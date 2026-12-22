package ws

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	pingInterval   = 15 * time.Second
	offlineGrace   = 15 * time.Second
	defaultRPCTime = 15 * time.Second
	maxWSReadLimit = 8 * 1024 * 1024 // 8 MiB matching Agent wsclient.Client
)

// FrameHandler handles an incoming frame from an authenticated Agent connection.
type FrameHandler func(ctx context.Context, nodeUUID string, frame wsproto.Frame) (*wsproto.Frame, error)

// NodeStateHook is invoked when a node connects or confirms offline after the 15s debounce grace period.
type NodeStateHook func(ctx context.Context, nodeUUID string, online bool)

type agentConn struct {
	nodeUUID  string
	ws        *websocket.Conn
	queue     *wsproto.PriorityQueue
	seq       atomic.Uint64
	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once

	pendingMu sync.Mutex
	pending   map[string]chan wsproto.Frame
}

func (ac *agentConn) markClosed() {
	ac.closeOnce.Do(func() {
		close(ac.done)
	})
}

// Hub manages multiplexed WSS connections from VPS Agents at /api/agent/ws.
type Hub struct {
	db     *sql.DB
	keys   *crypto.KeyRing
	logger *slog.Logger

	mu       sync.RWMutex
	conns    map[string]*agentConn
	handlers map[string]FrameHandler
	onState  []NodeStateHook
	grace    map[string]*time.Timer
}

// NewHub constructs a WSS Hub backed by SQLite for agent token + 24h grace authentication.
func NewHub(sqlDB *sql.DB, keys *crypto.KeyRing, logger *slog.Logger) *Hub {
	if logger == nil {
		logger = slog.Default()
	}
	return &Hub{
		db:       sqlDB,
		keys:     keys,
		logger:   logger,
		conns:    make(map[string]*agentConn),
		handlers: make(map[string]FrameHandler),
		grace:    make(map[string]*time.Timer),
	}
}

// RegisterHandler registers a handler for a specific wsproto frame type (used by Workers B/C).
func (h *Hub) RegisterHandler(frameType string, handler FrameHandler) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.handlers[frameType] = handler
}

// OnNodeState registers a callback notified on agent connect / debounced offline transitions.
func (h *Hub) OnNodeState(fn NodeStateHook) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onState = append(h.onState, fn)
}

// OnlineNodes returns the list of currently connected node UUIDs.
func (h *Hub) OnlineNodes() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]string, 0, len(h.conns))
	for id := range h.conns {
		out = append(out, id)
	}
	return out
}

// SendFrame enqueues an outbound frame to a connected agent via its 4-tier PriorityQueue.
func (h *Hub) SendFrame(nodeUUID string, frame wsproto.Frame) error {
	h.mu.RLock()
	ac, ok := h.conns[nodeUUID]
	h.mu.RUnlock()
	if !ok {
		return apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "target agent is offline")
	}
	if frame.Seq == 0 {
		frame.Seq = ac.seq.Add(1)
	}
	if frame.TS == 0 {
		frame.TS = time.Now().UTC().Unix()
	}
	return ac.queue.Push(frame)
}

// CallRPC sends a request frame to nodeUUID and awaits the correlated response frame.
func (h *Hub) CallRPC(ctx context.Context, nodeUUID, frameType string, payload any) (wsproto.Frame, error) {
	h.mu.RLock()
	ac, ok := h.conns[nodeUUID]
	h.mu.RUnlock()
	if !ok {
		return wsproto.Frame{}, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "target agent is offline")
	}

	reqID, err := crypto.NewUUIDv4()
	if err != nil {
		return wsproto.Frame{}, err
	}
	frame, err := wsproto.NewFrame(frameType, reqID, ac.seq.Add(1), payload)
	if err != nil {
		return wsproto.Frame{}, err
	}

	ch := make(chan wsproto.Frame, 1)
	ac.pendingMu.Lock()
	ac.pending[reqID] = ch
	ac.pendingMu.Unlock()
	defer func() {
		ac.pendingMu.Lock()
		delete(ac.pending, reqID)
		ac.pendingMu.Unlock()
	}()

	if err := ac.queue.Push(frame); err != nil {
		return wsproto.Frame{}, err
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultRPCTime)
		defer cancel()
	}

	select {
	case resp := <-ch:
		if resp.Error != nil {
			return resp, resp.Error
		}
		return resp, nil
	case <-ac.done:
		return wsproto.Frame{}, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "target agent disconnected")
	case <-ctx.Done():
		return wsproto.Frame{}, apierr.New(http.StatusGatewayTimeout, apierr.CodeAgentRPCTimeout, "agent RPC timed out")
	}
}

// ServeHTTP upgrades an authenticated Agent request at /api/agent/ws.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		apierr.WriteError(w, apierr.Unauthorized(apierr.CodeAuthRequired, "missing agent bearer token"))
		return
	}
	rawToken := strings.TrimSpace(authHeader[7:])
	nodeUUID, err := h.authenticateAgent(r.Context(), rawToken)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Agent is non-browser WSS client authenticated via Bearer token
	})
	if err != nil {
		h.logger.Warn("agent websocket accept failed", "node_uuid", nodeUUID, "err", err)
		return
	}
	conn.SetReadLimit(maxWSReadLimit)

	ctx, cancel := context.WithCancel(r.Context())
	ac := &agentConn{
		nodeUUID: nodeUUID,
		ws:       conn,
		queue:    wsproto.NewPriorityQueue(256),
		cancel:   cancel,
		done:     make(chan struct{}),
		pending:  make(map[string]chan wsproto.Frame),
	}

	hooks := h.registerConn(nodeUUID, ac)
	defer h.unregisterConn(nodeUUID, ac)

	// Start writeLoop and pingLoop BEFORE invoking OnNodeState(online=true) hooks asynchronously
	// so reconnect hooks performing SendFrame or CallRPC never deadlock waiting on readLoop/writeLoop.
	go h.writeLoop(ctx, ac)
	go h.pingLoop(ctx, ac)
	if len(hooks) > 0 {
		go func(hookList []NodeStateHook) {
			for _, fn := range hookList {
				fn(ctx, nodeUUID, true)
			}
		}(hooks)
	}
	h.readLoop(ctx, ac)
}

// authenticateAgent validates current token_hash or previous_token_hash within 24h grace window.
// When the new token succeeds while a previous token is still in grace, the previous token is cleared immediately.
func (h *Hub) authenticateAgent(ctx context.Context, rawToken string) (string, error) {
	if rawToken == "" {
		return "", apierr.Unauthorized(apierr.CodeAuthRequired, "empty agent token")
	}
	tokenHash, err := h.keys.HMACToken(crypto.PurposeAgentTokenHMAC, rawToken)
	if err != nil {
		return "", err
	}

	var uuid, prevHash string
	var prevExp sql.NullString
	err = h.db.QueryRowContext(ctx, `
		SELECT uuid, previous_token_hash, previous_token_expires_at
		FROM servers
		WHERE token_hash = ?
	`, tokenHash).Scan(&uuid, &prevHash, &prevExp)
	if err == nil {
		// Clear any active 24h grace token once the new primary token connects successfully.
		if prevHash != "" {
			_, _ = h.db.ExecContext(ctx, `
				UPDATE servers
				SET previous_token_hash = '', previous_token_expires_at = NULL, updated_at = ?
				WHERE uuid = ?
			`, db.FormatUTC(db.NowUTC()), uuid)
		}
		return uuid, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("lookup agent token: %w", err)
	}

	// Fallback: check 24h rotation grace token.
	err = h.db.QueryRowContext(ctx, `
		SELECT uuid, previous_token_expires_at
		FROM servers
		WHERE previous_token_hash = ?
	`, tokenHash).Scan(&uuid, &prevExp)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", apierr.Unauthorized(apierr.CodeAuthRequired, "invalid agent token")
		}
		return "", fmt.Errorf("lookup agent grace token: %w", err)
	}
	if !prevExp.Valid || prevExp.String == "" {
		return "", apierr.Unauthorized(apierr.CodeAuthRequired, "agent grace token expired")
	}
	expTime, err := db.ParseUTC(prevExp.String)
	if err != nil || !expTime.After(db.NowUTC()) {
		return "", apierr.Unauthorized(apierr.CodeAuthRequired, "agent grace token expired")
	}
	return uuid, nil
}

func (h *Hub) registerConn(nodeUUID string, ac *agentConn) []NodeStateHook {
	h.mu.Lock()
	if timer, ok := h.grace[nodeUUID]; ok {
		timer.Stop()
		delete(h.grace, nodeUUID)
	}
	if old, exists := h.conns[nodeUUID]; exists {
		old.markClosed()
		old.cancel()
		old.queue.Close()
		_ = old.ws.Close(websocket.StatusGoingAway, "superseded by newer connection")
	}
	h.conns[nodeUUID] = ac
	hooks := append([]NodeStateHook(nil), h.onState...)
	h.mu.Unlock()

	nowStr := db.FormatUTC(db.NowUTC())
	_, _ = h.db.Exec(`UPDATE servers SET online = 1, last_seen_at = ?, updated_at = ? WHERE uuid = ?`, nowStr, nowStr, nodeUUID)
	return hooks
}

func (h *Hub) unregisterConn(nodeUUID string, ac *agentConn) {
	ac.markClosed()
	ac.cancel()
	ac.queue.Close()
	_ = ac.ws.Close(websocket.StatusNormalClosure, "closing")

	h.mu.Lock()
	current, ok := h.conns[nodeUUID]
	if ok && current == ac {
		delete(h.conns, nodeUUID)
		h.grace[nodeUUID] = time.AfterFunc(offlineGrace, func() {
			h.markNodeOfflineIfDisconnected(nodeUUID)
		})
	}
	h.mu.Unlock()
}

func (h *Hub) markNodeOfflineIfDisconnected(nodeUUID string) {
	h.mu.Lock()
	if _, reconnected := h.conns[nodeUUID]; reconnected {
		delete(h.grace, nodeUUID)
		h.mu.Unlock()
		return
	}
	delete(h.grace, nodeUUID)
	hooks := append([]NodeStateHook(nil), h.onState...)
	h.mu.Unlock()

	nowStr := db.FormatUTC(db.NowUTC())
	_, _ = h.db.Exec(`UPDATE servers SET online = 0, updated_at = ? WHERE uuid = ?`, nowStr, nodeUUID)
	for _, fn := range hooks {
		fn(context.Background(), nodeUUID, false)
	}
}

func (h *Hub) readLoop(ctx context.Context, ac *agentConn) {
	for {
		// Liveness is enforced by pingLoop (15s Ping / 10s Pong timeout -> ac.cancel()).
		_, data, err := ac.ws.Read(ctx)
		if err != nil {
			return
		}

		frame, err := wsproto.UnmarshalFrame(data)
		if err != nil {
			h.logger.Warn("invalid agent ws frame", "node_uuid", ac.nodeUUID, "err", err)
			continue
		}

		// Deliver RPC reply if correlated with a pending outbound request.
		if frame.RequestID != "" {
			ac.pendingMu.Lock()
			ch, isReply := ac.pending[frame.RequestID]
			ac.pendingMu.Unlock()
			if isReply {
				select {
				case ch <- frame:
				default:
				}
				continue
			}
		}

		h.mu.RLock()
		handler := h.handlers[frame.Type]
		h.mu.RUnlock()
		if handler == nil {
			continue
		}

		go func(f wsproto.Frame) {
			reply, err := handler(ctx, ac.nodeUUID, f)
			if err != nil {
				apiErr, ok := err.(*apierr.Error)
				if !ok {
					apiErr = apierr.Internal(err.Error())
				}
				if f.RequestID != "" {
					_ = ac.queue.PushWithPriority(wsproto.NewErrorReply(f.Type, f.RequestID, ac.seq.Add(1), apiErr), wsproto.PriorityCritical)
				}
				return
			}
			if reply != nil {
				if reply.Seq == 0 {
					reply.Seq = ac.seq.Add(1)
				}
				_ = ac.queue.PushWithPriority(*reply, wsproto.PriorityCritical)
			}
		}(frame)
	}
}

func (h *Hub) writeLoop(ctx context.Context, ac *agentConn) {
	for {
		frame, err := ac.queue.Pop(ctx)
		if err != nil {
			return
		}
		raw, err := wsproto.MarshalFrame(frame)
		if err != nil {
			continue
		}
		writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = ac.ws.Write(writeCtx, websocket.MessageText, raw)
		cancel()
		if err != nil {
			ac.cancel()
			return
		}
	}
}

func (h *Hub) pingLoop(ctx context.Context, ac *agentConn) {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := ac.ws.Ping(pingCtx)
			cancel()
			if err != nil {
				ac.cancel()
				return
			}
		}
	}
}
