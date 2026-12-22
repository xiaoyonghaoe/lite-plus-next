package wsclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// Locked exponential backoff schedule (1s -> 2s -> 5s -> 15s ± 30% jitter).
var backoffSteps = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	5 * time.Second,
	15 * time.Second,
}

// Config configures the Agent's single multiplexed WSS connection to Panel.
type Config struct {
	Endpoint           string
	BearerToken        string
	CFAccessClientID   string
	CFAccessSecret     string
	CACertPath         string
	TLSServerName      string
	InsecureSkipVerify bool
	AllowInsecureWS    bool
	ReadTimeout        time.Duration
	PingInterval       time.Duration
	PendingUsagePath   string
	Logger             *slog.Logger
}

// ValidateEndpoint enforces encrypted wss:// endpoints by default unless
// allowInsecureWS is explicitly enabled (for local unit tests only).
func ValidateEndpoint(endpoint string, allowInsecureWS bool) error {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return fmt.Errorf("agent endpoint is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid agent endpoint %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Host == "" {
		return fmt.Errorf("invalid agent endpoint %q: missing host", raw)
	}
	switch scheme {
	case "wss":
		return nil
	case "ws":
		if allowInsecureWS {
			return nil
		}
		return fmt.Errorf("plain ws:// endpoint %q is rejected by default; use wss:// or set LITE_AGENT_ALLOW_INSECURE_WS=true for local tests only", raw)
	default:
		return fmt.Errorf("unsupported agent endpoint scheme %q (expected wss://)", u.Scheme)
	}
}

// BuildTLSConfig constructs a hardened TLS client config supporting a custom
// Panel CA certificate PEM file (e.g. IP-HTTPS / private PKI), optional ServerName
// override, and optional InsecureSkipVerify fallback.
func BuildTLSConfig(cfg Config) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if caPath := strings.TrimSpace(cfg.CACertPath); caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %q: %w", caPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("CA certificate %q contains no valid PEM certificates", caPath)
		}
		tlsCfg.RootCAs = pool
	}
	if sni := strings.TrimSpace(cfg.TLSServerName); sni != "" {
		tlsCfg.ServerName = sni
	}
	if cfg.InsecureSkipVerify {
		tlsCfg.InsecureSkipVerify = true
	}
	return tlsCfg, nil
}

// Handler handles an inbound RPC frame sent by the Panel.
type Handler func(ctx context.Context, frame wsproto.Frame) (*wsproto.Frame, error)

// Client maintains a persistent multiplexed WSS session with 4-tier PriorityQueue,
// 512-slot request_id deduplication ring, pending-usage.json persistence/replay,
// Ping/Pong keepalive (15s/30s), and jittered exponential backoff reconnect.
type Client struct {
	cfg       Config
	queue     *wsproto.PriorityQueue
	dedup     *wsproto.RequestDedupRing
	pending   *PendingUsageStore
	seq       atomic.Uint64
	connected atomic.Bool

	mu        sync.RWMutex
	handlers  map[string]Handler
	onConnect []func(context.Context)
}

// New constructs a new Agent WSS Client wired to shared/wsproto contracts.
func New(cfg Config) *Client {
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 30 * time.Second
	}
	if cfg.PingInterval <= 0 {
		cfg.PingInterval = 15 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	pending, err := NewPendingUsageStore(cfg.PendingUsagePath)
	if err != nil {
		cfg.Logger.Warn("failed loading pending-usage.json, starting empty", "path", cfg.PendingUsagePath, "err", err)
		pending, _ = NewPendingUsageStore("")
		pending.path = cfg.PendingUsagePath
	}

	c := &Client{
		cfg:      cfg,
		queue:    wsproto.NewPriorityQueue(256),
		dedup:    wsproto.NewRequestDedupRing(wsproto.DefaultDedupRingSize),
		pending:  pending,
		handlers: make(map[string]Handler),
	}

	// Register built-in metrics.usage.ack handler to prune acknowledged usage batches.
	c.RegisterHandler(wsproto.TypeMetricsUsageAck, c.handleUsageAck)
	return c
}

// PendingUsage returns the underlying PendingUsageStore.
func (c *Client) PendingUsage() *PendingUsageStore {
	return c.pending
}

// IsConnected reports whether the WSS transport is currently active.
func (c *Client) IsConnected() bool {
	return c.connected.Load()
}

// OnConnect registers a callback invoked every time a WSS session is established.
func (c *Client) OnConnect(fn func(context.Context)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onConnect = append(c.onConnect, fn)
}

// RegisterHandler attaches an RPC handler for a wsproto frame type.
func (c *Client) RegisterHandler(frameType string, fn Handler) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handlers[frameType] = fn
}

// NextSeq allocates the next monotonic outbound sequence number.
func (c *Client) NextSeq() uint64 {
	return c.seq.Add(1)
}

// Enqueue schedules an outbound frame through the 4-tier PriorityQueue.
func (c *Client) Enqueue(frameType string, payload any) error {
	f, err := wsproto.NewFrame(frameType, "", c.seq.Add(1), payload)
	if err != nil {
		return err
	}
	return c.queue.Push(f)
}

// EnqueueWithPriority schedules an outbound frame at an explicit priority tier.
func (c *Client) EnqueueWithPriority(frameType string, payload any, prio wsproto.Priority) error {
	f, err := wsproto.NewFrame(frameType, "", c.seq.Add(1), payload)
	if err != nil {
		return err
	}
	return c.queue.PushWithPriority(f, prio)
}

// EnqueueUsage persists the batch to pending-usage.json and enqueues a metrics.usage frame.
func (c *Client) EnqueueUsage(batch wsproto.UsageMetricsPayload) error {
	if err := c.pending.Add(batch); err != nil {
		return err
	}
	return c.Enqueue(wsproto.TypeMetricsUsage, batch)
}

// ReplayPendingUsage re-enqueues all unacknowledged batches from pending-usage.json.
func (c *Client) ReplayPendingUsage() int {
	batches := c.pending.List()
	replayed := 0
	for _, b := range batches {
		if err := c.Enqueue(wsproto.TypeMetricsUsage, b); err == nil {
			replayed++
		}
	}
	return replayed
}

// SendEvent emits a high-visibility event.notify message to the Panel.
func (c *Client) SendEvent(kind, message string, meta map[string]any) error {
	return c.Enqueue(wsproto.TypeEventNotify, wsproto.EventNotifyPayload{
		Kind:    kind,
		Message: message,
		Meta:    meta,
	})
}

func (c *Client) handleUsageAck(_ context.Context, frame wsproto.Frame) (*wsproto.Frame, error) {
	var ack wsproto.UsageAckPayload
	if err := frame.DecodePayload(&ack); err != nil {
		return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid metrics.usage.ack payload")
	}
	if ack.OK && ack.BatchID != "" {
		if _, err := c.pending.Ack(ack.BatchID); err != nil {
			c.cfg.Logger.Warn("failed persisting usage ack", "batch_id", ack.BatchID, "err", err)
		}
	}
	return nil, nil
}

// Run connects and stays connected until ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	if err := ValidateEndpoint(c.cfg.Endpoint, c.cfg.AllowInsecureWS); err != nil {
		c.queue.Close()
		return err
	}
	if _, err := BuildTLSConfig(c.cfg); err != nil {
		c.queue.Close()
		return err
	}

	attempt := 0
	for {
		if err := ctx.Err(); err != nil {
			c.queue.Close()
			return err
		}

		connectedAt := time.Now()
		wasConnected, err := c.dialAndServe(ctx)
		if ctx.Err() != nil {
			c.queue.Close()
			return ctx.Err()
		}
		if wasConnected && time.Since(connectedAt) >= 5*time.Second {
			attempt = 0
		}

		delay := BackoffWithJitter(attempt)
		attempt++
		c.cfg.Logger.Warn("agent wss disconnected, scheduling reconnect", "err", err, "delay", delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			c.queue.Close()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// BackoffWithJitter returns the reconnect delay for attempt with ±30% random jitter.
func BackoffWithJitter(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	idx := attempt
	if idx >= len(backoffSteps) {
		idx = len(backoffSteps) - 1
	}
	base := float64(backoffSteps[idx])
	factor := 0.7 + rand.Float64()*0.6 // [0.7, 1.3]
	return time.Duration(base * factor)
}

func (c *Client) dialAndServe(ctx context.Context) (bool, error) {
	if err := ValidateEndpoint(c.cfg.Endpoint, c.cfg.AllowInsecureWS); err != nil {
		return false, err
	}

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.cfg.BearerToken)
	if c.cfg.CFAccessClientID != "" && c.cfg.CFAccessSecret != "" {
		headers.Set("CF-Access-Client-Id", c.cfg.CFAccessClientID)
		headers.Set("CF-Access-Client-Secret", c.cfg.CFAccessSecret)
	}

	opts := &websocket.DialOptions{
		HTTPHeader: headers,
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.cfg.Endpoint)), "wss://") {
		tlsCfg, err := BuildTLSConfig(c.cfg)
		if err != nil {
			return false, err
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = tlsCfg
		opts.HTTPClient = &http.Client{Transport: tr}
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	conn, _, err := websocket.Dial(dialCtx, c.cfg.Endpoint, opts)
	cancel()
	if err != nil {
		return false, fmt.Errorf("dial %s: %w", c.cfg.Endpoint, err)
	}
	// Allow generous message size for full config / cert / decoy snapshots (8 MiB).
	conn.SetReadLimit(8 * 1024 * 1024)
	defer func() {
		c.connected.Store(false)
		_ = conn.Close(websocket.StatusNormalClosure, "closing")
	}()

	c.connected.Store(true)
	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()

	// Replay any unacknowledged usage batches immediately upon connect/reconnect.
	if n := c.ReplayPendingUsage(); n > 0 {
		c.cfg.Logger.Info("replaying unacknowledged usage batches", "count", n)
	}

	c.mu.RLock()
	hooks := make([]func(context.Context), len(c.onConnect))
	copy(hooks, c.onConnect)
	c.mu.RUnlock()
	for _, fn := range hooks {
		go fn(connCtx)
	}

	go c.writeLoop(connCtx, connCancel, conn)
	go c.pingLoop(connCtx, connCancel, conn)
	return true, c.readLoop(connCtx, conn)
}

func (c *Client) pingLoop(ctx context.Context, cancel context.CancelFunc, conn *websocket.Conn) {
	ticker := time.NewTicker(c.cfg.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pingTimeout := c.cfg.ReadTimeout / 2
			if pingTimeout <= 0 || pingTimeout > 10*time.Second {
				pingTimeout = 10 * time.Second
			}
			pCtx, pCancel := context.WithTimeout(ctx, pingTimeout)
			err := conn.Ping(pCtx)
			pCancel()
			if err != nil {
				c.cfg.Logger.Warn("agent wss ping failed", "err", err)
				cancel()
				return
			}
		}
	}
}

func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn) error {
	for {
		// Liveness is enforced by pingLoop (PingInterval / <=10s Pong timeout -> cancels ctx),
		// so idle connections without inbound Panel->Agent RPC frames stay open cleanly.
		_, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}

		frame, err := wsproto.UnmarshalFrame(data)
		if err != nil {
			continue
		}
		if frame.RequestID != "" && !c.dedup.RecordIfNew(frame.RequestID) {
			c.cfg.Logger.Info("duplicate RPC request_id ignored", "request_id", frame.RequestID, "type", frame.Type)
			continue
		}

		c.mu.RLock()
		handler := c.handlers[frame.Type]
		c.mu.RUnlock()
		if handler == nil {
			continue
		}

		go func(f wsproto.Frame) {
			reply, err := handler(ctx, f)
			if err != nil {
				apiErr, ok := err.(*apierr.Error)
				if !ok {
					apiErr = apierr.Internal(err.Error())
				}
				if f.RequestID != "" {
					_ = c.queue.PushWithPriority(wsproto.NewErrorReply(f.Type, f.RequestID, c.seq.Add(1), apiErr), wsproto.PriorityCritical)
				}
				return
			}
			if reply != nil && f.RequestID != "" {
				if reply.Seq == 0 {
					reply.Seq = c.seq.Add(1)
				}
				_ = c.queue.PushWithPriority(*reply, wsproto.PriorityCritical)
			}
		}(frame)
	}
}

func (c *Client) writeLoop(ctx context.Context, cancel context.CancelFunc, conn *websocket.Conn) {
	for {
		frame, err := c.queue.Pop(ctx)
		if err != nil {
			return
		}
		raw, err := wsproto.MarshalFrame(frame)
		if err != nil {
			continue
		}
		wCtx, wCancel := context.WithTimeout(ctx, 10*time.Second)
		err = conn.Write(wCtx, websocket.MessageText, raw)
		wCancel()
		if err != nil {
			cancel()
			return
		}
	}
}
