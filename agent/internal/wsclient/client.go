package wsclient

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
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
	ReadTimeout        time.Duration
	PingInterval       time.Duration
	Logger             *slog.Logger
}

// Handler handles an inbound RPC frame sent by the Panel.
type Handler func(ctx context.Context, frame wsproto.Frame) (*wsproto.Frame, error)

// Client maintains a persistent multiplexed WSS session with PriorityQueue,
// 512-slot request_id deduplication ring, and jittered exponential backoff reconnect.
type Client struct {
	cfg      Config
	queue    *wsproto.PriorityQueue
	dedup    *wsproto.RequestDedupRing
	seq      atomic.Uint64
	mu       sync.RWMutex
	handlers map[string]Handler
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
	return &Client{
		cfg:      cfg,
		queue:    wsproto.NewPriorityQueue(256),
		dedup:    wsproto.NewRequestDedupRing(wsproto.DefaultDedupRingSize),
		handlers: make(map[string]Handler),
	}
}

// RegisterHandler attaches an RPC handler for a wsproto frame type.
func (c *Client) RegisterHandler(frameType string, fn Handler) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handlers[frameType] = fn
}

// Enqueue schedules an outbound frame through the 4-tier PriorityQueue.
func (c *Client) Enqueue(frameType string, payload any) error {
	f, err := wsproto.NewFrame(frameType, "", c.seq.Add(1), payload)
	if err != nil {
		return err
	}
	return c.queue.Push(f)
}

// Run connects and stays connected until ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	attempt := 0
	for {
		if err := ctx.Err(); err != nil {
			c.queue.Close()
			return err
		}

		err := c.dialAndServe(ctx)
		if ctx.Err() != nil {
			c.queue.Close()
			return ctx.Err()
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

func (c *Client) dialAndServe(ctx context.Context) error {
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.cfg.BearerToken)
	if c.cfg.CFAccessClientID != "" && c.cfg.CFAccessSecret != "" {
		headers.Set("CF-Access-Client-Id", c.cfg.CFAccessClientID)
		headers.Set("CF-Access-Client-Secret", c.cfg.CFAccessSecret)
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	conn, _, err := websocket.Dial(dialCtx, c.cfg.Endpoint, &websocket.DialOptions{
		HTTPHeader: headers,
	})
	cancel()
	if err != nil {
		return fmt.Errorf("dial %s: %w", c.cfg.Endpoint, err)
	}
	defer func() { _ = conn.Close(websocket.StatusNormalClosure, "closing") }()

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()

	go c.writeLoop(connCtx, connCancel, conn)
	return c.readLoop(connCtx, conn)
}

func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn) error {
	for {
		readCtx, cancel := context.WithTimeout(ctx, c.cfg.ReadTimeout)
		_, data, err := conn.Read(readCtx)
		cancel()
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
			if reply != nil {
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
