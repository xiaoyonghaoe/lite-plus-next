package proxy

import (
	"context"
	"fmt"
	"net"
	"runtime/debug"
	"strings"
	"sync"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// SingBoxRunner embeds a real in-process sing-box instance using official include
// context registries, tracked AnyTLS session draining, automatic rollback on
// reload failure, and single-layer Interceptor accounting.
type SingBoxRunner struct {
	interceptor *Interceptor
	anytlsPool  *anytlsConnPool

	mu        sync.Mutex
	inst      *box.Box
	cancel    context.CancelFunc
	activeCfg []byte
}

// NewSingBoxRunner constructs a real in-process sing-box CoreRunner.
func NewSingBoxRunner(interceptor *Interceptor) *SingBoxRunner {
	return &SingBoxRunner{
		interceptor: interceptor,
		anytlsPool:  newAnyTLSConnPool(),
	}
}

func (r *SingBoxRunner) Name() string { return CoreSingBox }

func (r *SingBoxRunner) Version() string {
	if v := strings.TrimSpace(C.Version); v != "" && v != "unknown" {
		return v
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/sagernet/sing-box" && dep.Version != "" {
				return dep.Version
			}
		}
	}
	return "v1.14.3"
}

func (r *SingBoxRunner) Start(ctx context.Context, configJSON []byte) error {
	return r.Reload(ctx, configJSON)
}

// Reload parses configJSON first, stops any running sing-box instance, starts
// the new instance, and automatically rolls back to the previous working config
// if Start fails.
func (r *SingBoxRunner) Reload(_ context.Context, configJSON []byte) error {
	if len(configJSON) == 0 {
		return fmt.Errorf("sing-box config is empty")
	}

	// Parse & validate JSON against sing-box schema before touching the live instance.
	checkCtx := r.buildContext(context.Background())
	if _, err := singjson.UnmarshalExtendedContext[option.Options](checkCtx, configJSON); err != nil {
		return fmt.Errorf("sing-box parse config: %w", err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	prevCfg := append([]byte(nil), r.activeCfg...)
	wasRunning := r.inst != nil

	// Stop existing instance so ports can be cleanly rebound.
	r.stopLocked()

	inst, cancel, err := r.startLocked(configJSON)
	if err != nil {
		// Automatic rollback to previous working config if one was active.
		if wasRunning && len(prevCfg) > 0 {
			if rbInst, rbCancel, rbErr := r.startLocked(prevCfg); rbErr == nil {
				r.inst = rbInst
				r.cancel = rbCancel
				r.activeCfg = prevCfg
			}
		}
		return err
	}

	r.inst = inst
	r.cancel = cancel
	r.activeCfg = append([]byte(nil), configJSON...)
	return nil
}

func (r *SingBoxRunner) Stop(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	r.activeCfg = nil
	return nil
}

func (r *SingBoxRunner) DrainConnections(tag string) int {
	return r.anytlsPool.drain(tag)
}

func (r *SingBoxRunner) ActiveConfig() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.activeCfg...)
}

func (r *SingBoxRunner) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inst != nil
}

func (r *SingBoxRunner) buildContext(ctx context.Context) context.Context {
	return newSingBoxContextWithPool(ctx, r.anytlsPool)
}

func (r *SingBoxRunner) startLocked(configJSON []byte) (*box.Box, context.CancelFunc, error) {
	boxCtx, cancel := context.WithCancel(r.buildContext(context.Background()))
	opts, err := singjson.UnmarshalExtendedContext[option.Options](boxCtx, configJSON)
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("sing-box parse config: %w", err)
	}
	inst, err := box.New(box.Options{
		Context: boxCtx,
		Options: opts,
	})
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("sing-box init: %w", err)
	}
	if r.interceptor != nil {
		inst.Router().AppendTracker(&singBoxInterceptorTracker{in: r.interceptor})
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		cancel()
		return nil, nil, fmt.Errorf("sing-box start: %w", err)
	}
	return inst, cancel, nil
}

func (r *SingBoxRunner) stopLocked() {
	r.anytlsPool.drain("")
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
	if r.inst != nil {
		_ = r.inst.Close()
		r.inst = nil
	}
}

// singBoxInterceptorTracker bridges sing-box's adapter.ConnectionTracker directly
// into Lite-Plus Next's single-layer Interceptor (no loopback hop, no reflect/unsafe).
type singBoxInterceptorTracker struct {
	in *Interceptor
}

func (t *singBoxInterceptorTracker) extractMeta(metadata adapter.InboundContext) ConnMeta {
	clientIP := ""
	if metadata.Source.Addr.IsValid() {
		clientIP = metadata.Source.Addr.String()
	}
	targetDomain := strings.TrimSpace(metadata.Domain)
	if targetDomain == "" {
		targetDomain = strings.TrimSpace(metadata.Destination.Fqdn)
	}
	return t.in.ResolveMeta(metadata.Inbound, metadata.User, clientIP, targetDomain)
}

func (t *singBoxInterceptorTracker) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	if conn == nil || t.in == nil {
		return conn
	}
	meta := t.extractMeta(metadata)
	ic, err := t.in.InterceptConn(conn, meta)
	if err != nil {
		_ = conn.Close()
		return sbDeniedConn{Conn: conn}
	}
	return ic
}

func (t *singBoxInterceptorTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	if conn == nil || t.in == nil {
		return conn
	}
	meta := t.extractMeta(metadata)
	sess, err := t.in.InterceptSession(conn, meta)
	if err != nil {
		_ = conn.Close()
		return sbDeniedPacketConn{PacketConn: conn}
	}
	return &sbInterceptedPacketConn{
		PacketConn: conn,
		sess:       sess,
	}
}

func (t *singBoxInterceptorTracker) RoutedFlow(_ context.Context, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) tun.FlowTracker {
	return nil
}

type sbDeniedConn struct {
	net.Conn
}

func (sbDeniedConn) Read([]byte) (int, error)  { return 0, net.ErrClosed }
func (sbDeniedConn) Write([]byte) (int, error) { return 0, net.ErrClosed }

type sbDeniedPacketConn struct {
	N.PacketConn
}

func (sbDeniedPacketConn) ReadPacket(*buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, net.ErrClosed
}

func (sbDeniedPacketConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	if buffer != nil {
		buffer.Release()
	}
	return net.ErrClosed
}

type sbInterceptedPacketConn struct {
	N.PacketConn
	sess *InterceptedSession
}

func (c *sbInterceptedPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	dest, err := c.PacketConn.ReadPacket(buffer)
	if err == nil && buffer != nil && buffer.Len() > 0 {
		_ = c.sess.WaitRateLimit(context.Background(), buffer.Len())
		c.sess.AddUpload(int64(buffer.Len()))
	}
	return dest, err
}

func (c *sbInterceptedPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	n := 0
	if buffer != nil {
		n = buffer.Len()
		if n > 0 {
			if err := c.sess.WaitRateLimit(context.Background(), n); err != nil {
				buffer.Release()
				return err
			}
		}
	}
	err := c.PacketConn.WritePacket(buffer, destination)
	if err == nil && n > 0 {
		c.sess.AddDownload(int64(n))
	}
	return err
}

func (c *sbInterceptedPacketConn) Close() error {
	return c.sess.Close()
}
