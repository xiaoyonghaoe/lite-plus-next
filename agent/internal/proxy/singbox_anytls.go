package proxy

import (
	"context"
	"net"
	"strings"
	"sync"

	anytls "github.com/anytls/sing-anytls"
	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	sbTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// anytlsConnPool tracks accepted client TCP connections per AnyTLS inbound tag
// so DrainConnections can forcibly close stale session pools on hot-reload.
type anytlsConnPool struct {
	mu    sync.Mutex
	conns map[string]map[net.Conn]struct{}
}

func newAnyTLSConnPool() *anytlsConnPool {
	return &anytlsConnPool{
		conns: make(map[string]map[net.Conn]struct{}),
	}
}

func (p *anytlsConnPool) add(tag string, c net.Conn) {
	if p == nil || c == nil {
		return
	}
	p.mu.Lock()
	if p.conns[tag] == nil {
		p.conns[tag] = make(map[net.Conn]struct{})
	}
	p.conns[tag][c] = struct{}{}
	p.mu.Unlock()
}

func (p *anytlsConnPool) remove(tag string, c net.Conn) {
	if p == nil || c == nil {
		return
	}
	p.mu.Lock()
	if set := p.conns[tag]; set != nil {
		delete(set, c)
		if len(set) == 0 {
			delete(p.conns, tag)
		}
	}
	p.mu.Unlock()
}

func (p *anytlsConnPool) drain(tag string) int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	var toClose []net.Conn
	if tag == "" {
		for k, set := range p.conns {
			for c := range set {
				toClose = append(toClose, c)
			}
			delete(p.conns, k)
		}
	} else if set := p.conns[tag]; set != nil {
		for c := range set {
			toClose = append(toClose, c)
		}
		delete(p.conns, tag)
	}
	p.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

func registerTrackedAnyTLSInbound(registry *inbound.Registry, pool *anytlsConnPool) {
	inbound.Register[option.AnyTLSInboundOptions](registry, C.TypeAnyTLS, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.AnyTLSInboundOptions) (adapter.Inbound, error) {
		return newTrackedAnyTLSInbound(ctx, router, logger, tag, options, pool)
	})
}

type trackedAnyTLSInbound struct {
	inbound.Adapter
	tlsConfig sbTLS.ServerConfig
	router    adapter.ConnectionRouterEx
	logger    logger.ContextLogger
	listener  *listener.Listener
	service   *anytls.Service
	pool      *anytlsConnPool

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

func newTrackedAnyTLSInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.AnyTLSInboundOptions, pool *anytlsConnPool) (adapter.Inbound, error) {
	inb := &trackedAnyTLSInbound{
		Adapter: inbound.NewAdapter(C.TypeAnyTLS, tag),
		router:  uot.NewRouter(router, logger),
		logger:  logger,
		pool:    pool,
		conns:   make(map[net.Conn]struct{}),
	}

	if options.TLS != nil && options.TLS.Enabled {
		tlsConfig, err := sbTLS.NewServer(ctx, logger, common.PtrValueOrDefault(options.TLS))
		if err != nil {
			return nil, err
		}
		inb.tlsConfig = tlsConfig
	}

	paddingScheme := padding.DefaultPaddingScheme
	if len(options.PaddingScheme) > 0 {
		paddingScheme = []byte(strings.Join(options.PaddingScheme, "\n"))
	}

	svc, err := anytls.NewService(anytls.ServiceConfig{
		Users: common.Map(options.Users, func(it option.AnyTLSUser) anytls.User {
			return anytls.User(it)
		}),
		PaddingScheme: paddingScheme,
		Handler:       (*trackedAnyTLSHandler)(inb),
		Logger:        logger,
	})
	if err != nil {
		return nil, err
	}
	inb.service = svc
	inb.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           []string{N.NetworkTCP},
		Listen:            options.ListenOptions,
		ConnectionHandler: inb,
	})
	return inb, nil
}

func (h *trackedAnyTLSInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if h.tlsConfig != nil {
		if err := h.tlsConfig.Start(); err != nil {
			return err
		}
		scope.Add(h.tlsConfig.Close)
	}
	// LIFO cleanup order: stop accepting first, then sever active client TCP sessions.
	scope.Add(h.closeActiveConns)
	if err := h.listener.Start(); err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	return nil
}

func (h *trackedAnyTLSInbound) trackConn(conn net.Conn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	h.conns[conn] = struct{}{}
	h.pool.add(h.Tag(), conn)
	return true
}

func (h *trackedAnyTLSInbound) untrackConn(conn net.Conn) {
	h.mu.Lock()
	delete(h.conns, conn)
	h.mu.Unlock()
	h.pool.remove(h.Tag(), conn)
}

func (h *trackedAnyTLSInbound) isClosed() bool {
	h.mu.Lock()
	closed := h.closed
	h.mu.Unlock()
	return closed
}

func (h *trackedAnyTLSInbound) closeActiveConns() error {
	h.mu.Lock()
	h.closed = true
	conns := make([]net.Conn, 0, len(h.conns))
	for conn := range h.conns {
		conns = append(conns, conn)
	}
	clear(h.conns)
	h.mu.Unlock()
	for _, conn := range conns {
		h.pool.remove(h.Tag(), conn)
		_ = conn.Close()
	}
	return nil
}

func (h *trackedAnyTLSInbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	rawConn := conn
	if !h.trackConn(rawConn) {
		N.CloseOnHandshakeFailure(rawConn, onClose, net.ErrClosed)
		return
	}
	defer h.untrackConn(rawConn)
	defer rawConn.Close()

	if h.tlsConfig != nil {
		tlsConn, err := sbTLS.ServerHandshake(ctx, conn, h.tlsConfig)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			if !h.isClosed() {
				h.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", metadata.Source, ": TLS handshake"))
			}
			return
		}
		conn = tlsConn
	}
	err := h.service.NewConnection(adapter.WithContext(ctx, &metadata), conn, metadata.Source, onClose)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		if !h.isClosed() {
			h.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", metadata.Source))
		}
	}
}

type trackedAnyTLSHandler trackedAnyTLSInbound

func (h *trackedAnyTLSHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	//nolint:staticcheck
	metadata.InboundDetour = h.listener.ListenOptions().Detour
	metadata.Source = source
	metadata.Destination = destination.Unwrap()
	if userName, _ := auth.UserFromContext[string](ctx); userName != "" {
		metadata.User = userName
	}
	h.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}
