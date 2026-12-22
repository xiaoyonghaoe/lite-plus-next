package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
)

// CoreRunner abstracts an embedded proxy core (sing-box or xray-core).
// Production builds use real in-process embedded SingBoxRunner and XrayRunner by default;
// ManagedCoreRunner remains available for lightweight mock unit tests.
type CoreRunner interface {
	Name() string
	Version() string
	Start(ctx context.Context, configJSON []byte) error
	Reload(ctx context.Context, configJSON []byte) error
	Stop(ctx context.Context) error
	DrainConnections(tag string) int
	ActiveConfig() []byte
	Running() bool
}

// NewCoreRunner returns a real in-process embedded runner for sing-box or xray-core.
func NewCoreRunner(coreName string) CoreRunner {
	switch coreName {
	case CoreXray:
		return NewXrayRunner(nil)
	default:
		return NewSingBoxRunner(nil)
	}
}

// ManagedCoreRunner is a pure-Go in-process CoreRunner supporting config JSON validation,
// hot-reload, rollback, and tracked active connection draining (critical for AnyTLS hot-reload).
type ManagedCoreRunner struct {
	name    string
	version string

	mu          sync.RWMutex
	running     bool
	activeCfg   []byte
	trackedConn map[string]map[net.Conn]struct{} // inboundTag -> active conns
	validator   func([]byte) error
}

// NewManagedCoreRunner constructs a pure-Go ManagedCoreRunner.
func NewManagedCoreRunner(name, version string) *ManagedCoreRunner {
	return &ManagedCoreRunner{
		name:        name,
		version:     version,
		trackedConn: make(map[string]map[net.Conn]struct{}),
	}
}

func (r *ManagedCoreRunner) Name() string    { return r.name }
func (r *ManagedCoreRunner) Version() string { return r.version }

func (r *ManagedCoreRunner) Start(ctx context.Context, configJSON []byte) error {
	return r.Reload(ctx, configJSON)
}

func (r *ManagedCoreRunner) Reload(_ context.Context, configJSON []byte) error {
	if len(configJSON) == 0 {
		return fmt.Errorf("%s config is empty", r.name)
	}
	var parsed map[string]any
	if err := json.Unmarshal(configJSON, &parsed); err != nil {
		return fmt.Errorf("%s invalid json config: %w", r.name, err)
	}
	if r.validator != nil {
		if err := r.validator(configJSON); err != nil {
			return err
		}
	}

	r.mu.Lock()
	r.activeCfg = append([]byte(nil), configJSON...)
	r.running = true
	r.mu.Unlock()
	return nil
}

func (r *ManagedCoreRunner) Stop(_ context.Context) error {
	r.mu.Lock()
	var all []net.Conn
	for tag, set := range r.trackedConn {
		for c := range set {
			all = append(all, c)
		}
		delete(r.trackedConn, tag)
	}
	r.running = false
	r.activeCfg = nil
	r.mu.Unlock()

	for _, c := range all {
		_ = c.Close()
	}
	return nil
}

// TrackConnection registers an active inbound TCP connection (e.g., AnyTLS client session pool)
// so DrainConnections can forcibly sever stale sessions on hot-reload.
func (r *ManagedCoreRunner) TrackConnection(tag string, c net.Conn) {
	if c == nil {
		return
	}
	r.mu.Lock()
	if r.trackedConn[tag] == nil {
		r.trackedConn[tag] = make(map[net.Conn]struct{})
	}
	r.trackedConn[tag][c] = struct{}{}
	r.mu.Unlock()
}

// UntrackConnection removes a closed connection from the active pool.
func (r *ManagedCoreRunner) UntrackConnection(tag string, c net.Conn) {
	r.mu.Lock()
	if set := r.trackedConn[tag]; set != nil {
		delete(set, c)
		if len(set) == 0 {
			delete(r.trackedConn, tag)
		}
	}
	r.mu.Unlock()
}

// DrainConnections forcibly closes all active connections for tag (or all tags if tag == "").
// Essential for AnyTLS hot-reload to prevent dead client session pools (Spec Section 2.1.B).
func (r *ManagedCoreRunner) DrainConnections(tag string) int {
	r.mu.Lock()
	var toClose []net.Conn
	if tag == "" {
		for k, set := range r.trackedConn {
			for c := range set {
				toClose = append(toClose, c)
			}
			delete(r.trackedConn, k)
		}
	} else if set := r.trackedConn[tag]; set != nil {
		for c := range set {
			toClose = append(toClose, c)
		}
		delete(r.trackedConn, tag)
	}
	r.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

func (r *ManagedCoreRunner) ActiveConfig() []byte {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]byte(nil), r.activeCfg...)
}

func (r *ManagedCoreRunner) Running() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.running
}
