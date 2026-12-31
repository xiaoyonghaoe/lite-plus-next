package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// ApplyResult summarizes a dual-core proxy.config.apply execution.
type ApplyResult struct {
	Revision       int64
	SingBoxActive  bool
	XrayActive     bool
	DrainedAnyTLS  int
	RolledBack     bool
	ActiveInbounds int
}

// Manager orchestrates both embedded proxy cores (sing-box + xray-core),
// the unified single-layer Interceptor, Geodata sync, local CertManager,
// AnyTLS hot-reload pool draining, and automatic rollback to last known good snapshot.
type Manager struct {
	layout        *agentrt.Layout
	logger        *slog.Logger
	singRunner    CoreRunner
	xrayRunner    CoreRunner
	mtprotoRunner *MTProtoRunner
	interceptor   *Interceptor
	geo           *GeoManager
	certs         *CertManager
	canOverlap    bool

	mu            sync.Mutex
	lastGood      *wsproto.ProxyConfigApplyPayload
	lastGoodSing  []byte
	lastGoodXray  []byte
	lastGoodBridges *BridgePlan
	onDecoyApply  func(context.Context, []wsproto.DecoySiteSpec) error
	onInboundsChg func(activeInbounds int)
}

// ManagerConfig configures the dual-core Proxy Manager.
type ManagerConfig struct {
	Layout        *agentrt.Layout
	SingRunner    CoreRunner
	XrayRunner    CoreRunner
	Logger        *slog.Logger
	OnDecoyApply  func(context.Context, []wsproto.DecoySiteSpec) error
	OnInboundsChg func(activeInbounds int)
}

// NewManager creates a dual-core Proxy Manager wired to real embedded sing-box and xray-core runners by default.
func NewManager(cfg ManagerConfig) *Manager {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	layout := cfg.Layout
	if layout == nil {
		layout = agentrt.NewLayout("")
	}
	interceptor := NewInterceptor(layout)
	if cfg.SingRunner == nil {
		cfg.SingRunner = NewSingBoxRunner(interceptor)
	}
	if cfg.XrayRunner == nil {
		xr := NewXrayRunner(interceptor)
		xr.SetGeodataDir(layout.GeodataDir())
		cfg.XrayRunner = xr
	} else if xr, ok := cfg.XrayRunner.(*XrayRunner); ok && xr != nil && xr.getGeodataDir() == "" {
		xr.SetGeodataDir(layout.GeodataDir())
	}
	m := &Manager{
		layout:        layout,
		logger:        cfg.Logger,
		singRunner:    cfg.SingRunner,
		xrayRunner:    cfg.XrayRunner,
		mtprotoRunner: NewMTProtoRunner(interceptor, cfg.Logger),
		interceptor:   interceptor,
		geo:           NewGeoManager(layout.GeodataDir(), cfg.Logger),
		certs:         NewCertManager(layout.CertsDir()),
		canOverlap:    DetectDualStackOverlap(),
		onDecoyApply:  cfg.OnDecoyApply,
		onInboundsChg: cfg.OnInboundsChg,
	}
	return m
}

func (m *Manager) Interceptor() *Interceptor { return m.interceptor }
func (m *Manager) Geo() *GeoManager          { return m.geo }
func (m *Manager) Certs() *CertManager       { return m.certs }
func (m *Manager) SingVersion() string       { return m.singRunner.Version() }
func (m *Manager) XrayVersion() string       { return m.xrayRunner.Version() }
func (m *Manager) DualStackOverlap() bool    { return m.canOverlap }
func (m *Manager) ActiveBusinessConns() int  { return m.interceptor.ActiveConnCount() }
func (m *Manager) IdleSeconds() int          { return m.interceptor.IdleSeconds() }

// RestoreLastGoodSnapshot loads proxy-snapshot.json from disk and applies it on Agent boot.
func (m *Manager) RestoreLastGoodSnapshot(ctx context.Context) error {
	raw, err := os.ReadFile(m.layout.ProxySnapshotPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var payload wsproto.ProxyConfigApplyPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}
	_, err = m.ApplyConfig(ctx, payload)
	return err
}

// ApplyConfig validates, syncs geodata, compiles sing-box & xray configs, drains AnyTLS pools,
// reloads both cores, and automatically rolls back to the last known good snapshot on failure.
func (m *Manager) ApplyConfig(ctx context.Context, payload wsproto.ProxyConfigApplyPayload) (ApplyResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := ValidateSnapshot(payload); err != nil {
		return ApplyResult{}, err
	}

	if len(payload.GeoAssets) > 0 {
		if err := m.geo.SyncAssets(ctx, payload.GeoAssets); err != nil {
			return ApplyResult{}, err
		}
	}

	bridgePlan, err := PlanCrossCoreBridges(payload)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("plan cross-core bridges: %w", err)
	}

	opts := CompileOptions{
		CertsDir:            m.layout.CertsDir(),
		GeodataDir:          m.layout.GeodataDir(),
		DualStackCanOverlap: m.canOverlap,
		BridgePlan:          bridgePlan,
	}
	singCfg, hasSing, err := CompileSingBoxConfig(payload, opts)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("compile sing-box config: %w", err)
	}
	xrayCfg, hasXray, err := CompileXrayConfig(payload, opts)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("compile xray config: %w", err)
	}
	hasMTProto := false
	for _, inb := range payload.Inbounds {
		if effectiveCore(inb) == CoreMTProto {
			hasMTProto = true
			break
		}
	}

	// Register any local file certificates (for both inbounds and decoy sites) for 1-minute SHA256 hot-watch.
	for _, inb := range payload.Inbounds {
		if cp := strSetting(inb.Settings, "cert_path"); cp != "" {
			_ = m.certs.WatchLocalFile(strSetting(inb.Settings, "cert_id"), cp, strSetting(inb.Settings, "key_path"))
		}
	}
	for _, dc := range payload.Decoys {
		if dc.CertPath != "" && dc.CertID != "" {
			_ = m.certs.WatchLocalFile(dc.CertID, dc.CertPath, dc.KeyPath)
		}
	}

	// Drain AnyTLS active connection pools prior to sing-box reload (Spec Section 2.1.B),
	// including any split dual-stack listener tags (<tag>__v1).
	drainedAnyTLS := 0
	for _, inb := range payload.Inbounds {
		if strings.EqualFold(inb.Protocol, "anytls") {
			addrs := FoldListenAddresses(inb.Listen, inb.Stack, m.canOverlap)
			for idx := range addrs {
				tag := inb.Tag
				if idx > 0 {
					tag = fmt.Sprintf("%s__v%d", inb.Tag, idx)
				}
				drainedAnyTLS += m.singRunner.DrainConnections(tag)
			}
		}
	}

	// Pre-populate interceptor policies & tag/auth_user maps before cores start accepting connections.
	// On reload failure, rollbackLocked restores lastGood credentials cleanly.
	m.interceptor.SetStatsEnabled(payload.StatsOn)
	m.interceptor.ApplyCredentials(payload.Inbounds)

	// Detect cross-core port handoff across sing-box, xray, and mtproto (e.g., switching :443
	// from xray -> sing-box or mtproto). Release ports held by the old core BEFORE reloading
	// the new core so bind() never fails with "address already in use".
	newSingPorts, newXrayPorts, newMTPorts := collectCorePorts(payload.Inbounds)
	var oldSingPorts, oldXrayPorts, oldMTPorts map[int]struct{}
	if m.lastGood != nil {
		oldSingPorts, oldXrayPorts, oldMTPorts = collectCorePorts(m.lastGood.Inbounds)
	}
	stopXrayFirst := m.xrayRunner.Running() && (!hasXray || m.lastGood == nil || portsOverlap(oldXrayPorts, newSingPorts) || portsOverlap(oldXrayPorts, newMTPorts))
	stopSingFirst := m.singRunner.Running() && (!hasSing || m.lastGood == nil || portsOverlap(oldSingPorts, newXrayPorts) || portsOverlap(oldSingPorts, newMTPorts))
	stopMTFirst := m.mtprotoRunner != nil && m.mtprotoRunner.Running() && (!hasMTProto || m.lastGood == nil || portsOverlap(oldMTPorts, newSingPorts) || portsOverlap(oldMTPorts, newXrayPorts))
	if stopXrayFirst {
		_ = m.xrayRunner.Stop(ctx)
	}
	if stopSingFirst {
		_ = m.singRunner.Stop(ctx)
	}
	if stopMTFirst {
		_ = m.mtprotoRunner.Stop(ctx)
	}

	// Apply sing-box core.
	var applyErr error
	if hasSing {
		applyErr = m.singRunner.Reload(ctx, singCfg)
	} else if m.singRunner.Running() {
		applyErr = m.singRunner.Stop(ctx)
	}

	// Apply xray-core if sing-box succeeded.
	if applyErr == nil {
		if hasXray {
			applyErr = m.xrayRunner.Reload(ctx, xrayCfg)
		} else if m.xrayRunner.Running() {
			applyErr = m.xrayRunner.Stop(ctx)
		}
	}

	// Apply embedded mtg-multi MTProto inbounds after sing-box & xray so optional outbound bridges are ready.
	if applyErr == nil && m.mtprotoRunner != nil {
		var mtBridges map[string]*CrossCoreBridge
		if bridgePlan != nil {
			mtBridges = bridgePlan.MTProtoOutbounds
		}
		if hasMTProto {
			applyErr = m.mtprotoRunner.Reload(ctx, payload.Inbounds, mtBridges, m.canOverlap)
		} else if m.mtprotoRunner.Running() {
			applyErr = m.mtprotoRunner.Stop(ctx)
		}
	}

	if applyErr != nil {
		// Automatic rollback to last known good snapshot.
		rolledBack := m.rollbackLocked(ctx)
		return ApplyResult{
			Revision:      payload.Revision,
			DrainedAnyTLS: drainedAnyTLS,
			RolledBack:    rolledBack,
		}, fmt.Errorf("apply proxy config failed (rolled_back=%v): %w", rolledBack, applyErr)
	}

	// Reconcile built-in decoy web server sites if wired.
	if m.onDecoyApply != nil {
		if err := m.onDecoyApply(ctx, payload.Decoys); err != nil {
			m.logger.Warn("decoy reconcile warning", "err", err)
		}
	}

	// Commit as last known good snapshot and persist to disk.
	cp := payload
	m.lastGood = &cp
	m.lastGoodSing = singCfg
	m.lastGoodXray = xrayCfg
	m.lastGoodBridges = bridgePlan
	if raw, err := json.MarshalIndent(payload, "", "  "); err == nil {
		_ = agentrt.AtomicWriteFile(m.layout.ProxySnapshotPath(), raw, 0o600)
	}
	if m.onInboundsChg != nil {
		m.onInboundsChg(len(payload.Inbounds))
	}

	return ApplyResult{
		Revision:       payload.Revision,
		SingBoxActive:  hasSing,
		XrayActive:     hasXray,
		DrainedAnyTLS:  drainedAnyTLS,
		ActiveInbounds: len(payload.Inbounds),
	}, nil
}

func collectCorePorts(inbounds []wsproto.ProxyInboundSpec) (singPorts, xrayPorts, mtPorts map[int]struct{}) {
	singPorts = make(map[int]struct{})
	xrayPorts = make(map[int]struct{})
	mtPorts = make(map[int]struct{})
	for _, inb := range inbounds {
		if inb.Port <= 0 {
			continue
		}
		switch effectiveCore(inb) {
		case CoreXray:
			xrayPorts[inb.Port] = struct{}{}
		case CoreMTProto:
			mtPorts[inb.Port] = struct{}{}
		default:
			singPorts[inb.Port] = struct{}{}
		}
	}
	return singPorts, xrayPorts, mtPorts
}

func portsOverlap(a, b map[int]struct{}) bool {
	for p := range a {
		if _, ok := b[p]; ok {
			return true
		}
	}
	return false
}

func (m *Manager) rollbackLocked(ctx context.Context) bool {
	if m.lastGood == nil {
		_ = m.singRunner.Stop(ctx)
		_ = m.xrayRunner.Stop(ctx)
		if m.mtprotoRunner != nil {
			_ = m.mtprotoRunner.Stop(ctx)
		}
		return false
	}
	// Stop all cores first so cross-core port swaps roll back without bind conflicts.
	_ = m.singRunner.Stop(ctx)
	_ = m.xrayRunner.Stop(ctx)
	if m.mtprotoRunner != nil {
		_ = m.mtprotoRunner.Stop(ctx)
	}
	ok := true
	if len(m.lastGoodSing) > 0 {
		if err := m.singRunner.Reload(ctx, m.lastGoodSing); err != nil {
			ok = false
		}
	}
	if len(m.lastGoodXray) > 0 {
		if err := m.xrayRunner.Reload(ctx, m.lastGoodXray); err != nil {
			ok = false
		}
	}
	if m.mtprotoRunner != nil {
		var mtBridges map[string]*CrossCoreBridge
		if m.lastGoodBridges != nil {
			mtBridges = m.lastGoodBridges.MTProtoOutbounds
		}
		if err := m.mtprotoRunner.Reload(ctx, m.lastGood.Inbounds, mtBridges, m.canOverlap); err != nil {
			ok = false
		}
	}
	m.interceptor.SetStatsEnabled(m.lastGood.StatsOn)
	m.interceptor.ApplyCredentials(m.lastGood.Inbounds)
	return ok
}

// ReloadLastGood triggers a hot-reload of the last known good config (e.g. after local cert rotation).
func (m *Manager) ReloadLastGood(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastGood == nil {
		return nil
	}
	if len(m.lastGoodSing) > 0 {
		for _, inb := range m.lastGood.Inbounds {
			if strings.EqualFold(inb.Protocol, "anytls") {
				addrs := FoldListenAddresses(inb.Listen, inb.Stack, m.canOverlap)
				for idx := range addrs {
					tag := inb.Tag
					if idx > 0 {
						tag = fmt.Sprintf("%s__v%d", inb.Tag, idx)
					}
					m.singRunner.DrainConnections(tag)
				}
			}
		}
		if err := m.singRunner.Reload(ctx, m.lastGoodSing); err != nil {
			return err
		}
	}
	if len(m.lastGoodXray) > 0 {
		if err := m.xrayRunner.Reload(ctx, m.lastGoodXray); err != nil {
			return err
		}
	}
	return nil
}

// Stop cleanly shuts down all embedded proxy cores.
func (m *Manager) Stop(ctx context.Context) {
	_ = m.singRunner.Stop(ctx)
	_ = m.xrayRunner.Stop(ctx)
	if m.mtprotoRunner != nil {
		_ = m.mtprotoRunner.Stop(ctx)
	}
}
