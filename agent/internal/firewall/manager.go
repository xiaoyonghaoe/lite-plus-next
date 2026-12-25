package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// Backend abstracts OS-level firewall application, snapshot scanning, SSH temp sets, and integrity checks.
type Backend interface {
	Detect(ctx context.Context) (BackendKind, []string)
	ScanHostRules(ctx context.Context) ([]wsproto.FirewallRuleSpec, error)
	ApplyNFT(ctx context.Context, script string) error
	ExecSSHTemp(ctx context.Context, cmds [][]string) error
	VerifyIntegrity(ctx context.Context) (bool, error)
}

// PolicyAwareBackend is optionally implemented by OS backends (such as Linux PlatformBackend)
// that support falling back to iptables-restore / ip6tables-restore when nftables is absent.
type PolicyAwareBackend interface {
	ApplyPolicy(ctx context.Context, p wsproto.FirewallApplyPayload) error
	ClearPolicy(ctx context.Context) error
	ApplySSHTempPolicy(ctx context.Context, req wsproto.FirewallSSHTempPayload, sshPort int) error
}

// GeoPolicyBackend is optionally implemented by backends supporting nftables dynamic GeoIP sets.
type GeoPolicyBackend interface {
	ApplyPolicyWithScript(ctx context.Context, p wsproto.FirewallApplyPayload, nftScript string) error
	SupportsGeoIP(ctx context.Context) bool
}

// ConnectivityProbe checks whether the Agent can still reach the Panel after a firewall change.
type ConnectivityProbe func(ctx context.Context) error

// TamperCallback notifies Panel (event.notify: firewall_tampered) when self-heal triggers.
type TamperCallback func(detail string)

// Config configures the host static firewall Manager.
type Config struct {
	Layout          *agentrt.Layout
	Backend         Backend
	WatchdogProbe   ConnectivityProbe
	WatchdogTimeout time.Duration
	OnTamper        TamperCallback
	Logger          *slog.Logger
}

// Manager coordinates host static firewall policies, SSH native-TTL temp sets,
// 6-second connectivity watchdog auto-rollback, boot file persistence, and tamper self-heal.
type Manager struct {
	layout          *agentrt.Layout
	backend         Backend
	watchdogProbe   ConnectivityProbe
	watchdogTimeout time.Duration
	onTamper        TamperCallback
	logger          *slog.Logger

	mu           sync.Mutex
	activePolicy *wsproto.FirewallApplyPayload
	activeScript string
	capsCachedAt time.Time
	capsOK       bool
	capsVersion  int
}

// NewManager creates a host firewall Manager.
func NewManager(cfg Config) *Manager {
	if cfg.Layout == nil {
		cfg.Layout = agentrt.NewLayout("")
	}
	if cfg.Backend == nil {
		cfg.Backend = NewPlatformBackend()
	}
	if cfg.WatchdogTimeout <= 0 {
		cfg.WatchdogTimeout = WatchdogTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	m := &Manager{
		layout:          cfg.Layout,
		backend:         cfg.Backend,
		watchdogProbe:   cfg.WatchdogProbe,
		watchdogTimeout: cfg.WatchdogTimeout,
		onTamper:        cfg.OnTamper,
		logger:          cfg.Logger,
	}
	m.loadSavedSnapshot()
	return m
}

// Snapshot implements firewall.snapshot: detects active backend, conflicting managers, and host rules.
func (m *Manager) Snapshot(ctx context.Context) (wsproto.FirewallSnapshotResponse, error) {
	kind, conflicts := m.backend.Detect(ctx)
	hostRules, err := m.backend.ScanHostRules(ctx)
	if err != nil {
		return wsproto.FirewallSnapshotResponse{}, err
	}
	return wsproto.FirewallSnapshotResponse{
		Backend:      string(kind),
		ConflictMgrs: conflicts,
		HostRules:    hostRules,
	}, nil
}

// Apply implements firewall.apply with conflict checking, boot file persistence,
// and the mandatory 6-second connectivity watchdog auto-rollback (Spec Section 3.1).
func (m *Manager) Apply(ctx context.Context, raw wsproto.FirewallApplyPayload) (wsproto.GenericAckResponse, error) {
	norm, err := ValidateAndNormalizePayload(raw)
	if err != nil {
		return wsproto.GenericAckResponse{}, err
	}

	// Before enabling default_deny, always scan for conflicting ufw/firewalld managers.
	if norm.DefaultDenyV4 || norm.DefaultDenyV6 {
		_, conflicts := m.backend.Detect(ctx)
		if len(conflicts) > 0 {
			return wsproto.GenericAckResponse{}, apierr.Conflict(apierr.CodeConflict,
				fmt.Sprintf("cannot enable default_deny while conflicting firewall manager is active: %v", conflicts)).
				WithSuggestion("Disable ufw/firewalld or adopt existing host rules first")
		}
	}

	geoSets, err := loadGeoSets(ctx, m.layout.GeodataDir(), norm, nil)
	if err != nil {
		return wsproto.GenericAckResponse{}, fmt.Errorf("load firewall geoip sets: %w", err)
	}
	script := RenderNFTablesScriptWithGeoSets(norm, geoSets)

	m.mu.Lock()
	prevPolicy := m.activePolicy
	prevScript := m.activeScript
	m.mu.Unlock()

	if gb, ok := m.backend.(GeoPolicyBackend); ok {
		if err := gb.ApplyPolicyWithScript(ctx, norm, script); err != nil {
			return wsproto.GenericAckResponse{}, fmt.Errorf("apply firewall rules: %w", err)
		}
	} else if pb, ok := m.backend.(PolicyAwareBackend); ok {
		if err := pb.ApplyPolicy(ctx, norm); err != nil {
			return wsproto.GenericAckResponse{}, fmt.Errorf("apply firewall rules: %w", err)
		}
	} else if err := m.backend.ApplyNFT(ctx, script); err != nil {
		return wsproto.GenericAckResponse{}, fmt.Errorf("apply firewall rules: %w", err)
	}

	// 6-second connectivity watchdog: verify Panel reachability; immediately rollback on failure.
	if m.watchdogProbe != nil {
		probeCtx, cancel := context.WithTimeout(ctx, m.watchdogTimeout)
		probeErr := m.watchdogProbe(probeCtx)
		cancel()
		if probeErr != nil {
			m.logger.Error("firewall watchdog connectivity probe failed, rolling back immediately", "err", probeErr)
			if gb, ok := m.backend.(GeoPolicyBackend); ok && prevPolicy != nil && prevScript != "" {
				_ = gb.ApplyPolicyWithScript(context.Background(), *prevPolicy, prevScript)
			} else if pb, ok := m.backend.(PolicyAwareBackend); ok {
				if prevPolicy != nil {
					_ = pb.ApplyPolicy(context.Background(), *prevPolicy)
				} else {
					_ = pb.ClearPolicy(context.Background())
				}
			} else if prevScript != "" {
				_ = m.backend.ApplyNFT(context.Background(), prevScript)
			} else {
				// Rollback to permissive empty table.
				_ = m.backend.ApplyNFT(context.Background(), fmt.Sprintf("table inet %s\ndelete table inet %s\n", TableName, TableName))
			}
			return wsproto.GenericAckResponse{
				OK:         false,
				RolledBack: true,
				Detail:     fmt.Sprintf("connectivity watchdog failed within %s: %v", m.watchdogTimeout, probeErr),
			}, nil
		}
	}

	// Persist non-root boot file (/opt/lite-plus-agent/firewall-boot.nft) & JSON snapshot.
	if err := agentrt.AtomicWriteFile(m.layout.FirewallBootPath(), []byte(script), 0o640); err != nil {
		m.logger.Warn("failed persisting firewall-boot.nft", "err", err)
	}
	if snapBytes, err := json.MarshalIndent(norm, "", "  "); err == nil {
		_ = agentrt.AtomicWriteFile(m.layout.FirewallSnapshotPath(), snapBytes, 0o600)
	}

	m.mu.Lock()
	cp := norm
	m.activePolicy = &cp
	m.activeScript = script
	_ = prevPolicy
	m.mu.Unlock()

	return wsproto.GenericAckResponse{OK: true, Detail: "firewall applied"}, nil
}

// Adopt applies the new managed ruleset first, and only on success invokes disableHostFn
// to disable legacy host rules (Spec Section 3.1).
func (m *Manager) Adopt(ctx context.Context, raw wsproto.FirewallApplyPayload, disableHostFn func(context.Context) error) (wsproto.GenericAckResponse, error) {
	ack, err := m.Apply(ctx, raw)
	if err != nil || !ack.OK || ack.RolledBack {
		return ack, err
	}
	if disableHostFn != nil {
		if err := disableHostFn(ctx); err != nil {
			return ack, fmt.Errorf("managed rules applied, failed disabling legacy host rules: %w", err)
		}
	}
	return ack, nil
}

// ApplySSHTemp implements firewall.ssh_temp (open/close with native nftables timeout on @ssh_temp4/@ssh_temp6,
// or iptables LITEPLUS_SSH_TEMP fallback when nft is unavailable).
func (m *Manager) ApplySSHTemp(ctx context.Context, req wsproto.FirewallSSHTempPayload) (wsproto.GenericAckResponse, error) {
	if pb, ok := m.backend.(PolicyAwareBackend); ok {
		m.mu.Lock()
		sshPort := DefaultSSHPort
		if m.activePolicy != nil && m.activePolicy.SSHPort > 0 {
			sshPort = m.activePolicy.SSHPort
		}
		m.mu.Unlock()
		if err := pb.ApplySSHTempPolicy(ctx, req, sshPort); err != nil {
			return wsproto.GenericAckResponse{}, err
		}
		return wsproto.GenericAckResponse{
			OK:     true,
			Detail: fmt.Sprintf("ssh_temp %s applied (%s)", req.Action, req.Scope),
		}, nil
	}
	cmds, err := BuildSSHTempNFTCommands(req)
	if err != nil {
		return wsproto.GenericAckResponse{}, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error())
	}
	if err := m.backend.ExecSSHTemp(ctx, cmds); err != nil {
		return wsproto.GenericAckResponse{}, err
	}
	return wsproto.GenericAckResponse{
		OK:     true,
		Detail: fmt.Sprintf("ssh_temp %s applied (%s)", req.Action, req.Scope),
	}, nil
}

// CheckAndHeal verifies whether the managed table is intact; if externally flushed/tampered,
// it immediately restores the active ruleset and fires the firewall_tampered event callback.
func (m *Manager) CheckAndHeal(ctx context.Context) bool {
	m.mu.Lock()
	script := m.activeScript
	pol := m.activePolicy
	m.mu.Unlock()
	if script == "" && pol == nil {
		return false
	}

	ok, err := m.backend.VerifyIntegrity(ctx)
	if err != nil || ok {
		return false
	}

	m.logger.Warn("firewall table tampered or flushed externally, self-healing")
	var healErr error
	if gb, ok := m.backend.(GeoPolicyBackend); ok && pol != nil && script != "" {
		healErr = gb.ApplyPolicyWithScript(ctx, *pol, script)
	} else if pb, ok := m.backend.(PolicyAwareBackend); ok && pol != nil {
		healErr = pb.ApplyPolicy(ctx, *pol)
	} else {
		healErr = m.backend.ApplyNFT(ctx, script)
	}
	if healErr != nil {
		m.logger.Error("firewall self-heal failed", "err", healErr)
		return false
	}
	if m.onTamper != nil {
		m.onTamper("table inet liteplus was altered or flushed externally and has been restored")
	}
	return true
}

// StartSelfHealLoop runs CheckAndHeal every 3 seconds (Spec Section 3.1).
func (m *Manager) StartSelfHealLoop(ctx context.Context) {
	ticker := time.NewTicker(TamperCheckEvery)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.CheckAndHeal(ctx)
			}
		}
	}()
}

// Capabilities reports agent firewall capability flags for metrics.system (cached 30s to avoid repeated exec).
func (m *Manager) Capabilities(ctx context.Context) (supported bool, version int) {
	m.mu.Lock()
	if !m.capsCachedAt.IsZero() && time.Since(m.capsCachedAt) < 30*time.Second {
		ok, ver := m.capsOK, m.capsVersion
		m.mu.Unlock()
		return ok, ver
	}
	m.mu.Unlock()

	kind, _ := m.backend.Detect(ctx)
	ok, ver := false, 0
	if kind == BackendNFTables || kind == BackendIPTables || kind == BackendNetsh || kind == BackendUFW || kind == BackendFirewalld {
		ok, ver = true, 1
	}

	m.mu.Lock()
	m.capsCachedAt = time.Now()
	m.capsOK = ok
	m.capsVersion = ver
	m.mu.Unlock()
	return ok, ver
}

// GeoIPSupported reports whether the active firewall backend supports nftables dynamic GeoIP sets.
func (m *Manager) GeoIPSupported(ctx context.Context) bool {
	if gb, ok := m.backend.(GeoPolicyBackend); ok {
		return gb.SupportsGeoIP(ctx)
	}
	kind, _ := m.backend.Detect(ctx)
	return kind == BackendNFTables
}

func (m *Manager) loadSavedSnapshot() {
	raw, err := os.ReadFile(m.layout.FirewallSnapshotPath())
	if err != nil || len(raw) == 0 {
		return
	}
	var p wsproto.FirewallApplyPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return
	}
	m.activePolicy = &p
	if bootRaw, berr := os.ReadFile(m.layout.FirewallBootPath()); berr == nil && len(bootRaw) > 0 {
		m.activeScript = string(bootRaw)
	} else {
		m.activeScript = RenderNFTablesScript(p)
	}
}
