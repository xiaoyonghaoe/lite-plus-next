package protection

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	TableName             = "liteplus_protection"
	ChainName             = "input"
	ChainPriority         = -200 // Executes BEFORE static firewall (-150)
	DefaultBanDurationSec = 600
)

// PermanentBanExpiry matches Spec Section 3.2 (9999-12-31T23:59:59Z).
var PermanentBanExpiry = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix()

// Backend abstracts Linux nftables execution for liteplus_protection.
type Backend interface {
	ApplyNFT(ctx context.Context, script string) error
	ExecNFT(ctx context.Context, args []string) error
	Available() bool
}

// HitCallback reports L7/L4 protection hits to Panel via event.notify (protection_hit).
type HitCallback func(meta map[string]any)

type banEntry struct {
	IP          string
	ReasonType  string // local | shared | manual
	GroupID     string
	DurationSec int
	ExpiresAt   int64
}

// Config configures the Dynamic Protection Manager.
type Config struct {
	Backend Backend
	OnHit   HitCallback
	Logger  *slog.Logger
}

// Manager implements `table inet liteplus_protection` (priority -200),
// whitelist auto-unban, timeout/permanent bans, SYN rate limit, single-IP TCP conn_limit,
// and protection group snapshot synchronization.
type Manager struct {
	backend Backend
	onHit   HitCallback
	logger  *slog.Logger

	mu             sync.RWMutex
	enabled        bool
	runtimeEnabled bool
	whitelist      []netip.Prefix
	policies       []wsproto.ProtectionPolicySpec
	bans           map[string]banEntry // canonical IP -> banEntry
}

// NewManager creates a Dynamic Protection Manager.
func NewManager(cfg Config) *Manager {
	if cfg.Backend == nil {
		cfg.Backend = NewPlatformBackend()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Manager{
		backend: cfg.Backend,
		onHit:   cfg.OnHit,
		logger:  cfg.Logger,
		bans:    make(map[string]banEntry),
	}
}

// Available reports whether the underlying host supports dynamic nftables protection.
func (m *Manager) Available() bool {
	return m.backend.Available()
}

// RenderNFTablesScript builds the deterministic `table inet liteplus_protection` ruleset
// matching Spec Section 3.2 exact data-plane execution order:
//  1. iif lo return
//  2. ct state established,related ct direction reply return
//  3. ip saddr @wl4 return / ip6 saddr @wl6 return
//  4. ip saddr @ban4 drop / ip6 saddr @ban6 drop
//  5. Per-policy L4 SYN rate limit (60s dynamic meter) and single-IP TCP conn_limit
func RenderNFTablesScript(enabled bool, wl []netip.Prefix, bans map[string]banEntry, policies []wsproto.ProtectionPolicySpec, nowUnix int64) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("table inet %s\n", TableName))
	b.WriteString(fmt.Sprintf("delete table inet %s\n", TableName))
	if !enabled {
		return b.String()
	}

	b.WriteString(fmt.Sprintf("\ntable inet %s {\n", TableName))

	// Whitelist sets (@wl4 / @wl6)
	var wl4, wl6 []string
	for _, p := range wl {
		if p.Addr().Is4() {
			wl4 = append(wl4, p.String())
		} else {
			wl6 = append(wl6, p.String())
		}
	}
	b.WriteString("    set wl4 {\n        type ipv4_addr\n        flags interval\n")
	if len(wl4) > 0 {
		b.WriteString("        elements = { " + strings.Join(wl4, ", ") + " }\n")
	}
	b.WriteString("    }\n")
	b.WriteString("    set wl6 {\n        type ipv6_addr\n        flags interval\n")
	if len(wl6) > 0 {
		b.WriteString("        elements = { " + strings.Join(wl6, ", ") + " }\n")
	}
	b.WriteString("    }\n")

	// Dynamic ban sets (@ban4 / @ban6) supporting both timeout and permanent bans.
	var ban4, ban6 []string
	for _, entry := range bans {
		addr, err := netip.ParseAddr(entry.IP)
		if err != nil {
			continue
		}
		elem := addr.String()
		if entry.DurationSec >= 0 && entry.ExpiresAt > 0 && entry.ExpiresAt < PermanentBanExpiry {
			rem := entry.ExpiresAt - nowUnix
			if rem <= 0 {
				continue
			}
			elem = fmt.Sprintf("%s timeout %ds", addr.String(), rem)
		}
		if addr.Is4() {
			ban4 = append(ban4, elem)
		} else {
			ban6 = append(ban6, elem)
		}
	}
	b.WriteString("    set ban4 {\n        type ipv4_addr\n        flags timeout\n")
	if len(ban4) > 0 {
		b.WriteString("        elements = { " + strings.Join(ban4, ", ") + " }\n")
	}
	b.WriteString("    }\n")
	b.WriteString("    set ban6 {\n        type ipv6_addr\n        flags timeout\n")
	if len(ban6) > 0 {
		b.WriteString("        elements = { " + strings.Join(ban6, ", ") + " }\n")
	}
	b.WriteString("    }\n\n")

	b.WriteString(fmt.Sprintf("    chain %s {\n", ChainName))
	b.WriteString(fmt.Sprintf("        type filter hook input priority %d; policy accept;\n", ChainPriority))
	b.WriteString("        iif lo return\n")
	// Allows reply packets for outbound connections originated by this host,
	// while still immediately severing already-established inbound connections from banned IPs!
	b.WriteString("        ct state established,related ct direction reply return\n")
	b.WriteString("        ip saddr @wl4 return\n")
	b.WriteString("        ip6 saddr @wl6 return\n")
	b.WriteString("        ip saddr @ban4 drop\n")
	b.WriteString("        ip6 saddr @ban6 drop\n")

	for idx, pol := range policies {
		mode := strings.ToLower(strings.TrimSpace(pol.Mode))
		if mode != "observe" && mode != "enforce" {
			mode = "observe"
		}
		proto := strings.ToLower(strings.TrimSpace(pol.Protocol))
		if proto == "" {
			proto = "tcp"
		}
		if proto != "tcp" || pol.Port <= 0 || pol.Port > 65535 {
			continue
		}
		verdict := "counter"
		if mode == "enforce" {
			verdict = "counter drop"
		}
		// SYN rate limit with 60s dynamic meter.
		if pol.SynRate > 0 {
			burst := pol.SynBurst
			if burst <= 0 {
				burst = pol.SynRate * 2
			}
			b.WriteString(fmt.Sprintf("        tcp dport %d tcp flags syn meter syn4_%d size 65535 { ip saddr timeout 60s limit rate over %d/second burst %d packets } %s comment \"pol:%s:syn\"\n",
				pol.Port, idx, pol.SynRate, burst, verdict, pol.ID))
			b.WriteString(fmt.Sprintf("        tcp dport %d tcp flags syn meter syn6_%d size 65535 { ip6 saddr timeout 60s limit rate over %d/second burst %d packets } %s comment \"pol:%s:syn6\"\n",
				pol.Port, idx, pol.SynRate, burst, verdict, pol.ID))
		}
		// Single-IP concurrent TCP connection limit (ct count over N).
		if pol.ConnLimit > 0 {
			b.WriteString(fmt.Sprintf("        tcp dport %d ct state new meter conn4_%d size 65535 { ip saddr ct count over %d } %s comment \"pol:%s:conn\"\n",
				pol.Port, idx, pol.ConnLimit, verdict, pol.ID))
			b.WriteString(fmt.Sprintf("        tcp dport %d ct state new meter conn6_%d size 65535 { ip6 saddr ct count over %d } %s comment \"pol:%s:conn6\"\n",
				pol.Port, idx, pol.ConnLimit, verdict, pol.ID))
		}
	}

	b.WriteString("    }\n}\n")
	return b.String()
}

// Apply implements protection.apply: updates whitelist (auto-unbanning any newly whitelisted IPs),
// policies, and reconciles `table inet liteplus_protection`.
func (m *Manager) Apply(ctx context.Context, p wsproto.ProtectionApplyPayload) (wsproto.GenericAckResponse, error) {
	wl := make([]netip.Prefix, 0, len(p.WhitelistCIDRs))
	for _, raw := range p.WhitelistCIDRs {
		pfx, err := parsePrefixOrAddr(raw)
		if err != nil {
			return wsproto.GenericAckResponse{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid whitelist cidr %q: %v", raw, err))
		}
		wl = append(wl, pfx)
	}

	m.mu.Lock()
	m.enabled = p.Enabled && p.RuntimeEnabled
	m.runtimeEnabled = p.RuntimeEnabled
	m.whitelist = wl
	m.policies = append([]wsproto.ProtectionPolicySpec(nil), p.Policies...)

	// Whitelist linkage auto-unban: immediately remove any active ban covered by new whitelist.
	for ip := range m.bans {
		if addr, err := netip.ParseAddr(ip); err == nil && isWhitelisted(addr, wl) {
			delete(m.bans, ip)
		}
	}
	script := RenderNFTablesScript(m.enabled, m.whitelist, m.bans, m.policies, time.Now().UTC().Unix())
	m.mu.Unlock()

	if err := m.backend.ApplyNFT(ctx, script); err != nil {
		return wsproto.GenericAckResponse{}, err
	}
	return wsproto.GenericAckResponse{OK: true, Detail: "protection applied"}, nil
}

// ApplyBan implements protection.ban (ban/unban, supporting timeout or <0 permanent bans).
// Whitelisted IPs are strictly protected from being banned.
func (m *Manager) ApplyBan(ctx context.Context, req wsproto.ProtectionBanPayload) (wsproto.GenericAckResponse, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil {
		return wsproto.GenericAckResponse{}, apierr.BadRequest(apierr.CodeInvalidArgument, fmt.Sprintf("invalid ip %q", req.IP))
	}
	addr = addr.Unmap()
	ipStr := addr.String()
	setName := "ban4"
	if addr.Is6() {
		setName = "ban6"
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	m.mu.Lock()
	defer m.mu.Unlock()

	switch action {
	case "unban":
		delete(m.bans, ipStr)
		if m.enabled {
			_ = m.backend.ExecNFT(ctx, []string{"delete", "element", "inet", TableName, setName, fmt.Sprintf("{ %s }", ipStr)})
		}
		return wsproto.GenericAckResponse{OK: true, Detail: "unbanned " + ipStr}, nil

	case "ban":
		if isWhitelisted(addr, m.whitelist) {
			return wsproto.GenericAckResponse{OK: true, Detail: "skipped whitelisted ip " + ipStr}, nil
		}
		now := time.Now().UTC().Unix()
		dur := req.DurationSec
		var expiresAt int64
		var elemExpr string
		if dur < 0 {
			expiresAt = PermanentBanExpiry
			elemExpr = fmt.Sprintf("{ %s }", ipStr)
		} else {
			if dur == 0 {
				dur = DefaultBanDurationSec
			}
			expiresAt = req.ExpiresAt
			if expiresAt <= now {
				expiresAt = now + int64(dur)
			}
			elemExpr = fmt.Sprintf("{ %s timeout %ds }", ipStr, expiresAt-now)
		}
		m.bans[ipStr] = banEntry{
			IP:          ipStr,
			ReasonType:  req.ReasonType,
			GroupID:     req.GroupID,
			DurationSec: dur,
			ExpiresAt:   expiresAt,
		}
		if m.enabled {
			if err := m.backend.ExecNFT(ctx, []string{"add", "element", "inet", TableName, setName, elemExpr}); err != nil {
				return wsproto.GenericAckResponse{}, err
			}
		}
		return wsproto.GenericAckResponse{OK: true, Detail: "banned " + ipStr}, nil

	default:
		return wsproto.GenericAckResponse{}, apierr.BadRequest(apierr.CodeInvalidArgument, fmt.Sprintf("unsupported action %q", req.Action))
	}
}

// ApplyGroupSnapshot implements protection.group_snapshot: replaces all shared bans for GroupID
// (an empty snapshot clears shared bans when a node leaves a protection group).
func (m *Manager) ApplyGroupSnapshot(ctx context.Context, snap wsproto.ProtectionGroupSnapshotPayload) (wsproto.GenericAckResponse, error) {
	now := time.Now().UTC().Unix()
	m.mu.Lock()
	// Remove previous shared bans belonging to this group (or all shared bans if group_id == "").
	for ip, entry := range m.bans {
		if entry.ReasonType == "shared" && (snap.GroupID == "" || entry.GroupID == snap.GroupID) {
			delete(m.bans, ip)
		}
	}
	for _, b := range snap.Bans {
		addr, err := netip.ParseAddr(strings.TrimSpace(b.IP))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if isWhitelisted(addr, m.whitelist) {
			continue
		}
		dur := b.DurationSec
		exp := b.ExpiresAt
		if dur < 0 {
			exp = PermanentBanExpiry
		} else if exp <= now {
			if dur == 0 {
				dur = DefaultBanDurationSec
			}
			exp = now + int64(dur)
		}
		m.bans[addr.String()] = banEntry{
			IP:          addr.String(),
			ReasonType:  "shared",
			GroupID:     snap.GroupID,
			DurationSec: dur,
			ExpiresAt:   exp,
		}
	}
	script := RenderNFTablesScript(m.enabled, m.whitelist, m.bans, m.policies, now)
	m.mu.Unlock()

	if err := m.backend.ApplyNFT(ctx, script); err != nil {
		return wsproto.GenericAckResponse{}, err
	}
	return wsproto.GenericAckResponse{OK: true, Detail: fmt.Sprintf("group %s synced (%d bans)", snap.GroupID, len(snap.Bans))}, nil
}

// RecordHit processes a triggered L7 detection hit: skips whitelisted IPs, applies a local nftables ban
// when the policy is in enforce mode, and emits event.notify (protection_hit) via onHit callback.
func (m *Manager) RecordHit(ctx context.Context, hit L7Hit) {
	addr, err := netip.ParseAddr(strings.TrimSpace(hit.IP))
	if err != nil {
		return
	}
	addr = addr.Unmap()

	m.mu.RLock()
	whitelisted := isWhitelisted(addr, m.whitelist)
	cb := m.onHit
	m.mu.RUnlock()
	if whitelisted {
		return
	}

	dur := hit.BanDuration
	if dur == 0 {
		dur = DefaultBanDurationSec
	}
	if strings.EqualFold(hit.Mode, "enforce") {
		_, _ = m.ApplyBan(ctx, wsproto.ProtectionBanPayload{
			Action:      "ban",
			IP:          addr.String(),
			ReasonType:  "local",
			GroupID:     hit.GroupID,
			DurationSec: dur,
		})
	}
	if cb != nil {
		cb(map[string]any{
			"ip":           addr.String(),
			"policy_id":    hit.PolicyID,
			"source_id":    hit.SourceID,
			"reason":       hit.Reason,
			"mode":         hit.Mode,
			"count":        hit.Count,
			"duration_sec": dur,
			"group_id":     hit.GroupID,
		})
	}
}

// ActiveBans returns a snapshot of currently tracked ban IPs (for inspection/testing).
func (m *Manager) ActiveBans() map[string]banEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]banEntry, len(m.bans))
	for k, v := range m.bans {
		out[k] = v
	}
	return out
}

func parsePrefixOrAddr(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32), nil
	}
	return netip.PrefixFrom(a, 128), nil
}

func isWhitelisted(addr netip.Addr, wl []netip.Prefix) bool {
	for _, p := range wl {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
