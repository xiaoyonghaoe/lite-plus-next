package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	MaxBansPerNode     = 50
	PermanentBanExpiry = "9999-12-31T23:59:59Z"
)

// ProtectionLogSource defines an L7 attack detection log source (caddy_json | nginx_combined | nginx_json | sshd).
type ProtectionLogSource struct {
	ID         string `json:"id"`
	Parser     string `json:"parser"`      // caddy_json | nginx_combined | nginx_json | sshd
	Path       string `json:"path"`        // file path or "journal:sshd"
	DeployMode string `json:"deploy_mode"` // direct | proxy (proxy FORBIDS enforce mode!)
}

// ProtectionPolicy defines an L4/L7 dynamic protection policy.
type ProtectionPolicy struct {
	ID               string   `json:"id"`
	Name             string   `json:"name,omitempty"`
	Origin           string   `json:"origin,omitempty"`     // manual | inbound
	InboundID        string   `json:"inbound_id,omitempty"` // populated for inbound-managed policies
	Mode             string   `json:"mode"`                 // observe | enforce
	Protocol         string   `json:"protocol"`             // tcp | udp
	Port             int      `json:"port"`
	SynRate          int      `json:"syn_rate,omitempty"`
	SynBurst         int      `json:"syn_burst,omitempty"`
	ConnLimit        int      `json:"conn_limit,omitempty"`
	LogSourceID      string   `json:"log_source_id,omitempty"`
	RequestThreshold int      `json:"request_threshold,omitempty"`
	RequestWindowSec int      `json:"request_window_sec,omitempty"`
	Paths            []string `json:"paths,omitempty"`
	PathStatus       []int    `json:"path_status,omitempty"`
	PathThreshold    int      `json:"path_threshold,omitempty"`
	PathWindowSec    int      `json:"path_window_sec,omitempty"`
	BanDurationSec   int      `json:"ban_duration_sec,omitempty"` // default 600, <0 = permanent
	GroupID          string   `json:"group_id,omitempty"`
}

func isInboundProtectionPolicyID(id string) bool {
	return strings.HasPrefix(strings.TrimSpace(id), "inb-")
}

func inboundProtectionPolicyEqual(a, b ProtectionPolicy) bool {
	return a.ID == b.ID &&
		a.Mode == b.Mode &&
		a.Protocol == b.Protocol &&
		a.Port == b.Port &&
		a.SynRate == b.SynRate &&
		a.SynBurst == b.SynBurst &&
		a.ConnLimit == b.ConnLimit &&
		a.LogSourceID == b.LogSourceID &&
		a.RequestThreshold == b.RequestThreshold &&
		a.RequestWindowSec == b.RequestWindowSec &&
		a.BanDurationSec == b.BanDurationSec &&
		a.GroupID == b.GroupID
}

// ProtectionNodeConfig is the per-node dynamic protection configuration.
type ProtectionNodeConfig struct {
	NodeUUID       string                `json:"node_uuid"`
	Revision       int64                 `json:"revision"`
	Enabled        bool                  `json:"enabled"`
	RuntimeEnabled bool                  `json:"runtime_enabled"`
	Whitelist      []string              `json:"whitelist"`
	Policies       []ProtectionPolicy    `json:"policies"`
	LogSources     []ProtectionLogSource `json:"log_sources"`
	UpdatedAt      string                `json:"updated_at"`
}

// ProtectionBan represents a row in protection_bans.
type ProtectionBan struct {
	ID         string  `json:"id"`
	NodeUUID   string  `json:"node_uuid"`
	GroupID    *string `json:"group_id,omitempty"`
	IP         string  `json:"ip"`
	ReasonType string  `json:"reason_type"` // local | shared | manual
	Detail     string  `json:"detail"`
	ExpiresAt  string  `json:"expires_at"`
	RevokedAt  *string `json:"revoked_at,omitempty"`
	CreatedAt  string  `json:"created_at"`
}

// ProtectionGroup represents a cross-node shared ban protection group.
type ProtectionGroup struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Revision  int64    `json:"revision"`
	Members   []string `json:"members"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

// CreateBanRequest creates a manual or shared protection ban.
type CreateBanRequest struct {
	IP          string `json:"ip"`
	DurationSec int    `json:"duration_sec"` // 0 -> default 600s, <0 -> permanent (9999-12-31)
	Detail      string `json:"detail,omitempty"`
	GroupID     string `json:"group_id,omitempty"`
}

// GetProtectionConfig retrieves a node's dynamic protection config.
func (s *Service) GetProtectionConfig(ctx context.Context, nodeUUID string) (*ProtectionNodeConfig, error) {
	if _, err := s.GetServer(ctx, nodeUUID); err != nil {
		return nil, err
	}
	var cfg ProtectionNodeConfig
	var enabledInt, runtimeInt int
	var wlJSON, polJSON, logJSON string
	err := s.db.QueryRowContext(ctx, `
		SELECT node_uuid, revision, enabled, runtime_enabled, whitelist_json, policies_json, log_sources_json, updated_at
		FROM protection_node_configs
		WHERE node_uuid = ?
	`, nodeUUID).Scan(&cfg.NodeUUID, &cfg.Revision, &enabledInt, &runtimeInt, &wlJSON, &polJSON, &logJSON, &cfg.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return &ProtectionNodeConfig{
			NodeUUID:   nodeUUID,
			Revision:   1,
			Whitelist:  []string{},
			Policies:   []ProtectionPolicy{},
			LogSources: []ProtectionLogSource{},
			UpdatedAt:  db.FormatUTC(s.now().UTC()),
		}, nil
	}
	if err != nil {
		return nil, err
	}
	cfg.Enabled = enabledInt == 1
	cfg.RuntimeEnabled = runtimeInt == 1
	_ = json.Unmarshal([]byte(wlJSON), &cfg.Whitelist)
	_ = json.Unmarshal([]byte(polJSON), &cfg.Policies)
	_ = json.Unmarshal([]byte(logJSON), &cfg.LogSources)
	if cfg.Whitelist == nil {
		cfg.Whitelist = []string{}
	}
	if cfg.Policies == nil {
		cfg.Policies = []ProtectionPolicy{}
	}
	if cfg.LogSources == nil {
		cfg.LogSources = []ProtectionLogSource{}
	}
	for i := range cfg.Policies {
		p := &cfg.Policies[i]
		if isInboundProtectionPolicyID(p.ID) {
			p.Origin = "inbound"
			inbID := strings.TrimPrefix(p.ID, "inb-")
			p.InboundID = inbID
			var inbName, inbProto string
			var inbPort, inbMaxConns int
			if qerr := s.db.QueryRowContext(ctx, `SELECT name, protocol, port, max_conns_per_ip FROM inbounds WHERE id = ?`, inbID).
				Scan(&inbName, &inbProto, &inbPort, &inbMaxConns); qerr == nil && inbName != "" {
				limit := p.ConnLimit
				if limit <= 0 {
					limit = inbMaxConns
				}
				p.Name = fmt.Sprintf("入站限流 · %s (%s :%d · 单IP≤%d)", inbName, strings.ToUpper(inbProto), inbPort, limit)
			}
		} else if p.Origin == "" {
			p.Origin = "manual"
		}
	}
	return &cfg, nil
}

// UpdateProtectionConfig validates policies & log sources, bumps revision, performs whitelist auto-unban,
// and pushes protection.apply to the agent.
func (s *Service) UpdateProtectionConfig(ctx context.Context, nodeUUID string, req ProtectionNodeConfig) (*ProtectionNodeConfig, error) {
	if _, err := s.GetServer(ctx, nodeUUID); err != nil {
		return nil, err
	}

	// 1. Validate & normalize whitelist CIDRs.
	normWL := make([]string, 0, len(req.Whitelist))
	wlPrefixes := make([]netip.Prefix, 0, len(req.Whitelist))
	for _, entry := range req.Whitelist {
		c, _, err := NormalizeCIDR(entry)
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid whitelist entry: "+err.Error()).WithField("whitelist")
		}
		normWL = append(normWL, c)
		if p, pErr := netip.ParsePrefix(c); pErr == nil {
			wlPrefixes = append(wlPrefixes, p)
		}
	}

	// 2. Validate log sources (max 1 sshd source; track deploy_mode for proxy enforce check).
	logMap := make(map[string]ProtectionLogSource, len(req.LogSources))
	sshdCount := 0
	for i := range req.LogSources {
		ls := &req.LogSources[i]
		ls.Parser = strings.ToLower(strings.TrimSpace(ls.Parser))
		switch ls.Parser {
		case "caddy_json", "nginx_combined", "nginx_json", "sshd":
		default:
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "unsupported log source parser").
				WithField("log_sources").
				WithAllowedValues("caddy_json", "nginx_combined", "nginx_json", "sshd")
		}
		if ls.Parser == "sshd" {
			sshdCount++
			if sshdCount > 1 {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "at most 1 sshd log source is allowed per node").WithField("log_sources")
			}
		}
		if ls.ID == "" {
			id, _ := crypto.NewUUIDv4()
			ls.ID = id
		}
		ls.DeployMode = strings.ToLower(strings.TrimSpace(ls.DeployMode))
		if ls.DeployMode == "" {
			ls.DeployMode = "direct"
		}
		if ls.DeployMode != "direct" && ls.DeployMode != "proxy" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "deploy_mode must be direct or proxy").
				WithField("log_sources").
				WithAllowedValues("direct", "proxy")
		}
		logMap[ls.ID] = *ls
	}

	// 3. Validate policies (enforce block for proxy-mode log sources; sshd clears path fields).
	for i := range req.Policies {
		pol := &req.Policies[i]
		if pol.ID == "" {
			id, _ := crypto.NewUUIDv4()
			pol.ID = id
		}
		if pol.Mode == "" {
			pol.Mode = "observe"
		}
		if pol.Mode != "observe" && pol.Mode != "enforce" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "policy mode must be observe or enforce").
				WithField("policies").
				WithAllowedValues("observe", "enforce")
		}
		if pol.Protocol == "" {
			pol.Protocol = "tcp"
		}
		if pol.Protocol != "tcp" && pol.Protocol != "udp" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "policy protocol must be tcp or udp").WithField("policies")
		}
		if pol.BanDurationSec == 0 {
			pol.BanDurationSec = 600
		}
		if pol.LogSourceID != "" {
			ls, ok := logMap[pol.LogSourceID]
			if !ok {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "referenced log_source_id not found").WithField("policies")
			}
			// Hard Spec 3.2 Constraint: proxy-mode log sources FORBID enforce policies!
			if ls.DeployMode == "proxy" && pol.Mode == "enforce" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					"log source in proxy deploy_mode cannot be linked to an enforce protection policy (observe only to avoid banning proxy/CDN IPs)").
					WithField("policies")
			}
			if ls.Parser == "sshd" {
				pol.Paths = nil
				pol.PathStatus = nil
				pol.PathThreshold = 0
				pol.PathWindowSec = 0
			}
		}
	}

	cur, err := s.GetProtectionConfig(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}

	// Enforce read-only protection for inbound-managed (`inb-*`) policies:
	// users cannot edit, delete, or manually forge inbound-managed protection policies here.
	existingInbound := make(map[string]ProtectionPolicy)
	for _, cp := range cur.Policies {
		if isInboundProtectionPolicyID(cp.ID) {
			if cp.BanDurationSec == 0 {
				cp.BanDurationSec = 600
			}
			existingInbound[cp.ID] = cp
		}
	}
	seenInbound := make(map[string]bool, len(existingInbound))
	for i := range req.Policies {
		pol := &req.Policies[i]
		if isInboundProtectionPolicyID(pol.ID) {
			orig, ok := existingInbound[pol.ID]
			if !ok {
				return nil, apierr.Forbidden(apierr.CodeValidationFailed,
					"不能手动创建入站托管前缀 (inb-) 的动态防护策略").WithField("policies")
			}
			if !inboundProtectionPolicyEqual(orig, *pol) {
				return nil, apierr.Forbidden(apierr.CodeValidationFailed,
					"入站自动创建的动态防护策略不可在此编辑，请前往「入站管理」调整单 IP 并发限制").WithField("policies")
			}
			pol.Origin = "inbound"
			pol.InboundID = orig.InboundID
			pol.Name = orig.Name
			seenInbound[pol.ID] = true
		} else {
			pol.Origin = "manual"
			pol.InboundID = ""
		}
	}
	for id := range existingInbound {
		if !seenInbound[id] {
			return nil, apierr.Forbidden(apierr.CodeValidationFailed,
				"入站自动创建的动态防护策略不可在此删除，请在「入站管理」关闭该入站的单 IP 并发限制").WithField("policies")
		}
	}

	nowStr := db.FormatUTC(s.now().UTC())
	out := &ProtectionNodeConfig{
		NodeUUID:       nodeUUID,
		Revision:       cur.Revision + 1,
		Enabled:        req.Enabled,
		RuntimeEnabled: req.RuntimeEnabled,
		Whitelist:      normWL,
		Policies:       req.Policies,
		LogSources:     req.LogSources,
		UpdatedAt:      nowStr,
	}
	if out.Policies == nil {
		out.Policies = []ProtectionPolicy{}
	}
	if out.LogSources == nil {
		out.LogSources = []ProtectionLogSource{}
	}

	wlJSON, _ := json.Marshal(out.Whitelist)
	polJSON, _ := json.Marshal(out.Policies)
	logJSON, _ := json.Marshal(out.LogSources)

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO protection_node_configs(node_uuid, revision, enabled, runtime_enabled, whitelist_json, policies_json, log_sources_json, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_uuid) DO UPDATE SET
			revision = excluded.revision,
			enabled = excluded.enabled,
			runtime_enabled = excluded.runtime_enabled,
			whitelist_json = excluded.whitelist_json,
			policies_json = excluded.policies_json,
			log_sources_json = excluded.log_sources_json,
			updated_at = excluded.updated_at
	`, nodeUUID, out.Revision, boolToInt(out.Enabled), boolToInt(out.RuntimeEnabled),
		string(wlJSON), string(polJSON), string(logJSON), nowStr); err != nil {
		return nil, err
	}

	// Spec 3.2 Whitelist Auto-Unban: revoke any active local or group bans matching newly whitelisted CIDRs!
	if len(wlPrefixes) > 0 {
		s.autoUnbanWhitelistedIPs(ctx, nodeUUID, wlPrefixes, nowStr)
	}

	// Push protection.apply via WSS Hub if online.
	s.pushProtectionApply(ctx, out)
	return out, nil
}

func (s *Service) autoUnbanWhitelistedIPs(ctx context.Context, nodeUUID string, wlPrefixes []netip.Prefix, nowStr string) {
	// Find groups this node participates in.
	cfg, err := s.GetProtectionConfig(ctx, nodeUUID)
	if err != nil {
		return
	}
	groupIDs := make(map[string]struct{})
	for _, p := range cfg.Policies {
		if p.GroupID != "" {
			groupIDs[p.GroupID] = struct{}{}
		}
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, node_uuid, group_id, ip
		FROM protection_bans
		WHERE revoked_at IS NULL AND expires_at > ?
	`, nowStr)
	if err != nil {
		return
	}
	type banRef struct {
		id       string
		nodeUUID string
		groupID  string
		ip       string
	}
	var toRevoke []banRef
	for rows.Next() {
		var b banRef
		var gid sql.NullString
		if rows.Scan(&b.id, &b.nodeUUID, &gid, &b.ip) != nil {
			continue
		}
		if gid.Valid {
			b.groupID = gid.String
		}
		appliesHere := b.nodeUUID == nodeUUID
		if !appliesHere && b.groupID != "" {
			_, appliesHere = groupIDs[b.groupID]
		}
		if !appliesHere {
			continue
		}
		addr, parseErr := netip.ParseAddr(strings.TrimSpace(b.ip))
		if parseErr != nil {
			continue
		}
		for _, pref := range wlPrefixes {
			if pref.Contains(addr) {
				toRevoke = append(toRevoke, b)
				break
			}
		}
	}
	_ = rows.Close()

	for _, b := range toRevoke {
		_, _ = s.db.ExecContext(ctx, `UPDATE protection_bans SET revoked_at = ? WHERE id = ?`, nowStr, b.id)
		if s.hub != nil && s.isNodeConnected(b.nodeUUID) {
			_ = s.hub.SendFrame(b.nodeUUID, mustFrame(wsproto.TypeProtectionBan, wsproto.ProtectionBanPayload{
				Action:  "unban",
				IP:      b.ip,
				GroupID: b.groupID,
			}))
		}
	}
}

type protectionPolicyWire struct {
	wsproto.ProtectionPolicySpec
	RequestThreshold int   `json:"request_threshold,omitempty"`
	RequestWindowSec int   `json:"request_window_sec,omitempty"`
	PathStatus       []int `json:"path_status,omitempty"`
	PathThreshold    int   `json:"path_threshold,omitempty"`
	PathWindowSec    int   `json:"path_window_sec,omitempty"`
}

type protectionApplyWire struct {
	Revision       int64                  `json:"revision"`
	Enabled        bool                   `json:"enabled"`
	RuntimeEnabled bool                   `json:"runtime_enabled"`
	WhitelistCIDRs []string               `json:"whitelist_cidrs,omitempty"`
	Policies       []protectionPolicyWire `json:"policies,omitempty"`
	LogSources     []ProtectionLogSource  `json:"log_sources,omitempty"`
}

func buildProtectionApplyWire(cfg *ProtectionNodeConfig) protectionApplyWire {
	specs := make([]protectionPolicyWire, 0, len(cfg.Policies))
	for _, p := range cfg.Policies {
		specs = append(specs, protectionPolicyWire{
			ProtectionPolicySpec: wsproto.ProtectionPolicySpec{
				ID:           p.ID,
				Mode:         p.Mode,
				Protocol:     p.Protocol,
				Port:         p.Port,
				SynRate:      p.SynRate,
				SynBurst:     p.SynBurst,
				ConnLimit:    p.ConnLimit,
				LogSourceID:  p.LogSourceID,
				BanDurationS: p.BanDurationSec,
				GroupID:      p.GroupID,
				Paths:        p.Paths,
			},
			RequestThreshold: p.RequestThreshold,
			RequestWindowSec: p.RequestWindowSec,
			PathStatus:       p.PathStatus,
			PathThreshold:    p.PathThreshold,
			PathWindowSec:    p.PathWindowSec,
		})
	}
	return protectionApplyWire{
		Revision:       cfg.Revision,
		Enabled:        cfg.Enabled,
		RuntimeEnabled: cfg.RuntimeEnabled,
		WhitelistCIDRs: cfg.Whitelist,
		Policies:       specs,
		LogSources:     cfg.LogSources,
	}
}

func (s *Service) pushProtectionApply(ctx context.Context, cfg *ProtectionNodeConfig) {
	if s.hub == nil || !s.isNodeConnected(cfg.NodeUUID) {
		return
	}
	_, _ = s.hub.CallRPC(ctx, cfg.NodeUUID, wsproto.TypeProtectionApply, buildProtectionApplyWire(cfg))
}

// CreateProtectionBan records a ban (respecting whitelist, permanent <0 duration, and 50-ban retention cap).
func (s *Service) CreateProtectionBan(ctx context.Context, nodeUUID string, req CreateBanRequest, reasonType string) (*ProtectionBan, error) {
	if _, err := s.GetServer(ctx, nodeUUID); err != nil {
		return nil, err
	}
	ipStr := strings.TrimSpace(req.IP)
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid IP address").WithField("ip")
	}

	// Refuse to ban an IP that is explicitly whitelisted on this node.
	cfg, err := s.GetProtectionConfig(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}
	for _, wl := range cfg.Whitelist {
		if pref, pErr := netip.ParsePrefix(wl); pErr == nil && pref.Contains(addr) {
			return nil, apierr.Conflict(apierr.CodeConflict, "IP is in the node protection whitelist and cannot be banned").WithField("ip")
		}
	}

	if reasonType == "" {
		reasonType = "manual"
	}
	durSec := req.DurationSec
	if durSec == 0 {
		durSec = 600
	}
	now := s.now().UTC()
	nowStr := db.FormatUTC(now)
	var expStr string
	var expUnix int64
	if durSec < 0 {
		expStr = PermanentBanExpiry
		expUnix = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix()
	} else {
		expTime := now.Add(time.Duration(durSec) * time.Second)
		expStr = db.FormatUTC(expTime)
		expUnix = expTime.Unix()
	}

	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	var gidSQL sql.NullString
	var gidPtr *string
	if strings.TrimSpace(req.GroupID) != "" {
		g := strings.TrimSpace(req.GroupID)
		gidSQL = sql.NullString{String: g, Valid: true}
		gidPtr = &g
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO protection_bans(id, node_uuid, group_id, ip, reason_type, detail, expires_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
	`, id, nodeUUID, gidSQL, ipStr, reasonType, strings.TrimSpace(req.Detail), expStr, nowStr); err != nil {
		return nil, err
	}

	// Enforce 50-record cap per node (Spec 3.2).
	_, _ = s.db.ExecContext(ctx, `
		DELETE FROM protection_bans
		WHERE node_uuid = ? AND id NOT IN (
			SELECT id FROM protection_bans WHERE node_uuid = ? ORDER BY created_at DESC LIMIT ?
		)
	`, nodeUUID, nodeUUID, MaxBansPerNode)

	if s.hub != nil && s.isNodeConnected(nodeUUID) {
		_ = s.hub.SendFrame(nodeUUID, mustFrame(wsproto.TypeProtectionBan, wsproto.ProtectionBanPayload{
			Action:      "ban",
			IP:          ipStr,
			ReasonType:  reasonType,
			GroupID:     strings.TrimSpace(req.GroupID),
			DurationSec: durSec,
			ExpiresAt:   expUnix,
		}))
	}

	return &ProtectionBan{
		ID:         id,
		NodeUUID:   nodeUUID,
		GroupID:    gidPtr,
		IP:         ipStr,
		ReasonType: reasonType,
		Detail:     strings.TrimSpace(req.Detail),
		ExpiresAt:  expStr,
		CreatedAt:  nowStr,
	}, nil
}

func (s *Service) ListProtectionBans(ctx context.Context, nodeUUID string, includeRevoked bool) ([]ProtectionBan, error) {
	q := `SELECT id, node_uuid, group_id, ip, reason_type, detail, expires_at, revoked_at, created_at FROM protection_bans WHERE node_uuid = ?`
	args := []any{nodeUUID}
	if !includeRevoked {
		q += " AND revoked_at IS NULL AND expires_at > ?"
		args = append(args, db.FormatUTC(s.now().UTC()))
	}
	q += " ORDER BY created_at DESC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ProtectionBan, 0)
	for rows.Next() {
		var b ProtectionBan
		var gid, rev sql.NullString
		if err := rows.Scan(&b.ID, &b.NodeUUID, &gid, &b.IP, &b.ReasonType, &b.Detail, &b.ExpiresAt, &rev, &b.CreatedAt); err != nil {
			return nil, err
		}
		if gid.Valid && gid.String != "" {
			v := gid.String
			b.GroupID = &v
		}
		if rev.Valid && rev.String != "" {
			v := rev.String
			b.RevokedAt = &v
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// RevokeProtectionBan revokes a local ban or performs a group-wide revoke for a shared ban (Spec 3.2).
func (s *Service) RevokeProtectionBan(ctx context.Context, nodeUUID, banID string) error {
	var ip string
	var gid sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT ip, group_id FROM protection_bans WHERE id = ? AND node_uuid = ?`, banID, nodeUUID).Scan(&ip, &gid)
	if errors.Is(err, sql.ErrNoRows) {
		return apierr.NotFound(apierr.CodeNotFound, "protection ban not found")
	}
	if err != nil {
		return err
	}
	nowStr := db.FormatUTC(s.now().UTC())

	if gid.Valid && gid.String != "" {
		// Group-wide unban!
		_, _ = s.db.ExecContext(ctx, `UPDATE protection_bans SET revoked_at = ? WHERE group_id = ? AND ip = ? AND revoked_at IS NULL`, nowStr, gid.String, ip)
		_, _ = s.db.ExecContext(ctx, `UPDATE protection_groups SET revision = revision + 1, updated_at = ? WHERE id = ?`, nowStr, gid.String)
		members, _ := s.listGroupMembers(ctx, gid.String)
		for _, m := range members {
			if s.hub != nil && s.isNodeConnected(m) {
				_ = s.hub.SendFrame(m, mustFrame(wsproto.TypeProtectionBan, wsproto.ProtectionBanPayload{
					Action:  "unban",
					IP:      ip,
					GroupID: gid.String,
				}))
			}
		}
		return nil
	}

	if _, err := s.db.ExecContext(ctx, `UPDATE protection_bans SET revoked_at = ? WHERE id = ?`, nowStr, banID); err != nil {
		return err
	}
	if s.hub != nil && s.isNodeConnected(nodeUUID) {
		_ = s.hub.SendFrame(nodeUUID, mustFrame(wsproto.TypeProtectionBan, wsproto.ProtectionBanPayload{
			Action: "unban",
			IP:     ip,
		}))
	}
	return nil
}

// ============================================================================
// Cross-Node Protection Groups (revision, shared ban broadcast, leave & delete cleanup)
// ============================================================================

func (s *Service) CreateProtectionGroup(ctx context.Context, name string) (*ProtectionGroup, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > 80 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "group name must be 1..80 characters").WithField("name")
	}
	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now().UTC())
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO protection_groups(id, name, revision, created_at, updated_at)
		VALUES(?, ?, 1, ?, ?)
	`, id, trimmed, nowStr, nowStr); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, apierr.Conflict(apierr.CodeConflict, "protection group name already exists").WithField("name")
		}
		return nil, err
	}
	return &ProtectionGroup{
		ID:        id,
		Name:      trimmed,
		Revision:  1,
		Members:   []string{},
		CreatedAt: nowStr,
		UpdatedAt: nowStr,
	}, nil
}

func (s *Service) ListProtectionGroups(ctx context.Context) ([]ProtectionGroup, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, revision, created_at, updated_at FROM protection_groups ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}

	out := make([]ProtectionGroup, 0)
	for rows.Next() {
		var g ProtectionGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.Revision, &g.CreatedAt, &g.UpdatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	// Close rows before querying members to avoid SQLite MaxOpenConns(1) deadlock.
	for i := range out {
		members, err := s.listGroupMembers(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Members = members
	}
	return out, nil
}

// BroadcastGroupBan bumps group revision and fans out a shared ban to all other group members (skipping whitelisted nodes).
func (s *Service) BroadcastGroupBan(ctx context.Context, groupID, sourceNodeUUID, ip string, durationSec int, detail string) (int, error) {
	var rev int64
	if err := s.db.QueryRowContext(ctx, `SELECT revision FROM protection_groups WHERE id = ?`, groupID).Scan(&rev); errors.Is(err, sql.ErrNoRows) {
		return 0, apierr.NotFound(apierr.CodeNotFound, "protection group not found")
	} else if err != nil {
		return 0, err
	}
	nowStr := db.FormatUTC(s.now().UTC())
	_, _ = s.db.ExecContext(ctx, `UPDATE protection_groups SET revision = revision + 1, updated_at = ? WHERE id = ?`, nowStr, groupID)

	members, err := s.listGroupMembers(ctx, groupID)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, m := range members {
		if m == sourceNodeUUID {
			continue
		}
		if _, banErr := s.CreateProtectionBan(ctx, m, CreateBanRequest{
			IP:          ip,
			DurationSec: durationSec,
			Detail:      detail,
			GroupID:     groupID,
		}, "shared"); banErr == nil {
			count++
		}
	}
	return count, nil
}

// LeaveProtectionGroup removes a member from a group, clears its shared bans, strips group_id from its policies,
// and sends an empty protection.group_snapshot so the agent clears shared bans immediately (Spec 3.2).
func (s *Service) LeaveProtectionGroup(ctx context.Context, groupID, nodeUUID string) error {
	nowStr := db.FormatUTC(s.now().UTC())
	cfg, err := s.GetProtectionConfig(ctx, nodeUUID)
	if err != nil {
		return err
	}
	changed := false
	for i := range cfg.Policies {
		if cfg.Policies[i].GroupID == groupID {
			cfg.Policies[i].GroupID = ""
			changed = true
		}
	}
	if changed {
		if _, err := s.UpdateProtectionConfig(ctx, nodeUUID, *cfg); err != nil {
			return err
		}
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE protection_bans SET revoked_at = ? WHERE node_uuid = ? AND group_id = ? AND revoked_at IS NULL`, nowStr, nodeUUID, groupID)
	var rev int64
	_ = s.db.QueryRowContext(ctx, `SELECT revision FROM protection_groups WHERE id = ?`, groupID).Scan(&rev)
	rev++
	_, _ = s.db.ExecContext(ctx, `UPDATE protection_groups SET revision = ?, updated_at = ? WHERE id = ?`, rev, nowStr, groupID)

	if s.hub != nil && s.isNodeConnected(nodeUUID) {
		_ = s.hub.SendFrame(nodeUUID, mustFrame(wsproto.TypeProtectionGroupSnapshot, wsproto.ProtectionGroupSnapshotPayload{
			GroupID:  groupID,
			Revision: rev,
			Bans:     []wsproto.ProtectionBanPayload{},
		}))
		s.clearPendingGroupLeave(ctx, nodeUUID, groupID)
	} else {
		s.recordPendingGroupLeave(ctx, nodeUUID, groupID, rev)
	}
	return nil
}

// DeleteProtectionGroup clears all member shared bans, strips group_id from all member policies, re-pushes, and deletes the group.
func (s *Service) DeleteProtectionGroup(ctx context.Context, groupID string) error {
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM protection_groups WHERE id = ?`, groupID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "protection group not found")
	}

	members, err := s.listGroupMembers(ctx, groupID)
	if err != nil {
		return err
	}
	for _, m := range members {
		_ = s.LeaveProtectionGroup(ctx, groupID, m)
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM protection_groups WHERE id = ?`, groupID)
	return err
}

func (s *Service) listGroupMembers(ctx context.Context, groupID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT node_uuid, policies_json FROM protection_node_configs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	members := make([]string, 0)
	for rows.Next() {
		var u, polJSON string
		if rows.Scan(&u, &polJSON) != nil {
			continue
		}
		var pols []ProtectionPolicy
		if json.Unmarshal([]byte(polJSON), &pols) != nil {
			continue
		}
		for _, p := range pols {
			if p.GroupID == groupID {
				members = append(members, u)
				break
			}
		}
	}
	return members, rows.Err()
}

func mustFrame(frameType string, payload any) wsproto.Frame {
	f, _ := wsproto.NewFrame(frameType, "", 0, payload)
	return f
}

// --- HTTP Handlers for Protection ---

func (s *Service) handleGetProtectionConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.GetProtectionConfig(r.Context(), r.PathValue("uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, cfg)
}

func (s *Service) handlePutProtectionConfig(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var req ProtectionNodeConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	cfg, err := s.UpdateProtectionConfig(r.Context(), uuid, req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "protection.config.update", "server", uuid, audit.StatusOK, map[string]any{"revision": cfg.Revision, "enabled": cfg.Enabled})
	apierr.WriteJSON(w, http.StatusOK, cfg)
}

func (s *Service) handleListProtectionBans(w http.ResponseWriter, r *http.Request) {
	inc := strings.EqualFold(r.URL.Query().Get("include_revoked"), "true")
	items, err := s.ListProtectionBans(r.Context(), r.PathValue("uuid"), inc)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateProtectionBan(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var req CreateBanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	ban, err := s.CreateProtectionBan(r.Context(), uuid, req, "manual")
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "protection.ban.create", "server", uuid, audit.StatusOK, map[string]any{"ip": ban.IP})
	apierr.WriteJSON(w, http.StatusCreated, ban)
}

func (s *Service) handleRevokeProtectionBan(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	banID := r.PathValue("id")
	if err := s.RevokeProtectionBan(r.Context(), uuid, banID); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "protection.ban.revoke", "protection_ban", banID, audit.StatusOK, nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleListProtectionGroups(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListProtectionGroups(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateProtectionGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	g, err := s.CreateProtectionGroup(r.Context(), req.Name)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "protection.group.create", "protection_group", g.ID, audit.StatusOK, map[string]any{"name": g.Name})
	apierr.WriteJSON(w, http.StatusCreated, g)
}

func (s *Service) handleDeleteProtectionGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.DeleteProtectionGroup(r.Context(), id); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "protection.group.delete", "protection_group", id, audit.StatusOK, nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleLeaveProtectionGroup(w http.ResponseWriter, r *http.Request) {
	gid := r.PathValue("id")
	uuid := r.PathValue("uuid")
	if err := s.LeaveProtectionGroup(r.Context(), gid, uuid); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "protection.group.leave", "protection_group", gid, audit.StatusOK, map[string]any{"node_uuid": uuid})
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleBroadcastGroupBan(w http.ResponseWriter, r *http.Request) {
	gid := r.PathValue("id")
	var req struct {
		SourceNodeUUID string `json:"source_node_uuid"`
		IP             string `json:"ip"`
		DurationSec    int    `json:"duration_sec"`
		Detail         string `json:"detail"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	n, err := s.BroadcastGroupBan(r.Context(), gid, req.SourceNodeUUID, req.IP, req.DurationSec, req.Detail)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "protection.group.broadcast_ban", "protection_group", gid, audit.StatusOK, map[string]any{"ip": req.IP, "members_notified": n})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "broadcast_count": n})
}
