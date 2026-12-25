package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const MaxManualFirewallRules = 200

// FirewallNodePolicy represents host static firewall node-level switches (dual-stack interlocked).
type FirewallNodePolicy struct {
	NodeUUID          string `json:"node_uuid"`
	Revision          int64  `json:"revision"`
	DefaultDenyV4     bool   `json:"default_deny_v4"`
	DefaultDenyV6     bool   `json:"default_deny_v6"`
	BlockPingV4       bool   `json:"block_ping_v4"`
	BlockPingV6       bool   `json:"block_ping_v6"`
	ProtectionEnabled bool   `json:"protection_enabled"`
	UpdatedAt         string `json:"updated_at"`
}

// UpdateFirewallPolicyRequest updates dual-stack interlocked default_deny and block_ping switches.
type UpdateFirewallPolicyRequest struct {
	DefaultDeny       *bool `json:"default_deny,omitempty"` // interlocked both v4 & v6
	BlockPing         *bool `json:"block_ping,omitempty"`   // interlocked both v4 & v6
	DefaultDenyV4     *bool `json:"default_deny_v4,omitempty"`
	DefaultDenyV6     *bool `json:"default_deny_v6,omitempty"`
	BlockPingV4       *bool `json:"block_ping_v4,omitempty"`
	BlockPingV6       *bool `json:"block_ping_v6,omitempty"`
	ProtectionEnabled *bool `json:"protection_enabled,omitempty"`
	SkipSnapshotCheck bool  `json:"skip_snapshot_check,omitempty"`
	DryRun            bool  `json:"dry_run,omitempty"`
}

// FirewallRule represents one rule in Tab 1 (Port/Inbound Rules — strictly NEVER contains SSH rules).
type FirewallRule struct {
	ID        string  `json:"id"`
	NodeUUID  string  `json:"node_uuid"`
	Origin            string  `json:"origin"` // web | imported | inbound | outbound | file | host
	InboundID         *string `json:"inbound_id,omitempty"`
	InboundName       string  `json:"inbound_name,omitempty"`
	OutboundID        *string `json:"outbound_id,omitempty"`
	OutboundTag       string  `json:"outbound_tag,omitempty"`
	SourceInboundID   *string `json:"source_inbound_id,omitempty"`
	SourceInboundName string  `json:"source_inbound_name,omitempty"`
	Action            string  `json:"action"`   // allow | deny
	Protocol          string  `json:"protocol"` // tcp | udp
	Port              string  `json:"port"`
	Source            string  `json:"source"`
	SourceKind        string  `json:"source_kind,omitempty"` // any | cidr | geoip | geoip_not
	SourceRef         string  `json:"source_ref,omitempty"`
	Stack             string  `json:"stack"` // v4 | v6
	Priority          int     `json:"priority"`
	Enabled           bool    `json:"enabled"`
	Comment           string  `json:"comment"`
	CreatedAt         string  `json:"created_at"`
	UpdatedAt         string  `json:"updated_at"`
}

// UpsertFirewallRuleRequest creates or updates a Tab 1 manual rule (protocol="both" expands to tcp+udp).
type UpsertFirewallRuleRequest struct {
	Action     string `json:"action"`   // allow | deny
	Protocol   string `json:"protocol"` // tcp | udp | both
	Port       string `json:"port"`     // "*" | single port | lo-hi range
	Source     string `json:"source"`   // empty | IP | CIDR matching stack
	SourceKind string `json:"source_kind,omitempty"`
	SourceRef  string `json:"source_ref,omitempty"`
	Stack      string `json:"stack"`    // v4 | v6 | dual
	Priority   int    `json:"priority"` // 1..9999 (default 100)
	Enabled    *bool  `json:"enabled,omitempty"`
	Comment    string `json:"comment"` // <= 120 chars
	DryRun     bool   `json:"dry_run,omitempty"`
}

// SSHWhitelistEntry represents a global or per-node trusted SSH CIDR.
type SSHWhitelistEntry struct {
	ID        string  `json:"id"`
	Scope     string  `json:"scope"` // global | node
	NodeUUID  *string `json:"node_uuid,omitempty"`
	CIDR      string  `json:"cidr"`
	Note      string  `json:"note"`
	CreatedAt string  `json:"created_at"`
}

// CreateSSHWhitelistRequest adds a global or per-node trusted SSH CIDR.
type CreateSSHWhitelistRequest struct {
	Scope    string  `json:"scope"` // global | node
	NodeUUID *string `json:"node_uuid,omitempty"`
	CIDR     string  `json:"cidr"`
	Note     string  `json:"note,omitempty"`
}

// SSHNodeState summarizes a server's Tab 2 SSH configuration and active temp grants.
type SSHNodeState struct {
	ServerUUID          string          `json:"server_uuid"`
	ServerName          string          `json:"server_name"`
	Online              bool            `json:"online"`
	SSHPort             int             `json:"ssh_port"`
	SSHWhitelistEnabled bool            `json:"ssh_whitelist_enabled"`
	EffectiveCIDRCount  int             `json:"effective_cidr_count"`
	ActiveTempGrants    []SSHTempGrant  `json:"active_temp_grants"`
}

// UpdateSSHNodeRequest toggles ssh_whitelist_enabled and/or updates manual ssh_port.
type UpdateSSHNodeRequest struct {
	SSHPort             *int  `json:"ssh_port,omitempty"`
	SSHWhitelistEnabled *bool `json:"ssh_whitelist_enabled,omitempty"`
	DryRun              bool  `json:"dry_run,omitempty"`
}

// SSHTempAccessRequest opens or closes temporary SSH access on a server.
type SSHTempAccessRequest struct {
	Action   string `json:"action"` // open | close
	Scope    string `json:"scope"`  // my_ip | all
	ClientIP string `json:"client_ip,omitempty"`
	TTLSec   int    `json:"ttl_sec,omitempty"` // default 1800 (30m)
	DryRun   bool   `json:"dry_run,omitempty"`
}

// SSHTempGrant represents a row in ssh_temp_grants.
type SSHTempGrant struct {
	ID        string  `json:"id"`
	NodeUUID  string  `json:"node_uuid"`
	Scope     string  `json:"scope"`
	ClientIP  string  `json:"client_ip"`
	TTLSec    int     `json:"ttl_sec"`
	Source    string  `json:"source"` // panel | cf_2fa
	ExpiresAt string  `json:"expires_at"`
	RevokedAt *string `json:"revoked_at,omitempty"`
	CreatedAt string  `json:"created_at"`
}

// ============================================================================
// Tab 1: Port & Inbound Firewall Policy + Rules (STRICTLY excludes SSH rules)
// ============================================================================

func (s *Service) GetFirewallPolicy(ctx context.Context, nodeUUID string) (*FirewallNodePolicy, error) {
	if _, err := s.GetServer(ctx, nodeUUID); err != nil {
		return nil, err
	}
	var p FirewallNodePolicy
	var d4, d6, b4, b6 int
	err := s.db.QueryRowContext(ctx, `
		SELECT node_uuid, revision, default_deny_v4, default_deny_v6, block_ping_v4, block_ping_v6, updated_at
		FROM firewall_node_policies
		WHERE node_uuid = ?
	`, nodeUUID).Scan(&p.NodeUUID, &p.Revision, &d4, &d6, &b4, &b6, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		p = FirewallNodePolicy{NodeUUID: nodeUUID, Revision: 1, UpdatedAt: db.FormatUTC(s.now().UTC())}
	} else if err != nil {
		return nil, err
	} else {
		p.DefaultDenyV4 = d4 == 1
		p.DefaultDenyV6 = d6 == 1
		p.BlockPingV4 = b4 == 1
		p.BlockPingV6 = b6 == 1
	}
	var protEnabled int
	if perr := s.db.QueryRowContext(ctx, `SELECT enabled FROM protection_node_configs WHERE node_uuid = ?`, nodeUUID).Scan(&protEnabled); perr == nil {
		p.ProtectionEnabled = protEnabled == 1
	}
	return &p, nil
}

// UpdateFirewallPolicy enforces dual-stack interlock on default_deny and block_ping.
// When turning default_deny ON, inspects live host snapshot to block if conflicting ufw/firewalld managers exist (Spec 3.1).
func (s *Service) UpdateFirewallPolicy(ctx context.Context, nodeUUID string, req UpdateFirewallPolicyRequest) (*FirewallNodePolicy, error) {
	cur, err := s.GetFirewallPolicy(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}

	// Dual-stack interlock: setting either v4/v6 or unified switch updates both stacks together.
	newDefaultDeny := cur.DefaultDenyV4 || cur.DefaultDenyV6
	if req.DefaultDeny != nil {
		newDefaultDeny = *req.DefaultDeny
	} else if req.DefaultDenyV4 != nil {
		newDefaultDeny = *req.DefaultDenyV4
	} else if req.DefaultDenyV6 != nil {
		newDefaultDeny = *req.DefaultDenyV6
	}

	newBlockPing := cur.BlockPingV4 || cur.BlockPingV6
	if req.BlockPing != nil {
		newBlockPing = *req.BlockPing
	} else if req.BlockPingV4 != nil {
		newBlockPing = *req.BlockPingV4
	} else if req.BlockPingV6 != nil {
		newBlockPing = *req.BlockPingV6
	}

	// Spec 3.1: Enabling default_deny requires live snapshot scan to verify no conflicting ufw/firewalld manager.
	// Fail-closed: if the connected agent fails to snapshot, reject enabling default_deny.
	turningDefaultDenyOn := newDefaultDeny && !(cur.DefaultDenyV4 && cur.DefaultDenyV6)
	if turningDefaultDenyOn && !req.SkipSnapshotCheck && s.hub != nil && s.isNodeConnected(nodeUUID) {
		snap, snapErr := s.SnapshotFirewall(ctx, nodeUUID)
		if snapErr != nil {
			return nil, snapErr
		}
		if len(snap.ConflictMgrs) > 0 {
			return nil, apierr.Conflict(apierr.CodeConflict,
				"cannot enable default_deny while conflicting host firewall managers are active: "+strings.Join(snap.ConflictMgrs, ", ")).
				WithSuggestion("disable or adopt conflicting ufw/firewalld rules first")
		}
	}

	cur.DefaultDenyV4 = newDefaultDeny
	cur.DefaultDenyV6 = newDefaultDeny
	cur.BlockPingV4 = newBlockPing
	cur.BlockPingV6 = newBlockPing
	protToggled := false
	if req.ProtectionEnabled != nil && *req.ProtectionEnabled != cur.ProtectionEnabled {
		cur.ProtectionEnabled = *req.ProtectionEnabled
		protToggled = true
	}
	cur.Revision++
	cur.UpdatedAt = db.FormatUTC(s.now().UTC())

	if req.DryRun {
		return cur, nil
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO firewall_node_policies(node_uuid, revision, default_deny_v4, default_deny_v6, block_ping_v4, block_ping_v6, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_uuid) DO UPDATE SET
			revision = excluded.revision,
			default_deny_v4 = excluded.default_deny_v4,
			default_deny_v6 = excluded.default_deny_v6,
			block_ping_v4 = excluded.block_ping_v4,
			block_ping_v6 = excluded.block_ping_v6,
			updated_at = excluded.updated_at
	`, nodeUUID, cur.Revision, boolToInt(cur.DefaultDenyV4), boolToInt(cur.DefaultDenyV6),
		boolToInt(cur.BlockPingV4), boolToInt(cur.BlockPingV6), cur.UpdatedAt); err != nil {
		return nil, err
	}

	if protToggled || req.ProtectionEnabled != nil {
		protCfg, perr := s.GetProtectionConfig(ctx, nodeUUID)
		if perr != nil {
			return nil, perr
		}
		protCfg.Enabled = cur.ProtectionEnabled
		if cur.ProtectionEnabled && !protCfg.RuntimeEnabled {
			protCfg.RuntimeEnabled = true
		}
		protCfg.Revision++
		protCfg.UpdatedAt = cur.UpdatedAt
		wlJSON, _ := json.Marshal(protCfg.Whitelist)
		polJSON, _ := json.Marshal(protCfg.Policies)
		logJSON, _ := json.Marshal(protCfg.LogSources)
		if _, err := s.db.ExecContext(ctx, `
			INSERT INTO protection_node_configs(node_uuid, revision, enabled, runtime_enabled, whitelist_json, policies_json, log_sources_json, updated_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(node_uuid) DO UPDATE SET
				revision = excluded.revision,
				enabled = excluded.enabled,
				runtime_enabled = excluded.runtime_enabled,
				updated_at = excluded.updated_at
		`, nodeUUID, protCfg.Revision, boolToInt(protCfg.Enabled), boolToInt(protCfg.RuntimeEnabled),
			string(wlJSON), string(polJSON), string(logJSON), cur.UpdatedAt); err != nil {
			return nil, err
		}
		s.pushProtectionApply(ctx, protCfg)
	}

	_, _ = s.PushFirewallApply(ctx, nodeUUID)
	return cur, nil
}

// isSSHRule identifies any non-inbound TCP rule targeting the server's managed SSH port or priority 1 SSH rules,
// ensuring Firewall Tab 1 NEVER leaks SSH rules (Hard Red Line).
func isSSHRule(rule FirewallRule, sshPort int) bool {
	if strings.EqualFold(rule.Origin, "ssh") {
		return true
	}
	if rule.Origin == "inbound" {
		return false
	}
	if rule.Protocol == "tcp" && rule.Port == strconv.Itoa(sshPort) {
		return true
	}
	if rule.Priority == 1 && strings.Contains(strings.ToLower(rule.Comment), "ssh") {
		return true
	}
	return false
}

// ListFirewallRules lists Tab 1 port/inbound firewall rules for nodeUUID, strictly excluding SSH rules.
func (s *Service) ListFirewallRules(ctx context.Context, nodeUUID, originFilter string) ([]FirewallRule, error) {
	srv, err := s.GetServer(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}
	q := `
		SELECT r.id, r.node_uuid, r.origin, r.inbound_id, COALESCE(li.name, ''),
		       r.outbound_id, COALESCE(o.tag, ''),
		       r.source_inbound_id, COALESCE(si.name, ''),
		       r.action, r.protocol, r.port, r.source, r.source_kind, r.source_ref, r.stack, r.priority, r.enabled, r.comment, r.created_at, r.updated_at
		FROM firewall_rules r
		LEFT JOIN inbounds li ON li.id = r.inbound_id
		LEFT JOIN outbounds o ON o.id = r.outbound_id
		LEFT JOIN inbounds si ON si.id = r.source_inbound_id
		WHERE r.node_uuid = ?
	`
	args := []any{nodeUUID}
	if originFilter != "" {
		q += " AND r.origin = ?"
		args = append(args, originFilter)
	}
	q += " ORDER BY r.priority ASC, r.created_at ASC"

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]FirewallRule, 0)
	for rows.Next() {
		var r FirewallRule
		var inbID, outID, srcInbID sql.NullString
		var enabledInt int
		if err := rows.Scan(
			&r.ID, &r.NodeUUID, &r.Origin, &inbID, &r.InboundName,
			&outID, &r.OutboundTag, &srcInbID, &r.SourceInboundName,
			&r.Action, &r.Protocol, &r.Port,
			&r.Source, &r.SourceKind, &r.SourceRef, &r.Stack, &r.Priority, &enabledInt, &r.Comment, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if inbID.Valid && inbID.String != "" {
			v := inbID.String
			r.InboundID = &v
		}
		if outID.Valid && outID.String != "" {
			v := outID.String
			r.OutboundID = &v
		}
		if srcInbID.Valid && srcInbID.String != "" {
			v := srcInbID.String
			r.SourceInboundID = &v
		}
		r.Enabled = enabledInt == 1
		// Hard Red Line: Tab 1 MUST NEVER leak SSH rules!
		if isSSHRule(r, srv.SSHPort) {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateFirewallRule validates and creates 1..4 Tab 1 manual rules (protocol="both" and/or stack="dual" expand cleanly).
func (s *Service) CreateFirewallRule(ctx context.Context, nodeUUID string, req UpsertFirewallRuleRequest) ([]FirewallRule, error) {
	srv, err := s.GetServer(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}

	protos, stacks, normSource, srcKind, srcRef, priority, enabled, err := validateFirewallRuleRequest(req, srv.SSHPort)
	if err != nil {
		return nil, err
	}

	// Enforce max 200 manual rules per node.
	var curCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM firewall_rules WHERE node_uuid = ? AND origin NOT IN ('inbound', 'outbound')`, nodeUUID).Scan(&curCount); err != nil {
		return nil, err
	}
	totalNew := len(protos) * len(stacks)
	if curCount+totalNew > MaxManualFirewallRules {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("manual firewall rules limit (%d) exceeded", MaxManualFirewallRules))
	}

	nowStr := db.FormatUTC(s.now().UTC())
	created := make([]FirewallRule, 0, totalNew)
	for _, proto := range protos {
		for _, stk := range stacks {
			id, err := crypto.NewUUIDv4()
			if err != nil {
				return nil, err
			}
			created = append(created, FirewallRule{
				ID:         id,
				NodeUUID:   nodeUUID,
				Origin:     "web",
				Action:     req.Action,
				Protocol:   proto,
				Port:       strings.TrimSpace(req.Port),
				Source:     normSource,
				SourceKind: srcKind,
				SourceRef:  srcRef,
				Stack:      stk,
				Priority:   priority,
				Enabled:    enabled,
				Comment:    strings.TrimSpace(req.Comment),
				CreatedAt:  nowStr,
				UpdatedAt:  nowStr,
			})
		}
	}
	if req.DryRun {
		return created, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	for _, r := range created {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO firewall_rules (
				id, node_uuid, origin, inbound_id, action, protocol, port,
				source, source_kind, source_ref, stack, priority, enabled, comment, created_at, updated_at
			) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, r.ID, r.NodeUUID, r.Origin, r.Action, r.Protocol, r.Port,
			r.Source, r.SourceKind, r.SourceRef, r.Stack, r.Priority, boolToInt(r.Enabled), r.Comment, r.CreatedAt, r.UpdatedAt); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, nowStr, nodeUUID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	_, _ = s.PushFirewallApply(ctx, nodeUUID)
	return created, nil
}

// UpdateFirewallRule updates an existing manual Tab 1 rule.
func (s *Service) UpdateFirewallRule(ctx context.Context, nodeUUID, ruleID string, req UpsertFirewallRuleRequest) (*FirewallRule, error) {
	srv, err := s.GetServer(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}
	var origin, createdAt string
	err = s.db.QueryRowContext(ctx, `SELECT origin, created_at FROM firewall_rules WHERE id = ? AND node_uuid = ?`, ruleID, nodeUUID).Scan(&origin, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, apierr.NotFound(apierr.CodeNotFound, "firewall rule not found")
	}
	if err != nil {
		return nil, err
	}
	if origin == "inbound" || origin == "outbound" {
		return nil, apierr.Conflict(apierr.CodeConflict, "linked inbound/outbound firewall rules must be managed via inbound or outbound management")
	}

	protos, stacks, normSource, srcKind, srcRef, priority, enabled, err := validateFirewallRuleRequest(req, srv.SSHPort)
	if err != nil {
		return nil, err
	}
	if len(protos) != 1 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "protocol must be tcp or udp when editing an existing rule").WithField("protocol")
	}
	if len(stacks) != 1 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "stack must be v4 or v6 when editing an existing rule").WithField("stack")
	}

	nowStr := db.FormatUTC(s.now().UTC())
	updated := &FirewallRule{
		ID:         ruleID,
		NodeUUID:   nodeUUID,
		Origin:     origin,
		Action:     req.Action,
		Protocol:   protos[0],
		Port:       strings.TrimSpace(req.Port),
		Source:     normSource,
		SourceKind: srcKind,
		SourceRef:  srcRef,
		Stack:      stacks[0],
		Priority:   priority,
		Enabled:    enabled,
		Comment:    strings.TrimSpace(req.Comment),
		CreatedAt:  createdAt,
		UpdatedAt:  nowStr,
	}
	if req.DryRun {
		return updated, nil
	}

	if _, err := s.db.ExecContext(ctx, `
		UPDATE firewall_rules
		SET action = ?, protocol = ?, port = ?, source = ?, source_kind = ?, source_ref = ?, stack = ?, priority = ?, enabled = ?, comment = ?, updated_at = ?
		WHERE id = ? AND node_uuid = ?
	`, updated.Action, updated.Protocol, updated.Port, updated.Source, updated.SourceKind, updated.SourceRef, updated.Stack,
		updated.Priority, boolToInt(updated.Enabled), updated.Comment, nowStr, ruleID, nodeUUID); err != nil {
		return nil, err
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, nowStr, nodeUUID)
	_, _ = s.PushFirewallApply(ctx, nodeUUID)
	return updated, nil
}

// DeleteFirewallRule removes a manual Tab 1 rule (rejecting inbound-linked rules so linkage isn't silently broken).
func (s *Service) DeleteFirewallRule(ctx context.Context, nodeUUID, ruleID string) error {
	var origin string
	err := s.db.QueryRowContext(ctx, `SELECT origin FROM firewall_rules WHERE id = ? AND node_uuid = ?`, ruleID, nodeUUID).Scan(&origin)
	if errors.Is(err, sql.ErrNoRows) {
		return apierr.NotFound(apierr.CodeNotFound, "firewall rule not found")
	}
	if err != nil {
		return err
	}
	if origin == "inbound" || origin == "outbound" {
		return apierr.Conflict(apierr.CodeConflict, "cannot delete linked inbound/outbound firewall rule directly; manage it via inbound or outbound management instead")
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM firewall_rules WHERE id = ? AND node_uuid = ?`, ruleID, nodeUUID); err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, db.FormatUTC(s.now().UTC()), nodeUUID)
	_, _ = s.PushFirewallApply(ctx, nodeUUID)
	return nil
}

// SnapshotFirewall invokes firewall.snapshot RPC on the node agent.
func (s *Service) SnapshotFirewall(ctx context.Context, nodeUUID string) (*wsproto.FirewallSnapshotResponse, error) {
	if _, err := s.GetServer(ctx, nodeUUID); err != nil {
		return nil, err
	}
	if s.hub == nil {
		return nil, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "WSS hub unavailable")
	}
	frame, err := s.hub.CallRPC(ctx, nodeUUID, wsproto.TypeFirewallSnapshot, map[string]any{})
	if err != nil {
		return nil, err
	}
	var resp wsproto.FirewallSnapshotResponse
	if err := frame.DecodePayload(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// AdoptFirewallRules imports selected host rules as origin="imported" and pushes firewall.apply.
func (s *Service) AdoptFirewallRules(ctx context.Context, nodeUUID string, hostRules []wsproto.FirewallRuleSpec) ([]FirewallRule, error) {
	srv, err := s.GetServer(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	imported := make([]FirewallRule, 0, len(hostRules))
	for _, hr := range hostRules {
		if hr.Protocol != "tcp" && hr.Protocol != "udp" {
			continue
		}
		if hr.Stack != "v4" && hr.Stack != "v6" {
			continue
		}
		// Never adopt SSH port rule into Tab 1.
		if hr.Protocol == "tcp" && hr.Port == strconv.Itoa(srv.SSHPort) {
			continue
		}
		id, err := crypto.NewUUIDv4()
		if err != nil {
			return nil, err
		}
		prio := hr.Priority
		if prio < 2 || prio > 9999 {
			prio = 100
		}
		action := hr.Action
		if action != "allow" && action != "deny" {
			action = "allow"
		}
		r := FirewallRule{
			ID:        id,
			NodeUUID:  nodeUUID,
			Origin:    "imported",
			Action:    action,
			Protocol:  hr.Protocol,
			Port:      hr.Port,
			Source:    hr.Source,
			Stack:     hr.Stack,
			Priority:  prio,
			Enabled:   hr.Enabled,
			Comment:   hr.Comment,
			CreatedAt: nowStr,
			UpdatedAt: nowStr,
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO firewall_rules (
				id, node_uuid, origin, inbound_id, action, protocol, port,
				source, stack, priority, enabled, comment, created_at, updated_at
			) VALUES (?, ?, 'imported', NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, r.ID, r.NodeUUID, r.Action, r.Protocol, r.Port, r.Source, r.Stack,
			r.Priority, boolToInt(r.Enabled), r.Comment, r.CreatedAt, r.UpdatedAt); err != nil {
			return nil, err
		}
		imported = append(imported, r)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, nowStr, nodeUUID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	_, _ = s.PushFirewallApply(ctx, nodeUUID)
	return imported, nil
}

// buildFirewallApplyPayload compiles the node's firewall policy, SSH config, and Tab 1 rules.
func (s *Service) buildFirewallApplyPayload(ctx context.Context, nodeUUID string) (wsproto.FirewallApplyPayload, error) {
	srv, err := s.GetServer(ctx, nodeUUID)
	if err != nil {
		return wsproto.FirewallApplyPayload{}, err
	}
	pol, err := s.GetFirewallPolicy(ctx, nodeUUID)
	if err != nil {
		return wsproto.FirewallApplyPayload{}, err
	}
	rules, err := s.ListFirewallRules(ctx, nodeUUID, "")
	if err != nil {
		return wsproto.FirewallApplyPayload{}, err
	}
	cidrs, err := s.effectiveSSHCIDRs(ctx, nodeUUID)
	if err != nil {
		return wsproto.FirewallApplyPayload{}, err
	}

	specs := make([]wsproto.FirewallRuleSpec, 0, len(rules))
	geoCodes := make(map[string]struct{})
	for _, r := range rules {
		specs = append(specs, wsproto.FirewallRuleSpec{
			ID:         r.ID,
			Action:     r.Action,
			Protocol:   r.Protocol,
			Port:       r.Port,
			Source:     r.Source,
			SourceKind: r.SourceKind,
			SourceRef:  r.SourceRef,
			Stack:      r.Stack,
			Priority:   r.Priority,
			Enabled:    r.Enabled,
			Origin:     r.Origin,
			Comment:    r.Comment,
		})
		if r.Enabled && (r.SourceKind == "geoip" || r.SourceKind == "geoip_not") && r.SourceRef != "" {
			geoCodes[strings.ToLower(strings.TrimSpace(r.SourceRef))] = struct{}{}
		}
	}

	var geoAssets []wsproto.GeoAssetRef
	if len(geoCodes) > 0 {
		geoAssets = s.lookupFirewallGeoAssets(ctx, geoCodes)
	}

	s.mu.RLock()
	extraFn := s.extraFirewallRules
	s.mu.RUnlock()
	if extraFn != nil {
		if extra := extraFn(ctx, nodeUUID); len(extra) > 0 {
			specs = append(specs, extra...)
		}
	}

	return wsproto.FirewallApplyPayload{
		Revision:            pol.Revision,
		DefaultDenyV4:       pol.DefaultDenyV4,
		DefaultDenyV6:       pol.DefaultDenyV6,
		BlockPingV4:         pol.BlockPingV4,
		BlockPingV6:         pol.BlockPingV6,
		SSHPort:             srv.SSHPort,
		SSHWhitelistEnabled: srv.SSHWhitelistEnabled,
		SSHWhitelistCIDRs:   cidrs,
		Rules:               specs,
		GeoAssets:           geoAssets,
	}, nil
}

func (s *Service) lookupFirewallGeoAssets(ctx context.Context, codes map[string]struct{}) []wsproto.GeoAssetRef {
	var raw string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = 'geodata_manifest'`).Scan(&raw); err != nil || raw == "" {
		return nil
	}
	var m struct {
		Assets []wsproto.GeoAssetRef `json:"assets"`
	}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	var out []wsproto.GeoAssetRef
	for _, a := range m.Assets {
		if a.Kind == "geoip_srs" {
			if _, ok := codes[strings.ToLower(strings.TrimSpace(a.Code))]; ok {
				out = append(out, a)
			}
		}
	}
	return out
}

// PushFirewallApply compiles the node's firewall policy, SSH config, and Tab 1 rules and pushes firewall.apply via WSS.
func (s *Service) PushFirewallApply(ctx context.Context, nodeUUID string) (*wsproto.GenericAckResponse, error) {
	payload, err := s.buildFirewallApplyPayload(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}

	if s.hub == nil || !s.isNodeConnected(nodeUUID) {
		return &wsproto.GenericAckResponse{OK: true, Detail: "queued_offline"}, nil
	}

	rpcCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	frame, err := s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeFirewallApply, payload)
	if err != nil {
		return nil, err
	}
	var ack wsproto.GenericAckResponse
	_ = frame.DecodePayload(&ack)
	return &ack, nil
}

// ============================================================================
// Tab 2: SSH Open Rules, Anti-Lockout Whitelist & Temp Open/Close
// ============================================================================

// NormalizeCIDR validates an IP or CIDR and normalizes single IPs to /32 (IPv4) or /128 (IPv6).
func NormalizeCIDR(raw string) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("empty ip/cidr")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", "", fmt.Errorf("invalid CIDR %q", raw)
		}
		p = p.Masked()
		stack := "v4"
		if p.Addr().Is6() {
			stack = "v6"
		}
		return p.String(), stack, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", "", fmt.Errorf("invalid IP %q", raw)
	}
	if a.Is4() {
		return a.String() + "/32", "v4", nil
	}
	return a.String() + "/128", "v6", nil
}

func (s *Service) ListSSHWhitelist(ctx context.Context, scope, nodeUUID string) ([]SSHWhitelistEntry, error) {
	q := `SELECT id, scope, node_uuid, cidr, note, created_at FROM ssh_whitelist_entries`
	var where []string
	var args []any
	if scope != "" {
		where = append(where, "scope = ?")
		args = append(args, scope)
	}
	if nodeUUID != "" {
		where = append(where, "(scope = 'global' OR node_uuid = ?)")
		args = append(args, nodeUUID)
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY scope ASC, created_at ASC"

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]SSHWhitelistEntry, 0)
	for rows.Next() {
		var e SSHWhitelistEntry
		var nu sql.NullString
		if err := rows.Scan(&e.ID, &e.Scope, &nu, &e.CIDR, &e.Note, &e.CreatedAt); err != nil {
			return nil, err
		}
		if nu.Valid && nu.String != "" {
			v := nu.String
			e.NodeUUID = &v
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Service) CreateSSHWhitelistEntry(ctx context.Context, req CreateSSHWhitelistRequest) (*SSHWhitelistEntry, error) {
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "global"
	}
	if scope != "global" && scope != "node" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "scope must be global or node").
			WithField("scope").
			WithAllowedValues("global", "node")
	}

	cidr, _, err := NormalizeCIDR(req.CIDR)
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, err.Error()).WithField("cidr")
	}

	var nodeSQL sql.NullString
	var nodePtr *string
	if scope == "node" {
		if req.NodeUUID == nil || strings.TrimSpace(*req.NodeUUID) == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid is required for node-scoped SSH whitelist entry").WithField("node_uuid")
		}
		u := strings.TrimSpace(*req.NodeUUID)
		if _, err := s.GetServer(ctx, u); err != nil {
			return nil, err
		}
		nodeSQL = sql.NullString{String: u, Valid: true}
		nodePtr = &u
	}

	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now().UTC())
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO ssh_whitelist_entries(id, scope, node_uuid, cidr, note, created_at)
		VALUES(?, ?, ?, ?, ?, ?)
	`, id, scope, nodeSQL, cidr, strings.TrimSpace(req.Note), nowStr); err != nil {
		return nil, err
	}

	// Push updated SSH whitelist to affected nodes (Spec 7.4.A: global changes push to all SSH-tightened nodes).
	if scope == "node" && nodePtr != nil {
		_, _ = s.db.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, nowStr, *nodePtr)
		_, _ = s.PushFirewallApply(ctx, *nodePtr)
	} else if scope == "global" {
		s.pushFirewallToSSHEnabledNodes(ctx, nowStr)
	}

	return &SSHWhitelistEntry{
		ID:        id,
		Scope:     scope,
		NodeUUID:  nodePtr,
		CIDR:      cidr,
		Note:      strings.TrimSpace(req.Note),
		CreatedAt: nowStr,
	}, nil
}

// DeleteSSHWhitelistEntry enforces anti-lockout validation (SSH_WHITELIST_LOCKOUT):
// forbids deleting the last effective CIDR for any server that currently has ssh_whitelist_enabled = 1.
func (s *Service) DeleteSSHWhitelistEntry(ctx context.Context, id string) error {
	var scope string
	var nodeSQL sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT scope, node_uuid FROM ssh_whitelist_entries WHERE id = ?`, id).Scan(&scope, &nodeSQL)
	if errors.Is(err, sql.ErrNoRows) {
		return apierr.NotFound(apierr.CodeNotFound, "ssh whitelist entry not found")
	}
	if err != nil {
		return err
	}

	// Anti-lockout check: find any enabled server that would be left with 0 CIDRs after removing this entry.
	var enabledNodes []string
	if scope == "global" {
		rows, err := s.db.QueryContext(ctx, `SELECT uuid FROM servers WHERE ssh_whitelist_enabled = 1`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var u string
			if rows.Scan(&u) == nil {
				enabledNodes = append(enabledNodes, u)
			}
		}
		_ = rows.Close()
	} else if nodeSQL.Valid && nodeSQL.String != "" {
		var enabled int
		if err := s.db.QueryRowContext(ctx, `SELECT ssh_whitelist_enabled FROM servers WHERE uuid = ?`, nodeSQL.String).Scan(&enabled); err == nil && enabled == 1 {
			enabledNodes = append(enabledNodes, nodeSQL.String)
		}
	}

	for _, u := range enabledNodes {
		var remaining int
		if err := s.db.QueryRowContext(ctx, `
			SELECT COUNT(1) FROM ssh_whitelist_entries
			WHERE id != ? AND (scope = 'global' OR node_uuid = ?)
		`, id, u).Scan(&remaining); err != nil {
			return err
		}
		if remaining == 0 {
			return apierr.Conflict(apierr.CodeSSHWhitelistLockout,
				"cannot delete the last trusted SSH whitelist entry while ssh_whitelist_enabled is active on server "+u).
				WithSuggestion("add another trusted IP/CIDR or disable ssh_whitelist_enabled on affected servers first")
		}
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM ssh_whitelist_entries WHERE id = ?`, id); err != nil {
		return err
	}
	nowStr := db.FormatUTC(s.now().UTC())
	if scope == "node" && nodeSQL.Valid && nodeSQL.String != "" {
		_, _ = s.db.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, nowStr, nodeSQL.String)
		_, _ = s.PushFirewallApply(ctx, nodeSQL.String)
	} else if scope == "global" {
		s.pushFirewallToSSHEnabledNodes(ctx, nowStr)
	}
	return nil
}

func (s *Service) pushFirewallToSSHEnabledNodes(ctx context.Context, nowStr string) {
	rows, err := s.db.QueryContext(ctx, `SELECT uuid FROM servers WHERE ssh_whitelist_enabled = 1`)
	if err != nil {
		return
	}
	var uuids []string
	for rows.Next() {
		var u string
		if rows.Scan(&u) == nil {
			uuids = append(uuids, u)
		}
	}
	_ = rows.Close()

	for _, u := range uuids {
		_, _ = s.db.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, nowStr, u)
		_, _ = s.PushFirewallApply(ctx, u)
	}
}

// ListSSHNodes returns Tab 2 per-server SSH states (ssh_port, ssh_whitelist_enabled, effective CIDR count, active temp grants).
func (s *Service) ListSSHNodes(ctx context.Context) ([]SSHNodeState, error) {
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	out := make([]SSHNodeState, 0, len(servers))
	for _, srv := range servers {
		cidrs, _ := s.effectiveSSHCIDRs(ctx, srv.UUID)
		grants, _ := s.ListActiveSSHTempGrants(ctx, srv.UUID)
		out = append(out, SSHNodeState{
			ServerUUID:          srv.UUID,
			ServerName:          srv.Name,
			Online:              srv.Online,
			SSHPort:             srv.SSHPort,
			SSHWhitelistEnabled: srv.SSHWhitelistEnabled,
			EffectiveCIDRCount:  len(cidrs),
			ActiveTempGrants:    grants,
		})
	}
	return out, nil
}

// UpdateSSHNode updates per-server ssh_whitelist_enabled (with anti-lockout >=1 CIDR check) and manual ssh_port.
func (s *Service) UpdateSSHNode(ctx context.Context, nodeUUID string, req UpdateSSHNodeRequest) (*SSHNodeState, error) {
	srv, err := s.GetServer(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}

	newPort := srv.SSHPort
	if req.SSHPort != nil {
		if *req.SSHPort < 1 || *req.SSHPort > 65535 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "ssh_port must be 1..65535").WithField("ssh_port")
		}
		newPort = *req.SSHPort
	}

	newEnabled := srv.SSHWhitelistEnabled
	if req.SSHWhitelistEnabled != nil {
		newEnabled = *req.SSHWhitelistEnabled
	}

	cidrs, err := s.effectiveSSHCIDRs(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}
	// Hard Anti-Lockout Check (Spec 7.4): cannot enable ssh_whitelist_enabled without >= 1 valid CIDR.
	if newEnabled && len(cidrs) == 0 {
		return nil, apierr.Conflict(apierr.CodeSSHWhitelistLockout,
			"cannot enable SSH whitelist tightening without at least 1 valid global or node trusted CIDR").
			WithField("ssh_whitelist_enabled").
			WithSuggestion("register at least one trusted IP/CIDR via POST /api/v1/firewall/ssh/whitelist first")
	}

	if req.DryRun {
		grants, _ := s.ListActiveSSHTempGrants(ctx, nodeUUID)
		return &SSHNodeState{
			ServerUUID:          srv.UUID,
			ServerName:          srv.Name,
			Online:              srv.Online,
			SSHPort:             newPort,
			SSHWhitelistEnabled: newEnabled,
			EffectiveCIDRCount:  len(cidrs),
			ActiveTempGrants:    grants,
		}, nil
	}

	nowStr := db.FormatUTC(s.now().UTC())
	if _, err := s.db.ExecContext(ctx, `
		UPDATE servers SET ssh_port = ?, ssh_whitelist_enabled = ?, updated_at = ? WHERE uuid = ?
	`, newPort, boolToInt(newEnabled), nowStr, nodeUUID); err != nil {
		return nil, err
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, nowStr, nodeUUID)
	_, _ = s.PushFirewallApply(ctx, nodeUUID)

	grants, _ := s.ListActiveSSHTempGrants(ctx, nodeUUID)
	return &SSHNodeState{
		ServerUUID:          srv.UUID,
		ServerName:          srv.Name,
		Online:              srv.Online,
		SSHPort:             newPort,
		SSHWhitelistEnabled: newEnabled,
		EffectiveCIDRCount:  len(cidrs),
		ActiveTempGrants:    grants,
	}, nil
}

// SetNodeSSHPublicFromBot permanently opens (open=true -> ssh_whitelist_enabled=0) or
// closes/tightens (open=false -> ssh_whitelist_enabled=1) SSH access on nodeUUID from the
// Telegram Bot menu. Closing from Telegram does not require a pre-existing CIDR whitelist
// because Telegram itself serves as an out-of-band channel to re-open SSH at any time.
func (s *Service) SetNodeSSHPublicFromBot(ctx context.Context, nodeUUID string, open bool) (*SSHNodeState, error) {
	srv, err := s.GetServer(ctx, nodeUUID)
	if err != nil {
		return nil, err
	}
	newLocked := !open
	nowStr := db.FormatUTC(s.now().UTC())
	if _, err := s.db.ExecContext(ctx, `
		UPDATE servers SET ssh_whitelist_enabled = ?, updated_at = ? WHERE uuid = ?
	`, boolToInt(newLocked), nowStr, nodeUUID); err != nil {
		return nil, err
	}
	if newLocked {
		_, _ = s.db.ExecContext(ctx, `
			UPDATE ssh_temp_grants SET revoked_at = ? WHERE node_uuid = ? AND revoked_at IS NULL
		`, nowStr, nodeUUID)
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, nowStr, nodeUUID)
	_, _ = s.PushFirewallApply(ctx, nodeUUID)
	if s.audit != nil {
		act := "firewall.ssh.bot_open"
		if newLocked {
			act = "firewall.ssh.bot_close"
		}
		_ = s.audit.RecordMap(ctx, audit.Entry{
			ActorType:    audit.ActorAdmin,
			ActorID:      "telegram-bot",
			ClientName:   "telegram-bot",
			Action:       act,
			ResourceType: "server",
			ResourceID:   nodeUUID,
			Status:       audit.StatusOK,
		}, map[string]any{
			"server_name":           srv.Name,
			"ssh_port":              srv.SSHPort,
			"ssh_whitelist_enabled": newLocked,
		})
	}
	cidrs, _ := s.effectiveSSHCIDRs(ctx, nodeUUID)
	grants, _ := s.ListActiveSSHTempGrants(ctx, nodeUUID)
	return &SSHNodeState{
		ServerUUID:          srv.UUID,
		ServerName:          srv.Name,
		Online:              srv.Online,
		SSHPort:             srv.SSHPort,
		SSHWhitelistEnabled: newLocked,
		EffectiveCIDRCount:  len(cidrs),
		ActiveTempGrants:    grants,
	}, nil
}

// ApplySSHTempAccess opens or closes temporary SSH access, records ssh_temp_grants, and dispatches firewall.ssh_temp.
func (s *Service) ApplySSHTempAccess(ctx context.Context, nodeUUID string, req SSHTempAccessRequest, source string) (*SSHTempGrant, error) {
	if _, err := s.GetServer(ctx, nodeUUID); err != nil {
		return nil, err
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action != "open" && action != "close" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "action must be open or close").
			WithField("action").
			WithAllowedValues("open", "close")
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "my_ip"
	}
	if scope != "my_ip" && scope != "all" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "scope must be my_ip or all").
			WithField("scope").
			WithAllowedValues("my_ip", "all")
	}
	if source != "panel" && source != "cf_2fa" {
		source = "panel"
	}

	now := s.now().UTC()
	nowStr := db.FormatUTC(now)

	if action == "close" {
		if !req.DryRun {
			_, _ = s.db.ExecContext(ctx, `
				UPDATE ssh_temp_grants SET revoked_at = ?
				WHERE node_uuid = ? AND revoked_at IS NULL
			`, nowStr, nodeUUID)
			if s.hub != nil && s.isNodeConnected(nodeUUID) {
				_, _ = s.hub.CallRPC(ctx, nodeUUID, wsproto.TypeFirewallSSHTemp, wsproto.FirewallSSHTempPayload{
					Action: "close",
					Scope:  "all",
				})
			}
		}
		return &SSHTempGrant{
			NodeUUID:  nodeUUID,
			Scope:     "all",
			Source:    source,
			RevokedAt: &nowStr,
			CreatedAt: nowStr,
		}, nil
	}

	ttl := req.TTLSec
	if ttl <= 0 {
		ttl = 1800 // 30 minutes default
	}
	if ttl > 24*3600 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "ttl_sec must be <= 86400").WithField("ttl_sec")
	}
	clientIP := strings.TrimSpace(req.ClientIP)
	if scope == "my_ip" {
		if clientIP == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "client_ip is required for my_ip scope").WithField("client_ip")
		}
		if _, err := netip.ParseAddr(clientIP); err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "client_ip must be a valid IP address").WithField("client_ip")
		}
	} else {
		clientIP = ""
	}

	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	expStr := db.FormatUTC(now.Add(time.Duration(ttl) * time.Second))
	grant := &SSHTempGrant{
		ID:        id,
		NodeUUID:  nodeUUID,
		Scope:     scope,
		ClientIP:  clientIP,
		TTLSec:    ttl,
		Source:    source,
		ExpiresAt: expStr,
		CreatedAt: nowStr,
	}
	if req.DryRun {
		return grant, nil
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO ssh_temp_grants(id, node_uuid, scope, client_ip, ttl_sec, source, expires_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
	`, grant.ID, grant.NodeUUID, grant.Scope, grant.ClientIP, grant.TTLSec, grant.Source, grant.ExpiresAt, grant.CreatedAt); err != nil {
		return nil, err
	}

	if s.hub != nil && s.isNodeConnected(nodeUUID) {
		_, _ = s.hub.CallRPC(ctx, nodeUUID, wsproto.TypeFirewallSSHTemp, wsproto.FirewallSSHTempPayload{
			Action: "open",
			Scope:  grant.Scope,
			IP:     grant.ClientIP,
			TTLSec: grant.TTLSec,
		})
	}
	return grant, nil
}

func (s *Service) ListActiveSSHTempGrants(ctx context.Context, nodeUUID string) ([]SSHTempGrant, error) {
	nowStr := db.FormatUTC(s.now().UTC())
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, node_uuid, scope, client_ip, ttl_sec, source, expires_at, revoked_at, created_at
		FROM ssh_temp_grants
		WHERE node_uuid = ? AND revoked_at IS NULL AND expires_at > ?
		ORDER BY created_at DESC
	`, nodeUUID, nowStr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]SSHTempGrant, 0)
	for rows.Next() {
		var g SSHTempGrant
		var rev sql.NullString
		if err := rows.Scan(&g.ID, &g.NodeUUID, &g.Scope, &g.ClientIP, &g.TTLSec, &g.Source, &g.ExpiresAt, &rev, &g.CreatedAt); err != nil {
			return nil, err
		}
		if rev.Valid && rev.String != "" {
			v := rev.String
			g.RevokedAt = &v
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Service) effectiveSSHCIDRs(ctx context.Context, nodeUUID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT cidr FROM ssh_whitelist_entries
		WHERE scope = 'global' OR node_uuid = ?
		ORDER BY cidr ASC
	`, nodeUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]string, 0)
	for rows.Next() {
		var c string
		if rows.Scan(&c) == nil {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

func validateFirewallRuleRequest(req UpsertFirewallRuleRequest, sshPort int) ([]string, []string, string, string, string, int, bool, error) {
	if req.Action != "allow" && req.Action != "deny" {
		return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, "action must be allow or deny").
			WithField("action").
			WithAllowedValues("allow", "deny")
	}
	var protos []string
	switch strings.ToLower(strings.TrimSpace(req.Protocol)) {
	case "tcp":
		protos = []string{"tcp"}
	case "udp":
		protos = []string{"udp"}
	case "both":
		protos = []string{"tcp", "udp"}
	default:
		return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, "protocol must be tcp, udp, or both").
			WithField("protocol").
			WithAllowedValues("tcp", "udp", "both")
	}

	port := strings.TrimSpace(req.Port)
	if err := validatePortExpr(port); err != nil {
		return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, err.Error()).WithField("port")
	}
	// Hard Red Line: SSH port rules MUST be managed exclusively under Tab 2 (/api/v1/firewall/ssh).
	if port == strconv.Itoa(sshPort) && containsString(protos, "tcp") {
		return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, "SSH port rules must be managed exclusively under Tab 2 (/api/v1/firewall/ssh)").
			WithField("port")
	}

	var stacks []string
	switch strings.ToLower(strings.TrimSpace(req.Stack)) {
	case "v4":
		stacks = []string{"v4"}
	case "v6":
		stacks = []string{"v6"}
	case "dual", "both":
		stacks = []string{"v4", "v6"}
	default:
		return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, "stack must be v4, v6, or dual").
			WithField("stack").
			WithAllowedValues("v4", "v6", "dual")
	}

	srcKind := strings.ToLower(strings.TrimSpace(req.SourceKind))
	srcRef := strings.ToLower(strings.TrimSpace(req.SourceRef))
	normSource := ""
	if srcKind == "" {
		if strings.TrimSpace(req.Source) != "" {
			srcKind = "cidr"
		} else {
			srcKind = "any"
		}
	}
	switch srcKind {
	case "any":
		srcRef = ""
	case "cidr":
		srcRef = ""
		if strings.TrimSpace(req.Source) != "" {
			if len(stacks) > 1 {
				return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, "dual stack cannot be combined with a single-family source IP/CIDR").
					WithField("stack").
					WithSuggestion("choose v4 or v6 matching your source CIDR, or leave source empty for dual-stack")
			}
			cidr, stack, err := NormalizeCIDR(req.Source)
			if err != nil {
				return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, err.Error()).WithField("source")
			}
			if stack != stacks[0] {
				return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, "source IP/CIDR stack does not match rule stack").WithField("source")
			}
			normSource = cidr
		} else {
			srcKind = "any"
		}
	case "geoip", "geoip_not":
		if srcRef == "" {
			return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, "source_ref (geoip code) is required for geoip firewall rules").WithField("source_ref")
		}
	default:
		return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, "source_kind must be any, cidr, geoip, or geoip_not").WithField("source_kind")
	}

	priority := req.Priority
	if priority == 0 {
		priority = 100
	}
	if priority < 2 || priority > 9999 {
		return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, "priority must be 2..9999 (priority 1 is reserved for SSH protection)").WithField("priority")
	}

	if len([]rune(strings.TrimSpace(req.Comment))) > 120 {
		return nil, nil, "", "", "", 0, false, apierr.BadRequest(apierr.CodeValidationFailed, "comment must be <= 120 characters").WithField("comment")
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return protos, stacks, normSource, srcKind, srcRef, priority, enabled, nil
}

func validatePortExpr(port string) error {
	if port == "*" {
		return nil
	}
	if strings.Contains(port, "-") {
		parts := strings.Split(port, "-")
		if len(parts) != 2 {
			return fmt.Errorf("invalid port range %q", port)
		}
		lo, err1 := strconv.Atoi(parts[0])
		hi, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
			return fmt.Errorf("invalid port range %q", port)
		}
		return nil
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("port must be *, 1..65535, or lo-hi range")
	}
	return nil
}

func (s *Service) isNodeConnected(nodeUUID string) bool {
	if s.hub == nil {
		return false
	}
	for _, id := range s.hub.OnlineNodes() {
		if id == nodeUUID {
			return true
		}
	}
	return false
}

// --- HTTP Handlers for Firewall Tab 1 & Tab 2 ---

func (s *Service) handleGetFirewallPolicy(w http.ResponseWriter, r *http.Request) {
	pol, err := s.GetFirewallPolicy(r.Context(), r.PathValue("uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, pol)
}

func (s *Service) handlePutFirewallPolicy(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var req UpdateFirewallPolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	pol, err := s.UpdateFirewallPolicy(r.Context(), uuid, req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "firewall.policy.update", "server", uuid, audit.StatusOK, map[string]any{"default_deny": pol.DefaultDenyV4, "block_ping": pol.BlockPingV4})
	apierr.WriteJSON(w, http.StatusOK, pol)
}

func (s *Service) handleListFirewallRules(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListFirewallRules(r.Context(), r.PathValue("uuid"), r.URL.Query().Get("origin"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateFirewallRule(w http.ResponseWriter, r *http.Request) {
	raw, idemKey, reqHash, handled := s.readBodyAndCheckIdempotency(w, r, "firewall.rules.create")
	if handled {
		return
	}
	var req UpsertFirewallRuleRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	if strings.EqualFold(r.URL.Query().Get("dry_run"), "true") {
		req.DryRun = true
	}
	uuid := r.PathValue("uuid")
	created, err := s.CreateFirewallRule(r.Context(), uuid, req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if req.DryRun {
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"dry_run": true, "items": created})
		return
	}
	s.recordAudit(r, "firewall.rules.create", "server", uuid, audit.StatusOK, map[string]any{"count": len(created)})
	s.writeIdempotentJSON(r.Context(), w, "firewall.rules.create", idemKey, reqHash, http.StatusCreated, map[string]any{"items": created})
}

func (s *Service) handleUpdateFirewallRule(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	ruleID := r.PathValue("id")
	var req UpsertFirewallRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	rule, err := s.UpdateFirewallRule(r.Context(), uuid, ruleID, req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "firewall.rules.update", "firewall_rule", ruleID, audit.StatusOK, nil)
	apierr.WriteJSON(w, http.StatusOK, rule)
}

func (s *Service) handleDeleteFirewallRule(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	ruleID := r.PathValue("id")
	if err := s.DeleteFirewallRule(r.Context(), uuid, ruleID); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "firewall.rules.delete", "firewall_rule", ruleID, audit.StatusOK, nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleFirewallSnapshot(w http.ResponseWriter, r *http.Request) {
	snap, err := s.SnapshotFirewall(r.Context(), r.PathValue("uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, snap)
}

func (s *Service) handleFirewallAdopt(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var req struct {
		HostRules []wsproto.FirewallRuleSpec `json:"host_rules"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	imported, err := s.AdoptFirewallRules(r.Context(), uuid, req.HostRules)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "firewall.adopt", "server", uuid, audit.StatusOK, map[string]any{"imported": len(imported)})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": imported})
}

func (s *Service) handleFirewallApply(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	ack, err := s.PushFirewallApply(r.Context(), uuid)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "firewall.apply", "server", uuid, audit.StatusOK, map[string]any{"ok": ack.OK, "rolled_back": ack.RolledBack})
	apierr.WriteJSON(w, http.StatusOK, ack)
}

func (s *Service) handleListSSHWhitelist(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	items, err := s.ListSSHWhitelist(r.Context(), q.Get("scope"), q.Get("node_uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateSSHWhitelist(w http.ResponseWriter, r *http.Request) {
	var req CreateSSHWhitelistRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	entry, err := s.CreateSSHWhitelistEntry(r.Context(), req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "firewall.ssh.whitelist.create", "ssh_whitelist", entry.ID, audit.StatusOK, map[string]any{"cidr": entry.CIDR, "scope": entry.Scope})
	apierr.WriteJSON(w, http.StatusCreated, entry)
}

func (s *Service) handleDeleteSSHWhitelist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.DeleteSSHWhitelistEntry(r.Context(), id); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "firewall.ssh.whitelist.delete", "ssh_whitelist", id, audit.StatusOK, nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleListSSHNodes(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListSSHNodes(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleUpdateSSHNode(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var req UpdateSSHNodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	state, err := s.UpdateSSHNode(r.Context(), uuid, req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "firewall.ssh.node.update", "server", uuid, audit.StatusOK, map[string]any{
		"ssh_port":              state.SSHPort,
		"ssh_whitelist_enabled": state.SSHWhitelistEnabled,
	})
	apierr.WriteJSON(w, http.StatusOK, state)
}

func (s *Service) handleSSHTempAccess(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var req SSHTempAccessRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	if req.Scope == "" {
		req.Scope = "my_ip"
	}
	if req.Action == "open" && req.Scope == "my_ip" && strings.TrimSpace(req.ClientIP) == "" {
		req.ClientIP = auth.ClientIP(r)
	}
	grant, err := s.ApplySSHTempAccess(r.Context(), uuid, req, "panel")
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "firewall.ssh.temp."+req.Action, "server", uuid, audit.StatusOK, map[string]any{
		"scope":     grant.Scope,
		"client_ip": grant.ClientIP,
		"ttl_sec":   grant.TTLSec,
	})
	apierr.WriteJSON(w, http.StatusOK, grant)
}

func (s *Service) handleListSSHTempGrants(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListActiveSSHTempGrants(r.Context(), r.PathValue("uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// SSHKnockTestRequest verifies a 6-digit TOTP against cf_edge_config.ssh_totp_secret_enc
// and triggers a real cf_2fa temporary SSH open/close action.
type SSHKnockTestRequest struct {
	Action   string `json:"action"` // open | close
	Scope    string `json:"scope,omitempty"`
	ClientIP string `json:"client_ip,omitempty"`
	TTLSec   int    `json:"ttl_sec,omitempty"`
	TOTPCode string `json:"totp_code"`
}

// VerifyAndExecuteSSHKnock validates the 6-digit TOTP against the encrypted SSH 2FA secret
// in cf_edge_config and executes temporary SSH open/close with source="cf_2fa".
func (s *Service) VerifyAndExecuteSSHKnock(ctx context.Context, nodeUUID string, req SSHKnockTestRequest) (*SSHTempGrant, error) {
	code := strings.TrimSpace(req.TOTPCode)
	if len(code) != 6 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "请输入 6 位 TOTP 动态验证码").WithField("totp_code")
	}
	for _, ch := range code {
		if ch < '0' || ch > '9' {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "TOTP 动态验证码必须为 6 位纯数字").WithField("totp_code")
		}
	}

	var totpEnc string
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(ssh_totp_secret_enc, '') FROM cf_edge_config WHERE id = 1`).Scan(&totpEnc)
	if errors.Is(err, sql.ErrNoRows) || strings.TrimSpace(totpEnc) == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "尚未生成 SSH 2FA TOTP 密钥，请先前往「CF 凭证与订阅设置」生成并绑定验证器").
			WithField("totp_code").
			WithSuggestion("前往「CF 凭证与订阅设置 -> SSH 2FA 临时开门」生成 2FA 密钥后再试")
	}
	if err != nil {
		return nil, err
	}
	if s.keys == nil {
		return nil, apierr.Internal("keyring unavailable for SSH 2FA verification")
	}
	rawSecret, err := s.keys.Decrypt(crypto.PurposeTOTPSecret, totpEnc, []byte("cf_edge_config:ssh_totp_secret"))
	if err != nil {
		return nil, apierr.Internal("failed to decrypt SSH 2FA TOTP secret")
	}

	ok, err := totp.ValidateCustom(code, strings.TrimSpace(string(rawSecret)), s.now().UTC(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil || !ok {
		return nil, apierr.Unauthorized(apierr.CodeAuthTOTPInvalid, "SSH 2FA 6 位动态验证码错误或已过期").WithField("totp_code")
	}

	return s.ApplySSHTempAccess(ctx, nodeUUID, SSHTempAccessRequest{
		Action:   req.Action,
		Scope:    req.Scope,
		ClientIP: req.ClientIP,
		TTLSec:   req.TTLSec,
	}, "cf_2fa")
}

func (s *Service) handleSSHKnockTest(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var req SSHKnockTestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	if req.Scope == "" {
		req.Scope = "my_ip"
	}
	if req.Action == "" {
		req.Action = "open"
	}
	if req.Action == "open" && req.Scope == "my_ip" && strings.TrimSpace(req.ClientIP) == "" {
		req.ClientIP = auth.ClientIP(r)
	}
	grant, err := s.VerifyAndExecuteSSHKnock(r.Context(), uuid, req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "firewall.ssh.knock_test."+req.Action, "server", uuid, audit.StatusOK, map[string]any{
		"scope":     grant.Scope,
		"client_ip": grant.ClientIP,
		"ttl_sec":   grant.TTLSec,
		"source":    grant.Source,
	})
	apierr.WriteJSON(w, http.StatusOK, grant)
}
