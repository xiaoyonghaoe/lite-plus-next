package nodemgt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func checkServerFirewallCapability(srv *serverRecord) error {
	if srv == nil {
		return apierr.NotFound(apierr.CodeNotFound, "server not found")
	}
	if !srv.Online {
		return nil
	}
	var caps wsproto.AgentCaps
	if srv.CapabilitiesJSON != "" && srv.CapabilitiesJSON != "{}" {
		_ = json.Unmarshal([]byte(srv.CapabilitiesJSON), &caps)
	}
	if caps.RemoteProtocol != 2 || !caps.Firewall || caps.FirewallVersion < 1 {
		return apierr.BadRequest(apierr.CodeFirewallCapabilityRequired,
			fmt.Sprintf("server %q does not report firewall capability (requires remote_protocol=2, firewall=true, firewall_version>=1)", srv.Name)).
			WithField("firewall_allow").
			WithSuggestion("upgrade the agent or disable firewall_allow on this inbound")
	}
	return nil
}

// firewallTriggerChanged checks whether any parameter in Spec 2.2.A.2 changed.
// Note: changing only inbound Name does NOT trigger firewall recomputation.
func firewallTriggerChanged(oldInb, newInb *Inbound) bool {
	if oldInb.Enabled != newInb.Enabled ||
		oldInb.Port != newInb.Port ||
		oldInb.Protocol != newInb.Protocol ||
		oldInb.Stack != newInb.Stack {
		return true
	}
	if newInb.Protocol == "shadowsocks" {
		if oldInb.Settings.SSNetwork != newInb.Settings.SSNetwork {
			return true
		}
	} else if oldInb.Transport != newInb.Transport {
		return true
	}
	if len(oldInb.FirewallAllowNodes) != len(newInb.FirewallAllowNodes) {
		return true
	}
	for i := range oldInb.FirewallAllowNodes {
		if oldInb.FirewallAllowNodes[i] != newInb.FirewallAllowNodes[i] {
			return true
		}
	}
	return false
}

// syncInboundFirewall computes and replaces all origin='inbound' rules for inb, bumps revision,
// and dispatches firewall.apply asynchronously via PriorityQueue (non-blocking; offline nodes stay queued).
func (s *Service) syncInboundFirewall(ctx context.Context, inb *Inbound, srv *serverRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Remove previous rules belonging to this inbound.
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM firewall_rules WHERE node_uuid = ? AND origin = 'inbound' AND inbound_id = ?
	`, inb.NodeUUID, inb.ID); err != nil {
		return fmt.Errorf("delete old inbound firewall rules: %w", err)
	}

	// Determine starting priority: min(max(100, currentMaxPriority) + 1, 9999)
	var maxPrio sql.NullInt64
	_ = tx.QueryRowContext(ctx, `SELECT MAX(priority) FROM firewall_rules WHERE node_uuid = ?`, inb.NodeUUID).Scan(&maxPrio)
	basePrio := 100
	if maxPrio.Valid && int(maxPrio.Int64) > basePrio {
		basePrio = int(maxPrio.Int64)
	}
	nextPrio := func() int {
		if basePrio < 9999 {
			basePrio++
		}
		return basePrio
	}

	l4Protos := ExpandInboundL4Protos(inb.Protocol, inb.Transport, inb.Settings.SSNetwork)
	stacks := ExpandStacks(inb.Stack)
	portStr := strconv.Itoa(inb.Port)
	nowStr := db.FormatUTC(s.now())

	type allowNodeInfo struct {
		UUID string
		Name string
		IPv4 string
		IPv6 string
	}
	allowNodes := make([]allowNodeInfo, 0, len(inb.FirewallAllowNodes))
	for _, nid := range inb.FirewallAllowNodes {
		if nid == "" || nid == inb.NodeUUID {
			continue
		}
		var info allowNodeInfo
		err := tx.QueryRowContext(ctx, `SELECT uuid, name, ipv4, ipv6 FROM servers WHERE uuid = ?`, nid).
			Scan(&info.UUID, &info.Name, &info.IPv4, &info.IPv6)
		if err == nil {
			allowNodes = append(allowNodes, info)
		}
	}

	insertRule := func(action, proto, source, stack, comment string) error {
		rid, err := crypto.NewUUIDv4()
		if err != nil {
			return err
		}
		if len(comment) > 120 {
			comment = comment[:120]
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO firewall_rules(
				id, node_uuid, origin, inbound_id, action, protocol, port, source, stack, priority, enabled, comment, created_at, updated_at
			) VALUES(?, ?, 'inbound', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, rid, inb.NodeUUID, inb.ID, action, proto, portStr, source, stack, nextPrio(), boolToInt(inb.Enabled), comment, nowStr, nowStr)
		return err
	}

	if len(inb.FirewallAllowNodes) == 0 {
		// Scenario 1: Public inbound — open to all sources per (stack x l4_proto).
		for _, stack := range stacks {
			for _, proto := range l4Protos {
				comment := fmt.Sprintf("入站 %s · %s · %s/%s · %s", inb.Name, inb.Protocol, portStr, proto, stack)
				if err := insertRule("allow", proto, "", stack, comment); err != nil {
					return err
				}
			}
		}
	} else {
		// Scenario 2: Landing inbound — allowlisted relay nodes (/32 or /128) + catch-all [deny-others] at next priority.
		for _, stack := range stacks {
			wantV6 := stack == "v6"
			for _, proto := range l4Protos {
				seenCIDR := make(map[string]struct{})
				for _, an := range allowNodes {
					rawIP := an.IPv4
					if wantV6 {
						rawIP = an.IPv6
					}
					cidr, ok := normalizeHostCIDR(rawIP, wantV6)
					if !ok {
						continue
					}
					if _, dup := seenCIDR[cidr]; dup {
						continue
					}
					seenCIDR[cidr] = struct{}{}
					comment := fmt.Sprintf("入站 %s · %s · %s/%s · %s [%s]", inb.Name, inb.Protocol, portStr, proto, stack, an.Name)
					if err := insertRule("allow", proto, cidr, stack, comment); err != nil {
						return err
					}
				}
				// Always append [deny-others] catch-all deny rule immediately after allowlist rules.
				denyComment := fmt.Sprintf("入站 %s · %s · %s/%s · %s [deny-others]", inb.Name, inb.Protocol, portStr, proto, stack)
				if err := insertRule("deny", proto, "", stack, denyComment); err != nil {
					return err
				}
			}
		}
	}

	// Ensure firewall_node_policies row exists and increment revision.
	_, err = tx.ExecContext(ctx, `
		INSERT INTO firewall_node_policies(node_uuid, revision, updated_at)
		VALUES(?, 1, ?)
		ON CONFLICT(node_uuid) DO UPDATE SET revision = revision + 1, updated_at = excluded.updated_at
	`, inb.NodeUUID, nowStr)
	if err != nil {
		return fmt.Errorf("bump firewall policy revision: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return err
	}

	return s.pushFirewallApply(ctx, inb.NodeUUID)
}

// unlinkInboundFirewall removes all origin='inbound' firewall rules for inboundID and pushes update.
func (s *Service) unlinkInboundFirewall(ctx context.Context, nodeUUID, inboundID string) error {
	nowStr := db.FormatUTC(s.now())
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM firewall_rules WHERE node_uuid = ? AND origin = 'inbound' AND inbound_id = ?
	`, nodeUUID, inboundID)
	if err != nil {
		return fmt.Errorf("unlink inbound firewall rules: %w", err)
	}

	// Check if server still exists; if deleted, local DB cleanup suffices.
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM servers WHERE uuid = ?`, nodeUUID).Scan(&exists); err != nil || exists == 0 {
		return nil
	}

	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO firewall_node_policies(node_uuid, revision, updated_at)
		VALUES(?, 1, ?)
		ON CONFLICT(node_uuid) DO UPDATE SET revision = revision + 1, updated_at = excluded.updated_at
	`, nodeUUID, nowStr)

	return s.pushFirewallApply(ctx, nodeUUID)
}

func (s *Service) pushFirewallApply(ctx context.Context, nodeUUID string) error {
	if s.hub == nil || !s.isNodeOnline(nodeUUID) {
		// Offline node remains queued in SQLite; applied on reconnect.
		return nil
	}

	payload, err := s.buildFirewallApplyPayload(ctx, nodeUUID)
	if err != nil {
		return err
	}
	frame, err := wsproto.NewFrame(wsproto.TypeFirewallApply, "", 0, payload)
	if err != nil {
		return err
	}
	// Dispatch asynchronously via PriorityQueue (PriorityHigh, RequestID == "" coalesced automatically)
	// so inbound save returns promptly (<50ms) without blocking on agent nft/watchdog RPC.
	if err := s.hub.SendFrame(nodeUUID, frame); err != nil {
		if apiErr, ok := err.(*apierr.Error); ok && apiErr.Code == apierr.CodeAgentOffline {
			return nil
		}
		return err
	}
	return nil
}

func (s *Service) buildFirewallApplyPayload(ctx context.Context, nodeUUID string) (wsproto.FirewallApplyPayload, error) {
	var p wsproto.FirewallApplyPayload
	var d4, d6, b4, b6 int
	err := s.db.QueryRowContext(ctx, `
		SELECT revision, default_deny_v4, default_deny_v6, block_ping_v4, block_ping_v6
		FROM firewall_node_policies WHERE node_uuid = ?
	`, nodeUUID).Scan(&p.Revision, &d4, &d6, &b4, &b6)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return p, err
	}
	p.DefaultDenyV4 = d4 == 1
	p.DefaultDenyV6 = d6 == 1
	p.BlockPingV4 = b4 == 1
	p.BlockPingV6 = b6 == 1

	var sshWL int
	_ = s.db.QueryRowContext(ctx, `SELECT ssh_port, ssh_whitelist_enabled FROM servers WHERE uuid = ?`, nodeUUID).
		Scan(&p.SSHPort, &sshWL)
	p.SSHWhitelistEnabled = sshWL == 1

	wlRows, err := s.db.QueryContext(ctx, `
		SELECT cidr FROM ssh_whitelist_entries WHERE scope = 'global' OR (scope = 'node' AND node_uuid = ?)
	`, nodeUUID)
	if err == nil {
		for wlRows.Next() {
			var cidr string
			if wlRows.Scan(&cidr) == nil {
				p.SSHWhitelistCIDRs = append(p.SSHWhitelistCIDRs, cidr)
			}
		}
		_ = wlRows.Close()
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, action, protocol, port, source, stack, priority, enabled, origin, comment
		FROM firewall_rules WHERE node_uuid = ?
		ORDER BY priority ASC, created_at ASC
	`, nodeUUID)
	if err != nil {
		return p, err
	}
	defer rows.Close()

	for rows.Next() {
		var r wsproto.FirewallRuleSpec
		var en int
		if err := rows.Scan(&r.ID, &r.Action, &r.Protocol, &r.Port, &r.Source, &r.Stack, &r.Priority, &en, &r.Origin, &r.Comment); err != nil {
			return p, err
		}
		r.Enabled = en == 1
		p.Rules = append(p.Rules, r)
	}
	if err := rows.Err(); err != nil {
		return p, err
	}
	if extra := s.PanelLockdownFirewallRules(ctx, nodeUUID); len(extra) > 0 {
		p.Rules = append(p.Rules, extra...)
	}
	return p, nil
}

// ============================================================================
// Linkage Chain 2: Single-IP TCP Conn Limit -> Dynamic Protection (Spec 2.2.B)
// ============================================================================

func inboundProtectionPolicyID(inboundID string) string {
	return "inb-" + inboundID
}

// syncInboundConnLimit synchronizes `inb-<id>` policy in protection_node_configs.
// Automatically whitelists firewall_allow_nodes IPs so relay nodes are NEVER throttled!
func (s *Service) syncInboundConnLimit(ctx context.Context, inb *Inbound, oldNodeUUID string) error {
	if oldNodeUUID != "" && oldNodeUUID != inb.NodeUUID {
		_ = s.removeInboundConnLimit(ctx, oldNodeUUID, inb.ID)
	}

	active := inb.Enabled && InboundUsesTCP(inb.Protocol, inb.Transport, inb.Settings.SSNetwork) &&
		inb.Port >= 1 && inb.Port <= 65535 && inb.MaxConnsPerIP > 0
	if !active {
		return s.removeInboundConnLimit(ctx, inb.NodeUUID, inb.ID)
	}

	nowStr := db.FormatUTC(s.now())
	var rev int64
	var wlJSON, polJSON, logJSON string
	err := s.db.QueryRowContext(ctx, `
		SELECT revision, whitelist_json, policies_json, log_sources_json
		FROM protection_node_configs WHERE node_uuid = ?
	`, inb.NodeUUID).Scan(&rev, &wlJSON, &polJSON, &logJSON)
	if errors.Is(err, sql.ErrNoRows) {
		rev = 0
		wlJSON = "[]"
		polJSON = "[]"
		logJSON = "[]"
	} else if err != nil {
		return err
	}

	var whitelist []string
	var rawPolicies []map[string]any
	_ = json.Unmarshal([]byte(wlJSON), &whitelist)
	_ = json.Unmarshal([]byte(polJSON), &rawPolicies)
	if rawPolicies == nil {
		rawPolicies = make([]map[string]any, 0)
	}

	// Automatically whitelist all firewall_allow_nodes IPs (/32 & /128) in @wl4/@wl6 so relays are never throttled.
	for _, nid := range inb.FirewallAllowNodes {
		var ip4, ip6 string
		if err := s.db.QueryRowContext(ctx, `SELECT ipv4, ipv6 FROM servers WHERE uuid = ?`, nid).Scan(&ip4, &ip6); err == nil {
			if c4, ok := normalizeHostCIDR(ip4, false); ok {
				whitelist = append(whitelist, c4)
			}
			if c6, ok := normalizeHostCIDR(ip6, true); ok {
				whitelist = append(whitelist, c6)
			}
		}
	}
	whitelist = dedupStrings(whitelist)

	polID := inboundProtectionPolicyID(inb.ID)
	newPolMap := map[string]any{
		"id":         polID,
		"name":       fmt.Sprintf("入站限流 · %s (%s :%d · 单IP≤%d)", inb.Name, strings.ToUpper(inb.Protocol), inb.Port, inb.MaxConnsPerIP),
		"origin":     "inbound",
		"inbound_id": inb.ID,
		"mode":       "enforce",
		"protocol":   "tcp",
		"port":       inb.Port,
		"conn_limit": inb.MaxConnsPerIP,
	}
	replaced := false
	for i := range rawPolicies {
		if idStr, _ := rawPolicies[i]["id"].(string); idStr == polID {
			rawPolicies[i] = newPolMap
			replaced = true
			break
		}
	}
	if !replaced {
		rawPolicies = append(rawPolicies, newPolMap)
	}

	rev++
	newWLBytes, _ := json.Marshal(whitelist)
	newPolBytes, _ := json.Marshal(rawPolicies)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO protection_node_configs(node_uuid, revision, enabled, runtime_enabled, whitelist_json, policies_json, log_sources_json, updated_at)
		VALUES(?, ?, 1, 1, ?, ?, ?, ?)
		ON CONFLICT(node_uuid) DO UPDATE SET
			revision = excluded.revision,
			enabled = 1,
			runtime_enabled = 1,
			whitelist_json = excluded.whitelist_json,
			policies_json = excluded.policies_json,
			updated_at = excluded.updated_at
	`, inb.NodeUUID, rev, string(newWLBytes), string(newPolBytes), logJSON, nowStr)
	if err != nil {
		return fmt.Errorf("upsert inbound conn limit protection: %w", err)
	}

	var rawLogSources []map[string]any
	_ = json.Unmarshal([]byte(logJSON), &rawLogSources)

	s.pushProtectionApply(inb.NodeUUID, protectionApplyWirePayload{
		Revision:       rev,
		Enabled:        true,
		RuntimeEnabled: true,
		WhitelistCIDRs: whitelist,
		Policies:       rawPolicies,
		LogSources:     rawLogSources,
	})
	return nil
}

// removeInboundConnLimit removes `inb-<id>` policy without disabling the node's global protection switches,
// while preserving all L7 policy fields and log_sources verbatim.
func (s *Service) removeInboundConnLimit(ctx context.Context, nodeUUID, inboundID string) error {
	var rev int64
	var enabledInt, runtimeInt int
	var wlJSON, polJSON, logJSON string
	err := s.db.QueryRowContext(ctx, `
		SELECT revision, enabled, runtime_enabled, whitelist_json, policies_json, log_sources_json
		FROM protection_node_configs WHERE node_uuid = ?
	`, nodeUUID).Scan(&rev, &enabledInt, &runtimeInt, &wlJSON, &polJSON, &logJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	var whitelist []string
	var rawPolicies []map[string]any
	_ = json.Unmarshal([]byte(wlJSON), &whitelist)
	_ = json.Unmarshal([]byte(polJSON), &rawPolicies)

	polID := inboundProtectionPolicyID(inboundID)
	filtered := make([]map[string]any, 0, len(rawPolicies))
	removed := false
	for _, p := range rawPolicies {
		if idStr, _ := p["id"].(string); idStr == polID {
			removed = true
			continue
		}
		filtered = append(filtered, p)
	}
	if !removed {
		return nil
	}

	rev++
	newPolBytes, _ := json.Marshal(filtered)
	_, err = s.db.ExecContext(ctx, `
		UPDATE protection_node_configs
		SET revision = ?, policies_json = ?, updated_at = ?
		WHERE node_uuid = ?
	`, rev, string(newPolBytes), db.FormatUTC(s.now()), nodeUUID)
	if err != nil {
		return err
	}

	var rawLogSources []map[string]any
	_ = json.Unmarshal([]byte(logJSON), &rawLogSources)

	s.pushProtectionApply(nodeUUID, protectionApplyWirePayload{
		Revision:       rev,
		Enabled:        enabledInt == 1,
		RuntimeEnabled: runtimeInt == 1,
		WhitelistCIDRs: whitelist,
		Policies:       filtered,
		LogSources:     rawLogSources,
	})
	return nil
}

type protectionApplyWirePayload struct {
	Revision       int64            `json:"revision"`
	Enabled        bool             `json:"enabled"`
	RuntimeEnabled bool             `json:"runtime_enabled"`
	WhitelistCIDRs []string         `json:"whitelist_cidrs,omitempty"`
	Policies       []map[string]any `json:"policies,omitempty"`
	LogSources     []map[string]any `json:"log_sources,omitempty"`
}

func (s *Service) pushProtectionApply(nodeUUID string, payload protectionApplyWirePayload) {
	if s.hub == nil || !s.isNodeOnline(nodeUUID) {
		return
	}
	if frame, err := wsproto.NewFrame(wsproto.TypeProtectionApply, "", 0, payload); err == nil {
		_ = s.hub.SendFrame(nodeUUID, frame)
	}
}

// OnServerIPChanged recomputes and pushes firewall rules & protection whitelists for every inbound
// whose firewall_allow_nodes references changedNodeUUID, and triggers CF DDNS for any decoy sites on that node.
func (s *Service) OnServerIPChanged(ctx context.Context, changedNodeUUID string) error {
	// 1. Recompute firewall rules + protection whitelists on all landing inbounds allowing changedNodeUUID.
	rows, err := s.db.QueryContext(ctx, `
		SELECT id FROM inbounds WHERE firewall_allow = 1 AND firewall_allow_nodes_json LIKE ?
	`, "%"+changedNodeUUID+"%")
	if err != nil {
		return err
	}
	var affectedIDs []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			affectedIDs = append(affectedIDs, id)
		}
	}
	_ = rows.Close()

	for _, id := range affectedIDs {
		inb, err := s.GetInbound(ctx, id)
		if err != nil {
			continue
		}
		if !containsString(inb.FirewallAllowNodes, changedNodeUUID) {
			continue
		}
		srv, err := s.loadServer(ctx, inb.NodeUUID)
		if err != nil {
			continue
		}
		_ = s.syncInboundFirewall(ctx, inb, srv)
		_ = s.syncInboundConnLimit(ctx, inb, "")
	}

	// 2. DDNS follow: update CF A/AAAA records for any decoy sites bound to changedNodeUUID with a CF credential.
	if s.cfSvc != nil {
		if srv, err := s.loadServer(ctx, changedNodeUUID); err == nil {
			dRows, derr := s.db.QueryContext(ctx, `
				SELECT domain, cf_credential_id FROM decoy_sites
				WHERE node_uuid = ? AND enabled = 1 AND cf_credential_id IS NOT NULL AND cf_credential_id != ''
			`, changedNodeUUID)
			if derr == nil {
				type dRec struct{ domain, credID string }
				var decoys []dRec
				for dRows.Next() {
					var dr dRec
					if dRows.Scan(&dr.domain, &dr.credID) == nil {
						decoys = append(decoys, dr)
					}
				}
				_ = dRows.Close()
				for _, dr := range decoys {
					_ = s.cfSvc.SyncNodeDNS(ctx, dr.credID, dr.domain, srv.IPv4, srv.IPv6)
				}
			}
		}
	}

	// 3. Linked outbound follow: update any outbounds importing an inbound on changedNodeUUID
	// so relay nodes immediately receive the new landing IP.
	if inbRows, ierr := s.db.QueryContext(ctx, `SELECT id FROM inbounds WHERE node_uuid = ?`, changedNodeUUID); ierr == nil {
		var nodeInbIDs []string
		for inbRows.Next() {
			var iid string
			if inbRows.Scan(&iid) == nil && iid != "" {
				nodeInbIDs = append(nodeInbIDs, iid)
			}
		}
		_ = inbRows.Close()
		var outboundNodesToPush []string
		for _, iid := range nodeInbIDs {
			outboundNodesToPush = append(outboundNodesToPush, s.syncLinkedOutboundsForInbound(ctx, iid)...)
		}
		for _, nid := range dedupStrings(outboundNodesToPush) {
			_ = s.PushNodeSnapshot(ctx, nid)
		}
	}

	// 4. Panel public lockdown firewall follow: refresh managed server IP whitelist on panel host node.
	_ = s.SyncPanelLockdownFirewall(ctx)

	return nil
}
