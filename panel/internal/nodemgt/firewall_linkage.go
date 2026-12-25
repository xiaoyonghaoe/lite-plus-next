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

func checkServerFirewallGeoIPCapability(srv *serverRecord) error {
	if srv == nil || !srv.Online {
		return nil
	}
	var caps wsproto.AgentCaps
	if srv.CapabilitiesJSON != "" && srv.CapabilitiesJSON != "{}" {
		_ = json.Unmarshal([]byte(srv.CapabilitiesJSON), &caps)
	}
	if !caps.FirewallGeoIP {
		return apierr.BadRequest(apierr.CodeFirewallCapabilityRequired,
			fmt.Sprintf("server %q does not support nftables GeoIP firewall sets (firewall_geoip=false)", srv.Name)).
			WithField("firewall_geo_rules").
			WithSuggestion("upgrade lite-agent and ensure Linux nftables is active on this server")
	}
	return nil
}

// firewallTriggerChanged checks whether any parameter in Spec 2.2.A.2 changed.
// Note: changing only inbound Name does NOT trigger firewall recomputation.
func firewallTriggerChanged(oldInb, newInb *Inbound) bool {
	if oldInb.Enabled != newInb.Enabled ||
		oldInb.FirewallPublic != newInb.FirewallPublic ||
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
	if !sameStringSlice(oldInb.FirewallAllowNodes, newInb.FirewallAllowNodes) {
		return true
	}
	if !sameStringSlice(oldInb.FirewallAllowExternalInbounds, newInb.FirewallAllowExternalInbounds) {
		return true
	}
	if len(oldInb.FirewallGeoRules) != len(newInb.FirewallGeoRules) {
		return true
	}
	for i := range oldInb.FirewallGeoRules {
		if oldInb.FirewallGeoRules[i] != newInb.FirewallGeoRules[i] {
			return true
		}
	}
	return false
}

func hasAnyActiveLinkedOutbound(list []InboundLinkedOutbound) bool {
	for _, ob := range list {
		if ob.Enabled && len(ob.Nodes) > 0 {
			return true
		}
	}
	return false
}

// listFirewallLinkedOutbounds returns all outbounds that have firewall_auto_allow = 1
// referencing landingInboundID (regardless of whether the landing inbound is currently public).
func (s *Service) listFirewallLinkedOutbounds(ctx context.Context, landingInboundID string) []InboundLinkedOutbound {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, tag, enabled
		FROM outbounds
		WHERE source_inbound_id = ? AND firewall_auto_allow = 1
		ORDER BY created_at ASC
	`, landingInboundID)
	if err != nil {
		return []InboundLinkedOutbound{}
	}
	out := make([]InboundLinkedOutbound, 0)
	for rows.Next() {
		var item InboundLinkedOutbound
		var en int
		if rows.Scan(&item.OutboundID, &item.Tag, &en) == nil {
			item.Enabled = en == 1
			item.Nodes = []InboundLinkedRelayNode{}
			out = append(out, item)
		}
	}
	_ = rows.Close()

	for i := range out {
		nRows, nerr := s.db.QueryContext(ctx, `
			SELECT sv.uuid, sv.name, sv.ipv4, sv.ipv6
			FROM outbound_nodes onode
			JOIN servers sv ON sv.uuid = onode.node_uuid
			WHERE onode.outbound_id = ?
			ORDER BY sv.name ASC, sv.uuid ASC
		`, out[i].OutboundID)
		if nerr != nil {
			continue
		}
		for nRows.Next() {
			var n InboundLinkedRelayNode
			if nRows.Scan(&n.UUID, &n.Name, &n.IPv4, &n.IPv6) == nil {
				out[i].Nodes = append(out[i].Nodes, n)
			}
		}
		_ = nRows.Close()
	}
	return out
}

// syncInboundFirewall computes and replaces all auto-managed ('inbound' and 'outbound') firewall rules
// for managed landing inbound inb, bumps revision, and dispatches firewall.apply asynchronously.
// Even when FirewallPublic is true, outbound-linked ('outbound') and external-inbound allow rules
// remain explicitly recorded in firewall_rules so turning off public access seamlessly preserves them.
func (s *Service) syncInboundFirewall(ctx context.Context, inb *Inbound, srv *serverRecord) error {
	if inb == nil || inb.SourceType == InboundSourceExternal || inb.NodeUUID == "" {
		return nil
	}

	linkedOutbounds := s.listFirewallLinkedOutbounds(ctx, inb.ID)

	type extInboundInfo struct {
		ID        string
		Name      string
		EgressIPs []string
	}
	externalSources := make([]extInboundInfo, 0, len(inb.FirewallAllowExternalInbounds))
	for _, eid := range inb.FirewallAllowExternalInbounds {
		if eid == "" {
			continue
		}
		var name, settingsJSON string
		var en int
		err := s.db.QueryRowContext(ctx, `
			SELECT name, enabled, settings_json FROM inbounds WHERE id = ? AND source_type = 'external'
		`, eid).Scan(&name, &en, &settingsJSON)
		if err != nil || en != 1 {
			continue
		}
		var st InboundSettings
		_ = json.Unmarshal([]byte(settingsJSON), &st)
		if len(st.EgressIPs) == 0 {
			continue
		}
		externalSources = append(externalSources, extInboundInfo{
			ID:        eid,
			Name:      name,
			EgressIPs: st.EgressIPs,
		})
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Remove previous auto-managed rules belonging to this inbound (both inbound & outbound origins).
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM firewall_rules WHERE node_uuid = ? AND inbound_id = ? AND origin IN ('inbound', 'outbound')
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
	legacyAllowNodes := make([]allowNodeInfo, 0, len(inb.FirewallAllowNodes))
	for _, nid := range inb.FirewallAllowNodes {
		if nid == "" || nid == inb.NodeUUID {
			continue
		}
		var info allowNodeInfo
		err := tx.QueryRowContext(ctx, `SELECT uuid, name, ipv4, ipv6 FROM servers WHERE uuid = ?`, nid).
			Scan(&info.UUID, &info.Name, &info.IPv4, &info.IPv6)
		if err == nil {
			legacyAllowNodes = append(legacyAllowNodes, info)
		}
	}

	hasActiveOutbound := false
	for _, ob := range linkedOutbounds {
		if !ob.Enabled {
			continue
		}
		for _, rn := range ob.Nodes {
			if rn.UUID != "" && rn.UUID != inb.NodeUUID {
				hasActiveOutbound = true
				break
			}
		}
	}
	hasAnyWhitelist := hasActiveOutbound || len(externalSources) > 0 || len(legacyAllowNodes) > 0
	hasGeoRules := len(inb.FirewallGeoRules) > 0
	hasIncludeGeo := false
	hasExcludeGeo := false
	for _, gr := range inb.FirewallGeoRules {
		if gr.Mode == "include" {
			hasIncludeGeo = true
		} else if gr.Mode == "exclude" {
			hasExcludeGeo = true
		}
	}
	effectiveFWAllow := inb.FirewallPublic || hasAnyWhitelist || hasGeoRules

	insertRule := func(origin, outboundID, sourceInboundID, action, proto, source, sourceKind, sourceRef, stack, comment string) error {
		rid, err := crypto.NewUUIDv4()
		if err != nil {
			return err
		}
		if len(comment) > 120 {
			comment = comment[:120]
		}
		if sourceKind == "" {
			if source != "" {
				sourceKind = "cidr"
			} else {
				sourceKind = "any"
			}
		}
		var outSQL, srcInbSQL sql.NullString
		if outboundID != "" {
			outSQL = sql.NullString{String: outboundID, Valid: true}
		}
		if sourceInboundID != "" {
			srcInbSQL = sql.NullString{String: sourceInboundID, Valid: true}
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO firewall_rules(
				id, node_uuid, origin, inbound_id, outbound_id, source_inbound_id,
				action, protocol, port, source, source_kind, source_ref, stack, priority, enabled, comment, created_at, updated_at
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, rid, inb.NodeUUID, origin, inb.ID, outSQL, srcInbSQL,
			action, proto, portStr, source, sourceKind, sourceRef, stack, nextPrio(), boolToInt(inb.Enabled), comment, nowStr, nowStr)
		return err
	}

	if effectiveFWAllow {
		for _, stack := range stacks {
			wantV6 := stack == "v6"
			for _, proto := range l4Protos {
				seenOutboundKey := make(map[string]struct{})
				seenGenericCIDR := make(map[string]struct{})

				// 1. Outbound-driven whitelist rules (persisted even when FirewallPublic == true so
				// Firewall Management shows outbound attribution and disabling public preserves them).
				for _, ob := range linkedOutbounds {
					if !ob.Enabled {
						continue
					}
					for _, rn := range ob.Nodes {
						if rn.UUID == "" || rn.UUID == inb.NodeUUID {
							continue
						}
						rawIP := rn.IPv4
						if wantV6 {
							rawIP = rn.IPv6
						}
						cidr, ok := normalizeHostCIDR(rawIP, wantV6)
						if !ok {
							continue
						}
						dedupKey := ob.OutboundID + "|" + cidr
						if _, dup := seenOutboundKey[dedupKey]; dup {
							continue
						}
						seenOutboundKey[dedupKey] = struct{}{}
						seenGenericCIDR[cidr] = struct{}{}
						comment := fmt.Sprintf("出站 %s → 入站 %s · %s/%s · %s [%s]", ob.Tag, inb.Name, portStr, proto, stack, rn.Name)
						if err := insertRule("outbound", ob.OutboundID, "", "allow", proto, cidr, "cidr", "", stack, comment); err != nil {
							return err
						}
					}
				}

				// 2. External (unmanaged) inbound egress IP whitelist rules.
				for _, ext := range externalSources {
					seenExtCIDR := make(map[string]struct{})
					for _, rawIP := range ext.EgressIPs {
						cidr, ok := normalizeEgressEntryCIDR(rawIP, wantV6)
						if !ok {
							continue
						}
						if _, dup := seenExtCIDR[cidr]; dup {
							continue
						}
						seenExtCIDR[cidr] = struct{}{}
						seenGenericCIDR[cidr] = struct{}{}
						comment := fmt.Sprintf("入站 %s ← 外部入站 %s · %s/%s · %s", inb.Name, ext.Name, portStr, proto, stack)
						if err := insertRule("inbound", "", ext.ID, "allow", proto, cidr, "cidr", "", stack, comment); err != nil {
							return err
						}
					}
				}

				// 3. Legacy manual firewall_allow_nodes compatibility (skip CIDRs already emitted above).
				for _, an := range legacyAllowNodes {
					rawIP := an.IPv4
					if wantV6 {
						rawIP = an.IPv6
					}
					cidr, ok := normalizeHostCIDR(rawIP, wantV6)
					if !ok {
						continue
					}
					if _, dup := seenGenericCIDR[cidr]; dup {
						continue
					}
					seenGenericCIDR[cidr] = struct{}{}
					comment := fmt.Sprintf("入站 %s · %s · %s/%s · %s [%s]", inb.Name, inb.Protocol, portStr, proto, stack, an.Name)
					if err := insertRule("inbound", "", "", "allow", proto, cidr, "cidr", "", stack, comment); err != nil {
						return err
					}
				}

				// 4. Dynamic GeoData rules (strictly AFTER explicit whitelists so whitelisted relays are never dropped).
				for _, gr := range inb.FirewallGeoRules {
					if gr.Mode == "include" {
						comment := fmt.Sprintf("入站 %s · GeoIP放行 geoip:%s · %s/%s · %s", inb.Name, gr.Code, portStr, proto, stack)
						if err := insertRule("inbound", "", "", "allow", proto, "", "geoip", gr.Code, stack, comment); err != nil {
							return err
						}
					}
				}
				for _, gr := range inb.FirewallGeoRules {
					if gr.Mode == "exclude" {
						comment := fmt.Sprintf("入站 %s · GeoIP排除 !geoip:%s · %s/%s · %s", inb.Name, gr.Code, portStr, proto, stack)
						if err := insertRule("inbound", "", "", "allow", proto, "", "geoip_not", gr.Code, stack, comment); err != nil {
							return err
						}
					}
				}

				// 5. Tail rule: public allow-all OR catch-all [deny-others] (skipped if geoip_not already emits catch-all accept).
				if inb.FirewallPublic {
					comment := fmt.Sprintf("入站 %s · %s · %s/%s · %s", inb.Name, inb.Protocol, portStr, proto, stack)
					if err := insertRule("inbound", "", "", "allow", proto, "", "any", "", stack, comment); err != nil {
						return err
					}
				} else if !hasExcludeGeo && (hasAnyWhitelist || hasIncludeGeo) {
					denyComment := fmt.Sprintf("入站 %s · %s · %s/%s · %s [deny-others]", inb.Name, inb.Protocol, portStr, proto, stack)
					if err := insertRule("inbound", "", "", "deny", proto, "", "any", "", stack, denyComment); err != nil {
						return err
					}
				}
			}
		}
	}

	// Keep inbounds.firewall_allow in sync with effective firewall state.
	_, _ = tx.ExecContext(ctx, `UPDATE inbounds SET firewall_allow = ? WHERE id = ?`, boolToInt(effectiveFWAllow), inb.ID)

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

// unlinkInboundFirewall removes all auto-managed ('inbound' & 'outbound') firewall rules for inboundID and pushes update.
func (s *Service) unlinkInboundFirewall(ctx context.Context, nodeUUID, inboundID string) error {
	nowStr := db.FormatUTC(s.now())
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM firewall_rules WHERE node_uuid = ? AND inbound_id = ? AND origin IN ('inbound', 'outbound')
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

func (s *Service) recomputeInboundFirewallByID(ctx context.Context, inboundID string) {
	if strings.TrimSpace(inboundID) == "" {
		return
	}
	inb, err := s.GetInbound(ctx, inboundID)
	if err != nil || inb.SourceType == InboundSourceExternal || inb.NodeUUID == "" {
		return
	}
	srv, err := s.loadServer(ctx, inb.NodeUUID)
	if err != nil {
		return
	}
	_ = s.syncInboundFirewall(ctx, inb, srv)
	_ = s.syncInboundConnLimit(ctx, inb, "")
}

func (s *Service) recomputeLandingFirewallsForExternalInbound(ctx context.Context, externalInboundID string) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id FROM inbounds
		WHERE source_type = 'managed' AND firewall_allow_external_inbounds_json LIKE ?
	`, "%"+externalInboundID+"%")
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && id != "" {
			ids = append(ids, id)
		}
	}
	_ = rows.Close()
	for _, lid := range ids {
		s.recomputeInboundFirewallByID(ctx, lid)
	}
}

func (s *Service) detachExternalInboundFromLandingInbounds(ctx context.Context, externalInboundID string) []string {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, firewall_allow_external_inbounds_json FROM inbounds
		WHERE source_type = 'managed' AND firewall_allow_external_inbounds_json LIKE ?
	`, "%"+externalInboundID+"%")
	if err != nil {
		return nil
	}
	type rec struct {
		id  string
		raw string
	}
	var list []rec
	for rows.Next() {
		var r rec
		if rows.Scan(&r.id, &r.raw) == nil {
			list = append(list, r)
		}
	}
	_ = rows.Close()

	var affected []string
	nowStr := db.FormatUTC(s.now())
	for _, r := range list {
		var cur []string
		_ = json.Unmarshal([]byte(r.raw), &cur)
		next := make([]string, 0, len(cur))
		changed := false
		for _, id := range cur {
			if id == externalInboundID {
				changed = true
				continue
			}
			next = append(next, id)
		}
		if !changed {
			continue
		}
		rawNext, _ := json.Marshal(next)
		if _, uerr := s.db.ExecContext(ctx, `
			UPDATE inbounds SET firewall_allow_external_inbounds_json = ?, updated_at = ? WHERE id = ?
		`, string(rawNext), nowStr, r.id); uerr == nil {
			affected = append(affected, r.id)
		}
	}
	return affected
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
		SELECT id, action, protocol, port, source, source_kind, source_ref, stack, priority, enabled, origin, comment
		FROM firewall_rules WHERE node_uuid = ?
		ORDER BY priority ASC, created_at ASC
	`, nodeUUID)
	if err != nil {
		return p, err
	}
	defer rows.Close()

	geoRefsSeen := make(map[string]struct{})
	for rows.Next() {
		var r wsproto.FirewallRuleSpec
		var en int
		if err := rows.Scan(&r.ID, &r.Action, &r.Protocol, &r.Port, &r.Source, &r.SourceKind, &r.SourceRef, &r.Stack, &r.Priority, &en, &r.Origin, &r.Comment); err != nil {
			return p, err
		}
		r.Enabled = en == 1
		p.Rules = append(p.Rules, r)
		if r.Enabled && (r.SourceKind == "geoip" || r.SourceKind == "geoip_not") && r.SourceRef != "" {
			code := strings.ToLower(strings.TrimSpace(r.SourceRef))
			if _, dup := geoRefsSeen[code]; !dup {
				geoRefsSeen[code] = struct{}{}
				if asset, ok := s.findManifestAsset(ctx, "geoip_srs", code); ok {
					p.GeoAssets = append(p.GeoAssets, asset)
				}
			}
		}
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

	// Automatically whitelist all relay IPs (/32 & /128) — legacy firewall_allow_nodes,
	// outbound auto-allow relay nodes, and linked external inbound egress_ips — so relays are never throttled.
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
	for _, ob := range s.listFirewallLinkedOutbounds(ctx, inb.ID) {
		if !ob.Enabled {
			continue
		}
		for _, rn := range ob.Nodes {
			if c4, ok := normalizeHostCIDR(rn.IPv4, false); ok {
				whitelist = append(whitelist, c4)
			}
			if c6, ok := normalizeHostCIDR(rn.IPv6, true); ok {
				whitelist = append(whitelist, c6)
			}
		}
	}
	for _, eid := range inb.FirewallAllowExternalInbounds {
		var settingsJSON string
		var en int
		if err := s.db.QueryRowContext(ctx, `SELECT enabled, settings_json FROM inbounds WHERE id = ? AND source_type = 'external'`, eid).Scan(&en, &settingsJSON); err == nil && en == 1 {
			var st InboundSettings
			_ = json.Unmarshal([]byte(settingsJSON), &st)
			for _, rawIP := range st.EgressIPs {
				if c4, ok := normalizeEgressEntryCIDR(rawIP, false); ok {
					whitelist = append(whitelist, c4)
				}
				if c6, ok := normalizeEgressEntryCIDR(rawIP, true); ok {
					whitelist = append(whitelist, c6)
				}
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
	// 1. Recompute firewall rules + protection whitelists on all landing inbounds referencing changedNodeUUID
	//    (either via legacy firewall_allow_nodes or via auto-firewall outbounds bound to changedNodeUUID).
	recomputed := make(map[string]struct{})
	rows, err := s.db.QueryContext(ctx, `
		SELECT id FROM inbounds WHERE source_type = 'managed' AND firewall_allow = 1 AND firewall_allow_nodes_json LIKE ?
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
		recomputed[id] = struct{}{}
	}

	if obRows, oerr := s.db.QueryContext(ctx, `
		SELECT DISTINCT o.source_inbound_id
		FROM outbounds o
		JOIN outbound_nodes onode ON onode.outbound_id = o.id
		WHERE onode.node_uuid = ? AND o.firewall_auto_allow = 1 AND o.source_inbound_id IS NOT NULL AND o.source_inbound_id != ''
	`, changedNodeUUID); oerr == nil {
		var obLandingIDs []string
		for obRows.Next() {
			var lid string
			if obRows.Scan(&lid) == nil && lid != "" {
				obLandingIDs = append(obLandingIDs, lid)
			}
		}
		_ = obRows.Close()
		for _, lid := range obLandingIDs {
			if _, done := recomputed[lid]; done {
				continue
			}
			s.recomputeInboundFirewallByID(ctx, lid)
			recomputed[lid] = struct{}{}
		}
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
