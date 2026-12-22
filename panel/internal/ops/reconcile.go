package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const pendingGroupLeavesSettingKey = "ops_pending_group_leaves"

// recordPendingGroupLeave queues an empty protection.group_snapshot leave cleanup for an offline node
// (persisted in system_settings so it survives panel restarts).
func (s *Service) recordPendingGroupLeave(ctx context.Context, nodeUUID, groupID string, revision int64) {
	if nodeUUID == "" || groupID == "" {
		return
	}
	s.mu.Lock()
	if s.pendingGroupLeaves == nil {
		s.pendingGroupLeaves = make(map[string]map[string]int64)
	}
	if s.pendingGroupLeaves[nodeUUID] == nil {
		s.pendingGroupLeaves[nodeUUID] = make(map[string]int64)
	}
	s.pendingGroupLeaves[nodeUUID][groupID] = revision
	snapshot := clonePendingGroupLeaves(s.pendingGroupLeaves)
	s.mu.Unlock()

	s.persistPendingGroupLeaves(ctx, snapshot)
}

func (s *Service) clearPendingGroupLeave(ctx context.Context, nodeUUID, groupID string) {
	s.mu.Lock()
	changed := false
	if m, ok := s.pendingGroupLeaves[nodeUUID]; ok {
		if _, exists := m[groupID]; exists {
			delete(m, groupID)
			changed = true
			if len(m) == 0 {
				delete(s.pendingGroupLeaves, nodeUUID)
			}
		}
	}
	var snapshot map[string]map[string]int64
	if changed {
		snapshot = clonePendingGroupLeaves(s.pendingGroupLeaves)
	}
	s.mu.Unlock()

	if changed {
		s.persistPendingGroupLeaves(ctx, snapshot)
	}
}

func (s *Service) popPendingGroupLeaves(ctx context.Context, nodeUUID string) map[string]int64 {
	// Merge persisted state in case panel restarted while node was offline.
	persisted := s.loadPendingGroupLeaves(ctx)

	s.mu.Lock()
	if s.pendingGroupLeaves == nil {
		s.pendingGroupLeaves = make(map[string]map[string]int64)
	}
	for nu, groups := range persisted {
		if s.pendingGroupLeaves[nu] == nil {
			s.pendingGroupLeaves[nu] = make(map[string]int64)
		}
		for gid, rev := range groups {
			if cur, exists := s.pendingGroupLeaves[nu][gid]; !exists || rev > cur {
				s.pendingGroupLeaves[nu][gid] = rev
			}
		}
	}
	out := make(map[string]int64)
	if m, ok := s.pendingGroupLeaves[nodeUUID]; ok {
		for gid, rev := range m {
			out[gid] = rev
		}
		delete(s.pendingGroupLeaves, nodeUUID)
	}
	snapshot := clonePendingGroupLeaves(s.pendingGroupLeaves)
	s.mu.Unlock()

	if len(out) > 0 {
		s.persistPendingGroupLeaves(ctx, snapshot)
	}
	return out
}

func clonePendingGroupLeaves(src map[string]map[string]int64) map[string]map[string]int64 {
	cp := make(map[string]map[string]int64, len(src))
	for nu, gm := range src {
		inner := make(map[string]int64, len(gm))
		for gid, rev := range gm {
			inner[gid] = rev
		}
		cp[nu] = inner
	}
	return cp
}

func (s *Service) loadPendingGroupLeaves(ctx context.Context) map[string]map[string]int64 {
	if s.db == nil {
		return nil
	}
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, pendingGroupLeavesSettingKey).Scan(&raw)
	if err != nil || raw == "" {
		return nil
	}
	var out map[string]map[string]int64
	if json.Unmarshal([]byte(raw), &out) != nil {
		return nil
	}
	return out
}

func (s *Service) persistPendingGroupLeaves(ctx context.Context, data map[string]map[string]int64) {
	if s.db == nil {
		return
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return
	}
	nowStr := db.FormatUTC(s.now().UTC())
	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO system_settings(key, value, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, pendingGroupLeavesSettingKey, string(raw), nowStr)
}

// ReconcileNodeOnConnect asynchronously replays all offline-queued ops state when a node connects:
//   1. Host firewall rules & policy (firewall.apply)
//   2. Unexpired temporary SSH grants (firewall.ssh_temp with remaining TTL > 0)
//   3. Dynamic protection policy (protection.apply), active group snapshots + pending offline
//      group-leave empty snapshots (protection.group_snapshot), and active local/manual bans (protection.ban)
//   4. Pending deployment profile (server_deployment_profiles.apply_status == "saved" -> agent.config.apply -> "applied")
//   5. Current adaptive reporting mode if admin console is actively in "fast" mode.
func (s *Service) ReconcileNodeOnConnect(ctx context.Context, nodeUUID string) {
	if s.hub == nil || !s.isNodeConnected(nodeUUID) {
		return
	}

	// 1. Replay firewall.apply if this node has a firewall policy, rules, or SSH whitelist enabled.
	if s.nodeNeedsFirewallReconcile(ctx, nodeUUID) {
		if payload, err := s.buildFirewallApplyPayload(ctx, nodeUUID); err == nil {
			_ = s.hub.SendFrame(nodeUUID, mustFrame(wsproto.TypeFirewallApply, payload))
		}
	}

	// 2. Replay unexpired ssh_temp_grants AFTER firewall.apply so full ruleset does not erase temp SSH access.
	s.reconcileSSHTempGrants(ctx, nodeUUID)

	// 3. Replay protection.apply, active protection.group_snapshot, pending leave empty snapshots, and active bans.
	s.reconcileProtection(ctx, nodeUUID)

	// 4. Replay pending deployment profile (apply_status == "saved") asynchronously via CallRPC -> "applied",
	//    or push fast mode if admin console is currently active.
	var applyStatus string
	err := s.db.QueryRowContext(ctx, `SELECT apply_status FROM server_deployment_profiles WHERE server_uuid = ?`, nodeUUID).Scan(&applyStatus)
	if err == nil && applyStatus == "saved" {
		go func(u string) {
			rpcCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_, _ = s.ApplyDeploymentProfile(rpcCtx, u)
		}(nodeUUID)
	} else if s.activity != nil && s.activity.CurrentMode() == wsproto.IntervalModeFast {
		_ = s.hub.SendFrame(nodeUUID, mustFrame(wsproto.TypeAgentConfigApply, wsproto.AgentConfigApplyPayload{
			IntervalMode: wsproto.IntervalModeFast,
		}))
	}
}

func (s *Service) nodeNeedsFirewallReconcile(ctx context.Context, nodeUUID string) bool {
	var polCnt, ruleCnt, sshWL int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM firewall_node_policies WHERE node_uuid = ?`, nodeUUID).Scan(&polCnt)
	if polCnt > 0 {
		return true
	}
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM firewall_rules WHERE node_uuid = ?`, nodeUUID).Scan(&ruleCnt)
	if ruleCnt > 0 {
		return true
	}
	_ = s.db.QueryRowContext(ctx, `SELECT ssh_whitelist_enabled FROM servers WHERE uuid = ?`, nodeUUID).Scan(&sshWL)
	return sshWL == 1
}

func (s *Service) reconcileSSHTempGrants(ctx context.Context, nodeUUID string) {
	grants, err := s.ListActiveSSHTempGrants(ctx, nodeUUID)
	if err != nil || len(grants) == 0 {
		return
	}
	now := s.now().UTC()
	for _, g := range grants {
		expT, err := db.ParseUTC(g.ExpiresAt)
		if err != nil {
			continue
		}
		remSec := int(expT.Sub(now).Seconds())
		if remSec <= 0 {
			continue
		}
		_ = s.hub.SendFrame(nodeUUID, mustFrame(wsproto.TypeFirewallSSHTemp, wsproto.FirewallSSHTempPayload{
			Action: "open",
			Scope:  g.Scope,
			IP:     g.ClientIP,
			TTLSec: remSec,
		}))
	}
}

func (s *Service) reconcileProtection(ctx context.Context, nodeUUID string) {
	now := s.now().UTC()
	nowStr := db.FormatUTC(now)

	// 3a. Replay protection.apply if node has a stored protection_node_configs row.
	var cfgExists int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM protection_node_configs WHERE node_uuid = ?`, nodeUUID).Scan(&cfgExists)
	activeGroups := make(map[string]struct{})
	if cfgExists > 0 {
		if cfg, err := s.GetProtectionConfig(ctx, nodeUUID); err == nil {
			_ = s.hub.SendFrame(nodeUUID, mustFrame(wsproto.TypeProtectionApply, buildProtectionApplyWire(cfg)))
			for _, pol := range cfg.Policies {
				if pol.GroupID != "" {
					activeGroups[pol.GroupID] = struct{}{}
				}
			}
		}
	}

	// 3b. Replay active protection.group_snapshot for every group this node currently participates in.
	for groupID := range activeGroups {
		var rev int64
		if err := s.db.QueryRowContext(ctx, `SELECT revision FROM protection_groups WHERE id = ?`, groupID).Scan(&rev); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
		}
		bans := s.loadActiveGroupBansForNode(ctx, nodeUUID, groupID, now, nowStr)
		_ = s.hub.SendFrame(nodeUUID, mustFrame(wsproto.TypeProtectionGroupSnapshot, wsproto.ProtectionGroupSnapshotPayload{
			GroupID:  groupID,
			Revision: rev,
			Bans:     bans,
		}))
	}

	// 3c. Replay empty protection.group_snapshot for any group this node left/was removed from while offline.
	pendingLeaves := s.popPendingGroupLeaves(ctx, nodeUUID)
	for groupID, rev := range pendingLeaves {
		if _, rejoined := activeGroups[groupID]; rejoined {
			continue
		}
		_ = s.hub.SendFrame(nodeUUID, mustFrame(wsproto.TypeProtectionGroupSnapshot, wsproto.ProtectionGroupSnapshotPayload{
			GroupID:  groupID,
			Revision: rev,
			Bans:     []wsproto.ProtectionBanPayload{},
		}))
	}

	// 3d. Replay active non-group local/manual bans so offline bans take effect on reconnect.
	rows, err := s.db.QueryContext(ctx, `
		SELECT ip, reason_type, expires_at
		FROM protection_bans
		WHERE node_uuid = ? AND (group_id IS NULL OR group_id = '') AND revoked_at IS NULL AND expires_at > ?
		ORDER BY created_at ASC
	`, nodeUUID, nowStr)
	if err != nil {
		return
	}
	type localBan struct {
		ip         string
		reasonType string
		expiresAt  string
	}
	var localBans []localBan
	for rows.Next() {
		var b localBan
		if rows.Scan(&b.ip, &b.reasonType, &b.expiresAt) == nil {
			localBans = append(localBans, b)
		}
	}
	_ = rows.Close()

	for _, b := range localBans {
		durSec, expUnix, ok := computeRemainingBanTTL(b.expiresAt, now)
		if !ok {
			continue
		}
		_ = s.hub.SendFrame(nodeUUID, mustFrame(wsproto.TypeProtectionBan, wsproto.ProtectionBanPayload{
			Action:      "ban",
			IP:          b.ip,
			ReasonType:  b.reasonType,
			DurationSec: durSec,
			ExpiresAt:   expUnix,
		}))
	}
}

func (s *Service) loadActiveGroupBansForNode(ctx context.Context, nodeUUID, groupID string, now time.Time, nowStr string) []wsproto.ProtectionBanPayload {
	rows, err := s.db.QueryContext(ctx, `
		SELECT ip, reason_type, expires_at
		FROM protection_bans
		WHERE node_uuid = ? AND group_id = ? AND revoked_at IS NULL AND expires_at > ?
		ORDER BY created_at ASC
	`, nodeUUID, groupID, nowStr)
	if err != nil {
		return []wsproto.ProtectionBanPayload{}
	}
	defer rows.Close()

	out := make([]wsproto.ProtectionBanPayload, 0)
	for rows.Next() {
		var ip, reasonType, expStr string
		if rows.Scan(&ip, &reasonType, &expStr) != nil {
			continue
		}
		durSec, expUnix, ok := computeRemainingBanTTL(expStr, now)
		if !ok {
			continue
		}
		out = append(out, wsproto.ProtectionBanPayload{
			Action:      "ban",
			IP:          ip,
			ReasonType:  reasonType,
			GroupID:     groupID,
			DurationSec: durSec,
			ExpiresAt:   expUnix,
		})
	}
	return out
}

func computeRemainingBanTTL(expStr string, now time.Time) (durSec int, expUnix int64, ok bool) {
	if expStr == PermanentBanExpiry {
		return -1, time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix(), true
	}
	expT, err := db.ParseUTC(expStr)
	if err != nil {
		return 0, 0, false
	}
	rem := int(expT.Sub(now).Seconds())
	if rem <= 0 {
		return 0, 0, false
	}
	return rem, expT.Unix(), true
}
