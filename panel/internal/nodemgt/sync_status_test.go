package nodemgt_test

import (
	"context"
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestInboundNodeSyncStatus_SyncedFailedOffline(t *testing.T) {
	_, _, hub, _, svc := setupTestEnv(t)
	ctx := context.Background()

	// 1. Online node returns OK -> sync_status="synced"
	hub.rpcHandler = func(nodeUUID, frameType string, _ any) (wsproto.Frame, error) {
		return wsproto.NewFrame(frameType, "req", 1, wsproto.GenericAckResponse{
			OK:     true,
			Detail: "rev=101 inbounds=1",
		})
	}
	inb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay",
		Name:     "Sync-OK",
		Protocol: "vless",
		Core:     "xray",
		Port:     14443,
		Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "www.kernel.org:443", SNI: "www.kernel.org"},
	})
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	if inb.SyncStatus != "synced" || !strings.Contains(inb.SyncDetail, "rev=101") {
		t.Fatalf("expected synced status with rev=101, got status=%q detail=%q", inb.SyncStatus, inb.SyncDetail)
	}

	// 1b. Reordering inbounds only affects display/subscription order, never node runtime config,
	// so sync_status must remain "synced" (not regress to "pending").
	if err := svc.ReorderInbounds(ctx, []string{inb.ID}); err != nil {
		t.Fatalf("ReorderInbounds: %v", err)
	}
	afterReorder, err := svc.GetInbound(ctx, inb.ID)
	if err != nil {
		t.Fatalf("GetInbound after reorder: %v", err)
	}
	if afterReorder.SyncStatus != "synced" {
		t.Fatalf("expected sync_status to remain synced after ReorderInbounds, got %q (%q)", afterReorder.SyncStatus, afterReorder.SyncDetail)
	}

	// 2. Agent returns execution error + RolledBack -> sync_status="failed" with rollback detail
	hub.rpcHandler = func(nodeUUID, frameType string, _ any) (wsproto.Frame, error) {
		return wsproto.NewFrame(frameType, "req", 1, wsproto.GenericAckResponse{
			OK:         false,
			RolledBack: true,
			Detail:     "bind :14443: address already in use",
		})
	}
	updated, _, err := svc.UpdateInbound(ctx, inb.ID, nodemgt.InboundInput{
		NodeUUID: "node-relay",
		Name:     "Sync-Fail",
		Protocol: "vless",
		Core:     "xray",
		Port:     14443,
		Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "www.kernel.org:443", SNI: "www.kernel.org"},
	})
	if err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	}
	if updated.SyncStatus != "failed" || !strings.Contains(updated.SyncDetail, "address already in use") || !strings.Contains(updated.SyncDetail, "回滚") {
		t.Fatalf("expected failed status with rollback detail, got status=%q detail=%q", updated.SyncStatus, updated.SyncDetail)
	}

	// 3. Offline node -> sync_status="offline"
	hub.mu.Lock()
	hub.online["node-relay"] = false
	hub.mu.Unlock()
	if err := svc.PushNodeSnapshot(ctx, "node-relay"); err != nil {
		t.Fatalf("PushNodeSnapshot offline: %v", err)
	}
	fetched, err := svc.GetInbound(ctx, inb.ID)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	if fetched.SyncStatus != "offline" {
		t.Fatalf("expected offline status, got %q (%q)", fetched.SyncStatus, fetched.SyncDetail)
	}
}

func TestCreateRouteAutoDerivesNodeUUIDs(t *testing.T) {
	_, _, _, _, svc := setupTestEnv(t)
	ctx := context.Background()

	// Create custom outbound bound only to node-relay.
	ob, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:       "auto-out",
		Protocol:  "socks",
		Address:   "127.0.0.1",
		Port:      1080,
		NodeUUIDs: []string{"node-relay"},
	})
	if err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}

	// 1. Custom outbound with omitted NodeUUIDs -> automatically binds to outbound's nodes.
	rt, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name:              "Auto-Custom",
		Domains:           []string{"domain:example.com"},
		TargetOutboundTag: ob.Tag,
	})
	if err != nil {
		t.Fatalf("CreateRoute auto custom outbound: %v", err)
	}
	if len(rt.NodeUUIDs) != 1 || rt.NodeUUIDs[0] != "node-relay" {
		t.Fatalf("expected derived node_uuids=[node-relay], got %v", rt.NodeUUIDs)
	}

	// 2. Builtin direct outbound with omitted NodeUUIDs -> automatically binds to all servers.
	rtDirect, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name:              "Auto-Direct",
		Domains:           []string{"domain:cn.example.com"},
		TargetOutboundTag: "direct",
	})
	if err != nil {
		t.Fatalf("CreateRoute auto direct: %v", err)
	}
	if len(rtDirect.NodeUUIDs) < 2 {
		t.Fatalf("expected direct route to bind all servers (>=2), got %v", rtDirect.NodeUUIDs)
	}
}

func TestMoveInboundStripsSelfNodeFromFirewallAllowNodes(t *testing.T) {
	sqlDB, _, _, _, svc := setupTestEnv(t)
	ctx := context.Background()

	fwOn := true
	inb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:           "node-land",
		Name:               "Landing-SS",
		Protocol:           "shadowsocks",
		Core:               "xray",
		Port:               24680,
		FirewallAllow:      &fwOn,
		FirewallAllowNodes: []string{"node-relay"},
		Settings:           nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm", SSNetwork: "tcp"},
	})
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	// Move inbound from node-land -> node-relay while stale node-relay is still in FirewallAllowNodes alongside node-land.
	moved, _, err := svc.UpdateInbound(ctx, inb.ID, nodemgt.InboundInput{
		NodeUUID:           "node-relay",
		Name:               "Landing-SS",
		Protocol:           "shadowsocks",
		Core:               "xray",
		Port:               24680,
		FirewallAllow:      &fwOn,
		FirewallAllowNodes: []string{"node-relay", "node-land"},
		Settings:           nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm", SSNetwork: "tcp"},
	})
	if err != nil {
		t.Fatalf("UpdateInbound move node: %v", err)
	}
	if len(moved.FirewallAllowNodes) != 1 || moved.FirewallAllowNodes[0] != "node-land" {
		t.Fatalf("expected self node-relay stripped, got %v", moved.FirewallAllowNodes)
	}

	// Verify old node-land has 0 inbound rules left, and node-relay has exactly 1 allow + 1 deny-others (2 total, not 3).
	var oldCnt, newAllowCnt int
	_ = sqlDB.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM firewall_rules WHERE node_uuid = 'node-land' AND inbound_id = ?`, inb.ID).Scan(&oldCnt)
	_ = sqlDB.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM firewall_rules WHERE node_uuid = 'node-relay' AND inbound_id = ? AND action = 'allow'`, inb.ID).Scan(&newAllowCnt)
	if oldCnt != 0 || newAllowCnt != 1 {
		t.Fatalf("expected oldCnt=0 and newAllowCnt=1, got oldCnt=%d newAllowCnt=%d", oldCnt, newAllowCnt)
	}
}
