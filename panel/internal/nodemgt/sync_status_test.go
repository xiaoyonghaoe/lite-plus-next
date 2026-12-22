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
