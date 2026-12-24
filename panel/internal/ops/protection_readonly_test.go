package ops

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

func TestInboundManagedProtectionPolicyReadOnlyAndManualEdit(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name: "prot-node",
		IPv4: "198.51.100.77",
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	nodeUUID := srv.Server.UUID

	// Seed an inbound-created protection policy directly (as nodemgt.syncInboundConnLimit does).
	inboundPol := ProtectionPolicy{
		ID:        "inb-inbound-abc",
		Name:      "入站限流 · VLESS-Main (VLESS :443 · 单IP≤50)",
		Origin:    "inbound",
		InboundID: "inbound-abc",
		Mode:      "enforce",
		Protocol:  "tcp",
		Port:      443,
		ConnLimit: 50,
	}
	polBytes, _ := json.Marshal([]ProtectionPolicy{inboundPol})
	_, err = env.store.DB.Exec(`
		INSERT INTO protection_node_configs(node_uuid, revision, enabled, runtime_enabled, whitelist_json, policies_json, log_sources_json, updated_at)
		VALUES(?, 1, 1, 1, '[]', ?, '[]', '2026-06-15T06:00:00Z')
	`, nodeUUID, string(polBytes))
	if err != nil {
		t.Fatalf("seed protection_node_configs: %v", err)
	}

	// 1. Adding a manual policy alongside the untouched inbound policy succeeds.
	manualPol := ProtectionPolicy{
		ID:             "manual-1",
		Name:           "TCP :8443 限流防护",
		Mode:           "observe",
		Protocol:       "tcp",
		Port:           8443,
		SynRate:        40,
		ConnLimit:      80,
		BanDurationSec: 600,
	}
	updated, err := env.svc.UpdateProtectionConfig(ctx, nodeUUID, ProtectionNodeConfig{
		Enabled:        true,
		RuntimeEnabled: true,
		Policies:       []ProtectionPolicy{inboundPol, manualPol},
	})
	if err != nil {
		t.Fatalf("add manual policy alongside inbound policy: %v", err)
	}
	if len(updated.Policies) != 2 {
		t.Fatalf("expected 2 policies, got %d", len(updated.Policies))
	}

	// 2. Editing the manual policy succeeds.
	manualPol.Name = "TCP :8443 自动封禁 (单IP≤30)"
	manualPol.Mode = "enforce"
	manualPol.ConnLimit = 30
	updated, err = env.svc.UpdateProtectionConfig(ctx, nodeUUID, ProtectionNodeConfig{
		Enabled:        true,
		RuntimeEnabled: true,
		Policies:       []ProtectionPolicy{inboundPol, manualPol},
	})
	if err != nil {
		t.Fatalf("edit manual policy: %v", err)
	}
	if updated.Policies[1].ConnLimit != 30 || updated.Policies[1].Mode != "enforce" {
		t.Fatalf("expected updated manual policy, got %+v", updated.Policies[1])
	}

	// 3. Attempting to mutate the inbound-managed policy must return 403 Forbidden.
	tamperedInbound := inboundPol
	tamperedInbound.ConnLimit = 999
	if _, err := env.svc.UpdateProtectionConfig(ctx, nodeUUID, ProtectionNodeConfig{
		Enabled:        true,
		RuntimeEnabled: true,
		Policies:       []ProtectionPolicy{tamperedInbound, manualPol},
	}); err == nil {
		t.Fatal("expected 403 editing inbound protection policy, got nil")
	} else {
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusForbidden {
			t.Fatalf("expected 403 editing inbound protection policy, got %v", err)
		}
	}

	// 4. Attempting to delete the inbound-managed policy must return 403 Forbidden.
	if _, err := env.svc.UpdateProtectionConfig(ctx, nodeUUID, ProtectionNodeConfig{
		Enabled:        true,
		RuntimeEnabled: true,
		Policies:       []ProtectionPolicy{manualPol},
	}); err == nil {
		t.Fatal("expected 403 deleting inbound protection policy, got nil")
	} else {
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusForbidden {
			t.Fatalf("expected 403 deleting inbound protection policy, got %v", err)
		}
	}
}
