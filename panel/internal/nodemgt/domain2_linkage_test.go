package nodemgt_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestDomain2FirewallLinkagePreservesL7PolicyFieldsAndLogSources(t *testing.T) {
	ctx := context.Background()
	store, _, hub, _, svc := setupTestEnv(t)

	// Seed rich L7 protection policy + log_sources on node-relay BEFORE inbound sync!
	origPolicies := []map[string]any{
		{
			"id":                 "l7-pol-1",
			"name":               "Nginx-L7-Guard",
			"mode":               "observe",
			"protocol":           "tcp",
			"port":               80,
			"syn_rate":           120,
			"conn_limit":         200,
			"ban_duration_sec":   1800,
			"log_source_id":      "ls-nginx-1",
			"request_threshold":  150,
			"request_window_sec": 60,
			"paths":              []string{"/api/", "/login"},
			"group_id":           "grp-1",
		},
	}
	origLogSources := []map[string]any{
		{
			"id":          "ls-nginx-1",
			"parser":      "nginx_combined",
			"path":        "/var/log/nginx/access.log",
			"deploy_mode": "proxy",
		},
	}
	polBytes, _ := json.Marshal(origPolicies)
	lsBytes, _ := json.Marshal(origLogSources)
	_, err := store.DB.ExecContext(ctx, `
		INSERT INTO protection_node_configs(node_uuid, revision, enabled, runtime_enabled, whitelist_json, policies_json, log_sources_json, updated_at)
		VALUES('node-relay', 1, 1, 1, '["198.51.100.1/32"]', ?, ?, ?)
	`, string(polBytes), string(lsBytes), db.FormatUTC(time.Now().UTC()))
	if err != nil {
		t.Fatalf("seed protection_node_configs: %v", err)
	}

	// 1. Create inbound with max_conns_per_ip=42 -> triggers syncInboundConnLimit
	hub.mu.Lock()
	hub.sent = nil
	hub.mu.Unlock()

	maxConns := 42
	inb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:      "node-relay",
		Name:          "Test-ConnLimit",
		Core:          "sing-box",
		Protocol:      "shadowsocks",
		Port:          29100,
		MaxConnsPerIP: &maxConns,
		Settings:      nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm"},
	})
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	assertL7Preserved := func(stage string, wantInboundPol bool) {
		t.Helper()
		var gotPolJSON, gotLSJSON string
		if err := store.DB.QueryRowContext(ctx, `
			SELECT policies_json, log_sources_json FROM protection_node_configs WHERE node_uuid = 'node-relay'
		`).Scan(&gotPolJSON, &gotLSJSON); err != nil {
			t.Fatalf("%s: query protection_node_configs: %v", stage, err)
		}
		var pols []map[string]any
		if err := json.Unmarshal([]byte(gotPolJSON), &pols); err != nil {
			t.Fatalf("%s: unmarshal policies_json: %v", stage, err)
		}
		var l7 map[string]any
		hasInb := false
		for _, p := range pols {
			if p["id"] == "l7-pol-1" {
				l7 = p
			}
			if p["id"] == "inb-"+inb.ID {
				hasInb = true
			}
		}
		if l7 == nil {
			t.Fatalf("%s: existing L7 policy l7-pol-1 vanished! got=%s", stage, gotPolJSON)
		}
		if l7["name"] != "Nginx-L7-Guard" || l7["log_source_id"] != "ls-nginx-1" ||
			int(l7["request_threshold"].(float64)) != 150 ||
			int(l7["request_window_sec"].(float64)) != 60 ||
			int(l7["ban_duration_sec"].(float64)) != 1800 ||
			int(l7["syn_rate"].(float64)) != 120 ||
			l7["group_id"] != "grp-1" {
			t.Fatalf("%s: L7 policy fields were stripped! got=%+v", stage, l7)
		}
		paths, _ := l7["paths"].([]any)
		if len(paths) != 2 {
			t.Fatalf("%s: L7 paths stripped! got=%+v", stage, l7["paths"])
		}
		if hasInb != wantInboundPol {
			t.Fatalf("%s: want inb policy=%v, got=%v", stage, wantInboundPol, hasInb)
		}
		var ls []map[string]any
		if err := json.Unmarshal([]byte(gotLSJSON), &ls); err != nil || len(ls) != 1 || ls[0]["id"] != "ls-nginx-1" {
			t.Fatalf("%s: log_sources_json altered: %s", stage, gotLSJSON)
		}
	}

	assertL7Preserved("after_sync", true)

	// Verify pushed protection.apply frame ALSO carries log_sources & L7 policy fields!
	hub.mu.Lock()
	var protWire struct {
		LogSources []map[string]any `json:"log_sources"`
		Policies   []map[string]any `json:"policies"`
	}
	foundProt := false
	for _, f := range hub.sent {
		if f.Frame.Type == wsproto.TypeProtectionApply {
			if f.Frame.DecodePayload(&protWire) == nil {
				foundProt = true
			}
		}
	}
	hub.mu.Unlock()
	if !foundProt || len(protWire.LogSources) != 1 || protWire.LogSources[0]["id"] != "ls-nginx-1" {
		t.Fatalf("expected pushed protection.apply to include log_sources, found=%v got=%+v", foundProt, protWire)
	}

	// 2. Delete inbound -> triggers removeInboundConnLimit -> must STILL preserve L7 fields & log_sources!
	if _, err := svc.DeleteInbound(ctx, inb.ID, false); err != nil {
		t.Fatalf("DeleteInbound: %v", err)
	}
	assertL7Preserved("after_remove", false)
}
