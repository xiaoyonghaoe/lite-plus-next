package ai_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/app"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/ops"
)

func setupAITestServer(t *testing.T) (*app.Instance, *httptest.Server, string, string, string) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	cfg := config.Config{
		DBPath:        filepath.Join(tmp, "panel.db"),
		MasterKeyFile: filepath.Join(tmp, "master.key"),
		RPID:          "localhost",
		RPDisplayName: "Lite-Plus Test",
	}
	inst, err := app.BuildServer(ctx, app.Options{Config: cfg})
	if err != nil {
		t.Fatalf("BuildServer: %v", err)
	}
	t.Cleanup(inst.Shutdown)

	admin, err := inst.Auth.InitializeAdmin(ctx, "admin", "StrongPass123!")
	if err != nil {
		t.Fatalf("InitializeAdmin: %v", err)
	}
	readTok, err := inst.Auth.CreateAPIToken(ctx, admin.ID, "ai-reader", auth.ScopeAIRead, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken read: %v", err)
	}
	opTok, err := inst.Auth.CreateAPIToken(ctx, admin.ID, "ai-operator", auth.ScopeAIOperate, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken operate: %v", err)
	}

	srv, err := inst.Ops.CreateServer(ctx, ops.CreateServerRequest{
		Name: "us-relay-01",
		IPv4: "203.0.113.10",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	ts := httptest.NewServer(inst.Handler())
	t.Cleanup(ts.Close)
	return inst, ts, readTok.Token, opTok.Token, srv.Server.UUID
}

func postMCP(t *testing.T, baseURL, token string, rpcReq map[string]any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(rpcReq)
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/ai/mcp", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Lite-Client", "mcp-test-client")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/v1/ai/mcp: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if len(bytes.TrimSpace(body)) == 0 {
		return resp.StatusCode, nil
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode MCP response (%d): %v; raw=%s", resp.StatusCode, err, string(body))
	}
	return resp.StatusCode, out
}

func TestMCPHandshakeAndToolsList(t *testing.T) {
	_, ts, readTok, _, _ := setupAITestServer(t)

	// 1. initialize
	code, resp := postMCP(t, ts.URL, readTok, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2024-11-05"},
	})
	if code != http.StatusOK {
		t.Fatalf("initialize status=%d", code)
	}
	res := resp["result"].(map[string]any)
	if res["protocolVersion"] != "2024-11-05" {
		t.Fatalf("unexpected protocolVersion: %v", res["protocolVersion"])
	}

	// 2. notifications/initialized (notification without id -> 202 Accepted)
	code, _ = postMCP(t, ts.URL, readTok, map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if code != http.StatusAccepted {
		t.Fatalf("notifications/initialized expected 202, got %d", code)
	}

	// 3. tools/list
	code, resp = postMCP(t, ts.URL, readTok, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	})
	if code != http.StatusOK {
		t.Fatalf("tools/list status=%d", code)
	}
	tools := resp["result"].(map[string]any)["tools"].([]any)
	if len(tools) < 12 {
		t.Fatalf("expected >=12 composite MCP tools, got %d", len(tools))
	}
	names := make(map[string]bool)
	for _, rawTool := range tools {
		tm := rawTool.(map[string]any)
		names[tm["name"].(string)] = true
		if _, ok := tm["inputSchema"].(map[string]any); !ok {
			t.Fatalf("tool %s missing inputSchema", tm["name"])
		}
	}
	required := []string{
		"list_servers", "get_server_metrics", "list_inbounds", "list_outbounds",
		"probe_outbound_latency", "test_route", "query_traffic_stats", "get_billing_renewal_plan",
		"list_active_alerts", "get_audit_logs", "upsert_inbound", "upsert_outbound",
		"upsert_route", "upsert_decoy_site", "manage_user_grant", "manage_firewall_rule", "toggle_ssh_access",
	}
	for _, n := range required {
		if !names[n] {
			t.Fatalf("missing required MCP tool %q", n)
		}
	}

	// 4. GET /api/v1/ai/mcp?once=1 SSE handshake
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/ai/mcp?once=1", nil)
	req.Header.Set("Authorization", "Bearer "+readTok)
	sseResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/ai/mcp: %v", err)
	}
	defer sseResp.Body.Close()
	sseBody, _ := io.ReadAll(sseResp.Body)
	if !strings.Contains(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", sseResp.Header.Get("Content-Type"))
	}
	if !strings.Contains(string(sseBody), "event: endpoint") {
		t.Fatalf("expected endpoint event in SSE stream, got %q", string(sseBody))
	}
}

func TestMCPScopeDryRunIdempotencyAndAudit(t *testing.T) {
	inst, ts, readTok, opTok, nodeUUID := setupAITestServer(t)

	// 1. ai:read can call list_servers
	_, resp := postMCP(t, ts.URL, readTok, map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "list_servers",
			"arguments": map[string]any{},
		},
	})
	if resp["error"] != nil {
		t.Fatalf("list_servers failed: %v", resp["error"])
	}
	sc := resp["result"].(map[string]any)["structuredContent"].(map[string]any)
	if int(sc["count"].(float64)) != 1 {
		t.Fatalf("expected 1 server, got %v", sc["count"])
	}

	// 2. ai:read MUST be rejected on write tool upsert_inbound
	_, resp = postMCP(t, ts.URL, readTok, map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "upsert_inbound",
			"arguments": map[string]any{
				"node_uuid": nodeUUID,
				"name":      "blocked",
				"protocol":  "vless",
				"port":      443,
			},
		},
	})
	rpcErr, ok := resp["error"].(map[string]any)
	if !ok || rpcErr == nil {
		t.Fatalf("expected JSON-RPC error for ai:read on write tool, got %v", resp)
	}
	errData := rpcErr["data"].(map[string]any)
	if errData["code"] != "AUTH_FORBIDDEN_SCOPE" {
		t.Fatalf("expected AUTH_FORBIDDEN_SCOPE, got %v", errData["code"])
	}

	// 3. ai:operate dry_run=true previews inbound without persisting
	_, resp = postMCP(t, ts.URL, opTok, map[string]any{
		"jsonrpc": "2.0",
		"id":      12,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "upsert_inbound",
			"arguments": map[string]any{
				"node_uuid": nodeUUID,
				"name":      "DryRun-VLESS",
				"protocol":  "vless",
				"core":      "sing-box",
				"port":      18443,
				"security":  "none",
				"dry_run":   true,
			},
		},
	})
	if resp["error"] != nil {
		t.Fatalf("dry_run upsert_inbound failed: %v", resp["error"])
	}
	resObj := resp["result"].(map[string]any)
	if isErr, _ := resObj["isError"].(bool); isErr {
		t.Fatalf("dry_run returned tool error: %v", resObj)
	}
	drySC := resObj["structuredContent"].(map[string]any)
	if drySC["dry_run"] != true {
		t.Fatalf("expected dry_run=true, got %v", drySC)
	}
	inbs, _ := inst.NodeMgt.ListInbounds(context.Background(), nodeUUID, "")
	if len(inbs) != 0 {
		t.Fatalf("dry_run must not persist inbound, found %d", len(inbs))
	}

	// 4. ai:operate real create with idempotency_key replays cleanly without duplicating
	args := map[string]any{
		"node_uuid":       nodeUUID,
		"name":            "MCP-VLESS",
		"protocol":        "vless",
		"core":            "sing-box",
		"port":            18443,
		"security":        "none",
		"idempotency_key": "idem-mcp-inb-1",
	}
	_, resp1 := postMCP(t, ts.URL, opTok, map[string]any{
		"jsonrpc": "2.0",
		"id":      13,
		"method":  "tools/call",
		"params":  map[string]any{"name": "upsert_inbound", "arguments": args},
	})
	id1 := resp1["result"].(map[string]any)["structuredContent"].(map[string]any)["id"].(string)

	_, resp2 := postMCP(t, ts.URL, opTok, map[string]any{
		"jsonrpc": "2.0",
		"id":      14,
		"method":  "tools/call",
		"params":  map[string]any{"name": "upsert_inbound", "arguments": args},
	})
	id2 := resp2["result"].(map[string]any)["structuredContent"].(map[string]any)["id"].(string)
	if id1 != id2 {
		t.Fatalf("idempotency replay returned different ids: %s vs %s", id1, id2)
	}

	// 5. Verify actor_type="ai" audit logs were persisted
	logs, total, err := inst.Audit.List(context.Background(), audit.QueryFilter{ActorType: audit.ActorAI, Limit: 20})
	if err != nil {
		t.Fatalf("audit list: %v", err)
	}
	if total < 4 || len(logs) < 4 {
		t.Fatalf("expected >=4 ai audit entries, got total=%d len=%d", total, len(logs))
	}
	foundDenied := false
	foundUpsert := false
	for _, e := range logs {
		if e.Action == "ai.tool.upsert_inbound" && e.Status == audit.StatusDenied {
			foundDenied = true
		}
		if e.Action == "ai.tool.upsert_inbound" && e.Status == audit.StatusOK && e.ClientName == "mcp-test-client" {
			foundUpsert = true
		}
	}
	if !foundDenied || !foundUpsert {
		t.Fatalf("missing expected AI audit logs: foundDenied=%v foundUpsert=%v", foundDenied, foundUpsert)
	}
}
