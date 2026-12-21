package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

func setupMockPanelServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": "2.0.0"})
	})
	mux.HandleFunc("GET /api/v1/auth/me", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer tok-read" {
			apierr.WriteJSON(w, http.StatusOK, map[string]any{"auth_method": "token", "scope": "ai:read"})
			return
		}
		apierr.WriteError(w, apierr.Unauthorized(apierr.CodeAuthRequired, "unauthorized"))
	})
	mux.HandleFunc("GET /api/v1/servers", func(w http.ResponseWriter, r *http.Request) {
		apierr.WriteJSON(w, http.StatusOK, map[string]any{
			"items": []map[string]any{{"uuid": "node-1", "name": "jp-edge-01"}},
		})
	})
	mux.HandleFunc("GET /api/v1/servers/{uuid}", func(w http.ResponseWriter, r *http.Request) {
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"uuid": r.PathValue("uuid"), "name": "jp-edge-01"})
	})
	mux.HandleFunc("POST /api/v1/inbounds", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-op" {
			apierr.WriteError(w, apierr.Forbidden(apierr.CodeAuthForbiddenScope, "insufficient token scope"))
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if dry, _ := body["dry_run"].(bool); dry {
			apierr.WriteJSON(w, http.StatusOK, map[string]any{"dry_run": true, "action": "inbound.create"})
			return
		}
		apierr.WriteJSON(w, http.StatusCreated, map[string]any{
			"id":              "inb-1",
			"name":            body["name"],
			"idempotency_key": r.Header.Get("Idempotency-Key"),
		})
	})
	mux.HandleFunc("GET /api/v1/billing/renewal-plan", func(w http.ResponseWriter, r *http.Request) {
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"target_month": "2026-05", "items": []any{}})
	})
	mux.HandleFunc("GET /api/v1/monitor/alerts/events", func(w http.ResponseWriter, r *http.Request) {
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": []any{}})
	})
	mux.HandleFunc("GET /api/v1/audit-logs", func(w http.ResponseWriter, r *http.Request) {
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": []any{}, "total": 0})
	})
	mux.HandleFunc("POST /api/v1/ai/tools/{name}", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{
			"tool":    r.PathValue("name"),
			"dry_run": body["dry_run"],
			"payload": body,
		})
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func TestLiteCtlCoreCommands(t *testing.T) {
	ts := setupMockPanelServer(t)

	// 1. version --json
	var out, errBuf bytes.Buffer
	code := run([]string{"version", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"version"`) {
		t.Fatalf("version failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 2. health & auth whoami
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--server", ts.URL, "--json", "health"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"status":"ok"`) {
		t.Fatalf("health failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"auth", "whoami", "--server", ts.URL, "--token", "tok-read", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"ai:read"`) {
		t.Fatalf("auth whoami failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 3. servers list & servers get
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--server", ts.URL, "--token", "tok-read", "--json", "servers", "list"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "jp-edge-01") {
		t.Fatalf("servers list failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"--server", ts.URL, "--token", "tok-read", "--json", "servers", "get", "node-1"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "node-1") {
		t.Fatalf("servers get failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 4. inbounds upsert --dry-run & --idempotency-key with --json-file
	tmpJSON := filepath.Join(t.TempDir(), "inbound.json")
	_ = os.WriteFile(tmpJSON, []byte(`{"node_uuid":"node-1","name":"CLI-VLESS","protocol":"vless","port":19443}`), 0o600)

	// ai:read rejected on write
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--server", ts.URL, "--token", "tok-read", "--json", "--json-file", tmpJSON, "--dry-run", "inbounds", "upsert"}, strings.NewReader(""), &out, &errBuf)
	if code == 0 || !strings.Contains(errBuf.String(), "AUTH_FORBIDDEN_SCOPE") {
		t.Fatalf("expected AUTH_FORBIDDEN_SCOPE for ai:read upsert, code=%d err=%s", code, errBuf.String())
	}

	// ai:operate dry-run succeeds
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--server", ts.URL, "--token", "tok-op", "--json", "--json-file", tmpJSON, "--dry-run", "inbounds", "upsert"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"dry_run":true`) {
		t.Fatalf("inbounds upsert dry-run failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// ai:operate real create forwards Idempotency-Key
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--server", ts.URL, "--token", "tok-op", "--json", "--json-file", tmpJSON, "--idempotency-key", "cli-inb-1", "inbounds", "upsert"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"cli-inb-1"`) {
		t.Fatalf("inbounds upsert failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 5. billing, stats, alerts, audit, firewall, ssh
	for _, cmd := range [][]string{
		{"--server", ts.URL, "--token", "tok-read", "--json", "billing", "renewal-plan"},
		{"--server", ts.URL, "--token", "tok-read", "--json", "stats", "query", "--range", "7d", "--window", "24h"},
		{"--server", ts.URL, "--token", "tok-read", "--json", "alerts", "list"},
		{"--server", ts.URL, "--token", "tok-read", "--json", "audit", "list", "--actor-type", "ai"},
		{"--server", ts.URL, "--token", "tok-op", "--json", "--dry-run", "firewall", "rule", "--node", "node-1", "--action", "allow", "--protocol", "tcp", "--port", "8443", "--stack", "v4"},
		{"--server", ts.URL, "--token", "tok-op", "--json", "--dry-run", "ssh", "toggle", "--node", "node-1", "--action", "open", "--scope", "my_ip", "--ttl", "1800"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(cmd, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("command %v failed: code=%d err=%s", cmd, code, errBuf.String())
		}
	}
}

func TestLiteCtlMigrateLegacySubs(t *testing.T) {
	tmp := t.TempDir()
	legacyDBPath := filepath.Join(tmp, "legacy.db")
	targetDBPath := filepath.Join(tmp, "next.db")
	masterKeyPath := filepath.Join(tmp, "master.key")

	ldb, err := sql.Open("sqlite", legacyDBPath)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	_, err = ldb.Exec(`
		CREATE TABLE nodemgt_settings (sub_path TEXT);
		INSERT INTO nodemgt_settings(sub_path) VALUES('a1b2c3d4');
		CREATE TABLE nodemgt_users (id INTEGER PRIMARY KEY, username TEXT, status TEXT, quota_bytes INTEGER, used_bytes INTEGER, expires_at TEXT, remark TEXT);
		CREATE TABLE nodemgt_subscriptions (id INTEGER PRIMARY KEY, user_id INTEGER, token TEXT, enabled INTEGER);
		INSERT INTO nodemgt_users(id, username, status, quota_bytes, used_bytes, expires_at, remark) VALUES(1, 'alice_legacy', 'active', 10737418240, 0, '', 'migrated');
		INSERT INTO nodemgt_subscriptions(id, user_id, token, enabled) VALUES(1, 1, '0123456789abcdef0123456789abcdef', 1);
	`)
	if err != nil {
		t.Fatalf("seed legacy db: %v", err)
	}
	_ = ldb.Close()

	var out, errBuf bytes.Buffer
	code := run([]string{
		"--json",
		"migrate-legacy-subs",
		"--legacy-db", legacyDBPath,
		"--target-db", targetDBPath,
		"--master-key-file", masterKeyPath,
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("migrate-legacy-subs failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	var res map[string]any
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode migrate output: %v", err)
	}
	if int(res["users_imported"].(float64)) != 1 || int(res["tokens_imported"].(float64)) != 1 || res["migrated_sub_path"] != "a1b2c3d4" {
		t.Fatalf("unexpected migrate result: %v", res)
	}
}
