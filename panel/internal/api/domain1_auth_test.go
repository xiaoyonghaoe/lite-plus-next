package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestDomain1PasswordLoginToggleLockoutAndSessionTouch(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x55}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	cfg := config.Config{
		RPID:           "localhost",
		RPDisplayName:  "Lite-Plus Next",
		RPOrigins:      []string{"http://localhost:8080"},
		SessionTTL:     24 * time.Hour,
		SessionIdleTTL: 4 * time.Hour,
		StepUpTTL:      10 * time.Minute,
	}
	authSvc := auth.NewService(store.DB, kr, cfg)
	auditSvc := audit.NewService(store.DB)
	hub := ws.NewHub(store.DB, kr, nil)
	srv := api.NewServer(cfg, authSvc, auditSvc, hub)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Setup admin via /api/v1/install/setup
	setupBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "Password#12345"})
	resp, err := http.Post(ts.URL+"/api/v1/install/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("install setup failed: status=%v err=%v", resp, err)
	}
	cookies := resp.Cookies()
	var setupRes struct {
		Admin struct {
			ID string `json:"id"`
		} `json:"admin"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&setupRes)
	_ = resp.Body.Close()

	doReq := func(method, path string, body any) *http.Response {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return res
	}

	// 2. POST /api/v1/auth/session/touch succeeds with valid session cookie
	touchRes := doReq(http.MethodPost, "/api/v1/auth/session/touch", nil)
	if touchRes.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on session touch, got %d", touchRes.StatusCode)
	}
	_ = touchRes.Body.Close()

	// 3. Disabling password login with 0 passkeys MUST return 409 AUTH_LAST_METHOD_LOCKOUT
	lockRes := doReq(http.MethodPut, "/api/v1/auth/password-login", map[string]bool{"enabled": false})
	if lockRes.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 AUTH_LAST_METHOD_LOCKOUT with 0 passkeys, got %d", lockRes.StatusCode)
	}
	_ = lockRes.Body.Close()

	// 4. Insert a passkey row, then disabling & re-enabling password login MUST succeed
	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO admin_passkeys(id, admin_id, name, credential_id, credential_json, created_at)
		VALUES('pk-1', ?, 'MacBook', 'cred-1', '{}', '2026-06-01T00:00:00Z')
	`, setupRes.Admin.ID)
	if err != nil {
		t.Fatalf("insert passkey: %v", err)
	}

	disRes := doReq(http.MethodPut, "/api/v1/auth/password-login", map[string]bool{"enabled": false})
	if disRes.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 disabling password login with passkey present, got %d", disRes.StatusCode)
	}
	_ = disRes.Body.Close()

	meRes := doReq(http.MethodGet, "/api/v1/auth/me", nil)
	var meBody struct {
		Admin struct {
			PasswordEnabled bool `json:"password_enabled"`
		} `json:"admin"`
	}
	_ = json.NewDecoder(meRes.Body).Decode(&meBody)
	_ = meRes.Body.Close()
	if meBody.Admin.PasswordEnabled {
		t.Fatalf("expected password_enabled=false after toggle")
	}

	reEnRes := doReq(http.MethodPut, "/api/v1/auth/password-login", map[string]bool{"enabled": true})
	if reEnRes.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 re-enabling password login, got %d", reEnRes.StatusCode)
	}
	_ = reEnRes.Body.Close()
}
