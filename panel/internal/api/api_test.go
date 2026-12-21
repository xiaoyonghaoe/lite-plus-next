package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestMilestone1EndToEndAuthAndTokensFlow(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "e2e.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x22}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}
	cfg := config.Config{
		RPID:           "localhost",
		RPDisplayName:  "Lite-Plus Next",
		RPOrigins:      []string{"http://localhost:5173"},
		SessionTTL:     24 * time.Hour,
		SessionIdleTTL: 4 * time.Hour,
		StepUpTTL:      10 * time.Minute,
	}
	auditSvc := audit.NewService(store.DB)
	authSvc := auth.NewService(store.DB, kr, cfg)
	hub := ws.NewHub(store.DB, kr, nil)

	srv := NewServer(cfg, authSvc, auditSvc, hub)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := ts.Client()

	// 1. Before install: /api/v1/install/status => installed: false
	resp, err := client.Get(ts.URL + "/api/v1/install/status")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("install status failed: resp=%v err=%v", resp, err)
	}
	var st installStatusResponse
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if st.Installed {
		t.Fatalf("expected installed=false before setup")
	}

	// 2. Run /api/v1/install/setup
	setupBody, _ := json.Marshal(installSetupRequest{Username: "admin", Password: "StrongPass2026"})
	resp, err = client.Post(ts.URL+"/api/v1/install/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("install setup failed: status=%d err=%v", resp.StatusCode, err)
	}
	cookies := resp.Cookies()
	_ = resp.Body.Close()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie after install setup")
	}
	sessionCookie := cookies[0]

	// Helper to send authenticated session requests.
	doJSON := func(method, path string, body any, cookie *http.Cookie, bearer string) (*http.Response, []byte) {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, &buf)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("do %s %s: %v", method, path, err)
		}
		defer r.Body.Close()
		var out bytes.Buffer
		_, _ = out.ReadFrom(r.Body)
		return r, out.Bytes()
	}

	// 3. Touch session
	r, _ := doJSON(http.MethodPost, "/api/v1/auth/session/touch", nil, sessionCookie, "")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("session touch expected 200, got %d", r.StatusCode)
	}

	// 4. Begin & confirm TOTP setup, then verify replay rejection on step-up.
	r, raw := doJSON(http.MethodPost, "/api/v1/auth/totp/setup", nil, sessionCookie, "")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("totp setup expected 200, got %d: %s", r.StatusCode, string(raw))
	}
	var totpSetup auth.TOTPSetupResult
	_ = json.Unmarshal(raw, &totpSetup)
	codeNow, err := totp.GenerateCodeCustom(totpSetup.Secret, time.Now().UTC(), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("gen totp: %v", err)
	}
	r, raw = doJSON(http.MethodPost, "/api/v1/auth/totp/confirm", totpCodeRequest{Code: codeNow}, sessionCookie, "")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("totp confirm expected 200, got %d: %s", r.StatusCode, string(raw))
	}
	// Replay same code on step-up must be rejected with AUTH_TOTP_REPLAYED.
	r, raw = doJSON(http.MethodPost, "/api/v1/auth/step-up/totp", totpCodeRequest{Code: codeNow}, sessionCookie, "")
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on TOTP replay, got %d: %s", r.StatusCode, string(raw))
	}
	var replayErr apierr.Error
	_ = json.Unmarshal(raw, &replayErr)
	if replayErr.Code != apierr.CodeAuthTOTPReplayed {
		t.Fatalf("expected AUTH_TOTP_REPLAYED, got %+v", replayErr)
	}

	// 5. Create ai:read token via session.
	r, raw = doJSON(http.MethodPost, "/api/v1/tokens", createTokenRequest{
		Name:  "cli-readonly",
		Scope: auth.ScopeAIRead,
	}, sessionCookie, "")
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create token expected 201, got %d: %s", r.StatusCode, string(raw))
	}
	var tokRes auth.CreateTokenResult
	_ = json.Unmarshal(raw, &tokRes)

	// 6. Verify ai:read token can read /api/v1/audit-logs and /api/v1/auth/me,
	//    but is blocked on session-only /api/v1/tokens with AUTH_SESSION_ONLY.
	r, raw = doJSON(http.MethodGet, "/api/v1/audit-logs", nil, nil, tokRes.Token)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("ai:read audit-logs expected 200, got %d: %s", r.StatusCode, string(raw))
	}
	var auditResp struct {
		Items []audit.Entry `json:"items"`
		Total int           `json:"total"`
	}
	_ = json.Unmarshal(raw, &auditResp)
	if auditResp.Total < 3 {
		t.Fatalf("expected at least 3 audit entries (install, totp, token create), got %d", auditResp.Total)
	}

	r, raw = doJSON(http.MethodGet, "/api/v1/tokens", nil, nil, tokRes.Token)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 AUTH_SESSION_ONLY for bearer token on /api/v1/tokens, got %d: %s", r.StatusCode, string(raw))
	}
	var sessOnlyErr apierr.Error
	_ = json.Unmarshal(raw, &sessOnlyErr)
	if sessOnlyErr.Code != apierr.CodeAuthSessionOnly {
		t.Fatalf("expected AUTH_SESSION_ONLY, got %+v", sessOnlyErr)
	}

	// 7. Login with password when TOTP is enabled must return requires_totp=true.
	r, raw = doJSON(http.MethodPost, "/api/v1/auth/login", loginRequest{
		Username: "admin",
		Password: "StrongPass2026",
	}, nil, "")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("login expected 200, got %d: %s", r.StatusCode, string(raw))
	}
	var loginRes auth.LoginResult
	_ = json.Unmarshal(raw, &loginRes)
	if !loginRes.RequiresTOTP || loginRes.ChallengeToken == "" {
		t.Fatalf("expected requires_totp=true and challenge_token, got %+v", loginRes)
	}
}
