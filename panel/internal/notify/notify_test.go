package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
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

func setupNotifyTest(t *testing.T) (*db.Store, *crypto.KeyRing, *time.Time) {
	t.Helper()
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "notify.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x42}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	now := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	return store, kr, &now
}

func TestTelegramSendRetryAndSilenceRules(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	var attempts atomic.Int32
	var lastText string
	var lastThreadID any
	tgMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if !strings.Contains(r.URL.Path, "/bot123456:ABCDEF/sendMessage") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		lastText, _ = body["text"].(string)
		lastThreadID = body["message_thread_id"]
		// Fail first 2 attempts with 502, succeed on 3rd to verify exponential backoff retry.
		if n <= 2 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("bad gateway"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgMock.Close()

	var sleepCalls int
	svc := NewService(store.DB, kr,
		WithHTTPClient(tgMock.Client()),
		WithClock(func() time.Time { return *now }),
		WithSleep(func(d time.Duration) { sleepCalls++ }),
	)

	tok := "123456:ABCDEF"
	cfg, err := svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                true,
		BotToken:               &tok,
		ChatID:                 "-100999888",
		MessageThreadID:        "42",
		APIBaseURL:             tgMock.URL,
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            SilenceOff,
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}
	if !cfg.HasBotToken || cfg.BotTokenMasked == "" || strings.Contains(cfg.BotTokenMasked, "ABCDEF") {
		t.Fatalf("expected masked bot token, got %+v", cfg)
	}

	// Verify bot_token_enc in DB is encrypted with v1: envelope, not plaintext.
	var storedEnc string
	if err := store.DB.QueryRow(`SELECT bot_token_enc FROM notify_telegram_config WHERE id = 1`).Scan(&storedEnc); err != nil {
		t.Fatalf("read stored token: %v", err)
	}
	if !strings.HasPrefix(storedEnc, "v1:") || strings.Contains(storedEnc, tok) {
		t.Fatalf("expected AES-GCM encrypted token, got %q", storedEnc)
	}

	// 1. Send with retry (2 failures + 1 success = 3 attempts, 2 sleeps).
	err = svc.Send(ctx, Event{
		Type:     EventReturnRoute,
		Severity: SeverityWarning,
		NodeName: "JP-TYO-01",
		Title:    "回程切线",
		Body:     "CN2 GIA -> 163",
	})
	if err != nil {
		t.Fatalf("send with retry failed: %v", err)
	}
	if attempts.Load() != 3 || sleepCalls != 2 {
		t.Fatalf("expected 3 attempts & 2 backoff sleeps, got attempts=%d sleeps=%d", attempts.Load(), sleepCalls)
	}
	if lastThreadID != float64(42) || !strings.Contains(lastText, "JP-TYO-01") {
		t.Fatalf("unexpected telegram payload: thread=%v text=%q", lastThreadID, lastText)
	}

	// 2. Enable global silence (24h): non-recovery offline & renewal must be silenced,
	//    while login & recovery MUST NEVER be silenced.
	_, err = svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                true,
		ChatID:                 "-100999888",
		MessageThreadID:        "42",
		APIBaseURL:             tgMock.URL,
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            Silence24h,
	})
	if err != nil {
		t.Fatalf("update silence: %v", err)
	}

	before := attempts.Load()
	if err := svc.Send(ctx, Event{Type: EventNodeOnlineOffline, Severity: SeverityCritical, Title: "Offline"}); err != nil {
		t.Fatalf("silenced offline: %v", err)
	}
	if err := svc.Send(ctx, Event{Type: EventRenewalExpiry, Severity: SeverityWarning, Title: "Expiring"}); err != nil {
		t.Fatalf("silenced renewal: %v", err)
	}
	if attempts.Load() != before {
		t.Fatalf("expected offline & renewal alerts to be silenced, attempts went %d -> %d", before, attempts.Load())
	}

	// Login must bypass silence.
	if err := svc.Send(ctx, Event{Type: EventLogin, Severity: SeverityInfo, Title: "Admin Login"}); err != nil {
		t.Fatalf("login send: %v", err)
	}
	if attempts.Load() != before+1 {
		t.Fatalf("expected login to bypass silence")
	}

	// Recovery must bypass silence (even forever silence!).
	_, err = svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                true,
		ChatID:                 "-100999888",
		APIBaseURL:             tgMock.URL,
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            SilenceForever,
	})
	if err != nil {
		t.Fatalf("update forever silence: %v", err)
	}
	before = attempts.Load()
	if err := svc.Send(ctx, Event{Type: EventNodeOnlineOffline, IsRecovery: true, Severity: SeverityRecovery, Title: "Back Online"}); err != nil {
		t.Fatalf("recovery send: %v", err)
	}
	if err := svc.Send(ctx, Event{Type: EventReturnRoute, IsRecovery: true, Severity: SeverityRecovery, Title: "Route Recovered"}); err != nil {
		t.Fatalf("route recovery send: %v", err)
	}
	if attempts.Load() != before+2 {
		t.Fatalf("expected recovery events to bypass forever silence, got delta %d", attempts.Load()-before)
	}
}

func TestTelegramHTTPRoutesAndScopes(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	tgMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgMock.Close()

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
	notifySvc := NewService(store.DB, kr,
		WithHTTPClient(tgMock.Client()),
		WithClock(func() time.Time { return *now }),
		WithSleep(func(time.Duration) {}),
	)

	srv := api.NewServer(cfg, authSvc, auditSvc, hub, notifySvc.RegisterRoutes)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Setup admin session + ai:read token.
	setupBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "StrongPass2026"})
	resp, err := ts.Client().Post(ts.URL+"/api/v1/install/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("install setup: status=%d err=%v", resp.StatusCode, err)
	}
	cookie := resp.Cookies()[0]
	_ = resp.Body.Close()

	var adminID string
	_ = store.DB.QueryRow(`SELECT id FROM admins LIMIT 1`).Scan(&adminID)
	readTok, err := authSvc.CreateAPIToken(ctx, adminID, "reader", auth.ScopeAIRead, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	// PUT via session succeeds.
	tok := "99999:TESTTOKEN"
	putBody, _ := json.Marshal(UpdateTelegramConfigRequest{
		Enabled:                true,
		BotToken:               &tok,
		ChatID:                 "12345",
		APIBaseURL:             tgMock.URL,
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            SilenceOff,
	})
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/notify/telegram", bytes.NewReader(putBody))
	req.AddCookie(cookie)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT telegram: status=%d err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// POST /test via session succeeds.
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/notify/telegram/test", nil)
	req.AddCookie(cookie)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST test: status=%d err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// GET & POST /preview allowed for ai:read, PUT blocked with 403.
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/v1/notify/telegram", nil)
	req.Header.Set("Authorization", "Bearer "+readTok.Token)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET telegram via ai:read: status=%d err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	prevBody, _ := json.Marshal(PreviewRequest{EventType: EventReturnRoute})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/notify/telegram/preview", bytes.NewReader(prevBody))
	req.Header.Set("Authorization", "Bearer "+readTok.Token)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST preview via ai:read: status=%d err=%v", resp.StatusCode, err)
	}
	var prev PreviewResponse
	_ = json.NewDecoder(resp.Body).Decode(&prev)
	_ = resp.Body.Close()
	if !strings.Contains(prev.Text, "CN2 GIA") {
		t.Fatalf("unexpected preview text: %q", prev.Text)
	}

	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/api/v1/notify/telegram", bytes.NewReader(putBody))
	req.Header.Set("Authorization", "Bearer "+readTok.Token)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for ai:read PUT telegram, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
}

func TestNodeSilenceAndTelegramCallbacks(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	nodeUUID := "11111111-2222-3333-4444-555555555555"
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO servers (uuid, name, token_hash, created_at, updated_at)
		VALUES (?, 'node1', 'hmac-test', ?, ?)
	`, nodeUUID, db.FormatUTC(now), db.FormatUTC(now))
	if err != nil {
		t.Fatalf("seed server: %v", err)
	}

	var sentPayloads []map[string]any
	var callbackAnswers []map[string]any
	var editedMarkups []map[string]any
	tgMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			sentPayloads = append(sentPayloads, body)
		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			callbackAnswers = append(callbackAnswers, body)
		case strings.HasSuffix(r.URL.Path, "/editMessageReplyMarkup"):
			editedMarkups = append(editedMarkups, body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgMock.Close()

	var masterKey [32]byte
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	keys, err := crypto.NewKeyRing(masterKey[:])
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}
	curNow := now
	svc := NewService(store.DB, keys, WithHTTPClient(tgMock.Client()), WithClock(func() time.Time { return curNow }), WithSleep(func(time.Duration) {}))

	tok := "123456:TESTTOKEN"
	if _, err := svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                true,
		BotToken:               &tok,
		ChatID:                 "987654",
		APIBaseURL:             tgMock.URL,
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            SilenceOff,
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}

	// 1. Latency alert sends inline keyboard buttons.
	latEv := Event{
		Type:     EventReturnRoute,
		Severity: SeverityWarning,
		NodeUUID: nodeUUID,
		NodeName: "node1",
		Title:    "延迟异常升高告警",
		Body:     "test body",
		Meta:     map[string]any{"subtype": "ewma_latency"},
	}
	if err := svc.Send(ctx, latEv); err != nil {
		t.Fatalf("send latency alert: %v", err)
	}
	if len(sentPayloads) != 1 || sentPayloads[0]["reply_markup"] == nil {
		t.Fatalf("expected inline reply_markup on latency alert, got %+v", sentPayloads)
	}

	// 2. Unauthorized chat callback is rejected.
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, "987654", &tgCallbackQuery{
		ID:   "cb-unauth",
		From: &tgUser{ID: 111111},
		Data: "m:" + nodeUUID + ":l:24h",
		Message: &struct {
			MessageID int64 `json:"message_id"`
			Chat      struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		}{MessageID: 10, Chat: struct {
			ID int64 `json:"id"`
		}{ID: 111111}},
	})
	if len(callbackAnswers) != 1 || callbackAnswers[0]["show_alert"] != true {
		t.Fatalf("expected unauthorized callback rejection, got %+v", callbackAnswers)
	}
	if list, _ := svc.ListNodeSilences(ctx); len(list) != 0 {
		t.Fatalf("expected 0 silences after unauthorized callback, got %d", len(list))
	}

	// 3. Authorized callback sets latency silence for 24h and updates inline markup.
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, "987654", &tgCallbackQuery{
		ID:   "cb-mute-lat",
		From: &tgUser{ID: 987654},
		Data: "m:" + nodeUUID + ":l:24h",
		Message: &struct {
			MessageID int64 `json:"message_id"`
			Chat      struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		}{MessageID: 11, Chat: struct {
			ID int64 `json:"id"`
		}{ID: 987654}},
	})
	if len(editedMarkups) != 1 {
		t.Fatalf("expected reply_markup edit after mute, got %d", len(editedMarkups))
	}

	// Both latency warning AND latency recovery are suppressed, while offline & login STILL pass!
	sentPayloads = nil
	_ = svc.Send(ctx, latEv)
	latRec := latEv
	latRec.IsRecovery = true
	latRec.Severity = SeverityRecovery
	_ = svc.Send(ctx, latRec)
	if len(sentPayloads) != 0 {
		t.Fatalf("expected latency alert & recovery suppressed, got %d", len(sentPayloads))
	}

	_ = svc.Send(ctx, Event{Type: EventNodeOnlineOffline, Severity: SeverityCritical, NodeUUID: nodeUUID, NodeName: "node1", Title: "离线"})
	if len(sentPayloads) != 1 {
		t.Fatalf("expected node offline to pass when only latency is silenced, got %d", len(sentPayloads))
	}

	// 4. Advance clock past 24h -> latency silence expires automatically!
	curNow = now.Add(25 * time.Hour)
	_ = svc.Send(ctx, latEv)
	if len(sentPayloads) != 2 {
		t.Fatalf("expected latency alert to resume after 24h expiry, got %d", len(sentPayloads))
	}

	// 5. All-scope silence blocks offline alerts, but login security still passes; unmute callback deletes rule.
	if _, err := svc.SetNodeSilence(ctx, UpsertNodeSilenceRequest{NodeUUID: nodeUUID, Scope: NodeSilenceScopeAll, Duration: NodeSilenceDur6h}, "admin"); err != nil {
		t.Fatalf("set all silence: %v", err)
	}
	sentPayloads = nil
	_ = svc.Send(ctx, Event{Type: EventNodeOnlineOffline, Severity: SeverityCritical, NodeUUID: nodeUUID, NodeName: "node1", Title: "离线"})
	_ = svc.Send(ctx, Event{Type: EventLogin, Severity: SeverityInfo, NodeUUID: nodeUUID, Title: "登录"})
	if len(sentPayloads) != 1 {
		t.Fatalf("expected only login to pass under all-scope node silence, got %d", len(sentPayloads))
	}

	svc.handleCallbackQuery(ctx, tgMock.URL, tok, "987654", &tgCallbackQuery{
		ID:   "cb-unmute",
		From: &tgUser{ID: 987654},
		Data: "u:" + nodeUUID + ":a",
		Message: &struct {
			MessageID int64 `json:"message_id"`
			Chat      struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		}{MessageID: 12, Chat: struct {
			ID int64 `json:"id"`
		}{ID: 987654}},
	})
	if list, _ := svc.ListNodeSilences(ctx); len(list) != 0 {
		t.Fatalf("expected 0 silences after unmute, got %+v", list)
	}
}
