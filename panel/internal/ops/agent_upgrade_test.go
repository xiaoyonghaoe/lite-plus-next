package ops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type stubUpgradeRoundTripper func(*http.Request) (*http.Response, error)

func (f stubUpgradeRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type captureUpgradeNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (c *captureUpgradeNotifier) ChannelName() string { return "capture" }

func (c *captureUpgradeNotifier) Send(_ context.Context, ev notify.Event) error {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
	return nil
}

func (c *captureUpgradeNotifier) snapshot() []notify.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]notify.Event(nil), c.events...)
}

func TestServerUpgradeDefaultsAndPolicyValidation(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	// Default created server MUST default to upgrade_mode='manual' and upgrade_auto_stage=true.
	created, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "jp-node-1"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if created.Server.UpgradeMode != UpgradeModeManual {
		t.Fatalf("expected default upgrade_mode=manual, got %q", created.Server.UpgradeMode)
	}
	if !created.Server.UpgradeAutoStage {
		t.Fatal("expected default upgrade_auto_stage=true")
	}
	if created.Server.UpgradeIdleSeconds != DefaultUpgradeIdleSeconds {
		t.Fatalf("expected default upgrade_idle_seconds=%d, got %d", DefaultUpgradeIdleSeconds, created.Server.UpgradeIdleSeconds)
	}

	// Update to idle mode with custom threshold and window.
	mode := UpgradeModeWindowIdle
	idleSec := 300
	winStart := "02:30"
	winEnd := "04:30"
	autoStage := false
	updated, err := env.svc.UpdateServer(ctx, created.Server.UUID, UpdateServerRequest{
		UpgradeMode:        &mode,
		UpgradeAutoStage:   &autoStage,
		UpgradeIdleSeconds: &idleSec,
		UpgradeWindowStart: &winStart,
		UpgradeWindowEnd:   &winEnd,
	})
	if err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}
	if updated.UpgradeMode != UpgradeModeWindowIdle || updated.UpgradeAutoStage || updated.UpgradeIdleSeconds != 300 || updated.UpgradeWindowStart != "02:30" {
		t.Fatalf("unexpected updated upgrade policy: %+v", updated)
	}

	// Invalid mode must be rejected.
	badMode := "turbo"
	if _, err := env.svc.UpdateServer(ctx, created.Server.UUID, UpdateServerRequest{UpgradeMode: &badMode}); err == nil {
		t.Fatal("expected invalid upgrade_mode to fail validation")
	}
}

func TestAgentUpgradeResultEventSendsTelegramAlerts(t *testing.T) {
	env := setupOpsTest(t)
	capNotif := &captureUpgradeNotifier{}
	env.svc.notifier = capNotif
	ctx := context.Background()

	created, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "sg-edge-1"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	// 1. Report upgrade succeeded -> recovery Telegram alert + updated version.
	okFrame, _ := wsproto.NewFrame(wsproto.TypeEventNotify, "", 1, wsproto.EventNotifyPayload{
		Kind:    wsproto.EventAgentUpgradeResult,
		Message: "节点已成功升级并稳定上线",
		Meta: map[string]any{
			"outcome":      "succeeded",
			"from_version": "3.0.0",
			"to_version":   "3.2.0",
		},
	})
	if _, err := env.svc.HandleEventNotify(ctx, created.Server.UUID, okFrame); err != nil {
		t.Fatalf("HandleEventNotify succeeded: %v", err)
	}
	srv, err := env.svc.GetServer(ctx, created.Server.UUID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if srv.AgentVersion != "3.2.0" || srv.UpgradeStatus != "idle" {
		t.Fatalf("expected agent_version=3.2.0 status=idle, got ver=%q status=%q", srv.AgentVersion, srv.UpgradeStatus)
	}

	// 2. Report rollback -> critical Telegram alert + rolled_back status + error stored.
	rbFrame, _ := wsproto.NewFrame(wsproto.TypeEventNotify, "", 2, wsproto.EventNotifyPayload{
		Kind:    wsproto.EventAgentUpgradeResult,
		Message: "30s watchdog timeout",
		Meta: map[string]any{
			"outcome":      "rolled_back",
			"from_version": "3.2.0",
			"to_version":   "3.3.0",
			"detail":       "new binary failed to connect within 30s",
		},
	})
	if _, err := env.svc.HandleEventNotify(ctx, created.Server.UUID, rbFrame); err != nil {
		t.Fatalf("HandleEventNotify rolled_back: %v", err)
	}
	srv, _ = env.svc.GetServer(ctx, created.Server.UUID)
	if srv.UpgradeStatus != "rolled_back" || !strings.Contains(srv.UpgradeError, "30s") {
		t.Fatalf("expected rolled_back status with error, got status=%q err=%q", srv.UpgradeStatus, srv.UpgradeError)
	}

	evs := capNotif.snapshot()
	if len(evs) != 2 {
		t.Fatalf("expected 2 Telegram alerts (success + rollback), got %d", len(evs))
	}
	if evs[0].Type != notify.EventNodeOnlineOffline || evs[0].Severity != notify.SeverityRecovery || !evs[0].IsRecovery {
		t.Fatalf("unexpected success alert event: %+v", evs[0])
	}
	if evs[1].Type != notify.EventNodeOnlineOffline || evs[1].Severity != notify.SeverityCritical || evs[1].IsRecovery {
		t.Fatalf("unexpected rollback alert event: %+v", evs[1])
	}
}

func TestAgentReleaseProxyDownloadCachesAndAuthenticates(t *testing.T) {
	env := setupOpsTest(t)
	env.svc.dataDir = t.TempDir()
	ctx := context.Background()

	created, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "us-relay-1"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	binPayload := []byte("fake-lite-agent-linux-amd64-v3.2.0")
	sum := sha256.Sum256(binPayload)
	wantSHA := hex.EncodeToString(sum[:])
	checksumsBody := wantSHA + "  lite-agent-linux-amd64\n"

	upstreamHits := 0
	env.svc.upgradeHTTPClient = &http.Client{
		Transport: stubUpgradeRoundTripper(func(r *http.Request) (*http.Response, error) {
			upstreamHits++
			if strings.HasSuffix(r.URL.Path, "/checksums.txt") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(checksumsBody)),
					Header:     make(http.Header),
				}, nil
			}
			if strings.HasSuffix(r.URL.Path, "/lite-agent-linux-amd64") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewReader(binPayload)),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(strings.NewReader("not found")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/agent/releases/{version}/{asset}", env.svc.handleAgentReleaseProxyDownload)

	// 1. Unauthenticated request must return 401.
	reqUnauth := httptest.NewRequest(http.MethodGet, "/api/agent/releases/v3.2.0/lite-agent-linux-amd64", nil)
	recUnauth := httptest.NewRecorder()
	mux.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", recUnauth.Code)
	}

	// 2. Authenticated request fetches & caches binary once.
	req1 := httptest.NewRequest(http.MethodGet, "/api/agent/releases/v3.2.0/lite-agent-linux-amd64", nil)
	req1.Header.Set("Authorization", "Bearer "+created.AgentToken)
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK || !bytes.Equal(rec1.Body.Bytes(), binPayload) {
		t.Fatalf("expected 200 with payload, got code=%d body=%q", rec1.Code, rec1.Body.String())
	}
	if rec1.Header().Get("X-Checksum-SHA256") != wantSHA {
		t.Fatalf("missing or mismatched X-Checksum-SHA256 header")
	}

	// 3. Second request serves straight from disk cache with zero extra upstream hits.
	hitsBefore := upstreamHits
	req2 := httptest.NewRequest(http.MethodGet, "/api/agent/releases/v3.2.0/lite-agent-linux-amd64", nil)
	req2.Header.Set("Authorization", "Bearer "+created.AgentToken)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !bytes.Equal(rec2.Body.Bytes(), binPayload) {
		t.Fatalf("expected cached 200, got %d", rec2.Code)
	}
	if upstreamHits != hitsBefore {
		t.Fatalf("expected 0 upstream hits on cached download, got %d new hits", upstreamHits-hitsBefore)
	}
}
