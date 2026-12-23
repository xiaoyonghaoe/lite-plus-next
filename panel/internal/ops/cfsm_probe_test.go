package ops

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCFSMProbeProtocolAndThemes(t *testing.T) {
	env := setupOpsTest(t)
	svc := env.svc
	tmpData := t.TempDir()
	tmpWeb := t.TempDir()
	svc.dataDir = tmpData
	svc.staticWebDir = tmpWeb
	if err := os.MkdirAll(filepath.Join(tmpWeb, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpWeb, "assets", "panel-only.js"), []byte("console.log('panel')"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// Mark panel installed so `/` serves CFSM theme
	if _, err := svc.db.ExecContext(ctx, `INSERT INTO admins(id, username, password_hash, created_at, updated_at) VALUES('adm1','admin','hash','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}

	// 1. Default theme is built-in LuminaPlus
	if got := svc.GetActiveProbeTheme(ctx); got != builtinCFSMThemeID {
		t.Fatalf("expected default active theme %q, got %q", builtinCFSMThemeID, got)
	}

	// 2. Serve embedded LuminaPlus `/` + `/assets/*` + `/flags/us.svg` + `/os-icons/os-debian.svg`
	recRoot := httptest.NewRecorder()
	if !svc.handleDynamicProbeTheme(recRoot, httptest.NewRequest(http.MethodGet, "/", nil)) {
		t.Fatalf("expected / to serve embedded LuminaPlus")
	}
	if !strings.Contains(recRoot.Body.String(), "LuminaPlus") || !strings.Contains(recRoot.Body.String(), `src="/assets/`) {
		t.Fatalf("expected normalized LuminaPlus HTML, got %q", recRoot.Body.String()[:min(len(recRoot.Body.String()), 300)])
	}

	recFlag := httptest.NewRecorder()
	if !svc.handleDynamicProbeTheme(recFlag, httptest.NewRequest(http.MethodGet, "/flags/us.svg", nil)) {
		t.Fatalf("expected /flags/us.svg to be served")
	}
	if !strings.Contains(recFlag.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("expected svg content-type for flag, got %q", recFlag.Header().Get("Content-Type"))
	}

	recOS := httptest.NewRecorder()
	if !svc.handleDynamicProbeTheme(recOS, httptest.NewRequest(http.MethodGet, "/os-icons/os-debian.svg", nil)) {
		t.Fatalf("expected /os-icons/os-debian.svg to be served")
	}

	recPanel := httptest.NewRecorder()
	if svc.handleDynamicProbeTheme(recPanel, httptest.NewRequest(http.MethodGet, "/assets/panel-only.js", nil)) {
		t.Fatalf("must NOT shadow existing panel static assets")
	}

	// 3. Create 1 public + 1 hidden server and seed telemetry
	cycle30 := 30
	pubRes, err := svc.CreateServer(ctx, CreateServerRequest{
		Name:               "US-Edge-01",
		RegionOverride:     "US",
		Tags:               "prod,edge",
		TrafficLimitBytes:  1024 * 1024 * 1024 * 1000, // 1000 GiB
		TrafficLimitType:   "sum",
		BillingPriceMicros: 30_000_000,
		BillingCurrency:    "CNY",
		BillingCycleDays:   &cycle30,
	})
	if err != nil {
		t.Fatal(err)
	}
	pubSrv := pubRes.Server
	hidRes, err := svc.CreateServer(ctx, CreateServerRequest{
		Name:   "Hidden-Core",
		Hidden: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	hidSrv := hidRes.Server
	if _, err := svc.db.ExecContext(ctx, `UPDATE servers SET online = 1, ipv4 = '203.0.113.10' WHERE uuid = ?`, pubSrv.UUID); err != nil {
		t.Fatal(err)
	}
	tNow := svc.now().UTC()
	svc.mu.Lock()
	svc.telemetry[pubSrv.UUID] = &nodeTelemetry{
		latest: &MetricSample{
			Timestamp: tNow,
			Metrics: wsproto.SystemMetricsPayload{
				CPUUsage:   23.5,
				CPUCores:   4,
				CPUModel:   "AMD EPYC",
				OS:         "Debian 12",
				Arch:       "amd64",
				MemUsed:    2048 * 1048576,
				MemTotal:   8192 * 1048576,
				DiskUsed:   10240 * 1048576,
				DiskTotal:  51200 * 1048576,
				Load1:      0.12,
				Load5:      0.24,
				Load15:     0.36,
				NetInRate:  4096,
				NetOutRate: 2048,
				UptimeSec:  86400,
				Processes:  88,
				TCPConns:   22,
				UDPConns:   4,
			},
		},
		rollup1m: []RollupBucket{
			{
				BucketStart: tNow.Add(-5 * time.Minute),
				Count:       2,
				CPUSum:      40.0,
				MemPctSum:   50.0,
				NetInSum:    8192,
				NetOutSum:   4096,
			},
		},
	}
	svc.mu.Unlock()

	// 4. Verify GET /api/config
	recCfg := httptest.NewRecorder()
	svc.handleCFSMConfig(recCfg, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	if recCfg.Code != http.StatusOK {
		t.Fatalf("/api/config status = %d", recCfg.Code)
	}
	var cfg map[string]any
	if err := json.Unmarshal(recCfg.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["is_public"] != true || cfg["authorization"] != false {
		t.Fatalf("unexpected /api/config auth/public flags: %+v", cfg)
	}

	// 5. Verify GET /api/servers omits hidden server & returns exact MiB units and IPv4 reachability ("1", NOT raw IP!)
	recSrvs := httptest.NewRecorder()
	svc.handleCFSMServers(recSrvs, httptest.NewRequest(http.MethodGet, "/api/servers", nil))
	if recSrvs.Code != http.StatusOK {
		t.Fatalf("/api/servers status = %d", recSrvs.Code)
	}
	if strings.Contains(recSrvs.Body.String(), "203.0.113.10") || strings.Contains(recSrvs.Body.String(), hidSrv.UUID) {
		t.Fatalf("security leak in /api/servers: raw IP or hidden node exposed")
	}
	var srvsResp struct {
		Servers []map[string]any `json:"servers"`
		Stats   map[string]any   `json:"stats"`
	}
	if err := json.Unmarshal(recSrvs.Body.Bytes(), &srvsResp); err != nil {
		t.Fatal(err)
	}
	if len(srvsResp.Servers) != 1 {
		t.Fatalf("expected 1 visible server, got %d", len(srvsResp.Servers))
	}
	s0 := srvsResp.Servers[0]
	if s0["ram_total"] != float64(8192) || s0["ram_used"] != float64(2048) || s0["ip_v4"] != "1" || s0["region"] != "US" {
		t.Fatalf("unexpected CFSM server payload: %+v", s0)
	}

	// 6. Verify GET /api/server?id=<uuid> & GET /api/history/all?id=<uuid>&hours=24
	recOne := httptest.NewRecorder()
	svc.handleCFSMServer(recOne, httptest.NewRequest(http.MethodGet, "/api/server?id="+pubSrv.UUID, nil))
	if recOne.Code != http.StatusOK {
		t.Fatalf("/api/server status = %d", recOne.Code)
	}
	recHist := httptest.NewRecorder()
	svc.handleCFSMHistoryAll(recHist, httptest.NewRequest(http.MethodGet, "/api/history/all?id="+pubSrv.UUID+"&hours=24", nil))
	if recHist.Code != http.StatusOK {
		t.Fatalf("/api/history/all status = %d", recHist.Code)
	}
	var histRows []map[string]any
	if err := json.Unmarshal(recHist.Body.Bytes(), &histRows); err != nil || len(histRows) == 0 {
		t.Fatalf("expected history rows, got %s", recHist.Body.String())
	}

	// Unauthenticated hours > 24 returns 401 per CFSM spec
	recHist401 := httptest.NewRecorder()
	svc.handleCFSMHistoryAll(recHist401, httptest.NewRequest(http.MethodGet, "/api/history/all?id="+pubSrv.UUID+"&hours=48", nil))
	if recHist401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated >24h history, got %d", recHist401.Code)
	}

	// 7. Switch to an online GitHub theme_url (proxied + cached dynamically, zero ZIP), then reset to built-in LuminaPlus
	origClient := cfsmThemeHTTPClient
	t.Cleanup(func() {
		cfsmThemeHTTPClient = origClient
		cfsmThemeCacheMu.Lock()
		cfsmThemeCache = make(map[string]cfsmThemeCacheEntry)
		cfsmThemeCacheMu.Unlock()
	})
	cfsmThemeHTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case "https://raw.githubusercontent.com/demo/emerald/0123456789abcdef0123456789abcdef01234567/index.html":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
					Body:       io.NopCloser(strings.NewReader(`<!doctype html><html><head><title>Old</title><script src="./assets/em.js"></script></head><body>EMERALD_ONLINE_OK</body></html>`)),
				}, nil
			case "https://raw.githubusercontent.com/demo/emerald/0123456789abcdef0123456789abcdef01234567/assets/em.js":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/javascript; charset=utf-8"}},
					Body:       io.NopCloser(strings.NewReader(`console.log("emerald-online");`)),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader("not found")),
				}, nil
			}
		}),
	}

	onlineURL := "https://github.com/demo/emerald/tree/0123456789abcdef0123456789abcdef01234567"
	savedURL, err := svc.SetActiveProbeThemeURL(ctx, onlineURL, "Emerald")
	if err != nil {
		t.Fatalf("set online CFSM theme_url: %v", err)
	}
	if savedURL != onlineURL {
		t.Fatalf("expected %q, got %q", onlineURL, savedURL)
	}
	recCustom := httptest.NewRecorder()
	if !svc.handleDynamicProbeTheme(recCustom, httptest.NewRequest(http.MethodGet, "/", nil)) {
		t.Fatalf("expected online CFSM theme / to be served")
	}
	if !strings.Contains(recCustom.Body.String(), "EMERALD_ONLINE_OK") || !strings.Contains(recCustom.Body.String(), `src="/assets/em.js"`) {
		t.Fatalf("expected proxied online CFSM HTML, got %q", recCustom.Body.String())
	}
	recAsset := httptest.NewRecorder()
	if !svc.handleDynamicProbeTheme(recAsset, httptest.NewRequest(http.MethodGet, "/assets/em.js", nil)) {
		t.Fatalf("expected online CFSM /assets/em.js to be proxied")
	}
	if !strings.Contains(recAsset.Body.String(), "emerald-online") || !strings.Contains(recAsset.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("unexpected online asset response: cc=%q body=%q", recAsset.Header().Get("Cache-Control"), recAsset.Body.String())
	}

	// Verify BuildSanitizedProbeSnapshots exports both theme_url and sub_path into probe:meta
	if _, err := svc.db.ExecContext(ctx, `
		INSERT INTO cf_edge_config(id, sub_mode, sub_base_url, sub_path, probe_push_interval_min, updated_at)
		VALUES(1, 'cf_kv', 'https://edge.example.com', 'custom-sub-prefix', 3, '2026-01-01T00:00:00Z')
		ON CONFLICT(id) DO UPDATE SET sub_path = excluded.sub_path
	`); err != nil {
		t.Fatal(err)
	}
	_, _, metaSnap, err := svc.BuildSanitizedProbeSnapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if metaSnap.ThemeURL != onlineURL || metaSnap.SubPath != "custom-sub-prefix" {
		t.Fatalf("expected probe:meta theme_url=%q sub_path=custom-sub-prefix, got theme_url=%q sub_path=%q", onlineURL, metaSnap.ThemeURL, metaSnap.SubPath)
	}

	// Resetting to "" restores built-in LuminaPlus
	if _, err := svc.SetActiveProbeThemeURL(ctx, "", ""); err != nil {
		t.Fatal(err)
	}
	if got := svc.GetActiveProbeTheme(ctx); got != builtinCFSMThemeID || svc.GetActiveProbeThemeURL(ctx) != "" {
		t.Fatalf("expected built-in fallback after clear, got theme=%q url=%q", got, svc.GetActiveProbeThemeURL(ctx))
	}
}
