package ops

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func buildTestKomariZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestKomariThemeLifecycleAndRPC2(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	svc := env.svc
	tmpData := t.TempDir()
	tmpWeb := t.TempDir()
	svc.dataDir = tmpData
	svc.staticWebDir = tmpWeb

	// Create a fake panel static asset to verify Komari theme never shadows panel bundles.
	if err := os.MkdirAll(filepath.Join(tmpWeb, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpWeb, "assets", "panel-only.js"), []byte("panel"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Zip-Slip archive must be rejected.
	badZip := buildTestKomariZip(t, map[string]string{
		"komari-theme.json": `{"name":"Bad","short":"badtheme"}`,
		"dist/index.html":   `<html></html>`,
		"../escape.txt":     `pwn`,
	})
	if _, err := svc.InstallKomariThemeFromZip(ctx, badZip); err == nil {
		t.Fatalf("expected zip-slip archive to be rejected")
	}

	// 2. Valid Komari theme (matching JettHayes/komari-aperture structure).
	manifestJSON := `{
		"name": {"zh-CN": "镜界 · Aperture", "en": "Aperture"},
		"short": "aperture",
		"description": "Liquid Glass Komari Theme",
		"version": "2.1.0",
		"author": "Jett Hayes",
		"url": "https://github.com/JettHayes/komari-aperture",
		"preview": "preview.png",
		"configuration": {
			"type": "managed",
			"data": [
				{"key": "appearance", "type": "select", "options": "system,dark,light", "default": "dark"},
				{"key": "showVisitorBubble", "type": "switch", "default": false}
			]
		}
	}`
	goodZip := buildTestKomariZip(t, map[string]string{
		"komari-theme.json":                  manifestJSON,
		"preview.png":                        "PNGDATA",
		"dist/index.html":                    "<!doctype html><html><body>APERTURE_THEME_OK</body></html>",
		"dist/_next/static/chunks/main.css":  "body{color:blue}",
		"dist/assets/aperture-backdrop.jpg":  "JPGDATA",
		"dist/assets/panel-only.js":          "should-not-shadow",
	})

	installed, err := svc.InstallKomariThemeFromZip(ctx, goodZip)
	if err != nil {
		t.Fatalf("install komari theme: %v", err)
	}
	if installed.Short != "aperture" || installed.Name != "镜界 · Aperture" {
		t.Fatalf("unexpected installed theme: %+v", installed)
	}
	if installed.Settings["appearance"] != "dark" {
		t.Fatalf("expected default setting appearance=dark, got %v", installed.Settings["appearance"])
	}

	// 3. Activate theme and update settings.
	if err := svc.SetActiveProbeTheme(ctx, "aperture"); err != nil {
		t.Fatalf("activate theme: %v", err)
	}
	saved, err := svc.SaveProbeThemeSettings(ctx, "aperture", map[string]any{
		"appearance":        "light",
		"showVisitorBubble": true,
	})
	if err != nil {
		t.Fatalf("save settings: %v", err)
	}
	if saved["appearance"] != "light" || saved["showVisitorBubble"] != true {
		t.Fatalf("unexpected saved settings: %+v", saved)
	}

	// 4. Create one visible node and one hidden node, push telemetry.
	pubRes, err := svc.CreateServer(ctx, CreateServerRequest{Name: "tokyo-1", Region: "JP", Hidden: false})
	if err != nil {
		t.Fatalf("create visible server: %v", err)
	}
	pubSrv := pubRes.Server
	if _, err := svc.CreateServer(ctx, CreateServerRequest{Name: "secret-node", Region: "US", Hidden: true}); err != nil {
		t.Fatalf("create hidden server: %v", err)
	}
	svc.mu.Lock()
	svc.telemetry[pubSrv.UUID] = &nodeTelemetry{
		latest: &MetricSample{
			Timestamp: time.Now().UTC(),
			Metrics: wsproto.SystemMetricsPayload{
				CPUUsage:  37.5,
				CPUCores:  4,
				CPUModel:  "AMD EPYC",
				OS:        "Ubuntu 24.04",
				Arch:      "amd64",
				MemUsed:   2 << 30,
				MemTotal:  8 << 30,
				DiskUsed:  10 << 30,
				DiskTotal: 80 << 30,
				Load1:     0.42,
				NetInRate: 12000,
				NetOutRate: 34000,
				UptimeSec: 86400,
			},
		},
	}
	svc.mu.Unlock()

	// 5. Verify /api/public returns Komari format with theme & theme_settings.
	recPub := httptest.NewRecorder()
	svc.handleKomariPublic(recPub, httptest.NewRequest(http.MethodGet, "/api/public", nil))
	if recPub.Code != http.StatusOK {
		t.Fatalf("/api/public status=%d", recPub.Code)
	}
	var pubPayload struct {
		Status string         `json:"status"`
		Data   map[string]any `json:"data"`
	}
	if err := json.Unmarshal(recPub.Body.Bytes(), &pubPayload); err != nil {
		t.Fatalf("decode /api/public: %v", err)
	}
	if pubPayload.Data["theme"] != "aperture" {
		t.Fatalf("expected theme=aperture, got %v", pubPayload.Data["theme"])
	}

	// 6. Verify /api/rpc2 common:getNodes excludes hidden server and maps Komari fields.
	rpcReq := `{"jsonrpc":"2.0","id":1,"method":"common:getNodes"}`
	recRPC := httptest.NewRecorder()
	svc.handleKomariRPC2(recRPC, httptest.NewRequest(http.MethodPost, "/api/rpc2", strings.NewReader(rpcReq)))
	if recRPC.Code != http.StatusOK {
		t.Fatalf("/api/rpc2 status=%d", recRPC.Code)
	}
	var rpcResp struct {
		Result map[string]map[string]any `json:"result"`
	}
	if err := json.Unmarshal(recRPC.Body.Bytes(), &rpcResp); err != nil {
		t.Fatalf("decode rpc2: %v", err)
	}
	if len(rpcResp.Result) != 1 || rpcResp.Result[pubSrv.UUID] == nil {
		t.Fatalf("expected only 1 visible node in common:getNodes, got %+v", rpcResp.Result)
	}
	if rpcResp.Result[pubSrv.UUID]["cpu_name"] != "AMD EPYC" {
		t.Fatalf("expected cpu_name=AMD EPYC, got %v", rpcResp.Result[pubSrv.UUID]["cpu_name"])
	}

	// 6b. Verify Komari 1.5+ / ink RPC2 methods (public:*, common:getNodeRecentStatus, public:queryMetrics).
	batchReq := `[
		{"jsonrpc":"2.0","id":1,"method":"public:getPublicSettings"},
		{"jsonrpc":"2.0","id":2,"method":"public:getNodesInformation"},
		{"jsonrpc":"2.0","id":3,"method":"public:listMetricDefinitions"},
		{"jsonrpc":"2.0","id":4,"method":"public:getRecordsByUUID","params":{"uuid":"` + pubSrv.UUID + `","hours":"24"}},
		{"jsonrpc":"2.0","id":5,"method":"public:getPingRecords","params":{"uuid":"` + pubSrv.UUID + `","hours":"24"}},
		{"jsonrpc":"2.0","id":6,"method":"public:getPingMetricStats","params":{"entity_id":"` + pubSrv.UUID + `","hours":1}},
		{"jsonrpc":"2.0","id":7,"method":"common:getNodeRecentStatus","params":{"uuid":"` + pubSrv.UUID + `","limit":150}},
		{"jsonrpc":"2.0","id":8,"method":"common:getBackendVersion"},
		{"jsonrpc":"2.0","id":9,"method":"public:getMe"},
		{"jsonrpc":"2.0","id":10,"method":"public:getPublicPingTasks"},
		{"jsonrpc":"2.0","id":11,"method":"public:queryMetrics","params":{"entity_id":"` + pubSrv.UUID + `","metric_keys":["cpu.usage","load.average","ping.latency_ms"],"hours":1}},
		{"jsonrpc":"2.0","id":12,"method":"public:recordVisitorEvent","params":{"path":"/"}}
	]`
	recBatch := httptest.NewRecorder()
	svc.handleKomariRPC2(recBatch, httptest.NewRequest(http.MethodPost, "/api/rpc2", strings.NewReader(batchReq)))
	if recBatch.Code != http.StatusOK {
		t.Fatalf("public:* batch rpc2 status=%d body=%s", recBatch.Code, recBatch.Body.String())
	}
	var batchOut []struct {
		ID     int             `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  any             `json:"error"`
	}
	if err := json.Unmarshal(recBatch.Body.Bytes(), &batchOut); err != nil {
		t.Fatalf("decode batch rpc2: %v", err)
	}
	if len(batchOut) != 12 {
		t.Fatalf("expected 12 batch responses, got %d", len(batchOut))
	}
	for _, item := range batchOut {
		if item.Error != nil {
			t.Fatalf("rpc id=%d returned error: %+v", item.ID, item.Error)
		}
	}
	var nodesSlice []map[string]any
	if err := json.Unmarshal(batchOut[1].Result, &nodesSlice); err != nil || len(nodesSlice) != 1 {
		t.Fatalf("expected 1 node array from public:getNodesInformation, got %s", string(batchOut[1].Result))
	}
	var defs []map[string]any
	if err := json.Unmarshal(batchOut[2].Result, &defs); err != nil || len(defs) < 6 {
		t.Fatalf("expected >=6 metric defs from public:listMetricDefinitions, got %s", string(batchOut[2].Result))
	}

	// 7. Verify dynamic serving of /probe, /_next/static/*, non-conflicting /assets/*, and panel non-shadowing.
	recProbe := httptest.NewRecorder()
	if !svc.handleDynamicProbeTheme(recProbe, httptest.NewRequest(http.MethodGet, "/probe", nil)) {
		t.Fatalf("expected /probe to be handled")
	}
	if !strings.Contains(recProbe.Body.String(), "APERTURE_THEME_OK") {
		t.Fatalf("expected aperture index.html, got %q", recProbe.Body.String())
	}

	recNext := httptest.NewRecorder()
	if !svc.handleDynamicProbeTheme(recNext, httptest.NewRequest(http.MethodGet, "/_next/static/chunks/main.css", nil)) {
		t.Fatalf("expected /_next asset to be served")
	}
	if recNext.Body.String() != "body{color:blue}" {
		t.Fatalf("unexpected /_next asset content: %q", recNext.Body.String())
	}

	recThemeAsset := httptest.NewRecorder()
	if !svc.handleDynamicProbeTheme(recThemeAsset, httptest.NewRequest(http.MethodGet, "/assets/aperture-backdrop.jpg", nil)) {
		t.Fatalf("expected theme-only /assets/* to be served")
	}

	recPanelAsset := httptest.NewRecorder()
	if svc.handleDynamicProbeTheme(recPanelAsset, httptest.NewRequest(http.MethodGet, "/assets/panel-only.js", nil)) {
		t.Fatalf("theme dynamic handler must NOT shadow existing panel static files")
	}

	recLogo := httptest.NewRecorder()
	if !svc.handleDynamicProbeTheme(recLogo, httptest.NewRequest(http.MethodGet, "/assets/logo/linux.svg", nil)) {
		t.Fatalf("expected built-in /assets/logo/linux.svg fallback")
	}
	if !strings.Contains(recLogo.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("expected SVG content-type for logo, got %q", recLogo.Header().Get("Content-Type"))
	}

	recFlag := httptest.NewRecorder()
	if !svc.handleDynamicProbeTheme(recFlag, httptest.NewRequest(http.MethodGet, "/images/flags/US.svg", nil)) {
		t.Fatalf("expected built-in /images/flags/US.svg fallback")
	}
	if !strings.Contains(recFlag.Body.String(), "<svg") {
		t.Fatalf("expected SVG payload for US flag, got %q", recFlag.Body.String())
	}

	// 8. Delete theme resets active back to default.
	if err := svc.DeleteProbeTheme(ctx, "aperture"); err != nil {
		t.Fatalf("delete theme: %v", err)
	}
	if got := svc.GetActiveProbeTheme(ctx); got != "default" {
		t.Fatalf("expected active theme reset to default, got %q", got)
	}
}
