package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestListProtectionGroupsNoDeadlockUnderSingleConn(t *testing.T) {
	env := setupOpsTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Explicitly enforce SQLite single-connection pool as in production db.Open.
	env.store.DB.SetMaxOpenConns(1)

	s1, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Prot-Node-1"})
	if err != nil {
		t.Fatalf("create s1: %v", err)
	}
	s2, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Prot-Node-2"})
	if err != nil {
		t.Fatalf("create s2: %v", err)
	}

	g1, err := env.svc.CreateProtectionGroup(ctx, "Group-Alpha")
	if err != nil {
		t.Fatalf("create g1: %v", err)
	}
	g2, err := env.svc.CreateProtectionGroup(ctx, "Group-Beta")
	if err != nil {
		t.Fatalf("create g2: %v", err)
	}

	if _, err := env.svc.UpdateProtectionConfig(ctx, s1.Server.UUID, ProtectionNodeConfig{
		Enabled:        true,
		RuntimeEnabled: true,
		Policies:       []ProtectionPolicy{{ID: "p1", Mode: "enforce", Protocol: "tcp", Port: 443, GroupID: g1.ID}},
	}); err != nil {
		t.Fatalf("attach s1 to g1: %v", err)
	}
	if _, err := env.svc.UpdateProtectionConfig(ctx, s2.Server.UUID, ProtectionNodeConfig{
		Enabled:        true,
		RuntimeEnabled: true,
		Policies:       []ProtectionPolicy{{ID: "p2", Mode: "enforce", Protocol: "tcp", Port: 443, GroupID: g2.ID}},
	}); err != nil {
		t.Fatalf("attach s2 to g2: %v", err)
	}

	groups, err := env.svc.ListProtectionGroups(ctx)
	if err != nil {
		t.Fatalf("ListProtectionGroups failed (possible deadlock): %v", err)
	}
	if len(groups) != 2 {
		t.Fatalf("expected 2 protection groups, got %d", len(groups))
	}
	if len(groups[0].Members) != 1 || groups[0].Members[0] != s1.Server.UUID {
		t.Fatalf("unexpected g1 members: %+v", groups[0].Members)
	}
	if len(groups[1].Members) != 1 || groups[1].Members[0] != s2.Server.UUID {
		t.Fatalf("unexpected g2 members: %+v", groups[1].Members)
	}
}

func TestCFBridgeJSONSchemaAlignmentWithCFPages(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	// Set custom site_title in system_settings.
	_, _ = env.store.DB.Exec(`INSERT OR REPLACE INTO system_settings(key, value, updated_at) VALUES('site_title', 'My Edge Probe', ?)`, db.FormatUTC(*env.now))

	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name:              "Tokyo-Edge",
		Region:            "JP",
		TrafficLimitBytes: 100 << 30,
		BandwidthText:     "1Gbps",
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	latTarget, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind: "latency", Name: "北京电信", Target: "202.97.1.1", Mode: "icmp",
	})
	if err != nil {
		t.Fatalf("create latency target: %v", err)
	}
	rrTarget, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind: "return_route", Name: "上海电信回程", Target: "202.97.2.2", Mode: "traceroute", ISP: "telecom", ExpectedRoute: "CN2 GIA",
	})
	if err != nil {
		t.Fatalf("create rr target: %v", err)
	}

	// Ingest two metrics frames across two hours so rollup & aggregate history are populated.
	for i := 0; i < 2; i++ {
		ts := env.now.Add(time.Duration(i) * time.Hour)
		*env.now = ts
		f, _ := wsproto.NewFrame(wsproto.TypeMetricsSystem, "", 1, wsproto.SystemMetricsPayload{
			OS:           "linux",
			Arch:         "amd64",
			CPUCores:     4,
			CPUUsage:     42.5,
			MemUsed:      1 << 30,
			MemTotal:     4 << 30,
			SwapUsed:     128 << 20,
			SwapTotal:    1 << 30,
			DiskUsed:     20 << 30,
			DiskTotal:    80 << 30,
			Load1:        0.75,
			NetInRate:    5000,
			NetOutRate:   9000,
			NetInTotal:   100_000 + uint64(i*50_000),
			NetOutTotal:  200_000 + uint64(i*80_000),
			IntervalMode: wsproto.IntervalModeFast,
		})
		if _, err := env.svc.HandleMetricsSystem(ctx, srv.Server.UUID, f); err != nil {
			t.Fatalf("ingest metrics %d: %v", i, err)
		}
	}

	// Record ping samples & return route state.
	env.svc.RecordPingResult(ctx, srv.Server.UUID, latTarget.ID, wsproto.NetPingResponse{OK: true, AvgRTTMs: 38.5, LossPct: 0}, *env.now)
	_, _, err = env.svc.ProcessReturnRouteCheck(ctx, srv.Server.UUID, rrTarget.ID, "CN2 GIA", "CN2 GIA", 2, 3, *env.now)
	if err != nil {
		t.Fatalf("process return route: %v", err)
	}

	pubTokEnc, _ := env.keys.Encrypt(crypto.PurposeCFToken, []byte("pub-tok"), []byte(cfPublicKVTokenAAD))
	_, _ = env.store.DB.Exec(`
		INSERT INTO cf_edge_config(id, public_kv_account_id, public_kv_namespace_id, public_kv_token_enc, probe_push_interval_min, updated_at)
		VALUES (1, 'acct1', 'pubns', ?, 3, ?)
	`, pubTokEnc, db.FormatUTC(*env.now))

	pushed, err := env.svc.SyncPublicProbeToKV(ctx, false)
	if err != nil || len(pushed) != 3 {
		t.Fatalf("SyncPublicProbeToKV failed: pushed=%v err=%v", pushed, err)
	}

	// 1. Validate probe:live exact cf-pages fields.
	liveRaw, ok, _ := env.kv.Get(ctx, "acct1", "pubns", "", KVKeyProbeLive)
	if !ok {
		t.Fatalf("probe:live missing")
	}
	var liveDoc struct {
		UpdatedAt string           `json:"updated_at"`
		Nodes     []map[string]any `json:"nodes"`
	}
	if err := json.Unmarshal(liveRaw, &liveDoc); err != nil || len(liveDoc.Nodes) != 1 {
		t.Fatalf("unmarshal probe:live: %v raw=%s", err, string(liveRaw))
	}
	n := liveDoc.Nodes[0]
	for _, key := range []string{
		"cpu_pct", "mem_pct", "swap_pct", "disk_pct", "load_1",
		"net_up_bps", "net_down_bps", "total_up_bytes", "total_down_bytes",
		"month_used_bytes", "month_limit_bytes", "os", "arch",
		"latency_targets", "return_routes",
	} {
		if _, exists := n[key]; !exists {
			t.Fatalf("probe:live node missing cf-pages required key %q: %s", key, string(liveRaw))
		}
	}
	if n["os"] != "linux" || n["arch"] != "amd64" || n["net_up_bps"].(float64) != 9000 || n["net_down_bps"].(float64) != 5000 {
		t.Fatalf("unexpected probe:live values: %+v", n)
	}
	lts := n["latency_targets"].([]any)
	if len(lts) != 1 {
		t.Fatalf("expected 1 latency_target, got %+v", lts)
	}
	lt0 := lts[0].(map[string]any)
	for _, k := range []string{"id", "name", "rtt_ms", "loss_pct", "bars_1h"} {
		if _, exists := lt0[k]; !exists {
			t.Fatalf("latency_target missing key %q: %+v", k, lt0)
		}
	}
	rrs := n["return_routes"].([]any)
	if len(rrs) != 1 {
		t.Fatalf("expected 1 return_route, got %+v", rrs)
	}
	rr0 := rrs[0].(map[string]any)
	if rr0["isp"] != "telecom" || rr0["route"] != "CN2 GIA" || rr0["ok"] != true {
		t.Fatalf("unexpected return_route item: %+v", rr0)
	}

	// 2. Validate probe:meta exact cf-pages fields.
	metaRaw, ok, _ := env.kv.Get(ctx, "acct1", "pubns", "", KVKeyProbeMeta)
	if !ok {
		t.Fatalf("probe:meta missing")
	}
	var metaDoc struct {
		SiteTitle string           `json:"site_title"`
		UpdatedAt string           `json:"updated_at"`
		Nodes     []map[string]any `json:"nodes"`
	}
	if err := json.Unmarshal(metaRaw, &metaDoc); err != nil || metaDoc.SiteTitle != "My Edge Probe" || len(metaDoc.Nodes) != 1 {
		t.Fatalf("unexpected probe:meta: %v raw=%s", err, string(metaRaw))
	}
	if _, ok := metaDoc.Nodes[0]["mem_total_bytes"]; !ok {
		t.Fatalf("probe:meta missing mem_total_bytes: %s", string(metaRaw))
	}
	if _, ok := metaDoc.Nodes[0]["disk_total_bytes"]; !ok {
		t.Fatalf("probe:meta missing disk_total_bytes: %s", string(metaRaw))
	}

	// 3. Validate probe:history exact cf-pages fields.
	histRaw, ok, _ := env.kv.Get(ctx, "acct1", "pubns", "", KVKeyProbeHistory)
	if !ok {
		t.Fatalf("probe:history missing")
	}
	var histDoc struct {
		UpdatedAt string `json:"updated_at"`
		Aggregate []struct {
			TS      string `json:"ts"`
			UpBPS   uint64 `json:"up_bps"`
			DownBPS uint64 `json:"down_bps"`
		} `json:"aggregate"`
		ByNode map[string]struct {
			Load []map[string]any `json:"load"`
			Ping []map[string]any `json:"ping"`
		} `json:"by_node"`
	}
	if err := json.Unmarshal(histRaw, &histDoc); err != nil {
		t.Fatalf("unmarshal probe:history: %v raw=%s", err, string(histRaw))
	}
	if len(histDoc.Aggregate) < 2 || histDoc.Aggregate[0].UpBPS != 9000 || histDoc.Aggregate[0].DownBPS != 5000 {
		t.Fatalf("unexpected probe:history aggregate: %+v", histDoc.Aggregate)
	}
	nodeHist, exists := histDoc.ByNode[srv.Server.UUID]
	if !exists || len(nodeHist.Load) < 2 || len(nodeHist.Ping) != 1 {
		t.Fatalf("unexpected probe:history by_node: %+v raw=%s", nodeHist, string(histRaw))
	}
}

func TestEWMALatencyAlertsAndTrafficReportAndInstallScripts(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "EWMA-Node", IPv4: "203.0.113.10"})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}

	// Configure a small EWMA machine so warmup & spike trigger cleanly in tests.
	targetID := "t-ewma"
	key := srv.Server.UUID + ":" + targetID
	env.svc.mu.Lock()
	env.svc.ewmaMachines[key] = NewEWMAStateMachine(EWMAConfig{
		WindowSec:          300,
		MinSamples:         3,
		CooldownSec:        1800,
		DeviationRatio:     0.25,
		BaselineMinSamples: 3,
		MinCoverageRatio:   0.80,
	})
	env.svc.mu.Unlock()

	t0 := *env.now
	// 3 warmup samples at 40ms -> state transitions warming -> ready (baseline = 40ms).
	for i := 0; i < 3; i++ {
		env.svc.RecordPingResult(ctx, srv.Server.UUID, targetID, wsproto.NetPingResponse{OK: true, AvgRTTMs: 40.0}, t0.Add(time.Duration(i)*time.Second))
	}
	// Clear warmup window by advancing 310s, then inject 3 high-latency samples at 120ms (+200% > +25%).
	tSpike := t0.Add(310 * time.Second)
	for i := 0; i < 3; i++ {
		env.svc.RecordPingResult(ctx, srv.Server.UUID, targetID, wsproto.NetPingResponse{OK: true, AvgRTTMs: 120.0}, tSpike.Add(time.Duration(i)*time.Second))
	}

	events, err := env.svc.ListAlertEvents(ctx, "latency", 20)
	if err != nil {
		t.Fatalf("list alert events: %v", err)
	}
	foundEWMA := false
	for _, ev := range events {
		if strings.Contains(ev.Title, "延迟异常升高") {
			foundEWMA = true
		}
	}
	if !foundEWMA {
		t.Fatalf("expected EWMA alert_high event written to alert_events, got %+v", events)
	}
	if len(env.notifier.events) == 0 {
		t.Fatalf("expected EWMA alert dispatched to notifier")
	}

	// Test FirewallNodePolicy.ProtectionEnabled read/write.
	protOn := true
	pol, err := env.svc.UpdateFirewallPolicy(ctx, srv.Server.UUID, UpdateFirewallPolicyRequest{
		ProtectionEnabled: &protOn,
		SkipSnapshotCheck: true,
	})
	if err != nil || !pol.ProtectionEnabled {
		t.Fatalf("expected protection_enabled=true, got %+v err=%v", pol, err)
	}
	gotPol, err := env.svc.GetFirewallPolicy(ctx, srv.Server.UUID)
	if err != nil || !gotPol.ProtectionEnabled {
		t.Fatalf("GetFirewallPolicy expected protection_enabled=true, got %+v err=%v", gotPol, err)
	}
	protCfg, err := env.svc.GetProtectionConfig(ctx, srv.Server.UUID)
	if err != nil || !protCfg.Enabled {
		t.Fatalf("expected protection_node_configs.enabled=true, got %+v err=%v", protCfg, err)
	}

	// Test UpdateServer side-effects: IP change fires onIPChanged; traffic_reset_day syncs deployment profile.
	var ipHookCalls int32
	env.svc.SetOnPublicIPChanged(func(_ context.Context, nodeUUID string) {
		if nodeUUID == srv.Server.UUID {
			atomic.AddInt32(&ipHookCalls, 1)
		}
	})
	newIP := "203.0.113.20"
	newDay := 15
	newTime := "02:30:00"
	if _, err := env.svc.UpdateServer(ctx, srv.Server.UUID, UpdateServerRequest{
		IPv4:             &newIP,
		TrafficResetDay:  &newDay,
		TrafficResetTime: &newTime,
	}); err != nil {
		t.Fatalf("UpdateServer failed: %v", err)
	}
	if atomic.LoadInt32(&ipHookCalls) != 1 {
		t.Fatalf("expected onIPChanged called once on IPv4 change, got %d", ipHookCalls)
	}
	prof, err := env.svc.GetDeploymentProfile(ctx, srv.Server.UUID)
	if err != nil || prof.Config.TrafficResetDay != 15 || prof.Config.TrafficResetTime != "02:30:00" {
		t.Fatalf("expected deployment profile synced with traffic reset schedule, got %+v err=%v", prof, err)
	}

	// Test public install script routes & manual traffic-report/send route.
	cfg := config.Config{
		RPID:           "localhost",
		RPDisplayName:  "Lite-Plus Next",
		RPOrigins:      []string{"http://localhost:5173"},
		SessionTTL:     24 * time.Hour,
		SessionIdleTTL: 4 * time.Hour,
		StepUpTTL:      10 * time.Minute,
	}
	tgSvc := notify.NewService(env.store.DB, env.keys)
	httpSrv := api.NewServer(cfg, env.auth, env.audit, env.hub, tgSvc.RegisterRoutes, env.svc.RegisterRoutes)
	ts := httptest.NewServer(httpSrv.Handler())
	defer ts.Close()

	for _, tc := range []struct {
		path    string
		contain string
		forbid  string
	}{
		{"/install-agent.sh", "CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE", "tcp_fastopen"},
		{"/install-agent-macos.sh", "LaunchDaemons", ""},
		{"/install-agent.ps1", "function Install-LiteAgent", ""},
	} {
		resp, err := ts.Client().Get(ts.URL + tc.path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: resp=%v err=%v", tc.path, resp, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		body := string(raw)
		if !strings.Contains(body, tc.contain) {
			t.Fatalf("GET %s missing %q", tc.path, tc.contain)
		}
		if tc.forbid != "" && strings.Contains(body, tc.forbid) {
			t.Fatalf("GET %s must NOT contain %q", tc.path, tc.forbid)
		}
	}

	// Setup admin session and call POST /api/v1/monitor/traffic-report/send.
	setupBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "StrongPass2026"})
	resp, err := ts.Client().Post(ts.URL+"/api/v1/install/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup failed: %v", err)
	}
	cookie := resp.Cookies()[0]
	_ = resp.Body.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/monitor/traffic-report/send", bytes.NewBufferString(`{"period":"today"}`))
	req.AddCookie(cookie)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/monitor/traffic-report/send failed: resp=%v err=%v", resp, err)
	}
	var trResp map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&trResp)
	_ = resp.Body.Close()
	if trResp["sent"] != true || !strings.Contains(trResp["report"].(string), "EWMA-Node") {
		t.Fatalf("unexpected traffic report response: %+v", trResp)
	}
}

func TestInstallCommandsAndScriptsEnforceWSSOnly(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "WSS-Only-Node", IPv4: "203.0.113.10"})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}

	// Even when CustomPanelURL is configured with plain http://, GenerateInstallCommands MUST upgrade to https:// & wss://!
	prof, err := env.svc.GetDeploymentProfile(ctx, srv.Server.UUID)
	if err != nil {
		t.Fatalf("get deployment profile: %v", err)
	}
	prof.Config.CustomPanelURL = "http://203.0.113.10:37888"
	prof.Config.IgnoreCert = true
	if _, err := env.svc.UpdateDeploymentProfile(ctx, srv.Server.UUID, prof.Config); err != nil {
		t.Fatalf("update deployment profile: %v", err)
	}

	cmds, err := env.svc.GenerateInstallCommands(ctx, srv.Server.UUID, "testTok123456789012345")
	if err != nil {
		t.Fatalf("GenerateInstallCommands: %v", err)
	}
	for plat, cmd := range cmds.Commands {
		if strings.Contains(cmd, "http://") {
			t.Fatalf("platform %s emitted insecure http:// URL: %s", plat, cmd)
		}
		if strings.Contains(cmd, "ws://") {
			t.Fatalf("platform %s emitted insecure ws:// URL: %s", plat, cmd)
		}
		if !strings.Contains(cmd, "wss://203.0.113.10:37888/api/agent/ws") {
			t.Fatalf("platform %s missing enforced wss:// endpoint: %s", plat, cmd)
		}
	}

	// Verify all 3 rendered public install scripts NEVER emit insecure ws://.
	for name, body := range map[string]string{
		"linux":   renderPublicLinuxInstallScript(),
		"macos":   renderPublicMacOSInstallScript(),
		"windows": renderPublicWindowsInstallScript(),
	} {
		if strings.Contains(body, "ws://") {
			t.Fatalf("%s install script must never emit insecure ws://", name)
		}
		if !strings.Contains(body, "wss://") {
			t.Fatalf("%s install script must enforce wss://", name)
		}
	}
}
