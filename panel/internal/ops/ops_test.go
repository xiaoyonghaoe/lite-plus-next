package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/billing"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type spyNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (s *spyNotifier) ChannelName() string { return "spy" }
func (s *spyNotifier) Send(_ context.Context, ev notify.Event) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return nil
}
func (s *spyNotifier) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

type memKV struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newMemKV() *memKV {
	return &memKV{data: make(map[string][]byte)}
}

func (m *memKV) k(acct, ns, key string) string { return acct + "/" + ns + "/" + key }
func (m *memKV) Get(_ context.Context, acct, ns, _, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[m.k(acct, ns, key)]
	return v, ok, nil
}
func (m *memKV) Put(_ context.Context, acct, ns, _, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := append([]byte(nil), value...)
	m.data[m.k(acct, ns, key)] = cp
	return nil
}
func (m *memKV) Delete(_ context.Context, acct, ns, _, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, m.k(acct, ns, key))
	return nil
}

type opsTestEnv struct {
	store    *db.Store
	keys     *crypto.KeyRing
	audit    *audit.Service
	auth     *auth.Service
	hub      *ws.Hub
	notifier *spyNotifier
	billing  *billing.Service
	kv       *memKV
	svc      *Service
	now      *time.Time
}

func setupOpsTest(t *testing.T) *opsTestEnv {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ops.db")
	store, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x55}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	now := time.Date(2026, 6, 15, 6, 0, 0, 0, time.UTC) // 14:00 CST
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
	spy := &spyNotifier{}
	billSvc := billing.NewService(store.DB, spy, billing.WithClock(func() time.Time { return now }))
	kv := newMemKV()
	svc := NewService(store.DB, kr, hub, auditSvc, spy, billSvc,
		WithClock(func() time.Time { return now }),
		WithKVClient(kv),
		WithPanelURL("https://panel.test"),
		WithDBPath(dbPath),
	)
	svc.RegisterWSHandlers(hub)

	return &opsTestEnv{
		store:    store,
		keys:     kr,
		audit:    auditSvc,
		auth:     authSvc,
		hub:      hub,
		notifier: spy,
		billing:  billSvc,
		kv:       kv,
		svc:      svc,
		now:      &now,
	}
}

func TestServersCRUDAutoMountRotationAndCascadeDelete(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	// Create a default_on monitor target + apply_to_new load alert rule BEFORE creating server.
	mt, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind:       "latency",
		Name:       "北京电信",
		Target:     "bj-ct-v4.ip.zstaticcdn.com:80",
		DefaultOn:  true,
		ApplyToNew: true,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	rule, err := env.svc.CreateAlertRule(ctx, UpsertAlertRuleRequest{
		Kind:    "load",
		Name:    "High CPU",
		Enabled: true,
		Config:  map[string]any{"metric": "cpu", "threshold": 85, "apply_to_new": true, "node_uuids": []string{}},
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}

	// Create server 1 (US) and server 2 (JP), then server 3 (US with auto_order_by_region=true).
	autoOrder := true
	res1, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name:          "US-LAX-1",
		Region:        "US",
		BandwidthText: "100Mbps",
		Tags:          "prod; us ;prod",
	})
	if err != nil {
		t.Fatalf("create srv1: %v", err)
	}
	if len(res1.AgentToken) != 22 {
		t.Fatalf("expected 22-char base62 token, got len=%d (%q)", len(res1.AgentToken), res1.AgentToken)
	}
	if res1.Server.SSHWhitelistEnabled {
		t.Fatalf("hard red line violated: ssh_whitelist_enabled must default to false")
	}
	if res1.Server.SSHPort != 22 || res1.Server.BandwidthText != "100 Mbps" || res1.Server.Tags != "prod;us" {
		t.Fatalf("unexpected defaults/normalization: %+v", res1.Server)
	}

	// Verify auto-mount onto monitor_bindings & alert_rules!
	bySrv, err := env.svc.GetBindingsByServer(ctx, "latency")
	if err != nil || len(bySrv) != 1 || len(bySrv[0].Bindings) != 1 || bySrv[0].Bindings[0].TargetID != mt.ID {
		t.Fatalf("expected auto-mounted monitor target, got %+v err=%v", bySrv, err)
	}
	rules, _ := env.svc.ListAlertRules(ctx, "load")
	if !containsString(extractStringSlice(rules[0].Config["node_uuids"]), res1.Server.UUID) {
		t.Fatalf("expected server auto-mounted onto alert rule %s", rule.ID)
	}

	// Region auto-insert ordering: JP gets weight 2, then US-2 inserts right after US-1 (weight 2) shifting JP to weight 3.
	res2, _ := env.svc.CreateServer(ctx, CreateServerRequest{Name: "JP-TYO-1", Region: "JP"})
	res3, _ := env.svc.CreateServer(ctx, CreateServerRequest{Name: "US-LAX-2", Region: "US", AutoOrderByRegion: &autoOrder})
	list, _ := env.svc.ListServers(ctx, "", "", "")
	if len(list) != 3 || list[0].UUID != res1.Server.UUID || list[1].UUID != res3.Server.UUID || list[2].UUID != res2.Server.UUID {
		t.Fatalf("region auto-insert ordering failed: got order [%s, %s, %s]", list[0].Name, list[1].Name, list[2].Name)
	}

	// Align fake clock with real wall clock for live ws.Hub.authenticateAgent grace comparison.
	*env.now = time.Now().UTC()
	// 24h Token Rotation: first rotation succeeds; second during active grace fails with CONFLICT.
	rot, err := env.svc.RotateServerToken(ctx, res1.Server.UUID)
	if err != nil || len(rot.AgentToken) != 22 || rot.AgentToken == res1.AgentToken {
		t.Fatalf("rotate token failed: %+v err=%v", rot, err)
	}
	if _, err := env.svc.RotateServerToken(ctx, res1.Server.UUID); err == nil {
		t.Fatalf("expected second rotation during 24h grace to fail")
	}

	// Verify WSS Hub accepts old token during grace AND clears previous_token_hash on first auth with new token!
	wsSrv := httptest.NewServer(env.hub)
	defer wsSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")

	cOld, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + res1.AgentToken}},
	})
	if err != nil {
		t.Fatalf("old token should succeed during 24h grace: %v", err)
	}
	_ = cOld.Close(websocket.StatusNormalClosure, "bye")

	cNew, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + rot.AgentToken}},
	})
	if err != nil {
		t.Fatalf("new token should succeed: %v", err)
	}
	_ = cNew.Close(websocket.StatusNormalClosure, "bye")

	// Previous grace token MUST be cleared immediately once new token authenticated.
	var prevHash string
	_ = env.store.DB.QueryRow(`SELECT previous_token_hash FROM servers WHERE uuid = ?`, res1.Server.UUID).Scan(&prevHash)
	if prevHash != "" {
		t.Fatalf("expected previous_token_hash cleared immediately on new-token auth, got %q", prevHash)
	}

	// 4-platform non-root install commands.
	cmds, err := env.svc.GenerateInstallCommands(ctx, res1.Server.UUID, rot.AgentToken)
	if err != nil || len(cmds.Commands) != 4 || !strings.Contains(cmds.Commands["linux"], "CAP_NET_ADMIN,CAP_NET_RAW,CAP_NET_BIND_SERVICE") {
		t.Fatalf("unexpected 4-platform install commands: %+v err=%v", cmds, err)
	}

	// Add a cash-basis billing record linked to res1, then delete res1 -> billing record MUST survive with server_uuid=NULL & server_name="US-LAX-1".
	amt := int64(5_000_000)
	srvID := res1.Server.UUID
	_, err = env.billing.CreateRecord(ctx, billing.CreateRecordRequest{
		ServerUUID:   &srvID,
		PaidDate:     "2026-06-15",
		Type:         billing.RecordTypeRenewal,
		AmountMicros: &amt,
		Currency:     "USD",
	})
	if err != nil {
		t.Fatalf("create billing record: %v", err)
	}
	if err := env.svc.DeleteServer(ctx, res1.Server.UUID); err != nil {
		t.Fatalf("delete server: %v", err)
	}

	recs, err := env.billing.ListRecords(ctx, billing.RecordFilter{Year: 2026})
	if err != nil || len(recs) != 1 || recs[0].ServerUUID != nil || recs[0].ServerName != "US-LAX-1" {
		t.Fatalf("expected billing_record preserved with server_name snapshot, got %+v err=%v", recs, err)
	}
	// Verify UUID was also stripped from alert_rules.
	rulesAfter, _ := env.svc.ListAlertRules(ctx, "load")
	if containsString(extractStringSlice(rulesAfter[0].Config["node_uuids"]), res1.Server.UUID) {
		t.Fatalf("expected deleted server UUID stripped from alert_rules")
	}
}

func TestTrafficModesGlitchProtectionFirstDayAndCalibration(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	// 1. All 5 traffic calculation modes.
	if got := CalculateBilledTraffic(TrafficModeSum, 100, 300); got != 400 {
		t.Fatalf("sum: %d", got)
	}
	if got := CalculateBilledTraffic(TrafficModeMax, 100, 300); got != 300 {
		t.Fatalf("max: %d", got)
	}
	if got := CalculateBilledTraffic(TrafficModeMin, 100, 300); got != 100 {
		t.Fatalf("min: %d", got)
	}
	if got := CalculateBilledTraffic(TrafficModeUp, 100, 300); got != 100 {
		t.Fatalf("up: %d", got)
	}
	if got := CalculateBilledTraffic(TrafficModeDown, 100, 300); got != 300 {
		t.Fatalf("down: %d", got)
	}

	// 2. Glitch/reboot delta protection: single-direction dip stitching & cap.
	st := &trafficSampleState{}
	t0 := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	ComputeSafeTrafficDelta(st, 1000, 2000, t0)
	du, dd := ComputeSafeTrafficDelta(st, 1500, 2500, t0.Add(time.Minute))
	if du != 500 || dd != 500 {
		t.Fatalf("normal delta mismatch: %d %d", du, dd)
	}
	// Single-direction transient dip on upload (1500 -> 1200) recovers within 10m to 1900 => stitched delta = 400!
	du, dd = ComputeSafeTrafficDelta(st, 1200, 2700, t0.Add(2*time.Minute))
	if du != 0 || dd != 200 {
		t.Fatalf("expected 0 upload during dip, got %d %d", du, dd)
	}
	du, dd = ComputeSafeTrafficDelta(st, 1900, 3000, t0.Add(10*time.Minute))
	if du != 400 || dd != 300 {
		t.Fatalf("expected stitched upload 400, got %d %d", du, dd)
	}
	// Glitch cap: 4*directDelta + 64 MiB.
	if capped := CapGlitchDelta(500<<20, 10<<20); capped != (40<<20)+(64<<20) {
		t.Fatalf("expected 104 MiB cap, got %d", capped)
	}

	// 3. Non-midnight first-day tracking + non-destructive calibration (positive -> today, negative -> backward keeping >= 0).
	resetDay := 10
	srvRes, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name:              "Traffic-Node",
		TrafficLimitType:  TrafficModeSum,
		TrafficLimitBytes: 1000,
		TrafficResetDay:   &resetDay,
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	// Configure non-midnight reset time 12:00:00.
	dep, _ := env.svc.GetDeploymentProfile(ctx, srvRes.Server.UUID)
	dep.Config.TrafficResetTime = "12:00:00"
	_, _ = env.svc.UpdateDeploymentProfile(ctx, srvRes.Server.UUID, dep.Config)

	day1 := time.Date(2026, 6, 10, 6, 0, 0, 0, time.UTC) // 14:00 CST (after 12:00 reset)
	day2 := time.Date(2026, 6, 11, 6, 0, 0, 0, time.UTC) // 14:00 CST (next day -> seals day1!)
	day3 := time.Date(2026, 6, 15, 6, 0, 0, 0, time.UTC) // today
	_ = env.svc.RecordTrafficDelta(ctx, srvRes.Server.UUID, 100, 100, day1) // 200
	_ = env.svc.RecordTrafficDelta(ctx, srvRes.Server.UUID, 150, 150, day2) // 300
	_ = env.svc.RecordTrafficDelta(ctx, srvRes.Server.UUID, 50, 50, day3)   // 100 (total 600)

	var sealed int
	_ = env.store.DB.QueryRow(`SELECT sealed FROM traffic_cycle_first_days WHERE server_uuid = ?`, srvRes.Server.UUID).Scan(&sealed)
	if sealed != 1 {
		t.Fatalf("expected traffic_cycle_first_days sealed after crossing midnight")
	}

	// Positive calibration: target 850 (delta +250 -> attributed to today).
	cal1, err := env.svc.CalibrateTraffic(ctx, srvRes.Server.UUID, CalibrateTrafficRequest{TargetBytes: 850, Note: "match isp"})
	if err != nil || cal1.DeltaBytes != 250 || cal1.EffectiveBytes != 850 {
		t.Fatalf("positive calibration failed: %+v err=%v", cal1, err)
	}

	// Negative calibration: target 150 (delta -700 -> walks backward from today keeping every day >= 0!).
	cal2, err := env.svc.CalibrateTraffic(ctx, srvRes.Server.UUID, CalibrateTrafficRequest{TargetBytes: 150, Note: "refund"})
	if err != nil || cal2.DeltaBytes != -700 || cal2.EffectiveBytes != 150 {
		t.Fatalf("negative calibration failed: %+v err=%v", cal2, err)
	}

	sum, _ := env.svc.GetServerTraffic(ctx, srvRes.Server.UUID)
	if sum.RawBilledBytes != 600 {
		t.Fatalf("non-destructive rule violated: raw billed changed from 600 to %d", sum.RawBilledBytes)
	}
	for _, pt := range sum.Daily {
		if pt.NetBilledBytes < 0 {
			t.Fatalf("daily net went negative on %s: %d", pt.BizDate, pt.NetBilledBytes)
		}
	}
}

func TestZStaticCatalogAndDualViewMonitorBindings(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	// Exact 31 provinces × 3 carriers × 2 IP versions = 186 entries.
	all := AllZStaticCDNNodes()
	if len(all) != 186 {
		t.Fatalf("expected 186 zstaticcdn nodes (31x3x2), got %d", len(all))
	}

	// Chinese province + carrier fuzzy search: "北京电信" -> bj-ct-v4.ip.zstaticcdn.com:80 (tcping).
	bj := SearchZStaticCDN("北京电信", 0, "")
	if len(bj) == 0 || bj[0].Target != "bj-ct-v4.ip.zstaticcdn.com:80" || bj[0].DefaultMode != "tcping" {
		t.Fatalf("expected bj-ct-v4.ip.zstaticcdn.com:80 first for 北京电信, got %+v", bj)
	}
	// City alias: "深圳移动" -> gd-cm-v4.ip.zstaticcdn.com:80.
	sz := SearchZStaticCDN("深圳移动", 4, "")
	if len(sz) == 0 || sz[0].Target != "gd-cm-v4.ip.zstaticcdn.com:80" {
		t.Fatalf("expected gd-cm-v4.ip.zstaticcdn.com:80 for 深圳移动, got %+v", sz)
	}
	// Pinyin initials: "bjdx" -> bj-ct-v4.
	py := SearchZStaticCDN("bjdx", 4, "")
	if len(py) == 0 || py[0].Target != "bj-ct-v4.ip.zstaticcdn.com:80" {
		t.Fatalf("expected bj-ct-v4 for bjdx, got %+v", py)
	}

	// Dual-view bindings & edit/rename preserves bindings.
	srv, _ := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Mon-Node"})
	target, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind:          "return_route",
		Name:          "北京电信回程",
		Target:        "bj-ct-v4.ip.zstaticcdn.com",
		ISP:           "telecom",
		ExpectedRoute: "CN2 GIA",
		NodeUUIDs:     []string{srv.Server.UUID},
	})
	if err != nil {
		t.Fatalf("create return_route target: %v", err)
	}

	// Rename target -> bindings MUST remain intact!
	_, err = env.svc.UpdateMonitorTarget(ctx, target.ID, UpsertMonitorTargetRequest{
		Kind:          "return_route",
		Name:          "北京电信回程-已改名",
		Target:        "bj-ct-v4.ip.zstaticcdn.com",
		ISP:           "telecom",
		ExpectedRoute: "CN2 GIA",
	})
	if err != nil {
		t.Fatalf("rename target: %v", err)
	}
	byT, _ := env.svc.GetBindingsByTarget(ctx, "return_route")
	if len(byT) != 1 || len(byT[0].Bindings) != 1 || byT[0].Bindings[0].ServerUUID != srv.Server.UUID {
		t.Fatalf("expected bindings preserved after target rename, got %+v", byT)
	}
}

func TestAlertStateMachinesEWMAAndReturnRouteAndReachability(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()
	srv, _ := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Alert-Node", TrafficLimitBytes: 1000})
	t0 := *env.now

	// 1. Offline/Online grace state machine (180s): initial connect suppressed, short disconnect suppressed,
	//    >180s fires offline, reconnect fires recovery with duration.
	env.svc.HandleOfflineOnlineTransition(ctx, srv.Server.UUID, true, t0)
	if env.notifier.count() != 0 {
		t.Fatalf("initial connect should not notify")
	}
	env.svc.HandleOfflineOnlineTransition(ctx, srv.Server.UUID, false, t0.Add(10*time.Second))
	env.svc.HandleOfflineOnlineTransition(ctx, srv.Server.UUID, true, t0.Add(60*time.Second))
	if env.notifier.count() != 0 {
		t.Fatalf("reconnect inside 180s grace should not notify")
	}
	env.svc.HandleOfflineOnlineTransition(ctx, srv.Server.UUID, false, t0.Add(100*time.Second))
	fired := env.svc.CheckOfflineGrace(ctx, t0.Add(300*time.Second), 180*time.Second)
	if len(fired) != 1 || env.notifier.count() != 1 {
		t.Fatalf("expected 1 offline alert after 180s grace, fired=%v notifs=%d", fired, env.notifier.count())
	}
	env.svc.HandleOfflineOnlineTransition(ctx, srv.Server.UUID, true, t0.Add(400*time.Second))
	if env.notifier.count() != 2 {
		t.Fatalf("expected recovery notification on reconnect, count=%d", env.notifier.count())
	}

	// 2. Ping Latency 4-State EWMA Machine: warming -> ready -> smooth update -> frozen -> direction flip -> recovery_hold -> ready.
	ewma := NewEWMAStateMachine(EWMAConfig{
		WindowSec:          300,
		MinSamples:         10,
		CooldownSec:        1800,
		DeviationRatio:     0.25,
		BaselineMinSamples: 5,
		MinCoverageRatio:   0.80,
	})
	for _, v := range []float64{100, 100, 100, 100, 100} {
		ewma.AddWarmupSample(v)
	}
	if ewma.State != EWMAStateReady || ewma.BaselineMs != 100 {
		t.Fatalf("expected ready with baseline 100, got %s %.2f", ewma.State, ewma.BaselineMs)
	}
	// Clean window with avg=110 -> 0.9*100 + 0.1*110 = 101.
	tr := ewma.Evaluate(EWMAWindowStats{AvgMs: 110, MinMs: 95, MaxMs: 120, SampleCount: 15, CoverageRatio: 0.9}, t0)
	if tr.Event != "" || ewma.BaselineMs != 101 {
		t.Fatalf("expected smooth EWMA update to 101, got %.2f event=%s", ewma.BaselineMs, tr.Event)
	}
	// Spike >= 126.25 -> frozen + alert_high.
	tr = ewma.Evaluate(EWMAWindowStats{AvgMs: 150, MinMs: 130, MaxMs: 170, SampleCount: 15, CoverageRatio: 0.9}, t0.Add(5*time.Minute))
	if ewma.State != EWMAStateFrozen || tr.Event != "alert_high" || ewma.BaselineMs != 101 {
		t.Fatalf("expected frozen alert_high keeping baseline 101, got %+v", tr)
	}
	// Direction flip (high -> low <= 75.75) triggers immediate direction_flip_low!
	tr = ewma.Evaluate(EWMAWindowStats{AvgMs: 60, MinMs: 55, MaxMs: 65, SampleCount: 15, CoverageRatio: 0.9}, t0.Add(6*time.Minute))
	if tr.Event != "direction_flip_low" {
		t.Fatalf("expected immediate direction_flip_low, got %+v", tr)
	}
	// Hysteresis dead-zone (e.g. 120ms when baseline=101, recovery band is ±15% -> <116.15ms): stays frozen without premature recovery!
	tr = ewma.Evaluate(EWMAWindowStats{AvgMs: 120, MinMs: 115, MaxMs: 124, SampleCount: 15, CoverageRatio: 0.9}, t0.Add(8*time.Minute))
	if ewma.State != EWMAStateFrozen || tr.Event != "" {
		t.Fatalf("expected frozen in hysteresis dead-zone without premature recovery, got %+v", tr)
	}
	// Normal window inside recovery band -> recovery_hold (no immediate recovery spam yet!).
	tr = ewma.Evaluate(EWMAWindowStats{AvgMs: 100, MinMs: 95, MaxMs: 105, SampleCount: 15, CoverageRatio: 0.9}, t0.Add(10*time.Minute))
	if ewma.State != EWMAStateRecoveryHold || tr.Event != "" {
		t.Fatalf("expected silent recovery_hold before full clean window, got %+v", tr)
	}
	// Relapse during hold within cooldown -> frozen silently; recovering back to hold does NOT emit duplicate recovery!
	tr = ewma.Evaluate(EWMAWindowStats{AvgMs: 150, MinMs: 140, MaxMs: 160, SampleCount: 15, CoverageRatio: 0.9}, t0.Add(12*time.Minute))
	if ewma.State != EWMAStateFrozen || tr.Event != "" {
		t.Fatalf("expected silent relapse during cooldown, got %+v", tr)
	}
	tr = ewma.Evaluate(EWMAWindowStats{AvgMs: 100, MinMs: 95, MaxMs: 105, SampleCount: 15, CoverageRatio: 0.9}, t0.Add(13*time.Minute))
	if ewma.State != EWMAStateRecoveryHold || tr.Event != "" {
		t.Fatalf("expected recovery_hold restart, got %+v", tr)
	}
	// Clean full window inside recovery band -> ready + single recovery event!
	tr = ewma.Evaluate(EWMAWindowStats{AvgMs: 100, MinMs: 95, MaxMs: 105, SampleCount: 15, CoverageRatio: 0.9}, t0.Add(19*time.Minute))
	if ewma.State != EWMAStateReady || tr.Event != "recovery" {
		t.Fatalf("expected ready + single recovery after full clean recovery_hold window, got state=%s ev=%s", ewma.State, tr.Event)
	}

	// 3. Return-Route 3-Tier ASN Classifier + Edge-Triggered 1-Time Alert.
	if got := ClassifyReturnRoute("telecom", []wsproto.TracerouteHop{{TTL: 1, IP: "59.43.1.1"}}, nil); got != "CN2 GIA" {
		t.Fatalf("expected CN2 GIA, got %s", got)
	}
	if got := ClassifyReturnRoute("telecom", []wsproto.TracerouteHop{{TTL: 1, IP: "202.97.1.1"}, {TTL: 2, IP: "59.43.1.1"}}, nil); got != "CN2 GT" {
		t.Fatalf("expected CN2 GT, got %s", got)
	}
	if got := ClassifyReturnRoute("mobile", []wsproto.TracerouteHop{{TTL: 1, IP: "1.1.1.1", ASN: "AS58807"}}, nil); got != "CMIN2" {
		t.Fatalf("expected CMIN2, got %s", got)
	}

	rrTarget, _ := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind: "return_route", Name: "BJ-CT", Target: "bj-ct-v4.ip.zstaticcdn.com", ISP: "telecom", ExpectedRoute: "CN2 GIA",
	})
	beforeNotifs := env.notifier.count()
	// 5 consecutive mismatches with switch_confirm=2 MUST send STRICTLY 1 switch notification!
	var switchNotifs int
	for i := 0; i < 5; i++ {
		act, _, err := env.svc.ProcessReturnRouteCheck(ctx, srv.Server.UUID, rrTarget.ID, "163", "CN2 GIA", 2, 3, t0.Add(time.Duration(i)*3*time.Minute))
		if err != nil {
			t.Fatalf("process return route: %v", err)
		}
		if act == "switched" {
			switchNotifs++
		}
	}
	if switchNotifs != 1 || env.notifier.count() != beforeNotifs+1 {
		t.Fatalf("edge-triggered guarantee violated: expected strictly 1 switch notification, got %d", switchNotifs)
	}
	// 3 consecutive recoveries with recovery_confirm=3 sends STRICTLY 1 recovery notification!
	var recNotifs int
	for i := 0; i < 4; i++ {
		act, _, _ := env.svc.ProcessReturnRouteCheck(ctx, srv.Server.UUID, rrTarget.ID, "CN2 GIA", "CN2 GIA", 2, 3, t0.Add(time.Duration(20+i)*time.Minute))
		if act == "recovered" {
			recNotifs++
		}
	}
	if recNotifs != 1 {
		t.Fatalf("expected strictly 1 recovery notification, got %d", recNotifs)
	}

	// 4. Mainland Reachability Suspected-Blocked Joint Detector.
	// Establish baseline for 3 carriers.
	for i := 0; i < 2; i++ {
		env.svc.EvaluateMainlandReachability(srv.Server.UUID, 4, true, []ReachabilityCarrierSample{
			{ISP: "telecom", Reached: true, LastAnchorHop: "202.97.1.1", LastReachableTTL: 12, PingLossPct: 0, PingSampleCount: 5},
			{ISP: "unicom", Reached: true, LastAnchorHop: "219.158.1.1", LastReachableTTL: 11, PingLossPct: 0, PingSampleCount: 5},
			{ISP: "mobile", Reached: true, LastAnchorHop: "223.120.1.1", LastReachableTTL: 13, PingLossPct: 0, PingSampleCount: 5},
		}, 3)
	}
	// Simulate 5 consecutive truncated + 100% loss across all 3 carriers (sliding window len 5 => 100% >= 90%).
	var lastVerdict ReachabilityVerdict
	for i := 0; i < 6; i++ {
		lastVerdict = env.svc.EvaluateMainlandReachability(srv.Server.UUID, 4, true, []ReachabilityCarrierSample{
			{ISP: "telecom", Reached: false, LastReachableTTL: 4, TrailingTimeouts: 5, PingLossPct: 100, PingSampleCount: 5},
			{ISP: "unicom", Reached: false, LastReachableTTL: 4, TrailingTimeouts: 5, PingLossPct: 100, PingSampleCount: 5},
			{ISP: "mobile", Reached: false, LastReachableTTL: 4, TrailingTimeouts: 5, PingLossPct: 100, PingSampleCount: 5},
		}, 3)
	}
	if lastVerdict.State != "suspected_blocked" || !lastVerdict.HighConfidence {
		t.Fatalf("expected suspected_blocked with high_confidence=true, got %+v", lastVerdict)
	}

	// 5. Load ratio window, Stepped Traffic (80% -> 85% -> 100%), Traffic Report, and Ping Loss alert.
	loadSamples := []LoadSample{
		{TS: t0.Add(-5 * time.Minute), Value: 90},
		{TS: t0.Add(-4 * time.Minute), Value: 85},
		{TS: t0.Add(-3 * time.Minute), Value: 82},
		{TS: t0.Add(-2 * time.Minute), Value: 88},
		{TS: t0.Add(-1 * time.Minute), Value: 50},
	}
	if trig, exceed, total := EvaluateLoadWindow(loadSamples, t0, 15*time.Minute, 80, 0.8); !trig || exceed != 4 || total != 5 {
		t.Fatalf("expected load window triggered 4/5 >= ceil(5*0.8)=4, got trig=%v %d/%d", trig, exceed, total)
	}

	_ = env.svc.RecordTrafficDelta(ctx, srv.Server.UUID, 800, 0, t0)
	if tier := env.svc.EvaluateSteppedTrafficAlert(ctx, srv.Server.UUID, t0); tier != 80 {
		t.Fatalf("expected stepped traffic tier 80, got %d", tier)
	}
	_ = env.svc.RecordTrafficDelta(ctx, srv.Server.UUID, 50, 0, t0)
	if tier := env.svc.EvaluateSteppedTrafficAlert(ctx, srv.Server.UUID, t0); tier != 85 {
		t.Fatalf("expected stepped traffic tier 85, got %d", tier)
	}
	_ = env.svc.RecordTrafficDelta(ctx, srv.Server.UUID, 200, 0, t0)
	if tier := env.svc.EvaluateSteppedTrafficAlert(ctx, srv.Server.UUID, t0); tier != 100 {
		t.Fatalf("expected stepped traffic tier 100, got %d", tier)
	}
	report, err := env.svc.BuildTrafficReport(ctx, "today", t0)
	if err != nil || !strings.Contains(report, "Alert-Node") || !strings.Contains(report, "总计") {
		t.Fatalf("unexpected traffic report: %q err=%v", report, err)
	}

	if act := env.svc.EvaluatePingLoss(ctx, srv.Server.UUID, "t-ping", 20.0, 50.0, t0, 60, 5.0, 1, 300); act != "alert" {
		t.Fatalf("expected ping loss alert, got %q", act)
	}
	if act := env.svc.EvaluatePingLoss(ctx, srv.Server.UUID, "t-ping", 0.0, 40.0, t0.Add(65*time.Second), 60, 5.0, 1, 300); act != "recovery" {
		t.Fatalf("expected ping loss recovery, got %q", act)
	}
}

func TestFirewallSSHAntiLockoutAndDynamicProtection(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	s1, _ := env.svc.CreateServer(ctx, CreateServerRequest{Name: "FW-Node-1"})
	s2, _ := env.svc.CreateServer(ctx, CreateServerRequest{Name: "FW-Node-2"})

	// Tab 1 dual-stack interlock + protocol="both" split + SSH rule exclusion.
	on := true
	pol, err := env.svc.UpdateFirewallPolicy(ctx, s1.Server.UUID, UpdateFirewallPolicyRequest{
		DefaultDeny: &on,
		BlockPing:   &on,
	})
	if err != nil || !pol.DefaultDenyV4 || !pol.DefaultDenyV6 || !pol.BlockPingV4 || !pol.BlockPingV6 {
		t.Fatalf("expected dual-stack interlock on policy, got %+v err=%v", pol, err)
	}

	createdRules, err := env.svc.CreateFirewallRule(ctx, s1.Server.UUID, UpsertFirewallRuleRequest{
		Action:   "allow",
		Protocol: "both",
		Port:     "443",
		Stack:    "v4",
		Comment:  "HTTPS",
	})
	if err != nil || len(createdRules) != 2 {
		t.Fatalf("expected protocol=both to split into 2 rules, got %d err=%v", len(createdRules), err)
	}

	// Manually inject a host SSH rule into DB and verify Tab 1 ListFirewallRules NEVER leaks it!
	_, _ = env.store.DB.Exec(`
		INSERT INTO firewall_rules(id, node_uuid, origin, action, protocol, port, source, stack, priority, enabled, comment, created_at, updated_at)
		VALUES('ssh-leak-test', ?, 'host', 'allow', 'tcp', '22', '', 'v4', 1, 1, 'SSH port', ?, ?)
	`, s1.Server.UUID, db.FormatUTC(*env.now), db.FormatUTC(*env.now))
	tab1Rules, _ := env.svc.ListFirewallRules(ctx, s1.Server.UUID, "")
	for _, r := range tab1Rules {
		if r.ID == "ssh-leak-test" || r.Port == "22" {
			t.Fatalf("hard red line violated: Tab 1 leaked SSH rule %+v", r)
		}
	}

	// Tab 2 Anti-Lockout: enabling ssh_whitelist_enabled with 0 CIDRs MUST fail with SSH_WHITELIST_LOCKOUT.
	_, err = env.svc.UpdateSSHNode(ctx, s1.Server.UUID, UpdateSSHNodeRequest{SSHWhitelistEnabled: &on})
	apiErr, ok := err.(*apierr.Error)
	if !ok || apiErr.Code != apierr.CodeSSHWhitelistLockout {
		t.Fatalf("expected SSH_WHITELIST_LOCKOUT with 0 CIDRs, got %v", err)
	}

	// Add 1 global CIDR -> enabling succeeds -> deleting that last global CIDR MUST fail with SSH_WHITELIST_LOCKOUT!
	wl, err := env.svc.CreateSSHWhitelistEntry(ctx, CreateSSHWhitelistRequest{Scope: "global", CIDR: "203.0.113.5", Note: "Home"})
	if err != nil || wl.CIDR != "203.0.113.5/32" {
		t.Fatalf("create whitelist failed: %+v err=%v", wl, err)
	}
	if _, err := env.svc.UpdateSSHNode(ctx, s1.Server.UUID, UpdateSSHNodeRequest{SSHWhitelistEnabled: &on}); err != nil {
		t.Fatalf("enabling ssh whitelist with valid CIDR failed: %v", err)
	}
	err = env.svc.DeleteSSHWhitelistEntry(ctx, wl.ID)
	if apiErr, ok := err.(*apierr.Error); !ok || apiErr.Code != apierr.CodeSSHWhitelistLockout {
		t.Fatalf("expected SSH_WHITELIST_LOCKOUT when deleting last global CIDR, got %v", err)
	}

	// Dynamic Protection: proxy-mode log source MUST block enforce policy!
	_, err = env.svc.UpdateProtectionConfig(ctx, s1.Server.UUID, ProtectionNodeConfig{
		Enabled: true,
		LogSources: []ProtectionLogSource{
			{ID: "ls-proxy", Parser: "nginx_json", Path: "/var/log/nginx/access.log", DeployMode: "proxy"},
		},
		Policies: []ProtectionPolicy{
			{ID: "p1", Mode: "enforce", Protocol: "tcp", Port: 443, LogSourceID: "ls-proxy"},
		},
	})
	if err == nil {
		t.Fatalf("expected proxy-mode enforce protection policy to be rejected")
	}

	// Protection Group + Whitelist Auto-Unban + Group Delete Cleanup.
	grp, err := env.svc.CreateProtectionGroup(ctx, "Edge-Cluster")
	if err != nil {
		t.Fatalf("create protection group: %v", err)
	}
	for _, uid := range []string{s1.Server.UUID, s2.Server.UUID} {
		_, err = env.svc.UpdateProtectionConfig(ctx, uid, ProtectionNodeConfig{
			Enabled:        true,
			RuntimeEnabled: true,
			Policies: []ProtectionPolicy{
				{ID: "p-grp", Mode: "enforce", Protocol: "tcp", Port: 443, GroupID: grp.ID},
			},
		})
		if err != nil {
			t.Fatalf("attach node to group: %v", err)
		}
	}

	// Broadcast shared ban from s1 -> s2 receives ban.
	n, err := env.svc.BroadcastGroupBan(ctx, grp.ID, s1.Server.UUID, "198.51.100.77", 600, "scan")
	if err != nil || n != 1 {
		t.Fatalf("expected 1 peer banned, got n=%d err=%v", n, err)
	}
	bansS2, _ := env.svc.ListProtectionBans(ctx, s2.Server.UUID, false)
	if len(bansS2) != 1 || bansS2[0].IP != "198.51.100.77" {
		t.Fatalf("expected shared ban on s2, got %+v", bansS2)
	}

	// Add 198.51.100.77 to s2 whitelist -> auto-unbans immediately!
	cfgS2, _ := env.svc.GetProtectionConfig(ctx, s2.Server.UUID)
	cfgS2.Whitelist = []string{"198.51.100.77/32"}
	if _, err := env.svc.UpdateProtectionConfig(ctx, s2.Server.UUID, *cfgS2); err != nil {
		t.Fatalf("whitelist update failed: %v", err)
	}
	bansS2After, _ := env.svc.ListProtectionBans(ctx, s2.Server.UUID, false)
	if len(bansS2After) != 0 {
		t.Fatalf("expected whitelist auto-unban to revoke active ban, got %+v", bansS2After)
	}

	// Delete group -> strips group_id from all member policies!
	if err := env.svc.DeleteProtectionGroup(ctx, grp.ID); err != nil {
		t.Fatalf("delete group: %v", err)
	}
	cfgS1After, _ := env.svc.GetProtectionConfig(ctx, s1.Server.UUID)
	if cfgS1After.Policies[0].GroupID != "" {
		t.Fatalf("expected group_id stripped after deleting group, got %q", cfgS1After.Policies[0].GroupID)
	}
}

func TestCFPublicProbeSanitizationAndSSH2FAQueueConsumer(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	// Create 1 public server (with private remark, real IPv4/IPv6, private price) + 1 hidden server.
	pubSrv, _ := env.svc.CreateServer(ctx, CreateServerRequest{
		Name:               "Public-HK",
		Region:             "HK",
		PublicRemark:       "Hong Kong CMI",
		PrivateRemark:      "SECRET_ROOT_PASS_DO_NOT_LEAK",
		IPv4:               "203.0.113.88",
		IPv6:               "2001:db8::88",
		BillingPriceMicros: 99_990_000,
	})
	_, _ = env.svc.CreateServer(ctx, CreateServerRequest{
		Name:   "Hidden-Internal",
		Hidden: true,
		IPv4:   "198.51.100.99",
	})

	// Configure cf_edge_config with encrypted public & ssh KV tokens.
	pubTokEnc, _ := env.keys.Encrypt(crypto.PurposeCFToken, []byte("pub-tok"), []byte(cfPublicKVTokenAAD))
	sshTokEnc, _ := env.keys.Encrypt(crypto.PurposeCFToken, []byte("ssh-tok"), []byte(cfSSHKVTokenAAD))
	_, err := env.store.DB.Exec(`
		INSERT INTO cf_edge_config(
			id, public_kv_account_id, public_kv_namespace_id, public_kv_token_enc, probe_push_interval_min,
			ssh_kv_account_id, ssh_kv_namespace_id, ssh_kv_token_enc, updated_at
		) VALUES (1, 'acct1', 'pubns', ?, 3, 'acct1', 'sshns', ?, ?)
	`, pubTokEnc, sshTokEnc, db.FormatUTC(*env.now))
	if err != nil {
		t.Fatalf("insert cf_edge_config: %v", err)
	}

	// Sync probe snapshots -> inspect raw JSON to guarantee ZERO secret leakage!
	pushed, err := env.svc.SyncPublicProbeToKV(ctx, false)
	if err != nil || len(pushed) != 3 {
		t.Fatalf("expected all 3 probe keys pushed initially, got %v err=%v", pushed, err)
	}
	liveRaw, _, _ := env.kv.Get(ctx, "acct1", "pubns", "", KVKeyProbeLive)
	metaRaw, _, _ := env.kv.Get(ctx, "acct1", "pubns", "", KVKeyProbeMeta)
	combined := string(liveRaw) + string(metaRaw)
	for _, forbidden := range []string{"Hidden-Internal", "203.0.113.88", "2001:db8::88", "SECRET_ROOT_PASS_DO_NOT_LEAK", "99990000", pubSrv.AgentToken} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("sanitization failed: leaked %q into public KV payload: %s", forbidden, combined)
		}
	}
	if !strings.Contains(combined, "Public-HK") || !strings.Contains(combined, "Hong Kong CMI") {
		t.Fatalf("expected public fields present in probe KV")
	}

	// Immediate re-sync without state flip -> throttled (0 keys pushed).
	pushed2, _ := env.svc.SyncPublicProbeToKV(ctx, false)
	if len(pushed2) != 0 {
		t.Fatalf("expected throttle to skip push, got %v", pushed2)
	}
	// Advance 6s + stateFlip=true -> pushes probe:live!
	*env.now = env.now.Add(6 * time.Second)
	pushed3, _ := env.svc.SyncPublicProbeToKV(ctx, true)
	if len(pushed3) != 1 || pushed3[0] != KVKeyProbeLive {
		t.Fatalf("expected 5s debounce stateFlip to push probe:live, got %v", pushed3)
	}

	// SSH 2FA Queue Consumer: enqueue 1 expired cmd + 1 valid cmd + 1 duplicate cmd_id.
	queue := []SSHQueueCommand{
		{
			CmdID:     "cmd-expired",
			NodeUUID:  pubSrv.Server.UUID,
			Action:    "open",
			Scope:     "my_ip",
			ClientIP:  "198.51.100.1",
			TTLSec:    1800,
			CreatedAt: db.FormatUTC(env.now.Add(-5 * time.Minute)),
			ExpiresAt: db.FormatUTC(env.now.Add(-3 * time.Minute)),
		},
		{
			CmdID:     "cmd-valid-1",
			NodeUUID:  pubSrv.Server.UUID,
			Action:    "open",
			Scope:     "my_ip",
			ClientIP:  "198.51.100.2",
			TTLSec:    1800,
			CreatedAt: db.FormatUTC(*env.now),
			ExpiresAt: db.FormatUTC(env.now.Add(90 * time.Second)),
		},
		{
			CmdID:     "cmd-valid-1", // duplicate must be ignored!
			NodeUUID:  pubSrv.Server.UUID,
			Action:    "open",
			Scope:     "my_ip",
			ClientIP:  "198.51.100.2",
			TTLSec:    1800,
			CreatedAt: db.FormatUTC(*env.now),
			ExpiresAt: db.FormatUTC(env.now.Add(90 * time.Second)),
		},
	}
	qBytes, _ := json.Marshal(queue)
	_ = env.kv.Put(ctx, "acct1", "sshns", "", KVKeySSHCmdQueue, qBytes)

	processed, err := env.svc.PollSSHCommandQueueOnce(ctx)
	if err != nil || processed != 1 {
		t.Fatalf("expected exactly 1 valid SSH 2FA command processed, got %d err=%v", processed, err)
	}

	// Verify audit_logs recorded actor_type="cf_edge".
	logs, _, err := env.audit.List(ctx, audit.QueryFilter{ActorType: audit.ActorCFEdge})
	if err != nil || len(logs) < 2 {
		t.Fatalf("expected cf_edge audit logs (1 denied expired + 1 ok applied), got %+v err=%v", logs, err)
	}
	// Verify ssh_temp_grants recorded source="cf_2fa" and ssh:status:<uuid> updated in KV.
	grants, _ := env.svc.ListActiveSSHTempGrants(ctx, pubSrv.Server.UUID)
	if len(grants) != 1 || grants[0].Source != "cf_2fa" || grants[0].ClientIP != "198.51.100.2" {
		t.Fatalf("unexpected cf_2fa temp grant: %+v", grants)
	}
	statusRaw, ok, _ := env.kv.Get(ctx, "acct1", "sshns", "", KVKeySSHStatusPfx+pubSrv.Server.UUID)
	if !ok || !strings.Contains(string(statusRaw), `"applied"`) {
		t.Fatalf("expected ssh:status updated to applied, got ok=%v raw=%s", ok, string(statusRaw))
	}
}

func TestOpsHTTPRoutesAndDashboardSummary(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()
	cfg := config.Config{
		RPID:           "localhost",
		RPDisplayName:  "Lite-Plus Next",
		RPOrigins:      []string{"http://localhost:5173"},
		SessionTTL:     24 * time.Hour,
		SessionIdleTTL: 4 * time.Hour,
		StepUpTTL:      10 * time.Minute,
	}
	tgSvc := notify.NewService(env.store.DB, env.keys)
	srv := api.NewServer(cfg, env.auth, env.audit, env.hub,
		tgSvc.RegisterRoutes,
		env.billing.RegisterRoutes,
		env.svc.RegisterRoutes,
	)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Setup admin session.
	setupBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "StrongPass2026"})
	resp, err := ts.Client().Post(ts.URL+"/api/v1/install/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("install setup: status=%d err=%v", resp.StatusCode, err)
	}
	cookie := resp.Cookies()[0]
	_ = resp.Body.Close()

	// Create server via HTTP.
	body, _ := json.Marshal(CreateServerRequest{Name: "API-Node", Region: "SG", BandwidthText: "500mbps"})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/servers", bytes.NewReader(body))
	req.AddCookie(cookie)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/servers: status=%d err=%v", resp.StatusCode, err)
	}
	var created CreateServerResult
	_ = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close()

	// Ingest a metrics.system frame directly via handler.
	mFrame, _ := wsproto.NewFrame(wsproto.TypeMetricsSystem, "", 1, wsproto.SystemMetricsPayload{
		IntervalMode: wsproto.IntervalModeFast,
		CPUUsage:     32.5,
		MemUsed:      512 << 20,
		MemTotal:     2048 << 20,
		NetInRate:    1024,
		NetOutRate:   2048,
		NetInTotal:   100_000,
		NetOutTotal:  200_000,
		PublicIPv4:   "198.51.100.55",
	})
	_, _ = env.svc.HandleMetricsSystem(ctx, created.Server.UUID, mFrame)

	// GET /api/v1/monitor/zstaticcdn?q=北京电信
	reqZ, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/monitor/zstaticcdn?q=%E5%8C%97%E4%BA%AC%E7%94%B5%E4%BF%A1", nil)
	reqZ.AddCookie(cookie)
	rZ, err := ts.Client().Do(reqZ)
	if err != nil || rZ.StatusCode != http.StatusOK {
		t.Fatalf("GET zstaticcdn: status=%d err=%v", rZ.StatusCode, err)
	}
	_ = rZ.Body.Close()

	// GET /api/v1/dashboard/summary
	reqDash, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/dashboard/summary", nil)
	reqDash.AddCookie(cookie)
	rDash, err := ts.Client().Do(reqDash)
	if err != nil || rDash.StatusCode != http.StatusOK {
		t.Fatalf("GET dashboard summary: status=%d err=%v", rDash.StatusCode, err)
	}
	var dash DashboardSummary
	_ = json.NewDecoder(rDash.Body).Decode(&dash)
	_ = rDash.Body.Close()
	if dash.ServerStatus.Total != 1 || dash.ServerStatus.Online != 1 || len(dash.HourlyToday) < 1 || len(dash.HourlyToday) > 24 || len(dash.DailyBilled30d) != 30 {
		t.Fatalf("unexpected dashboard summary: %+v", dash)
	}
	for i := 1; i < len(dash.HourlyToday); i++ {
		if dash.HourlyToday[i].UploadBytes < dash.HourlyToday[i-1].UploadBytes ||
			dash.HourlyToday[i].DownloadBytes < dash.HourlyToday[i-1].DownloadBytes {
			t.Fatalf("expected cumulative monotonic HourlyToday, got %+v", dash.HourlyToday)
		}
	}
}

func TestDashboardSummaryCumulativeCurveDBSplitAndOfflineBillingAlignment(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	// Fix clock at 14:30 CST (06:30 UTC) so HourlyToday must have 15 points (00..14), never future 0-filled hours!
	fixedNow := time.Date(2026, 6, 15, 6, 30, 0, 0, time.UTC)
	*env.now = fixedNow

	cycleDays := 30
	expAt := "2026-06-30T00:00:00Z"
	srvRes, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name:               "Dash-Node",
		BillingPriceMicros: 10_000_000, // $10
		BillingCurrency:    "USD",
		BillingCycleDays:   &cycleDays,
		BillingExpiredAt:   &expAt, // 15 days remaining => $5 remaining value
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	// Seed today's persisted ledger (simulating panel restart mid-day) + live hourly deltas
	_, err = env.store.DB.ExecContext(ctx, `
		INSERT INTO traffic_daily_ledgers(server_uuid, biz_date, upload_bytes, download_bytes, updated_at)
		VALUES(?, '2026-06-15', 5000, 8000, ?)
	`, srvRes.Server.UUID, db.FormatUTC(fixedNow))
	if err != nil {
		t.Fatalf("insert daily ledger: %v", err)
	}
	// Seed a $10 USD payment today (with NO FX snapshot in DB -> offline fallback 7.25 CNY!)
	amt := int64(10_000_000)
	if _, err := env.billing.CreateRecord(ctx, billing.CreateRecordRequest{
		ServerUUID:   &srvRes.Server.UUID,
		PaidDate:     "2026-06-15",
		Type:         billing.RecordTypeRenewal,
		AmountMicros: &amt,
		Currency:     "USD",
		Note:         "offline-fx-check",
	}); err != nil {
		t.Fatalf("create billing record: %v", err)
	}

	dash, err := env.svc.GetDashboardSummary(ctx, 2026, 6, "CNY")
	if err != nil {
		t.Fatalf("GetDashboardSummary: %v", err)
	}
	if len(dash.HourlyToday) != 15 {
		t.Fatalf("expected 15 cumulative hourly points (00..14 CST), got %d", len(dash.HourlyToday))
	}
	if dash.HourlyToday[14].UploadBytes != 5000 || dash.HourlyToday[14].DownloadBytes != 8000 {
		t.Fatalf("expected ledger baseline preserved in cumulative curve, got %+v", dash.HourlyToday[14])
	}
	for i := 1; i < len(dash.HourlyToday); i++ {
		if dash.HourlyToday[i].UploadBytes < dash.HourlyToday[i-1].UploadBytes ||
			dash.HourlyToday[i].DownloadBytes < dash.HourlyToday[i-1].DownloadBytes {
			t.Fatalf("cumulative curve dropped at hour %d: %+v", i, dash.HourlyToday)
		}
	}
	if dash.DatabaseFileBytes <= 0 || dash.DatabaseBytes != dash.DatabaseFileBytes+dash.DatabaseWalShmBytes {
		t.Fatalf("expected split DB file + WAL/SHM bytes, got file=%d wal_shm=%d total=%d",
			dash.DatabaseFileBytes, dash.DatabaseWalShmBytes, dash.DatabaseBytes)
	}
	// $10 USD at offline fallback 7.25 => ¥72.50 (72_500_000 micros), NEVER 10_000_000!
	if dash.MonthBilling.PaidMicros != 72_500_000 || dash.MonthBilling.YearPaidMicros != 72_500_000 {
		t.Fatalf("expected offline USD->CNY 72_500_000 micros, got month=%d year=%d",
			dash.MonthBilling.PaidMicros, dash.MonthBilling.YearPaidMicros)
	}
	if dash.MonthBilling.RemainingPrepaidMicros <= 0 {
		t.Fatalf("expected positive RemainingPrepaidMicros, got %d", dash.MonthBilling.RemainingPrepaidMicros)
	}
}

func TestGlobalSSHWhitelistPushAndDefaultDenySnapshotFailClosed(t *testing.T) {
	env := setupOpsTest(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvRes, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Live-FW-Node"})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}

	// Start a real WSS Hub server and connect a mock Agent that answers firewall.snapshot & firewall.apply.
	wsSrv := httptest.NewServer(env.hub)
	defer wsSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")

	agentConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + srvRes.AgentToken}},
	})
	if err != nil {
		t.Fatalf("dial mock agent: %v", err)
	}
	defer func() { _ = agentConn.Close(websocket.StatusNormalClosure, "done") }()

	// Wait until Hub registers the node online.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !env.svc.isNodeConnected(srvRes.Server.UUID) {
		time.Sleep(10 * time.Millisecond)
	}
	if !env.svc.isNodeConnected(srvRes.Server.UUID) {
		t.Fatalf("mock agent did not register on hub")
	}

	var mu sync.Mutex
	snapshotMode := "error" // "error" | "conflict" | "clean"
	var appliedPayloads []wsproto.FirewallApplyPayload

	go func() {
		for {
			_, data, readErr := agentConn.Read(ctx)
			if readErr != nil {
				return
			}
			f, uErr := wsproto.UnmarshalFrame(data)
			if uErr != nil {
				continue
			}
			switch f.Type {
			case wsproto.TypeFirewallSnapshot:
				mu.Lock()
				mode := snapshotMode
				mu.Unlock()
				var reply wsproto.Frame
				switch mode {
				case "error":
					reply = wsproto.NewErrorReply(f.Type, f.RequestID, 1, apierr.Internal("snapshot probe failed"))
				case "conflict":
					reply, _ = wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.FirewallSnapshotResponse{
						Backend:      "nftables",
						ConflictMgrs: []string{"ufw"},
					})
				default:
					reply, _ = wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.FirewallSnapshotResponse{
						Backend: "nftables",
					})
				}
				raw, _ := wsproto.MarshalFrame(reply)
				_ = agentConn.Write(ctx, websocket.MessageText, raw)
			case wsproto.TypeFirewallApply:
				var p wsproto.FirewallApplyPayload
				_ = f.DecodePayload(&p)
				mu.Lock()
				appliedPayloads = append(appliedPayloads, p)
				mu.Unlock()
				reply, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.GenericAckResponse{OK: true})
				raw, _ := wsproto.MarshalFrame(reply)
				_ = agentConn.Write(ctx, websocket.MessageText, raw)
			}
		}
	}()

	on := true
	// 1. Snapshot failure MUST fail closed when enabling default_deny!
	if _, err := env.svc.UpdateFirewallPolicy(ctx, srvRes.Server.UUID, UpdateFirewallPolicyRequest{DefaultDeny: &on}); err == nil {
		t.Fatalf("expected UpdateFirewallPolicy to fail closed when snapshot fails")
	}
	polAfterFail, _ := env.svc.GetFirewallPolicy(ctx, srvRes.Server.UUID)
	if polAfterFail.DefaultDenyV4 || polAfterFail.DefaultDenyV6 {
		t.Fatalf("expected default_deny to remain OFF after failed snapshot")
	}

	// 2. Snapshot reporting conflict_managers=["ufw"] MUST reject enabling default_deny with 409 CONFLICT!
	mu.Lock()
	snapshotMode = "conflict"
	mu.Unlock()
	_, err = env.svc.UpdateFirewallPolicy(ctx, srvRes.Server.UUID, UpdateFirewallPolicyRequest{DefaultDeny: &on})
	if apiErr, ok := err.(*apierr.Error); !ok || apiErr.Code != apierr.CodeConflict {
		t.Fatalf("expected CONFLICT when ufw is active, got %v", err)
	}

	// 3. Clean snapshot allows enabling default_deny and pushes firewall.apply.
	mu.Lock()
	snapshotMode = "clean"
	mu.Unlock()
	if _, err := env.svc.UpdateFirewallPolicy(ctx, srvRes.Server.UUID, UpdateFirewallPolicyRequest{DefaultDeny: &on}); err != nil {
		t.Fatalf("expected UpdateFirewallPolicy to succeed on clean snapshot, got %v", err)
	}

	// 4. Global SSH whitelist mutations MUST push firewall.apply to SSH-enabled nodes!
	wl1, err := env.svc.CreateSSHWhitelistEntry(ctx, CreateSSHWhitelistRequest{Scope: "global", CIDR: "203.0.113.10/32"})
	if err != nil {
		t.Fatalf("create global wl1: %v", err)
	}
	if _, err := env.svc.UpdateSSHNode(ctx, srvRes.Server.UUID, UpdateSSHNodeRequest{SSHWhitelistEnabled: &on}); err != nil {
		t.Fatalf("enable ssh whitelist: %v", err)
	}

	mu.Lock()
	countBeforeGlobalAdd := len(appliedPayloads)
	mu.Unlock()

	wl2, err := env.svc.CreateSSHWhitelistEntry(ctx, CreateSSHWhitelistRequest{Scope: "global", CIDR: "198.51.100.20/32"})
	if err != nil {
		t.Fatalf("create global wl2: %v", err)
	}
	mu.Lock()
	countAfterGlobalAdd := len(appliedPayloads)
	lastAddPayload := appliedPayloads[countAfterGlobalAdd-1]
	mu.Unlock()
	if countAfterGlobalAdd != countBeforeGlobalAdd+1 || len(lastAddPayload.SSHWhitelistCIDRs) != 2 {
		t.Fatalf("expected global SSH whitelist add to push firewall.apply with 2 CIDRs, got delta=%d cidrs=%v",
			countAfterGlobalAdd-countBeforeGlobalAdd, lastAddPayload.SSHWhitelistCIDRs)
	}

	if err := env.svc.DeleteSSHWhitelistEntry(ctx, wl2.ID); err != nil {
		t.Fatalf("delete global wl2: %v", err)
	}
	mu.Lock()
	countAfterGlobalDel := len(appliedPayloads)
	lastDelPayload := appliedPayloads[countAfterGlobalDel-1]
	mu.Unlock()
	if countAfterGlobalDel != countAfterGlobalAdd+1 || len(lastDelPayload.SSHWhitelistCIDRs) != 1 || lastDelPayload.SSHWhitelistCIDRs[0] != wl1.CIDR {
		t.Fatalf("expected global SSH whitelist delete to push firewall.apply with 1 CIDR (%s), got delta=%d cidrs=%v",
			wl1.CIDR, countAfterGlobalDel-countAfterGlobalAdd, lastDelPayload.SSHWhitelistCIDRs)
	}

	// 5. Verify Docker install command aligns on LITE_AGENT_ENDPOINT.
	cmds, err := env.svc.GenerateInstallCommands(ctx, srvRes.Server.UUID, "tok")
	if err != nil || !strings.Contains(cmds.Commands["docker"], "LITE_AGENT_ENDPOINT=") {
		t.Fatalf("expected LITE_AGENT_ENDPOINT in docker command, got %q", cmds.Commands["docker"])
	}
}

func TestServerLiveMetricsEnrichmentAndMonitorProbeScheduler(t *testing.T) {
	env := setupOpsTest(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvRes, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Metrics-Node", Region: "JP"})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}

	// 1. Ingest 2 metrics.system frames (to generate real traffic delta + live CPU/Mem/Disk/Net).
	f1, _ := wsproto.NewFrame(wsproto.TypeMetricsSystem, "", 1, wsproto.SystemMetricsPayload{
		CPUUsage:    18.5,
		CPUCores:    4,
		OS:          "linux",
		Arch:        "amd64",
		MemUsed:     2 << 30,
		MemTotal:    8 << 30,
		DiskUsed:    15 << 30,
		DiskTotal:   50 << 30,
		Load1:       0.42,
		NetInRate:   12_000,
		NetOutRate:  8_000,
		NetInTotal:  1_000_000,
		NetOutTotal: 2_000_000,
		UptimeSec:   3600,
	})
	if _, err := env.svc.HandleMetricsSystem(ctx, srvRes.Server.UUID, f1); err != nil {
		t.Fatalf("metrics frame 1: %v", err)
	}
	*env.now = env.now.Add(12 * time.Second)
	f2, _ := wsproto.NewFrame(wsproto.TypeMetricsSystem, "", 2, wsproto.SystemMetricsPayload{
		CPUUsage:    24.75,
		CPUCores:    4,
		OS:          "linux",
		Arch:        "amd64",
		MemUsed:     2 << 30,
		MemTotal:    8 << 30,
		DiskUsed:    15 << 30,
		DiskTotal:   50 << 30,
		Load1:       0.55,
		NetInRate:   15_000,
		NetOutRate:  9_000,
		NetInTotal:  1_150_000,
		NetOutTotal: 2_100_000,
		UptimeSec:   3612,
	})
	if _, err := env.svc.HandleMetricsSystem(ctx, srvRes.Server.UUID, f2); err != nil {
		t.Fatalf("metrics frame 2: %v", err)
	}

	list, err := env.svc.ListServers(ctx, "", "", "")
	if err != nil || len(list) != 1 {
		t.Fatalf("list servers: %+v err=%v", list, err)
	}
	s := list[0]
	if s.CPUPct != 24.75 || s.MemPct != 25 || s.DiskPct != 30 {
		t.Fatalf("expected cpu=24.75 mem=25 disk=30, got cpu=%.2f mem=%.2f disk=%.2f", s.CPUPct, s.MemPct, s.DiskPct)
	}
	if s.MemUsedBytes != 2<<30 || s.MemTotalBytes != 8<<30 || s.DiskUsedBytes != 15<<30 || s.DiskTotalBytes != 50<<30 {
		t.Fatalf("unexpected raw mem/disk bytes: %+v", s)
	}
	if s.NetUpBPS != 9_000 || s.NetDownBPS != 15_000 || s.Load1 != 0.55 || s.OS != "linux" || s.Arch != "amd64" {
		t.Fatalf("unexpected net/load/os fields: %+v", s)
	}
	if s.MonthUsedBytes != 250_000 {
		t.Fatalf("expected month_used_bytes=250000 (including buffered delta), got %d", s.MonthUsedBytes)
	}

	// 2. Connect mock agent handling net.ping and net.traceroute, then run RunDueMonitorProbes.
	wsSrv := httptest.NewServer(env.hub)
	defer wsSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")

	agentConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + srvRes.AgentToken}},
	})
	if err != nil {
		t.Fatalf("dial mock agent: %v", err)
	}
	defer func() { _ = agentConn.Close(websocket.StatusNormalClosure, "done") }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !env.svc.isNodeConnected(srvRes.Server.UUID) {
		time.Sleep(10 * time.Millisecond)
	}
	if !env.svc.isNodeConnected(srvRes.Server.UUID) {
		t.Fatalf("mock agent did not register on hub")
	}

	go func() {
		for {
			_, data, readErr := agentConn.Read(ctx)
			if readErr != nil {
				return
			}
			f, uErr := wsproto.UnmarshalFrame(data)
			if uErr != nil {
				continue
			}
			switch f.Type {
			case wsproto.TypeNetPing:
				var req wsproto.NetPingRequest
				_ = f.DecodePayload(&req)
				reply, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.NetPingResponse{
					Target:   req.Target,
					OK:       true,
					AvgRTTMs: 36.4,
					MinRTTMs: 34.1,
					MaxRTTMs: 39.2,
					LossPct:  0,
				})
				raw, _ := wsproto.MarshalFrame(reply)
				_ = agentConn.Write(ctx, websocket.MessageText, raw)
			case wsproto.TypeNetTraceroute:
				var req wsproto.NetTracerouteRequest
				_ = f.DecodePayload(&req)
				reply, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.NetTracerouteResponse{
					Target:  req.Target,
					Reached: true,
					Hops: []wsproto.TracerouteHop{
						{TTL: 1, IP: "59.43.10.1", RTTMs: 12.5, ASN: "AS4809"},
						{TTL: 2, IP: "1.1.1.1", RTTMs: 28.0},
					},
				})
				raw, _ := wsproto.MarshalFrame(reply)
				_ = agentConn.Write(ctx, websocket.MessageText, raw)
			}
		}
	}()

	latTarget, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind:        "latency",
		Name:        "Cloudflare TCPing",
		Target:      "1.1.1.1:443",
		Mode:        "tcping",
		IntervalSec: 30,
		NodeUUIDs:   []string{srvRes.Server.UUID},
	})
	if err != nil {
		t.Fatalf("create latency target: %v", err)
	}
	rrTarget, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind:          "return_route",
		Name:          "BJ-CT Return Route",
		Target:        "bj-ct-v4.ip.zstaticcdn.com",
		Mode:          "traceroute",
		ISP:           "telecom",
		ExpectedRoute: "CN2 GIA",
		IntervalSec:   60,
		NodeUUIDs:     []string{srvRes.Server.UUID},
	})
	if err != nil {
		t.Fatalf("create return_route target: %v", err)
	}

	dispatched := env.svc.RunDueMonitorProbes(ctx, *env.now)
	if dispatched != 2 {
		t.Fatalf("expected 2 due probes dispatched, got %d", dispatched)
	}
	// Immediate re-run within interval_sec MUST dispatch 0.
	if again := env.svc.RunDueMonitorProbes(ctx, env.now.Add(5*time.Second)); again != 0 {
		t.Fatalf("expected 0 probes within interval_sec, got %d", again)
	}

	// Verify DashboardSummary has live AvgRTTMs and non-empty LatencyTrend6h.
	sum, err := env.svc.GetDashboardSummary(ctx, 2026, 6, "CNY")
	if err != nil {
		t.Fatalf("dashboard summary: %v", err)
	}
	if sum.LatencyOverview.AvgRTTMs != 36.4 || len(sum.LatencyOverview.LatencyTrend6h) == 0 {
		t.Fatalf("expected dashboard latency 36.4ms with trend, got %+v", sum.LatencyOverview)
	}

	// Verify GetServer returns AvgLatencyMs & Latencies.
	gotSrv, err := env.svc.GetServer(ctx, srvRes.Server.UUID)
	if err != nil || gotSrv.AvgLatencyMs != 36.4 || len(gotSrv.Latencies) != 1 || gotSrv.Latencies[0].TargetID != latTarget.ID {
		t.Fatalf("expected enriched server latency 36.4ms, got %+v err=%v", gotSrv, err)
	}

	// Verify GetBindingsByTarget returns live RTT for latency target & CurrentRoute for return_route target.
	latViews, _ := env.svc.GetBindingsByTarget(ctx, "latency")
	if len(latViews) != 1 || len(latViews[0].Bindings) != 1 || latViews[0].Bindings[0].AvgRTTMs == nil || *latViews[0].Bindings[0].AvgRTTMs != 36.4 {
		t.Fatalf("expected live AvgRTTMs in latency bindings, got %+v", latViews)
	}
	rrViews, _ := env.svc.GetBindingsByTarget(ctx, "return_route")
	if len(rrViews) != 1 || len(rrViews[0].Bindings) != 1 || rrViews[0].Bindings[0].CurrentRoute != "CN2 GIA" || rrViews[0].Target.ID != rrTarget.ID {
		t.Fatalf("expected CN2 GIA in return_route bindings, got %+v", rrViews)
	}
}
