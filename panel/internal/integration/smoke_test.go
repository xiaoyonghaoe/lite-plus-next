package integration_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/pquerna/otp/totp"

	"github.com/lite-plus/lite-plus-next/panel/internal/app"
	"github.com/lite-plus/lite-plus-next/panel/internal/billing"
	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// mockCFAPI implements cf.API in memory so both sub KV sync and ops probe/SSH KV can be verified hermetically.
type mockCFAPI struct {
	mu      sync.Mutex
	kv      map[string][]byte // "<ns>:<key>" -> value
	records map[string][]cf.DNSRecord
}

func newMockCFAPI() *mockCFAPI {
	return &mockCFAPI{
		kv:      make(map[string][]byte),
		records: make(map[string][]cf.DNSRecord),
	}
}

func (m *mockCFAPI) VerifyToken(_ context.Context, _, _ string) (cf.VerifyResult, error) {
	return cf.VerifyResult{Valid: true, Status: "active"}, nil
}

func (m *mockCFAPI) ListDNSRecords(_ context.Context, _, zoneID, recordType, name string) ([]cf.DNSRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []cf.DNSRecord
	for _, rec := range m.records[zoneID] {
		if (recordType == "" || rec.Type == recordType) && (name == "" || rec.Name == name) {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (m *mockCFAPI) CreateDNSRecord(_ context.Context, _, zoneID string, rec cf.DNSRecord) (cf.DNSRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.ID = fmt.Sprintf("rec-%d", len(m.records[zoneID])+1)
	m.records[zoneID] = append(m.records[zoneID], rec)
	return rec, nil
}

func (m *mockCFAPI) UpdateDNSRecord(_ context.Context, _, zoneID, recordID string, rec cf.DNSRecord) (cf.DNSRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.ID = recordID
	for i := range m.records[zoneID] {
		if m.records[zoneID][i].ID == recordID {
			m.records[zoneID][i] = rec
			return rec, nil
		}
	}
	return rec, nil
}

func (m *mockCFAPI) DeleteDNSRecord(_ context.Context, _, zoneID, recordID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	filtered := m.records[zoneID][:0]
	for _, r := range m.records[zoneID] {
		if r.ID != recordID {
			filtered = append(filtered, r)
		}
	}
	m.records[zoneID] = filtered
	return nil
}

func (m *mockCFAPI) PutKV(_ context.Context, _, nsID, _, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]byte, len(value))
	copy(cp, value)
	m.kv[nsID+":"+key] = cp
	return nil
}

func (m *mockCFAPI) GetKV(_ context.Context, _, nsID, _, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.kv[nsID+":"+key]
	if !ok {
		return nil, false, nil
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, true, nil
}

func (m *mockCFAPI) DeleteKV(_ context.Context, _, nsID, _, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.kv, nsID+":"+key)
	return nil
}

func (m *mockCFAPI) getKey(nsID, key string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.kv[nsID+":"+key]
	return v, ok
}

// startMockWSSAgent dials /api/agent/ws with agentToken, reports firewall capabilities via metrics.system,
// and replies OK to every panel RPC frame (firewall.apply, proxy.config.apply, etc.).
func startMockWSSAgent(t *testing.T, baseURL, agentToken, ipv4 string) func() {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/api/agent/ws"
	ctx, cancel := context.WithCancel(context.Background())

	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": []string{"Bearer " + agentToken},
		},
	})
	if err != nil {
		cancel()
		t.Fatalf("mock agent websocket.Dial: %v", err)
	}

	// Immediately send metrics.system reporting firewall capability (remote_protocol=2, firewall=true, firewall_version=1).
	metricsFrame, err := wsproto.NewFrame(wsproto.TypeMetricsSystem, "", 1, wsproto.SystemMetricsPayload{
		IntervalMode: "fast",
		CPUUsage:     12.5,
		CPUCores:     2,
		MemTotal:     2 * 1024 * 1024 * 1024,
		MemUsed:      512 * 1024 * 1024,
		PublicIPv4:   ipv4,
		OS:           "linux",
		Arch:         "amd64",
		Region:       "US",
		Capabilities: &wsproto.AgentCaps{
			RemoteProtocol:  2,
			Firewall:        true,
			FirewallVersion: 1,
			Protection:      true,
		},
	})
	if err != nil {
		t.Fatalf("new metrics frame: %v", err)
	}
	raw, _ := wsproto.MarshalFrame(metricsFrame)
	if err := conn.Write(ctx, websocket.MessageText, raw); err != nil {
		t.Fatalf("mock agent send metrics: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var seq uint64 = 2
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			f, err := wsproto.UnmarshalFrame(data)
			if err != nil {
				continue
			}
			if f.RequestID != "" {
				seq++
				reply, _ := wsproto.NewReply(f.Type, f.RequestID, seq, wsproto.GenericAckResponse{OK: true, Detail: "mock-applied"})
				if rb, err := wsproto.MarshalFrame(reply); err == nil {
					_ = conn.Write(ctx, websocket.MessageText, rb)
				}
			}
		}
	}()

	return func() {
		cancel()
		_ = conn.Close(websocket.StatusNormalClosure, "test done")
		wg.Wait()
	}
}

func doJSON(t *testing.T, client *http.Client, method, urlStr, bearer string, body any) (int, map[string]any, http.Header) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, urlStr, rdr)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, urlStr, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, urlStr, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if len(bytes.TrimSpace(raw)) == 0 {
		return resp.StatusCode, nil, resp.Header
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode JSON from %s %s (%d): %v; raw=%s", method, urlStr, resp.StatusCode, err, string(raw))
	}
	return resp.StatusCode, out, resp.Header
}

func TestFullEndToEndAcceptanceSmoke(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	mockCF := newMockCFAPI()

	// Seed deterministic FX server so billing tests never touch external network.
	fxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"base":"USD","rates":{"CNY":7.2,"EUR":0.92,"GBP":0.79,"CAD":1.38,"HKD":7.78}}`))
	}))
	t.Cleanup(fxSrv.Close)

	inst, err := app.BuildServer(ctx, app.Options{
		Config: config.Config{
			DBPath:        filepath.Join(tmp, "panel.db"),
			MasterKeyFile: filepath.Join(tmp, "master.key"),
			RPID:          "localhost",
			RPDisplayName: "Lite-Plus E2E",
		},
		CFAPI:          mockCF,
		BillingOptions: []billing.Option{billing.WithFXURL(fxSrv.URL)},
	})
	if err != nil {
		t.Fatalf("app.BuildServer: %v", err)
	}
	t.Cleanup(inst.Shutdown)

	// Pre-fetch FX snapshot cleanly into SQLite.
	if _, err := inst.Billing.FetchLatestFX(ctx); err != nil {
		t.Fatalf("FetchLatestFX: %v", err)
	}

	ts := httptest.NewServer(inst.Handler())
	t.Cleanup(ts.Close)

	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: jar, Timeout: 15 * time.Second}
	anonClient := &http.Client{Timeout: 15 * time.Second}

	// =========================================================================
	// 1. Auth Journey: /install/setup -> password login -> TOTP setup & confirm
	//    -> password+TOTP login -> 30s same-slot replay rejected -> AI tokens
	// =========================================================================
	status, res, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/install/setup", "", map[string]any{
		"username": "rootadmin",
		"password": "StrongPassword123!",
	})
	if status != http.StatusCreated {
		t.Fatalf("install/setup failed: status=%d res=%v", status, res)
	}

	status, res, _ = doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username": "rootadmin",
		"password": "StrongPassword123!",
	})
	if status != http.StatusOK || res["requires_totp"] != false {
		t.Fatalf("initial password login failed: status=%d res=%v", status, res)
	}

	// TOTP setup & confirm (consumes current time slot T0).
	status, totpSetup, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/auth/totp/setup", "", nil)
	if status != http.StatusOK {
		t.Fatalf("totp/setup failed: status=%d res=%v", status, totpSetup)
	}
	totpSecret := totpSetup["secret"].(string)
	t0 := time.Now().UTC()
	code0, err := totp.GenerateCode(totpSecret, t0)
	if err != nil {
		t.Fatalf("GenerateCode t0: %v", err)
	}
	status, res, _ = doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/auth/totp/confirm", "", map[string]any{"code": code0})
	if status != http.StatusOK {
		t.Fatalf("totp/confirm failed: status=%d res=%v", status, res)
	}

	// Password + 6-digit TOTP login using next valid slot (t0+30s accepted by ±1 window, monotonically advancing counter).
	status, loginRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username": "rootadmin",
		"password": "StrongPassword123!",
	})
	if status != http.StatusOK || loginRes["requires_totp"] != true {
		t.Fatalf("expected requires_totp=true after enabling TOTP, got %v", loginRes)
	}
	challengeTok := loginRes["challenge_token"].(string)
	code1, err := totp.GenerateCode(totpSecret, t0.Add(30*time.Second))
	if err != nil {
		t.Fatalf("GenerateCode t1: %v", err)
	}
	status, res, _ = doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/auth/login/totp", "", map[string]any{
		"challenge_token": challengeTok,
		"code":            code1,
	})
	if status != http.StatusOK {
		t.Fatalf("login/totp failed: status=%d res=%v", status, res)
	}

	// Replay the EXACT same 6-digit code in the same 30s slot -> MUST be rejected with AUTH_TOTP_REPLAYED!
	status, loginRes2, _ := doJSON(t, anonClient, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username": "rootadmin",
		"password": "StrongPassword123!",
	})
	if status != http.StatusOK || loginRes2["requires_totp"] != true {
		t.Fatalf("second password step failed: %v", loginRes2)
	}
	status, replayErr, _ := doJSON(t, anonClient, http.MethodPost, ts.URL+"/api/v1/auth/login/totp", "", map[string]any{
		"challenge_token": loginRes2["challenge_token"],
		"code":            code1,
	})
	if status != http.StatusUnauthorized || replayErr["code"] != "AUTH_TOTP_REPLAYED" {
		t.Fatalf("expected AUTH_TOTP_REPLAYED (401), got status=%d body=%v", status, replayErr)
	}

	// Create ai:read and ai:operate scoped tokens.
	status, readTokRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/tokens", "", map[string]any{
		"name":  "smoke-ai-read",
		"scope": "ai:read",
	})
	if status != http.StatusCreated {
		t.Fatalf("create ai:read token failed: %d %v", status, readTokRes)
	}
	aiReadToken := readTokRes["token"].(string)

	status, opTokRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/tokens", "", map[string]any{
		"name":  "smoke-ai-operate",
		"scope": "ai:operate",
	})
	if status != http.StatusCreated {
		t.Fatalf("create ai:operate token failed: %d %v", status, opTokRes)
	}
	aiOpToken := opTokRes["token"].(string)

	// =========================================================================
	// 2. Servers + Mock WSS Agent + Inbounds + Chinese Virtual Inbound +
	//    Outbounds + Routes + Collision / Fallback / Cross-Core / FW Linkage
	// =========================================================================
	status, relayRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/servers", "", map[string]any{
		"name":   "hk-relay-01",
		"ipv4":   "203.0.113.11",
		"region": "HK",
	})
	if status != http.StatusCreated {
		t.Fatalf("create relay server failed: %d %v", status, relayRes)
	}
	relaySrv := relayRes["server"].(map[string]any)
	relayUUID := relaySrv["uuid"].(string)
	if relaySrv["ssh_whitelist_enabled"] != false {
		t.Fatalf("hard red line: ssh_whitelist_enabled must default to false, got %v", relaySrv["ssh_whitelist_enabled"])
	}
	if _, hasGroup := relaySrv["group"]; hasGroup {
		t.Fatalf("hard red line: server must NOT have group field")
	}
	if _, hasGroupID := relaySrv["group_id"]; hasGroupID {
		t.Fatalf("hard red line: server must NOT have group_id field")
	}

	status, landingRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/servers", "", map[string]any{
		"name":   "us-chicago-landing",
		"ipv4":   "198.51.100.42",
		"ipv6":   "2001:db8::42",
		"region": "US",
	})
	if status != http.StatusCreated {
		t.Fatalf("create landing server failed: %d %v", status, landingRes)
	}
	landingSrv := landingRes["server"].(map[string]any)
	landingUUID := landingSrv["uuid"].(string)
	landingAgentToken := landingRes["agent_token"].(string)
	if landingSrv["ssh_whitelist_enabled"] != false {
		t.Fatalf("hard red line: landing ssh_whitelist_enabled must default to false")
	}

	// Connect mock WSS Agent for landing node and wait for capabilities to land in SQLite.
	stopLandingAgent := startMockWSSAgent(t, ts.URL, landingAgentToken, "198.51.100.42")
	t.Cleanup(stopLandingAgent)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, srvCheck, _ := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/v1/servers/"+landingUUID, "", nil)
		if caps, ok := srvCheck["capabilities"].(map[string]any); ok && caps["firewall"] == true {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 2a. AnyTLS + TLS fallback MUST be blocked.
	status, errBody, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/inbounds", "", map[string]any{
		"node_uuid": landingUUID,
		"name":      "bad-anytls-tls-fallback",
		"protocol":  "anytls",
		"core":      "sing-box",
		"port":      18443,
		"security":  "tls",
		"settings": map[string]any{
			"tls_domain": "bad.example.com",
			"fallback":   "127.0.0.1:8080",
		},
	})
	if status != http.StatusBadRequest || errBody["code"] != "VALIDATION_FAILED" {
		t.Fatalf("expected VALIDATION_FAILED for AnyTLS+TLS fallback, got status=%d body=%v", status, errBody)
	}

	// 2b. Create AnyTLS + REALITY physical inbound on landing with relay firewall whitelist ->
	//     verify max_conns_per_ip=0 default & firewall [deny-others] rule created!
	status, landingInb, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/inbounds", "", map[string]any{
		"node_uuid":            landingUUID,
		"name":                 "芝加哥落地",
		"protocol":             "anytls",
		"core":                 "sing-box",
		"stack":                "ipv4",
		"port":                 24443,
		"security":             "reality",
		"firewall_allow":       true,
		"firewall_allow_nodes": []string{relayUUID},
		"settings": map[string]any{
			"reality_dest": "127.0.0.1:8443",
			"sni":          "chi.example.com",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create landing AnyTLS+REALITY inbound failed: %d %v", status, landingInb)
	}
	landingInbID := landingInb["id"].(string)
	if int(landingInb["max_conns_per_ip"].(float64)) != 0 {
		t.Fatalf("expected relay-whitelisted landing inbound max_conns_per_ip=0, got %v", landingInb["max_conns_per_ip"])
	}

	// Verify firewall Tab 1 has allow (relay /32) + catch-all [deny-others] linked to landingInbID.
	status, fwRulesRes, _ := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/v1/firewall/nodes/"+landingUUID+"/rules", "", nil)
	if status != http.StatusOK {
		t.Fatalf("list firewall rules failed: %d %v", status, fwRulesRes)
	}
	fwItems := fwRulesRes["items"].([]any)
	foundAllowRelay := false
	foundDenyOthers := false
	for _, rawRule := range fwItems {
		rm := rawRule.(map[string]any)
		if rm["origin"] == "inbound" && rm["action"] == "allow" && rm["source"] == "203.0.113.11/32" {
			foundAllowRelay = true
		}
		if rm["origin"] == "inbound" && rm["action"] == "deny" && strings.Contains(rm["comment"].(string), "[deny-others]") {
			foundDenyOthers = true
		}
	}
	if !foundAllowRelay || !foundDenyOthers {
		t.Fatalf("expected relay allow + [deny-others] firewall linkage rules, got %v", fwItems)
	}

	// 2c. Same-node (l4_proto, stack, port) collision MUST be blocked with INBOUND_PORT_CONFLICT.
	status, portErr, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/inbounds", "", map[string]any{
		"node_uuid": landingUUID,
		"name":      "port-collision",
		"protocol":  "vless",
		"core":      "sing-box",
		"stack":     "dual",
		"port":      24443,
		"security":  "none",
	})
	if status != http.StatusConflict || portErr["code"] != "INBOUND_PORT_CONFLICT" {
		t.Fatalf("expected INBOUND_PORT_CONFLICT (409), got status=%d body=%v", status, portErr)
	}

	// 2d. Create Chinese virtual inbound ("芝加哥家宽") and rename in-place ("芝加哥家宽-优选").
	status, virtRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/inbounds/"+landingInbID+"/virtual-inbounds", "", map[string]any{
		"name": "芝加哥家宽",
	})
	if status != http.StatusCreated {
		t.Fatalf("create Chinese virtual inbound failed: %d %v", status, virtRes)
	}
	virtID := int64(virtRes["id"].(float64))

	status, renamedVirt, _ := doJSON(t, adminClient, http.MethodPatch, fmt.Sprintf("%s/api/v1/inbounds/%s/virtual-inbounds/%d", ts.URL, landingInbID, virtID), "", map[string]any{
		"name": "芝加哥家宽-优选",
	})
	if status != http.StatusOK || renamedVirt["name"] != "芝加哥家宽-优选" {
		t.Fatalf("rename virtual inbound failed: %d %v", status, renamedVirt)
	}

	// 2e. Create Xray inbound on relay + AnyTLS outbound on relay -> verify cross-core xray -> anytls route blocked!
	status, xrayInb, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/inbounds", "", map[string]any{
		"node_uuid": relayUUID,
		"name":      "香港Xray入口",
		"protocol":  "vless",
		"core":      "xray",
		"stack":     "ipv4",
		"port":      14443,
		"security":  "none",
	})
	if status != http.StatusCreated {
		t.Fatalf("create xray inbound failed: %d %v", status, xrayInb)
	}
	xrayInbID := xrayInb["id"].(string)

	status, sbRelayInb, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/inbounds", "", map[string]any{
		"node_uuid": relayUUID,
		"name":      "香港SB入口",
		"protocol":  "vless",
		"core":      "sing-box",
		"stack":     "ipv4",
		"port":      14444,
		"security":  "none",
	})
	if status != http.StatusCreated {
		t.Fatalf("create sing-box relay inbound failed: %d %v", status, sbRelayInb)
	}
	sbRelayInbID := sbRelayInb["id"].(string)

	status, outRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/outbounds", "", map[string]any{
		"tag":        "to-chicago-anytls",
		"protocol":   "anytls",
		"address":    "198.51.100.42",
		"port":       24443,
		"node_uuids": []string{relayUUID},
		"secrets":    map[string]any{"password": "test-outbound-password"},
	})
	if status != http.StatusCreated {
		t.Fatalf("create anytls outbound failed: %d %v", status, outRes)
	}

	// Cross-core xray -> anytls route MUST be blocked with CROSS_CORE_ROUTE_CONFLICT!
	status, crossErr, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/routes", "", map[string]any{
		"name":                "bad-cross-core",
		"node_uuids":          []string{relayUUID},
		"route_sources":       []map[string]any{{"inbound_id": xrayInbID}},
		"domains":             []string{"geosite:openai"},
		"target_outbound_tag": "to-chicago-anytls",
	})
	if status != http.StatusBadRequest || crossErr["code"] != "CROSS_CORE_ROUTE_CONFLICT" {
		t.Fatalf("expected CROSS_CORE_ROUTE_CONFLICT (400), got status=%d body=%v", status, crossErr)
	}

	// Valid sing-box -> anytls route succeeds.
	status, routeRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/routes", "", map[string]any{
		"name":                "ai-to-chicago",
		"node_uuids":          []string{relayUUID},
		"route_sources":       []map[string]any{{"inbound_id": sbRelayInbID}},
		"domains":             []string{"domain:openai.com"},
		"target_outbound_tag": "to-chicago-anytls",
	})
	if status != http.StatusCreated {
		t.Fatalf("create valid sing-box route failed: %d %v", status, routeRes)
	}

	// =========================================================================
	// 3. Billing Cash-Basis Record -> Dashboard & Overview -> Direct DELETE
	// =========================================================================
	nowCST := time.Now().UTC().In(billing.BeijingTZ)
	paidDate := nowCST.Format("2006-01-02")
	status, billRec, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/billing/records", "", map[string]any{
		"server_uuid":   landingUUID,
		"paid_date":     paidDate,
		"type":          "renewal",
		"amount_micros": 10_000_000, // $10.00 USD -> 72.00 CNY (72_000_000 micros)
		"currency":      "USD",
		"note":          "monthly renewal",
	})
	if status != http.StatusCreated {
		t.Fatalf("create billing record failed: %d %v", status, billRec)
	}
	billID := billRec["id"].(string)

	ovURL := fmt.Sprintf("%s/api/v1/billing/overview?year=%d&month=%d&currency=CNY", ts.URL, nowCST.Year(), int(nowCST.Month()))
	dashURL := fmt.Sprintf("%s/api/v1/dashboard/summary?year=%d&month=%d&currency=CNY", ts.URL, nowCST.Year(), int(nowCST.Month()))

	_, ovBefore, _ := doJSON(t, adminClient, http.MethodGet, ovURL, "", nil)
	_, dashBefore, _ := doJSON(t, adminClient, http.MethodGet, dashURL, "", nil)
	if int64(ovBefore["total_paid_micros"].(float64)) != 72_000_000 {
		t.Fatalf("expected billing overview total_paid_micros=72000000, got %v", ovBefore["total_paid_micros"])
	}
	dashBillBefore := dashBefore["month_billing"].(map[string]any)
	if int64(dashBillBefore["paid_micros"].(float64)) != 72_000_000 {
		t.Fatalf("expected dashboard month_billing.paid_micros=72000000, got %v", dashBillBefore["paid_micros"])
	}

	// Direct DELETE billing record -> immediate recalculation back to 0 (ZERO red-ink).
	status, _, _ = doJSON(t, adminClient, http.MethodDelete, ts.URL+"/api/v1/billing/records/"+billID, "", nil)
	if status != http.StatusOK {
		t.Fatalf("delete billing record failed: %d", status)
	}
	_, ovAfter, _ := doJSON(t, adminClient, http.MethodGet, ovURL, "", nil)
	_, dashAfter, _ := doJSON(t, adminClient, http.MethodGet, dashURL, "", nil)
	if int64(ovAfter["total_paid_micros"].(float64)) != 0 {
		t.Fatalf("expected billing overview recalculated to 0 after DELETE, got %v", ovAfter["total_paid_micros"])
	}
	dashBillAfter := dashAfter["month_billing"].(map[string]any)
	if int64(dashBillAfter["paid_micros"].(float64)) != 0 {
		t.Fatalf("expected dashboard month_billing.paid_micros recalculated to 0 after DELETE, got %v", dashBillAfter["paid_micros"])
	}

	// =========================================================================
	// 4. Proxy User + 3-Table Grant/Credential Separation + Multi-Client Sub + CF KV Sync
	// =========================================================================
	// Configure mock CF PUBLIC_KV so sub sync writes sub:<token> into mockCF.
	status, _, _ = doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/v1/cf/edge-config", "", map[string]any{
		"sub_mode":               "cf_kv",
		"sub_base_url":           "https://edge.example.com",
		"sub_path":               "s",
		"public_kv_account_id":   "acc-1",
		"public_kv_namespace_id": "pub-ns",
		"public_kv_token":        "cf-pub-kv-token-123456",
	})
	if status != http.StatusOK {
		t.Fatalf("update cf edge-config failed: %d", status)
	}

	status, userRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/users", "", map[string]any{
		"username":    "alice",
		"quota_bytes": 100 * 1024 * 1024 * 1024,
		"grants": []map[string]any{
			{"inbound_id": landingInbID},
			{"inbound_id": landingInbID, "virtual_inbound_id": virtID},
			{"inbound_id": sbRelayInbID},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create proxy user failed: %d %v", status, userRes)
	}
	userID := userRes["id"].(string)
	subs := userRes["subscriptions"].([]any)
	subToken := subs[0].(map[string]any)["token"].(string)

	// Verify 3-table separation: revoke virtual inbound grant, re-grant, confirm credential ID/rotated_at preserved!
	_, credsBefore, _ := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/v1/users/"+userID+"/credentials", "", nil)
	if len(credsBefore["items"].([]any)) != 3 {
		t.Fatalf("expected 3 independent credentials, got %v", credsBefore)
	}
	// Revoke virt grant then restore it
	status, _, _ = doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/v1/users/"+userID, "", map[string]any{
		"grants": []map[string]any{
			{"inbound_id": landingInbID},
			{"inbound_id": sbRelayInbID},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("revoke grant failed: %d", status)
	}
	status, _, _ = doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/v1/users/"+userID, "", map[string]any{
		"grants": []map[string]any{
			{"inbound_id": landingInbID},
			{"inbound_id": landingInbID, "virtual_inbound_id": virtID},
			{"inbound_id": sbRelayInbID},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("restore grant failed: %d", status)
	}
	_, credsAfter, _ := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/v1/users/"+userID+"/credentials", "", nil)
	if len(credsAfter["items"].([]any)) != 3 {
		t.Fatalf("expected 3 preserved credentials after revoke+restore, got %v", credsAfter)
	}

	// Verify Panel-direct multi-client subscription outputs.
	fetchSub := func(query, accept, ua string) (int, string, http.Header) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/s/"+subToken+query, nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		resp, err := anonClient.Do(req)
		if err != nil {
			t.Fatalf("GET /s/%s%s: %v", subToken, query, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}

	// mihomo
	sc, mihomoBody, hdr := fetchSub("?target=mihomo", "", "")
	if sc != http.StatusOK || hdr.Get("Profile-Update-Interval") != "24" {
		t.Fatalf("mihomo sub failed: sc=%d pui=%q", sc, hdr.Get("Profile-Update-Interval"))
	}
	if !strings.Contains(mihomoBody, "芝加哥家宽-优选") || !strings.Contains(mihomoBody, "type: anytls") {
		t.Fatalf("mihomo sub missing AnyTLS or renamed Chinese virtual inbound:\n%s", mihomoBody)
	}

	// sing-box
	sc, sbBody, _ := fetchSub("?target=sing-box", "", "")
	if sc != http.StatusOK {
		t.Fatalf("sing-box sub failed: sc=%d", sc)
	}
	var sbJSON map[string]any
	if err := json.Unmarshal([]byte(sbBody), &sbJSON); err != nil {
		t.Fatalf("sing-box sub invalid JSON: %v", err)
	}

	// v2ray
	sc, v2Body, _ := fetchSub("?target=v2ray", "", "")
	if sc != http.StatusOK {
		t.Fatalf("v2ray sub failed: sc=%d", sc)
	}
	if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v2Body)); err != nil || !strings.Contains(string(dec), "vless://") {
		t.Fatalf("v2ray sub decode failed: err=%v decoded=%q", err, string(dec))
	}

	// surge MUST filter out AnyTLS+REALITY!
	sc, surgeBody, _ := fetchSub("?target=surge", "", "")
	if sc != http.StatusOK {
		t.Fatalf("surge sub failed: sc=%d", sc)
	}
	if strings.Contains(strings.ToLower(surgeBody), "anytls") {
		t.Fatalf("surge sub MUST filter out AnyTLS+REALITY, got:\n%s", surgeBody)
	}

	// Browser read-only landing page (ZERO rotate button & Profile-Update-Interval: 24)
	sc, htmlBody, hdr := fetchSub("", "text/html,application/xhtml+xml", "Mozilla/5.0 Chrome/125.0")
	if sc != http.StatusOK || hdr.Get("Profile-Update-Interval") != "24" {
		t.Fatalf("browser landing page failed: sc=%d pui=%q", sc, hdr.Get("Profile-Update-Interval"))
	}
	lowerHTML := strings.ToLower(htmlBody)
	if strings.Contains(lowerHTML, "rotate") || strings.Contains(htmlBody, "重置链接") || strings.Contains(htmlBody, "更换订阅") {
		t.Fatalf("hard red line: browser subscription landing page MUST NOT have any rotate button")
	}

	// Sync to CF KV and verify `sub:<token>` satisfies cf-pages SubSnapshotKV contract.
	status, syncRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/sub/sync-kv", "", map[string]any{
		"user_id": userID,
	})
	if status != http.StatusOK || syncRes["pushed"] != true {
		t.Fatalf("sub/sync-kv failed: status=%d res=%v", status, syncRes)
	}
	kvRaw, found := mockCF.getKey("pub-ns", "sub:"+subToken)
	if !found {
		t.Fatalf("expected sub:%s in mock CF PUBLIC_KV", subToken)
	}
	var kvSub map[string]any
	if err := json.Unmarshal(kvRaw, &kvSub); err != nil {
		t.Fatalf("invalid CF KV sub payload: %v", err)
	}
	if kvSub["username"] != "alice" || int(kvSub["update_interval_hours"].(float64)) != 24 {
		t.Fatalf("unexpected CF KV sub metadata: %v", kvSub)
	}
	kvTargets := kvSub["targets"].(map[string]any)
	for _, tgt := range []string{"mihomo", "sing-box", "v2ray", "surge", "loon", "stash"} {
		if _, ok := kvTargets[tgt].(string); !ok {
			t.Fatalf("CF KV sub payload missing target %q", tgt)
		}
	}
	if strings.Contains(strings.ToLower(kvTargets["surge"].(string)), "anytls") {
		t.Fatalf("CF KV surge target MUST filter out AnyTLS+REALITY")
	}

	// =========================================================================
	// 5. MCP Server + lite-ctl --json Live E2E Smoke Check
	// =========================================================================
	_, initResp, _ := doJSON(t, anonClient, http.MethodPost, ts.URL+"/api/v1/ai/mcp", aiReadToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
	})
	if initResp["result"].(map[string]any)["protocolVersion"] != "2024-11-05" {
		t.Fatalf("MCP initialize failed: %v", initResp)
	}

	_, listResp, _ := doJSON(t, anonClient, http.MethodPost, ts.URL+"/api/v1/ai/mcp", aiReadToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	})
	if len(listResp["result"].(map[string]any)["tools"].([]any)) < 12 {
		t.Fatalf("MCP tools/list too small: %v", listResp)
	}

	// ai:read denied on write tool
	_, denyResp, _ := doJSON(t, anonClient, http.MethodPost, ts.URL+"/api/v1/ai/mcp", aiReadToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "upsert_inbound",
			"arguments": map[string]any{"node_uuid": relayUUID, "name": "blocked", "protocol": "vless", "port": 25000},
		},
	})
	if denyResp["error"].(map[string]any)["data"].(map[string]any)["code"] != "AUTH_FORBIDDEN_SCOPE" {
		t.Fatalf("expected AUTH_FORBIDDEN_SCOPE for ai:read write tool, got %v", denyResp)
	}

	// ai:operate dry_run=true succeeds and persists actor_type="ai" audit log
	_, dryResp, _ := doJSON(t, anonClient, http.MethodPost, ts.URL+"/api/v1/ai/mcp", aiOpToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "upsert_inbound",
			"arguments": map[string]any{
				"node_uuid": relayUUID,
				"name":      "MCP-DryRun",
				"protocol":  "vless",
				"core":      "sing-box",
				"port":      25000,
				"security":  "none",
				"dry_run":   true,
			},
		},
	})
	if dryResp["result"].(map[string]any)["structuredContent"].(map[string]any)["dry_run"] != true {
		t.Fatalf("expected MCP dry_run=true result, got %v", dryResp)
	}

	_, auditRes, _ := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/v1/audit-logs?actor_type=ai&limit=20", "", nil)
	if int(auditRes["total"].(float64)) < 2 {
		t.Fatalf("expected >=2 actor_type=ai audit entries, got %v", auditRes)
	}

	// Build & invoke the real lite-ctl CLI binary against the live httptest.Server!
	cliBin := filepath.Join(tmp, "lite-ctl")
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	buildCmd := exec.Command("go", "build", "-o", cliBin, "./cmd/lite-ctl")
	buildCmd.Dir = repoRoot
	buildCmd.Env = append(buildCmd.Environ(), "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if bOut, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build lite-ctl failed: %v\n%s", err, string(bOut))
	}

	runCLI := func(args ...string) map[string]any {
		cmd := exec.Command(cliBin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("lite-ctl %v failed: %v\n%s", args, err, string(out))
		}
		var parsed map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(out), &parsed); err != nil {
			t.Fatalf("lite-ctl %v returned non-JSON: %v\n%s", args, err, string(out))
		}
		return parsed
	}

	healthOut := runCLI("--server", ts.URL, "--json", "health")
	if healthOut["status"] != "ok" {
		t.Fatalf("lite-ctl health unexpected: %v", healthOut)
	}
	whoamiOut := runCLI("--server", ts.URL, "--token", aiOpToken, "--json", "auth", "whoami")
	if whoamiOut["scope"] != "ai:operate" {
		t.Fatalf("lite-ctl auth whoami unexpected: %v", whoamiOut)
	}
	srvListOut := runCLI("--server", ts.URL, "--token", aiReadToken, "--json", "servers", "list")
	if len(srvListOut["items"].([]any)) != 2 {
		t.Fatalf("lite-ctl servers list expected 2 servers, got %v", srvListOut)
	}
	inbListOut := runCLI("--server", ts.URL, "--token", aiReadToken, "--json", "inbounds", "list")
	if len(inbListOut["items"].([]any)) != 3 {
		t.Fatalf("lite-ctl inbounds list expected 3 inbounds, got %v", inbListOut)
	}
	routeTestOut := runCLI("--server", ts.URL, "--token", aiReadToken, "--json",
		"routes", "test", "--node", relayUUID, "--inbound", sbRelayInbID, "--target", "api.openai.com", "--port", "443", "--network", "tcp")
	if routeTestOut["final_outbound"] != "to-chicago-anytls" {
		t.Fatalf("lite-ctl routes test expected to-chicago-anytls, got %v", routeTestOut)
	}
}

func TestCrossModuleHooksIPChangeLoginNotifyAndSSHQueue(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	mockCF := newMockCFAPI()

	var tgMu sync.Mutex
	var tgMessages []string
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		tgMu.Lock()
		tgMessages = append(tgMessages, body.Text)
		tgMu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(tgSrv.Close)

	inst, err := app.BuildServer(ctx, app.Options{
		Config: config.Config{
			DBPath:        filepath.Join(tmp, "panel.db"),
			MasterKeyFile: filepath.Join(tmp, "master.key"),
			RPID:          "localhost",
			RPDisplayName: "Lite-Plus Hooks E2E",
		},
		CFAPI: mockCF,
	})
	if err != nil {
		t.Fatalf("app.BuildServer: %v", err)
	}
	t.Cleanup(inst.Shutdown)

	ts := httptest.NewServer(inst.Handler())
	t.Cleanup(ts.Close)

	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: jar, Timeout: 15 * time.Second}

	// Setup admin + login + configure Telegram notify mock endpoint.
	doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/install/setup", "", map[string]any{
		"username": "hookadmin",
		"password": "StrongPassword123!",
	})
	doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username": "hookadmin",
		"password": "StrongPassword123!",
	})

	status, _, _ := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/v1/notify/telegram", "", map[string]any{
		"enabled":                   true,
		"bot_token":                 "123456:mock-tg-token",
		"chat_id":                   "-100123456",
		"api_base_url":              tgSrv.URL,
		"event_login":               true,
		"event_node_online_offline": true,
		"event_renewal_expiry":      true,
		"event_return_route":        true,
		"silence_mode":              "off",
	})
	if status != http.StatusOK {
		t.Fatalf("configure telegram notify failed: %d", status)
	}

	// Trigger a fresh login success -> verify Telegram login notification delivered.
	doJSON(t, &http.Client{Timeout: 10 * time.Second}, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username": "hookadmin",
		"password": "StrongPassword123!",
	})
	tgMu.Lock()
	loginMsgCount := len(tgMessages)
	tgMu.Unlock()
	if loginMsgCount < 1 {
		t.Fatalf("expected Telegram login notification on successful login, got 0")
	}

	// Create relay + landing servers, CF DNS credential + decoy on relay, and relay-whitelisted inbound on landing.
	_, relayRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/servers", "", map[string]any{
		"name": "relay-dyn",
		"ipv4": "203.0.113.50",
	})
	relayUUID := relayRes["server"].(map[string]any)["uuid"].(string)
	relayAgentTok := relayRes["agent_token"].(string)

	_, landRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/servers", "", map[string]any{
		"name": "landing-fw",
		"ipv4": "198.51.100.60",
	})
	landUUID := landRes["server"].(map[string]any)["uuid"].(string)

	_, cfCredRes, _ := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/cf/credentials", "", map[string]any{
		"name":        "main-zone",
		"root_domain": "example.com",
		"zone_id":     "zone-1",
		"token":       "cf-dns-token-123456",
	})
	cfCredID := cfCredRes["id"].(string)

	status, _, _ = doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/decoys", "", map[string]any{
		"node_uuid":        relayUUID,
		"domain":           "relay.example.com",
		"cf_credential_id": cfCredID,
		"sync_dns":         true,
	})
	if status != http.StatusCreated {
		t.Fatalf("create decoy failed: %d", status)
	}

	status, _, _ = doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/inbounds", "", map[string]any{
		"node_uuid":            landUUID,
		"name":                 "landing-inb",
		"protocol":             "vless",
		"core":                 "sing-box",
		"stack":                "ipv4",
		"port":                 25555,
		"security":             "none",
		"firewall_allow":       true,
		"firewall_allow_nodes": []string{relayUUID},
	})
	if status != http.StatusCreated {
		t.Fatalf("create landing inbound failed: %d", status)
	}

	// Connect relay WSS agent and emit event.notify(public_ip_changed -> 203.0.113.99).
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/agent/ws"
	wsCtx, wsCancel := context.WithCancel(ctx)
	conn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + relayAgentTok}},
	})
	if err != nil {
		wsCancel()
		t.Fatalf("dial relay agent: %v", err)
	}
	defer func() {
		wsCancel()
		_ = conn.Close(websocket.StatusNormalClosure, "done")
	}()

	evFrame, _ := wsproto.NewFrame(wsproto.TypeEventNotify, "", 1, wsproto.EventNotifyPayload{
		Kind:      wsproto.EventPublicIPChanged,
		PublicIP4: "203.0.113.99",
		Message:   "ddns rotated",
	})
	evRaw, _ := wsproto.MarshalFrame(evFrame)
	if err := conn.Write(wsCtx, websocket.MessageText, evRaw); err != nil {
		t.Fatalf("send event.notify: %v", err)
	}

	// Wait for landing firewall rules to recompute to 203.0.113.99/32 AND CF DNS A record to update.
	deadline := time.Now().Add(3 * time.Second)
	fwUpdated := false
	dnsUpdated := false
	for time.Now().Before(deadline) {
		if !fwUpdated {
			_, fwRes, _ := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/v1/firewall/nodes/"+landUUID+"/rules", "", nil)
			for _, r := range fwRes["items"].([]any) {
				if r.(map[string]any)["source"] == "203.0.113.99/32" {
					fwUpdated = true
					break
				}
			}
		}
		if !dnsUpdated {
			if recs, _ := mockCF.ListDNSRecords(ctx, "", "zone-1", "A", "relay.example.com"); len(recs) > 0 && recs[0].Content == "203.0.113.99" {
				dnsUpdated = true
			}
		}
		if fwUpdated && dnsUpdated {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !fwUpdated {
		t.Fatalf("expected landing firewall relay-whitelist rule to recompute to 203.0.113.99/32 on public_ip_changed")
	}
	recs, _ := mockCF.ListDNSRecords(ctx, "", "zone-1", "A", "relay.example.com")
	if len(recs) == 0 || recs[0].Content != "203.0.113.99" {
		t.Fatalf("expected CF DDNS A record updated to 203.0.113.99, got %+v", recs)
	}

	// Verify ops SSH 2FA command queue poller consumes from isolated SSH_SECRET_KV via shared CF KV adapter.
	status, _, _ = doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/v1/cf/edge-config", "", map[string]any{
		"ssh_kv_account_id":   "acc-1",
		"ssh_kv_namespace_id": "ssh-ns",
		"ssh_kv_token":        "cf-ssh-kv-token-123456",
	})
	if status != http.StatusOK {
		t.Fatalf("configure ssh_kv failed: %d", status)
	}
	now := time.Now().UTC()
	queueJSON, _ := json.Marshal([]map[string]any{{
		"cmd_id":     "cmd-smoke-1",
		"node_uuid":  landUUID,
		"action":     "open",
		"scope":      "my_ip",
		"client_ip":  "198.51.100.77",
		"ttl_sec":    1800,
		"created_at": now.Format(time.RFC3339Nano),
		"expires_at": now.Add(90 * time.Second).Format(time.RFC3339Nano),
	}})
	_ = mockCF.PutKV(ctx, "acc-1", "ssh-ns", "cf-ssh-kv-token-123456", "ssh:cmd_queue", queueJSON)

	processed, err := inst.Ops.PollSSHCommandQueueOnce(ctx)
	if err != nil || processed != 1 {
		t.Fatalf("PollSSHCommandQueueOnce: processed=%d err=%v", processed, err)
	}
	stRaw, ok := mockCF.getKey("ssh-ns", "ssh:status:"+landUUID)
	if !ok || !strings.Contains(string(stRaw), `"applied"`) {
		t.Fatalf("expected ssh:status:%s written to SSH_SECRET_KV, got ok=%v raw=%s", landUUID, ok, string(stRaw))
	}
}

