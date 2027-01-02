package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type stubProbeResolver struct {
	calls   atomic.Int32
	records map[string][]net.IPAddr
	errs    map[string]error
}

func (r *stubProbeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.calls.Add(1)
	if err, ok := r.errs[host]; ok {
		return nil, err
	}
	if ips, ok := r.records[host]; ok {
		return ips, nil
	}
	return nil, errors.New("nxdomain")
}

func connectMockAgent(t *testing.T, ctx context.Context, env *opsTestEnv, nodeUUID, token string) (*websocket.Conn, context.CancelFunc) {
	t.Helper()
	agentCtx, cancel := context.WithCancel(ctx)
	wsSrv := httptest.NewServer(env.hub)
	t.Cleanup(wsSrv.Close)
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	conn, _, err := websocket.Dial(agentCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + token}},
	})
	if err != nil {
		cancel()
		t.Fatalf("dial mock agent: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = conn.Close(websocket.StatusNormalClosure, "done")
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !env.svc.isNodeConnected(nodeUUID) {
		time.Sleep(10 * time.Millisecond)
	}
	if !env.svc.isNodeConnected(nodeUUID) {
		t.Fatalf("mock agent %s did not register on hub", nodeUUID)
	}
	return conn, cancel
}

func TestValidateExternalProbeTargetSSRFVectors(t *testing.T) {
	ctx := context.Background()
	res := &stubProbeResolver{
		records: map[string][]net.IPAddr{
			"public.example":   {{IP: net.ParseIP("93.184.216.34")}},
			"private.example":  {{IP: net.ParseIP("10.0.0.8")}},
			"mixed.example":    {{IP: net.ParseIP("93.184.216.34")}, {IP: net.ParseIP("169.254.169.254")}},
			"v6public.example": {{IP: net.ParseIP("2606:4700:4700::1111")}},
		},
		errs: map[string]error{
			"fail.example": errors.New("dns timeout"),
		},
	}

	ssrfBlocked := []string{
		"0.0.0.0",
		"[::]",
		"127.0.0.1",
		"127.0.0.1:8080",
		"http://127.0.0.1/health",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"http://169.254.169.254/latest/meta-data/",
		"100.64.0.1",
		"192.0.2.1",
		"198.51.100.1",
		"203.0.113.1",
		"::1",
		"[::1]:443",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"fe80::1%eth0",
		"[fe80::1%eth0]:80",
		"fc00::1",
		"http://%2531%2532%2537%252e0%252e0%252e1/",
		"private.example",
		"mixed.example",
	}
	for _, target := range ssrfBlocked {
		_, err := validateExternalProbeTarget(ctx, target, 0, res)
		if err == nil {
			t.Fatalf("expected SSRF_BLOCKED for %q, got nil", target)
		}
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.StatusCode() != http.StatusBadRequest || ae.Code != apierr.CodeSSRFBlocked {
			t.Fatalf("expected 400 SSRF_BLOCKED for %q, got %v", target, err)
		}
	}

	validationRejected := []string{
		"",
		"   ",
		"1.1.1.1\n8.8.8.8",
		"1.1.1.1 80",
		"http://user:pass@1.1.1.1/",
		`http://1.1.1.1\@127.0.0.1`,
		"user@1.1.1.1",
		"ftp://1.1.1.1",
		"file:///etc/passwd",
		"1.1.1.1:0",
		"1.1.1.1:65536",
		"1.1.1.1:abc",
		"1.1.1.1:",
		"2130706433",
		"0x7f000001",
		"0177.0.0.1",
		"fail.example",
	}
	for _, target := range validationRejected {
		_, err := validateExternalProbeTarget(ctx, target, 0, res)
		if err == nil {
			t.Fatalf("expected VALIDATION_FAILED for %q, got nil", target)
		}
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.StatusCode() != http.StatusBadRequest || ae.Code != apierr.CodeValidationFailed {
			t.Fatalf("expected 400 VALIDATION_FAILED for %q, got %v", target, err)
		}
	}

	// Family mismatch
	if _, err := validateExternalProbeTarget(ctx, "public.example", 6, res); err == nil {
		t.Fatalf("expected family mismatch error for IPv4-only host with ipVersion=6")
	}
	if _, err := validateExternalProbeTarget(ctx, "v6public.example", 4, res); err == nil {
		t.Fatalf("expected family mismatch error for IPv6-only host with ipVersion=4")
	}

	// HTTPing rejects domain resolving to public IP with explicit contract message and zero DNS calls.
	beforeCalls := res.calls.Load()
	_, err := validateHTTPingTarget(ctx, "http://example.com", 4, res)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.CodeValidationFailed || !strings.Contains(ae.Message, "httping 不支持域名目标") {
		t.Fatalf("expected httping domain rejection, got %v", err)
	}
	if gotCalls := res.calls.Load() - beforeCalls; gotCalls != 0 {
		t.Fatalf("expected zero DNS calls for httping domain rejection, got %d", gotCalls)
	}

	// HTTPing accepts literal public IP URL (IPv4 and IPv6)
	gotHTTP, err := validateHTTPingTarget(ctx, "https://1.1.1.1:8443/cdn-cgi/trace", 4, res)
	if err != nil {
		t.Fatalf("expected literal public IP httping target accepted, got %v", err)
	}
	if !gotHTTP.IsLiteralIP || gotHTTP.Port != 8443 || gotHTTP.ResolvedIP != "1.1.1.1" {
		t.Fatalf("unexpected httping resolved target: %+v", gotHTTP)
	}
	gotHTTPv6, err := validateHTTPingTarget(ctx, "http://[2606:4700:4700::1111]:443/", 6, res)
	if err != nil {
		t.Fatalf("expected literal public IPv6 httping target accepted, got %v", err)
	}
	if !gotHTTPv6.IsLiteralIP || !gotHTTPv6.IsIPv6 || gotHTTPv6.IPVersion != 6 || gotHTTPv6.Port != 443 || gotHTTPv6.ResolvedIP != "2606:4700:4700::1111" {
		t.Fatalf("unexpected httping v6 resolved target: %+v", gotHTTPv6)
	}

	// validateRegisteredNodeIP
	for _, bad := range []string{"", "127.0.0.1", "10.0.0.1", "169.254.169.254", "1.1.1.1:80", "http://1.1.1.1", "fe80::1%eth0", "example.com"} {
		if _, err := validateRegisteredNodeIP(bad); err == nil {
			t.Fatalf("expected validateRegisteredNodeIP(%q) to fail", bad)
		}
	}
	if ip, err := validateRegisteredNodeIP("1.1.1.1"); err != nil || ip != "1.1.1.1" {
		t.Fatalf("expected 1.1.1.1 accepted, got %q %v", ip, err)
	}
	if ip, err := validateRegisteredNodeIP("2606:4700:4700::1111"); err != nil || ip != "2606:4700:4700::1111" {
		t.Fatalf("expected public IPv6 accepted, got %q %v", ip, err)
	}
}

func TestMonitorTargetsRejectSSRFAndHTTPingDomain(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	env.svc.SetProbeResolver(&stubProbeResolver{
		records: map[string][]net.IPAddr{
			"ok.example": {{IP: net.ParseIP("93.184.216.34")}},
		},
	})

	// Private target rejected with SSRF_BLOCKED
	_, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind: "latency", Name: "Local", Target: "127.0.0.1:22", Mode: "tcping",
	})
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.CodeSSRFBlocked {
		t.Fatalf("expected SSRF_BLOCKED, got %v", err)
	}

	// httping domain rejected with VALIDATION_FAILED
	_, err = env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind: "latency", Name: "HTTPDomain", Target: "https://ok.example/health", Mode: "httping",
	})
	if !errors.As(err, &ae) || ae.Code != apierr.CodeValidationFailed || !strings.Contains(ae.Message, "httping 不支持域名目标") {
		t.Fatalf("expected httping domain rejection, got %v", err)
	}

	// tcping domain accepted and original target preserved
	created, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind: "latency", Name: "TCPDomain", Target: "ok.example:443", Mode: "tcping",
	})
	if err != nil {
		t.Fatalf("expected tcping domain accepted, got %v", err)
	}
	if created.Target != "ok.example:443" {
		t.Fatalf("expected original display target preserved, got %q", created.Target)
	}

	// Update to private target rejected
	_, err = env.svc.UpdateMonitorTarget(ctx, created.ID, UpsertMonitorTargetRequest{
		Kind: "latency", Name: "TCPDomain", Target: "169.254.169.254:80", Mode: "tcping",
	})
	if !errors.As(err, &ae) || ae.Code != apierr.CodeSSRFBlocked {
		t.Fatalf("expected update SSRF_BLOCKED, got %v", err)
	}
}

func TestSchedulerSkipsLegacyHTTPingDomainAndPrivateTarget(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	env.svc.SetProbeResolver(&stubProbeResolver{
		records: map[string][]net.IPAddr{
			"legacy.example": {{IP: net.ParseIP("93.184.216.34")}},
			"valid.example":  {{IP: net.ParseIP("1.1.1.1")}},
		},
	})

	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Sched-Node", IPv4: "1.1.1.2"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	nowStr := env.now.UTC().Format(time.RFC3339)

	// Seed legacy invalid rows directly in DB bypassing CreateMonitorTarget.
	for _, row := range []struct {
		id, kind, target, mode string
	}{
		{"legacy-http-domain", "latency", "https://legacy.example/ping", "httping"},
		{"legacy-private", "latency", "127.0.0.1:22", "tcping"},
		{"legacy-private-rr", "return_route", "10.0.0.2", "traceroute"},
		{"valid-tcp-domain", "latency", "valid.example:443", "tcping"},
	} {
		if _, err := env.svc.db.ExecContext(ctx, `
			INSERT INTO monitor_targets(id, kind, name, target, mode, ip_version, isp, expected_route, default_on, apply_to_new, interval_sec, created_at, updated_at)
			VALUES(?, ?, ?, ?, ?, 4, '', '', 0, 0, 30, ?, ?)
		`, row.id, row.kind, row.id, row.target, row.mode, nowStr, nowStr); err != nil {
			t.Fatalf("seed target %s: %v", row.id, err)
		}
		if _, err := env.svc.db.ExecContext(ctx, `
			INSERT INTO monitor_bindings(target_id, node_uuid, check_cn_reachability, created_at)
			VALUES(?, ?, 0, ?)
		`, row.id, srv.Server.UUID, nowStr); err != nil {
			t.Fatalf("seed binding %s: %v", row.id, err)
		}
	}

	conn, cancelAgent := connectMockAgent(t, ctx, env, srv.Server.UUID, srv.AgentToken)
	defer cancelAgent()
	var (
		mu         sync.Mutex
		received   []wsproto.NetPingRequest
		traceCount int
	)
	go func() {
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			f, err := wsproto.UnmarshalFrame(data)
			if err != nil {
				continue
			}
			if f.Type == wsproto.TypeNetTraceroute {
				mu.Lock()
				traceCount++
				mu.Unlock()
				continue
			}
			if f.Type != wsproto.TypeNetPing {
				continue
			}
			var req wsproto.NetPingRequest
			_ = f.DecodePayload(&req)
			mu.Lock()
			received = append(received, req)
			mu.Unlock()
			reply, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.NetPingResponse{Target: req.Target, OK: true, AvgRTTMs: 12.3})
			raw, _ := wsproto.MarshalFrame(reply)
			_ = conn.Write(ctx, websocket.MessageText, raw)
		}
	}()

	env.svc.RunDueMonitorProbes(ctx, *env.now)

	mu.Lock()
	defer mu.Unlock()
	if traceCount != 0 {
		t.Fatalf("expected legacy private return_route probe to be skipped, got %d traceroute RPCs", traceCount)
	}
	if len(received) != 1 {
		t.Fatalf("expected only 1 valid probe dispatched (legacy rows skipped), got %d: %+v", len(received), received)
	}
	if received[0].Target != "1.1.1.1:443" || received[0].Mode != "tcping" {
		t.Fatalf("unexpected dispatched ping request: %+v", received[0])
	}
}

func TestServersAndTelemetryIPValidation(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)

	for _, bad := range []CreateServerRequest{
		{Name: "BadV4-1", IPv4: "not-an-ip"},
		{Name: "BadV4-2", IPv4: "1.1.1.1:80"},
		{Name: "BadV4-3", IPv4: "2606:4700:4700::1111"},
		{Name: "BadV4-4", IPv4: "1.1.1.1%eth0"},
		{Name: "BadV6-1", IPv6: "1.1.1.1"},
		{Name: "BadV6-2", IPv6: "::ffff:1.1.1.1"},
		{Name: "BadV6-3", IPv6: "fe80::1%eth0"},
		{Name: "BadV6-4", IPv6: "http://[::1]"},
	} {
		if _, err := env.svc.CreateServer(ctx, bad); err == nil {
			t.Fatalf("expected CreateServer(%+v) to fail", bad)
		}
	}

	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name: "Valid-IP-Node",
		IPv4: "1.1.1.1",
		IPv6: "2606:4700:4700::1111",
	})
	if err != nil {
		t.Fatalf("CreateServer valid failed: %v", err)
	}

	badV4 := "1.1.1.1:443"
	if _, err := env.svc.UpdateServer(ctx, srv.Server.UUID, UpdateServerRequest{IPv4: &badV4}); err == nil {
		t.Fatalf("expected UpdateServer invalid IPv4 to fail")
	}
	badV6 := "1.2.3.4"
	if _, err := env.svc.UpdateServer(ctx, srv.Server.UUID, UpdateServerRequest{IPv6: &badV6}); err == nil {
		t.Fatalf("expected UpdateServer invalid IPv6 to fail")
	}

	// Telemetry HandleMetricsSystem ignores malformed, wrong-family, and IPv4-mapped IPs.
	for _, p := range []wsproto.SystemMetricsPayload{
		{PublicIPv4: "http://127.0.0.1", PublicIPv6: "fe80::1%eth0"},
		{PublicIPv4: "2606:4700:4700::1111", PublicIPv6: "8.8.8.8"},
		{PublicIPv4: "::ffff:1.1.1.1", PublicIPv6: "::ffff:1.1.1.1"},
	} {
		badMetrics, _ := wsproto.NewFrame(wsproto.TypeMetricsSystem, "", 1, p)
		if _, err := env.svc.HandleMetricsSystem(ctx, srv.Server.UUID, badMetrics); err != nil {
			t.Fatalf("HandleMetricsSystem: %v", err)
		}
		got, _ := env.svc.GetServer(ctx, srv.Server.UUID)
		if got.IPv4 != "1.1.1.1" || got.IPv6 != "2606:4700:4700::1111" {
			t.Fatalf("invalid/wrong-family metrics IP %+v overwrote DB: v4=%q v6=%q", p, got.IPv4, got.IPv6)
		}
	}

	// EventNotify public_ip_changed ignores malformed, wrong-family, and IPv4-mapped IPs.
	for _, ev := range []wsproto.EventNotifyPayload{
		{Kind: wsproto.EventPublicIPChanged, PublicIP4: "8.8.8.8:80", PublicIP6: "not-ipv6"},
		{Kind: wsproto.EventPublicIPChanged, PublicIP4: "2606:4700:4700::2222", PublicIP6: "8.8.4.4"},
		{Kind: wsproto.EventPublicIPChanged, PublicIP4: "::ffff:1.1.1.1", PublicIP6: "::ffff:1.1.1.1"},
	} {
		badEvent, _ := wsproto.NewFrame(wsproto.TypeEventNotify, "", 1, ev)
		if _, err := env.svc.HandleEventNotify(ctx, srv.Server.UUID, badEvent); err != nil {
			t.Fatalf("HandleEventNotify: %v", err)
		}
		got, _ := env.svc.GetServer(ctx, srv.Server.UUID)
		if got.IPv4 != "1.1.1.1" || got.IPv6 != "2606:4700:4700::1111" {
			t.Fatalf("invalid/wrong-family event IP %+v overwrote DB: v4=%q v6=%q", ev, got.IPv4, got.IPv6)
		}
	}

	// Valid public_ip_changed updates DB cleanly.
	goodEvent, _ := wsproto.NewFrame(wsproto.TypeEventNotify, "", 1, wsproto.EventNotifyPayload{
		Kind:      wsproto.EventPublicIPChanged,
		PublicIP4: "8.8.8.8",
	})
	if _, err := env.svc.HandleEventNotify(ctx, srv.Server.UUID, goodEvent); err != nil {
		t.Fatalf("HandleEventNotify good: %v", err)
	}
	got, _ := env.svc.GetServer(ctx, srv.Server.UUID)
	if got.IPv4 != "8.8.8.8" || got.IPv6 != "2606:4700:4700::1111" {
		t.Fatalf("expected valid event IP update, got v4=%q v6=%q", got.IPv4, got.IPv6)
	}
}

func TestTopologyInboundPortCheckEndpoint(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	srv1, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Topo-Node-1", IPv4: "1.1.1.1"})
	if err != nil {
		t.Fatalf("CreateServer 1: %v", err)
	}
	srv2, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Topo-Node-2", IPv4: "8.8.8.8"})
	if err != nil {
		t.Fatalf("CreateServer 2: %v", err)
	}
	nowStr := env.now.UTC().Format(time.RFC3339)

	// Seed managed inbound on srv1 and external inbound.
	if _, err := env.svc.db.ExecContext(ctx, `
		INSERT INTO inbounds(id, source_type, node_uuid, name, enabled, sort_index, protocol, core, listen, stack, port, transport, security, flow, share_strategy, public_host, public_port, firewall_allow, settings_json, secrets_enc, created_at, updated_at)
		VALUES('inb-managed', 'managed', ?, 'VLESS-443', 1, 0, 'vless', 'xray', '0.0.0.0', 'ipv4', 8443, 'tcp', 'none', '', 'node', '', 0, 0, '{}', '', ?, ?),
		      ('inb-external', 'external', NULL, 'Ext-9443', 1, 1, 'vless', 'external', '0.0.0.0', 'ipv4', 9443, 'tcp', 'none', '', 'node', '', 0, 0, '{}', '', ?, ?)
	`, srv1.Server.UUID, nowStr, nowStr, nowStr, nowStr); err != nil {
		t.Fatalf("seed inbounds: %v", err)
	}

	conn, cancelAgent := connectMockAgent(t, ctx, env, srv1.Server.UUID, srv1.AgentToken)
	defer cancelAgent()
	gotReq := make(chan wsproto.NetPingRequest, 1)
	go func() {
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			f, err := wsproto.UnmarshalFrame(data)
			if err != nil || f.Type != wsproto.TypeNetPing {
				continue
			}
			var req wsproto.NetPingRequest
			_ = f.DecodePayload(&req)
			gotReq <- req
			reply, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.NetPingResponse{Target: req.Target, OK: true, AvgRTTMs: 0.4})
			raw, _ := wsproto.MarshalFrame(reply)
			_ = conn.Write(ctx, websocket.MessageText, raw)
		}
	}()

	// Valid managed inbound succeeds and sends 127.0.0.1:8443.
	body, _ := json.Marshal(map[string]string{"node_uuid": srv1.Server.UUID, "inbound_id": "inb-managed"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/inbound-port-check", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	env.svc.handleTopologyInboundPortCheck(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for managed inbound, got %d body=%s", rec.Code, rec.Body.String())
	}
	dispatched := <-gotReq
	if dispatched.Target != "127.0.0.1:8443" || dispatched.Mode != "tcping" || dispatched.Count != 2 || dispatched.TimeoutSec != 3 {
		t.Fatalf("unexpected loopback ping request: %+v", dispatched)
	}

	// Invalid JSON and empty parameters return 400.
	for _, rawBody := range []string{`{invalid`, `{}`, `{"node_uuid":"","inbound_id":"inb-managed"}`, `{"node_uuid":"` + srv1.Server.UUID + `","inbound_id":""}`} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/topology/inbound-port-check", strings.NewReader(rawBody))
		w := httptest.NewRecorder()
		env.svc.handleTopologyInboundPortCheck(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for body %q, got %d body=%s", rawBody, w.Code, w.Body.String())
		}
	}

	// Forged inbound_id, mismatched node_uuid, external inbound all return 404.
	for _, tc := range []map[string]string{
		{"node_uuid": srv1.Server.UUID, "inbound_id": "does-not-exist"},
		{"node_uuid": srv2.Server.UUID, "inbound_id": "inb-managed"},
		{"node_uuid": srv1.Server.UUID, "inbound_id": "inb-external"},
	} {
		b, _ := json.Marshal(tc)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/topology/inbound-port-check", bytes.NewReader(b))
		w := httptest.NewRecorder()
		env.svc.handleTopologyInboundPortCheck(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %+v, got %d body=%s", tc, w.Code, w.Body.String())
		}
	}
}

func TestReadOnlyTokenForbiddenOnProbeRoutesAndRPCFormatting(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	env.svc.SetProbeResolver(&stubProbeResolver{
		records: map[string][]net.IPAddr{
			"tcp.example":   {{IP: net.ParseIP("93.184.216.34")}},
			"https.example": {{IP: net.ParseIP("93.184.216.34")}},
		},
	})
	env.svc.SetReturnRouteClassifier(&ReturnRouteClassifier{})

	// Mount routes to test real auth middleware scopes.
	mux := http.NewServeMux()
	env.svc.RegisterRoutes(mux, api.RouteDeps{
		Auth:  env.auth,
		Audit: env.audit,
		Hub:   env.hub,
	})
	nowStr := env.now.UTC().Format(time.RFC3339)
	if _, err := env.svc.db.ExecContext(ctx, `
		INSERT INTO admins(id, username, password_hash, password_enabled, totp_enabled, totp_secret_enc, totp_last_counter, created_at, updated_at)
		VALUES('admin-test', 'admin', 'hash', 1, 0, '', 0, ?, ?)
	`, nowStr, nowStr); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	readTok, err := env.auth.CreateAPIToken(ctx, "admin-test", "readonly-ai", auth.ScopeAIRead, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	for _, path := range []string{"/api/v1/monitor/ping", "/api/v1/monitor/traceroute", "/api/v1/topology/inbound-port-check"} {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader([]byte(`{}`)))
		req.Header.Set("Authorization", "Bearer "+readTok.Token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for read-only token on %s, got %d body=%s", path, rec.Code, rec.Body.String())
		}
	}

	// Verify wire formatting on ping and traceroute RPC handlers.
	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "RPC-Format-Node", IPv4: "1.1.1.1"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	tgt, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind: "latency", Name: "TCP", Target: "tcp.example:443", Mode: "tcping",
	})
	if err != nil {
		t.Fatalf("CreateMonitorTarget: %v", err)
	}

	conn, cancelAgent := connectMockAgent(t, ctx, env, srv.Server.UUID, srv.AgentToken)
	defer cancelAgent()
	pingCh := make(chan wsproto.NetPingRequest, 4)
	traceCh := make(chan wsproto.NetTracerouteRequest, 4)
	go func() {
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			f, err := wsproto.UnmarshalFrame(data)
			if err != nil {
				continue
			}
			switch f.Type {
			case wsproto.TypeNetPing:
				var req wsproto.NetPingRequest
				_ = f.DecodePayload(&req)
				pingCh <- req
				reply, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.NetPingResponse{Target: req.Target, OK: true, AvgRTTMs: 10})
				raw, _ := wsproto.MarshalFrame(reply)
				_ = conn.Write(ctx, websocket.MessageText, raw)
			case wsproto.TypeNetTraceroute:
				var req wsproto.NetTracerouteRequest
				_ = f.DecodePayload(&req)
				traceCh <- req
				reply, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.NetTracerouteResponse{
					Target:  req.Target,
					Reached: true,
					Hops: []wsproto.TracerouteHop{
						{TTL: 1, IP: "59.43.10.1", RTTMs: 12.0, ASN: "AS4809"},
					},
				})
				raw, _ := wsproto.MarshalFrame(reply)
				_ = conn.Write(ctx, websocket.MessageText, raw)
			}
		}
	}()

	// Passing valid target_id must NOT skip SSRF validation on req.Target.
	badPing, _ := json.Marshal(map[string]any{
		"node_uuid": srv.Server.UUID,
		"target_id": tgt.ID,
		"target":    "127.0.0.1:22",
		"mode":      "tcping",
	})
	rec := httptest.NewRecorder()
	env.svc.handleRunPingRPC(rec, httptest.NewRequest(http.MethodPost, "/api/v1/monitor/ping", bytes.NewReader(badPing)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), apierr.CodeSSRFBlocked) {
		t.Fatalf("expected 400 SSRF_BLOCKED even with target_id, got %d body=%s", rec.Code, rec.Body.String())
	}

	// tcping domain resolves to ip:port
	tcpPing, _ := json.Marshal(map[string]any{"node_uuid": srv.Server.UUID, "target": "tcp.example:443", "mode": "tcping"})
	rec = httptest.NewRecorder()
	env.svc.handleRunPingRPC(rec, httptest.NewRequest(http.MethodPost, "/api/v1/monitor/ping", bytes.NewReader(tcpPing)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for tcping, got %d body=%s", rec.Code, rec.Body.String())
	}
	if p := <-pingCh; p.Target != "93.184.216.34:443" {
		t.Fatalf("expected tcping target 93.184.216.34:443, got %q", p.Target)
	}

	// icmp IPv6 sends bare IP with no brackets and no port
	icmpV6, _ := json.Marshal(map[string]any{"node_uuid": srv.Server.UUID, "target": "[2606:4700:4700::1111]:443", "mode": "icmp"})
	rec = httptest.NewRecorder()
	env.svc.handleRunPingRPC(rec, httptest.NewRequest(http.MethodPost, "/api/v1/monitor/ping", bytes.NewReader(icmpV6)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for icmp v6, got %d body=%s", rec.Code, rec.Body.String())
	}
	if p := <-pingCh; p.Target != "2606:4700:4700::1111" {
		t.Fatalf("expected bare IPv6 icmp target, got %q", p.Target)
	}

	// tcp traceroute with https:// URL propagates port 443 and response includes transit_path
	traceBody, _ := json.Marshal(map[string]any{
		"node_uuid": srv.Server.UUID,
		"target":    "https://https.example/test",
		"protocol":  "auto",
		"isp":       "telecom",
	})
	rec = httptest.NewRecorder()
	env.svc.handleRunTracerouteRPC(rec, httptest.NewRequest(http.MethodPost, "/api/v1/monitor/traceroute", bytes.NewReader(traceBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for traceroute, got %d body=%s", rec.Code, rec.Body.String())
	}
	tr := <-traceCh
	if tr.Target != "93.184.216.34" || tr.IPVersion != 4 || tr.Port != 443 {
		t.Fatalf("unexpected traceroute request sent to agent: %+v", tr)
	}
	var traceResp wsproto.NetTracerouteResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &traceResp); err != nil {
		t.Fatalf("decode trace response: %v", err)
	}
	if len(traceResp.TransitPath) == 0 || traceResp.TransitPath[0] != "CN2" {
		t.Fatalf("expected TransitPath to pass through CN2, got %+v", traceResp.TransitPath)
	}
}
