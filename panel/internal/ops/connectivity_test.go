package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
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

// ── Async Connectivity Job API Tests ───────────────────────────────────────

func newConnectivityTestMux(t *testing.T, env *opsTestEnv) (*http.ServeMux, string, string) {
	t.Helper()
	ctx := context.Background()
	mux := http.NewServeMux()
	env.svc.RegisterRoutes(mux, api.RouteDeps{
		Auth:  env.auth,
		Audit: env.audit,
		Hub:   env.hub,
	})
	nowStr := env.now.UTC().Format(time.RFC3339)
	if _, err := env.svc.db.ExecContext(ctx, `
		INSERT INTO admins(id, username, password_hash, password_enabled, totp_enabled, totp_secret_enc, totp_last_counter, created_at, updated_at)
		VALUES('admin-conn', 'admin', 'hash', 1, 0, '', 0, ?, ?)
	`, nowStr, nowStr); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	readTok, err := env.auth.CreateAPIToken(ctx, "admin-conn", "conn-read", auth.ScopeAIRead, nil)
	if err != nil {
		t.Fatalf("create read token: %v", err)
	}
	opTok, err := env.auth.CreateAPIToken(ctx, "admin-conn", "conn-op", auth.ScopeAIOperate, nil)
	if err != nil {
		t.Fatalf("create operate token: %v", err)
	}
	return mux, readTok.Token, opTok.Token
}

func doJSONReq(mux *http.ServeMux, method, path, token string, body any) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func startMockProbeAgent(
	t *testing.T,
	ctx context.Context,
	env *opsTestEnv,
	nodeUUID, token string,
	onPing func(wsproto.NetPingRequest) wsproto.NetPingResponse,
	onTrace func(wsproto.NetTracerouteRequest) wsproto.NetTracerouteResponse,
) context.CancelFunc {
	t.Helper()
	conn, cancel := connectMockAgent(t, ctx, env, nodeUUID, token)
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
				go func(fid, ftype string, r wsproto.NetPingRequest) {
					resp := wsproto.NetPingResponse{Target: r.Target, OK: true, AvgRTTMs: 11.2}
					if onPing != nil {
						resp = onPing(r)
					}
					reply, _ := wsproto.NewReply(ftype, fid, 1, resp)
					raw, _ := wsproto.MarshalFrame(reply)
					_ = conn.Write(ctx, websocket.MessageText, raw)
				}(f.RequestID, f.Type, req)
			case wsproto.TypeNetTraceroute:
				var req wsproto.NetTracerouteRequest
				_ = f.DecodePayload(&req)
				go func(fid, ftype string, r wsproto.NetTracerouteRequest) {
					resp := wsproto.NetTracerouteResponse{Target: r.Target, Reached: true}
					if onTrace != nil {
						resp = onTrace(r)
					}
					reply, _ := wsproto.NewReply(ftype, fid, 1, resp)
					raw, _ := wsproto.MarshalFrame(reply)
					_ = conn.Write(ctx, websocket.MessageText, raw)
				}(f.RequestID, f.Type, req)
			}
		}
	}()
	return func() {
		cancel()
		_ = conn.Close(websocket.StatusNormalClosure, "closed")
	}
}

func waitForConnectivityJob(t *testing.T, mux *http.ServeMux, opToken, jobID string, wantStatuses ...string) ConnectivityJobSnapshot {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rec := doJSONReq(mux, http.MethodGet, "/api/v1/monitor/connectivity/jobs/"+jobID, opToken, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET job %s returned %d body=%s", jobID, rec.Code, rec.Body.String())
		}
		var snap ConnectivityJobSnapshot
		if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
			t.Fatalf("decode job snapshot: %v", err)
		}
		if slices.Contains(wantStatuses, snap.Status) {
			return snap
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("job %s did not reach status %v in time", jobID, wantStatuses)
	return ConnectivityJobSnapshot{}
}

func TestConnectivityCapabilitiesAndAuthScopes(t *testing.T) {
	env := setupOpsTest(t)
	mux, readTok, opTok := newConnectivityTestMux(t, env)

	// Read-only token can read capabilities and gets no host filesystem paths.
	rec := doJSONReq(mux, http.MethodGet, "/api/v1/monitor/connectivity/capabilities", readTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for read-only token on capabilities, got %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"mmdb_path", "GeoLite2", "C:\\", "/etc/", "/var/", "/data/"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("capabilities leaked forbidden path token %q in %s", forbidden, body)
		}
	}
	var caps ConnectivityCapabilitiesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &caps); err != nil {
		t.Fatalf("decode caps: %v", err)
	}
	if caps.MaxMatrixNodes != 12 ||
		caps.MaxMatrixNodesPing != 16 ||
		caps.MaxMatrixNodesTrace != 12 ||
		caps.MaxPairs != 132 ||
		caps.MaxPairsPing != 240 ||
		caps.MaxPairsTrace != 132 ||
		caps.MaxDirectionalPairs != 200 ||
		caps.MaxExternalSources != 30 ||
		caps.MaxActiveJobs != 2 ||
		caps.PerNodeConcurrency != 4 {
		t.Fatalf("unexpected capabilities payload: %+v", caps)
	}

	// Read-only token is forbidden (403) on server-probe, external-probe, GET job, DELETE job.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/monitor/connectivity/server-probe"},
		{http.MethodPost, "/api/v1/monitor/connectivity/external-probe"},
		{http.MethodGet, "/api/v1/monitor/connectivity/jobs/nonexistent"},
		{http.MethodDelete, "/api/v1/monitor/connectivity/jobs/nonexistent"},
	} {
		r := doJSONReq(mux, tc.method, tc.path, readTok, map[string]any{})
		if r.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for read-only token on %s %s, got %d body=%s", tc.method, tc.path, r.Code, r.Body.String())
		}
	}

	// Operate token gets 404 for unknown job_id on GET and DELETE.
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		r := doJSONReq(mux, method, "/api/v1/monitor/connectivity/jobs/does-not-exist", opTok, nil)
		if r.Code != http.StatusNotFound || !strings.Contains(r.Body.String(), apierr.CodeNotFound) {
			t.Fatalf("expected 404 NOT_FOUND for %s unknown job, got %d body=%s", method, r.Code, r.Body.String())
		}
	}

	// Legacy modes "pair" and "bidirectional" are rejected with 400 VALIDATION_FAILED.
	for _, legacy := range []string{"pair", "bidirectional", "unknown"} {
		r := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
			"mode":         legacy,
			"source_uuids": []string{"a"},
			"target_uuids": []string{"b"},
		})
		if r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), apierr.CodeValidationFailed) {
			t.Fatalf("expected 400 VALIDATION_FAILED for legacy mode %q, got %d body=%s", legacy, r.Code, r.Body.String())
		}
	}

	// Expired finished job returns 404.
	job, _, _, err := env.svc.getConnectivityJobManager().createJob("server", "directional", false, "", "", 4, []ConnectivityJobItem{}, false)
	if err != nil {
		t.Fatalf("createJob: %v", err)
	}
	*env.now = env.now.Add(connectivityJobTTL + time.Minute)
	r := doJSONReq(mux, http.MethodGet, "/api/v1/monitor/connectivity/jobs/"+job.id, opTok, nil)
	if r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for expired job, got %d body=%s", r.Code, r.Body.String())
	}
}

func TestConnectivityServerProbeDirectionalAndRoundTripHonesty(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	env.svc.SetReturnRouteClassifier(&ReturnRouteClassifier{})
	mux, _, opTok := newConnectivityTestMux(t, env)

	srvA, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Node-A", IPv4: "1.1.1.1"})
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	srvB, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Node-B", IPv4: "8.8.8.8"})
	if err != nil {
		t.Fatalf("create B: %v", err)
	}
	srvNoIP, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Node-NoV4"})
	if err != nil {
		t.Fatalf("create NoV4: %v", err)
	}
	srvPriv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Node-Priv", IPv4: "10.0.0.5"})
	if err != nil {
		t.Fatalf("create Priv: %v", err)
	}

	var mode atomic.Value
	mode.Store("sym")
	traceFnFor := func(node string) func(wsproto.NetTracerouteRequest) wsproto.NetTracerouteResponse {
		return func(req wsproto.NetTracerouteRequest) wsproto.NetTracerouteResponse {
			switch mode.Load().(string) {
			case "sym":
				return wsproto.NetTracerouteResponse{
					Target:  req.Target,
					Reached: true,
					Hops:    []wsproto.TracerouteHop{{TTL: 1, IP: "59.43.10.1", RTTMs: 10, ASN: "AS4809"}},
				}
			case "asym":
				asn := "AS4809"
				if node == "B" {
					asn = "AS2914"
				}
				return wsproto.NetTracerouteResponse{
					Target:  req.Target,
					Reached: true,
					Hops:    []wsproto.TracerouteHop{{TTL: 1, IP: "59.43.10.1", RTTMs: 10, ASN: asn}},
				}
			case "empty":
				return wsproto.NetTracerouteResponse{
					Target:  req.Target,
					Reached: true,
					Hops:    []wsproto.TracerouteHop{{TTL: 1, RTTMs: 0}},
				}
			default:
				return wsproto.NetTracerouteResponse{Target: req.Target}
			}
		}
	}

	cancelA := startMockProbeAgent(t, ctx, env, srvA.Server.UUID, srvA.AgentToken, nil, traceFnFor("A"))
	defer cancelA()
	cancelB := startMockProbeAgent(t, ctx, env, srvB.Server.UUID, srvB.AgentToken, nil, traceFnFor("B"))
	defer cancelB()

	// Directional 1->many: self-loop excluded, missing IP and private IP become per-item errors without blocking valid edge.
	rec := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":         "directional",
		"source_uuids": []string{srvA.Server.UUID},
		"target_uuids": []string{srvA.Server.UUID, srvB.Server.UUID, srvNoIP.Server.UUID, srvPriv.Server.UUID},
		"probe_type":   "ping",
		"ping_mode":    "tcping",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for directional 1->many, got %d body=%s", rec.Code, rec.Body.String())
	}
	var accepted ConnectivityJobAcceptedResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted.Total != 3 {
		t.Fatalf("expected 3 non-self edges, got %+v", accepted)
	}
	pairSnap := waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	if pairSnap.Completed != 3 || pairSnap.Symmetric != nil || pairSnap.IncludeReturn {
		t.Fatalf("unexpected directional 1->many snapshot: %+v", pairSnap)
	}
	byTarget := map[string]ConnectivityJobItem{}
	for _, it := range pairSnap.Items {
		byTarget[it.TargetUUID] = it
	}
	if byTarget[srvB.Server.UUID].Status != connectivityItemCompleted {
		t.Fatalf("expected valid target B completed, got %+v", byTarget[srvB.Server.UUID])
	}
	if byTarget[srvNoIP.Server.UUID].ErrorCode != apierr.CodeValidationFailed {
		t.Fatalf("expected VALIDATION_FAILED for missing IP target, got %+v", byTarget[srvNoIP.Server.UUID])
	}
	if byTarget[srvPriv.Server.UUID].ErrorCode != apierr.CodeSSRFBlocked {
		t.Fatalf("expected SSRF_BLOCKED for private IP target, got %+v", byTarget[srvPriv.Server.UUID])
	}

	// Directional many->1: [A, B] -> [A] excludes self-loop A->A leaving only B->A.
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":         "directional",
		"source_uuids": []string{srvA.Server.UUID, srvB.Server.UUID},
		"target_uuids": []string{srvA.Server.UUID},
		"probe_type":   "ping",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for directional many->1, got %d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted.Total != 1 {
		t.Fatalf("expected 1 non-self edge for many->1, got %+v", accepted)
	}
	waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)

	// Directional 1->1 with include_return=true: symmetric == true
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":           "directional",
		"include_return": true,
		"source_uuids":   []string{srvA.Server.UUID},
		"target_uuids":   []string{srvB.Server.UUID},
		"probe_type":     "both",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for directional round-trip sym, got %d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	symSnap := waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	if !symSnap.IncludeReturn || symSnap.Symmetric == nil || !*symSnap.Symmetric || symSnap.SymmetryReason != "去回程骨干链路一致" {
		t.Fatalf("expected include_return=true symmetric=true, got include_return=%v sym=%+v (reason=%q)", symSnap.IncludeReturn, symSnap.Symmetric, symSnap.SymmetryReason)
	}

	// Verify instant probes do NOT write return_route_states.
	var rrCount int
	if err := env.svc.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM return_route_states`).Scan(&rrCount); err != nil {
		t.Fatalf("count return_route_states: %v", err)
	}
	if rrCount != 0 {
		t.Fatalf("expected instant connectivity probe NOT to write return_route_states, got %d rows", rrCount)
	}

	// Directional many->many with include_return=true deduplicates overlapping edges:
	// source=[A,B], target=[B,A] -> only {A->B, B->A} = 2 edges.
	mode.Store("asym")
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":           "directional",
		"include_return": true,
		"source_uuids":   []string{srvA.Server.UUID, srvB.Server.UUID},
		"target_uuids":   []string{srvB.Server.UUID, srvA.Server.UUID},
		"probe_type":     "traceroute",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for directional round-trip asym, got %d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted.Total != 2 {
		t.Fatalf("expected 2 deduplicated edges for overlapping many->many round-trip, got %+v", accepted)
	}
	asymSnap := waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	if asymSnap.Symmetric == nil || *asymSnap.Symmetric || asymSnap.SymmetryReason != "去回程骨干链路不对称" {
		t.Fatalf("expected symmetric=false, got %+v (reason=%q)", asymSnap.Symmetric, asymSnap.SymmetryReason)
	}

	// Directional round-trip: both empty transit_path -> symmetric == nil
	mode.Store("empty")
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":           "directional",
		"include_return": true,
		"source_uuids":   []string{srvA.Server.UUID},
		"target_uuids":   []string{srvB.Server.UUID},
		"probe_type":     "traceroute",
	})
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	emptySnap := waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	if emptySnap.Symmetric != nil || emptySnap.SymmetryReason == "" {
		t.Fatalf("expected symmetric=nil for empty transit_path, got %+v (reason=%q)", emptySnap.Symmetric, emptySnap.SymmetryReason)
	}

	// Directional round-trip: reverse offline -> symmetric == nil with honest reason
	cancelB()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && env.svc.isNodeConnected(srvB.Server.UUID) {
		time.Sleep(10 * time.Millisecond)
	}
	if env.svc.isNodeConnected(srvB.Server.UUID) {
		t.Fatalf("expected node B to disconnect from hub")
	}
	mode.Store("sym")
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":           "directional",
		"include_return": true,
		"source_uuids":   []string{srvA.Server.UUID},
		"target_uuids":   []string{srvB.Server.UUID},
		"probe_type":     "traceroute",
	})
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	offSnap := waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	if offSnap.Symmetric != nil || !strings.Contains(offSnap.SymmetryReason, "离线") {
		t.Fatalf("expected symmetric=nil with offline reason, got %+v (reason=%q)", offSnap.Symmetric, offSnap.SymmetryReason)
	}

	// Multi-hop reverse symmetric path: ["CN2", "NTT"] (D->C) vs ["NTT", "CN2"] (C->D) -> symmetric == true.
	var muSym sync.Mutex
	var stepOrder []string
	srvC, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Node-C", IPv4: "9.9.9.9"})
	if err != nil {
		t.Fatalf("create C: %v", err)
	}
	cancelC := startMockProbeAgent(t, ctx, env, srvC.Server.UUID, srvC.AgentToken, nil, func(req wsproto.NetTracerouteRequest) wsproto.NetTracerouteResponse {
		return wsproto.NetTracerouteResponse{
			Target:  req.Target,
			Reached: true,
			Hops: []wsproto.TracerouteHop{
				{TTL: 1, IP: "129.250.2.2", RTTMs: 10, ASN: "AS2914"},
				{TTL: 2, IP: "59.43.10.1", RTTMs: 20, ASN: "AS4809"},
			},
		}
	})
	defer cancelC()
	srvD, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Node-D", IPv4: "4.2.2.2"})
	if err != nil {
		t.Fatalf("create D: %v", err)
	}
	cancelD := startMockProbeAgent(t, ctx, env, srvD.Server.UUID, srvD.AgentToken, func(r wsproto.NetPingRequest) wsproto.NetPingResponse {
		muSym.Lock()
		stepOrder = append(stepOrder, "D:ping")
		muSym.Unlock()
		return wsproto.NetPingResponse{Target: r.Target, OK: true, AvgRTTMs: 10}
	}, func(req wsproto.NetTracerouteRequest) wsproto.NetTracerouteResponse {
		muSym.Lock()
		stepOrder = append(stepOrder, "D:trace")
		muSym.Unlock()
		return wsproto.NetTracerouteResponse{
			Target:  req.Target,
			Reached: true,
			Hops: []wsproto.TracerouteHop{
				{TTL: 1, IP: "59.43.10.1", RTTMs: 10, ASN: "AS4809"},
				{TTL: 2, IP: "129.250.2.2", RTTMs: 20, ASN: "AS2914"},
			},
		}
	})
	defer cancelD()
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":           "directional",
		"include_return": true,
		"source_uuids":   []string{srvD.Server.UUID},
		"target_uuids":   []string{srvC.Server.UUID},
		"probe_type":     "both",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for reverse-sym directional round-trip, got %d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	revSymSnap := waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	if revSymSnap.Symmetric == nil || !*revSymSnap.Symmetric {
		t.Fatalf("expected symmetric=true for reversed paths [CN2,NTT] vs [NTT,CN2], got %+v (reason=%q)", revSymSnap.Symmetric, revSymSnap.SymmetryReason)
	}
	// Verify strict serial order for probe_type: "both" (D:ping before D:trace).
	muSym.Lock()
	if !slices.Equal(stepOrder, []string{"D:ping", "D:trace"}) {
		muSym.Unlock()
		t.Fatalf("expected strict serial [D:ping D:trace] order, got %v", stepOrder)
	}
	muSym.Unlock()

	// Multi-pair directional round-trip (1->2 with include_return=true -> 4 edges) leaves top-level Symmetric nil.
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":           "directional",
		"include_return": true,
		"source_uuids":   []string{srvD.Server.UUID},
		"target_uuids":   []string{srvC.Server.UUID, srvA.Server.UUID},
		"probe_type":     "traceroute",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for multi-pair directional round-trip, got %d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted.Total != 4 {
		t.Fatalf("expected 4 edges for 1->2 round-trip, got %+v", accepted)
	}
	multiSnap := waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	if !multiSnap.IncludeReturn || multiSnap.Symmetric != nil {
		t.Fatalf("expected top-level Symmetric=nil for multi-pair round-trip, got include_return=%v sym=%+v", multiSnap.IncludeReturn, multiSnap.Symmetric)
	}

	// DELETE on already completed job returns 200 with status="completed" (does not rewrite to "canceled").
	delDone := doJSONReq(mux, http.MethodDelete, "/api/v1/monitor/connectivity/jobs/"+accepted.JobID, opTok, nil)
	if delDone.Code != http.StatusOK || !strings.Contains(delDone.Body.String(), `"completed"`) {
		t.Fatalf("expected 200 completed when deleting finished job, got %d body=%s", delDone.Code, delDone.Body.String())
	}
	stillDone := waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	if stillDone.Status != connectivityJobCompleted {
		t.Fatalf("expected completed job status unchanged, got %s", stillDone.Status)
	}

	// Missing target_uuids reports field="target_uuids".
	missRec := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":         "directional",
		"source_uuids": []string{srvD.Server.UUID},
		"target_uuids": []string{"non-existent-target-uuid"},
		"probe_type":   "ping",
	})
	if missRec.Code != http.StatusBadRequest || !strings.Contains(missRec.Body.String(), `"target_uuids"`) {
		t.Fatalf("expected 400 with field=target_uuids, got %d body=%s", missRec.Code, missRec.Body.String())
	}
}

func TestConnectivityMatrixLimitsPartialDegradationAndConcurrencyCap(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	mux, _, opTok := newConnectivityTestMux(t, env)

	// Create 31 servers to test ping matrix 16/17, trace matrix 12/13, directional 200/201, external 30/31.
	var srvs []*CreateServerResult
	uuids := make([]string, 31)
	for i := 0; i < 31; i++ {
		s, err := env.svc.CreateServer(ctx, CreateServerRequest{
			Name: fmt.Sprintf("M-%d", i),
			IPv4: fmt.Sprintf("1.1.1.%d", i+1),
		})
		if err != nil {
			t.Fatalf("create server %d: %v", i, err)
		}
		srvs = append(srvs, s)
		uuids[i] = s.Server.UUID
	}

	// Trace matrix: 13 nodes rejected (400), 12 nodes accepted (202, 132 edges).
	rec := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":         "matrix",
		"source_uuids": uuids[:13],
		"probe_type":   "both",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 13-node trace matrix, got %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":         "matrix",
		"source_uuids": uuids[:12],
		"probe_type":   "traceroute",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for 12-node trace matrix, got %d body=%s", rec.Code, rec.Body.String())
	}
	var accepted ConnectivityJobAcceptedResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted.Total != 132 {
		t.Fatalf("expected 132 edges for 12-node trace matrix, got %+v", accepted)
	}
	waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)

	// Ping matrix: 17 nodes rejected (400), 16 nodes accepted (202, 240 edges).
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":         "matrix",
		"source_uuids": uuids[:17],
		"probe_type":   "ping",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 17-node ping matrix, got %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":         "matrix",
		"source_uuids": uuids[:16],
		"probe_type":   "ping",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for 16-node ping matrix, got %d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted.Total != 240 {
		t.Fatalf("expected 240 edges for 16-node ping matrix, got %+v", accepted)
	}
	waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)

	// Directional: 15*14 - 9 = 201 edges rejected (400); 15*14 - 10 = 200 edges accepted (202).
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":         "directional",
		"source_uuids": uuids[:15],
		"target_uuids": uuids[6:20],
		"probe_type":   "ping",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 201 directional edges, got %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":         "directional",
		"source_uuids": uuids[:15],
		"target_uuids": uuids[5:19],
		"probe_type":   "ping",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for 200 directional edges, got %d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted.Total != 200 {
		t.Fatalf("expected 200 edges, got %+v", accepted)
	}
	waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)

	// Directional 500x500 short-string DoS vector must short-circuit immediately with 400 VALIDATION_FAILED.
	bigSrc := make([]string, 500)
	bigTgt := make([]string, 500)
	for i := 0; i < 500; i++ {
		bigSrc[i] = fmt.Sprintf("s%d", i)
		bigTgt[i] = fmt.Sprintf("t%d", i)
	}
	startDoS := time.Now()
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":           "directional",
		"include_return": true,
		"source_uuids":   bigSrc,
		"target_uuids":   bigTgt,
		"probe_type":     "ping",
	})
	elapsedDoS := time.Since(startDoS)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), apierr.CodeValidationFailed) {
		t.Fatalf("expected 400 VALIDATION_FAILED for 500x500 directional DoS payload, got %d body=%s", rec.Code, rec.Body.String())
	}
	if elapsedDoS > 200*time.Millisecond {
		t.Fatalf("expected 500x500 directional rejection to short-circuit fast, took %v", elapsedDoS)
	}

	// External probe: 31 sources rejected (400), 30 sources accepted (202).
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/external-probe", opTok, map[string]any{
		"source_uuids": uuids[:31],
		"target":       "1.1.1.1",
		"probe_type":   "ping",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 31 external sources, got %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/external-probe", opTok, map[string]any{
		"source_uuids": uuids[:30],
		"target":       "1.1.1.1",
		"probe_type":   "ping",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for 30 external sources, got %d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted.Total != 30 {
		t.Fatalf("expected 30 items for external probe, got %+v", accepted)
	}
	waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)

	// Partial degradation in 3-node matrix where node 2 is offline.
	var curInFlight, maxInFlight atomic.Int32
	pingFn := func(r wsproto.NetPingRequest) wsproto.NetPingResponse {
		c := curInFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if c <= prev || maxInFlight.CompareAndSwap(prev, c) {
				break
			}
		}
		time.Sleep(35 * time.Millisecond)
		curInFlight.Add(-1)
		return wsproto.NetPingResponse{Target: r.Target, OK: true, AvgRTTMs: 5.5}
	}
	cancel0 := startMockProbeAgent(t, ctx, env, srvs[0].Server.UUID, srvs[0].AgentToken, pingFn, nil)
	defer cancel0()
	cancel1 := startMockProbeAgent(t, ctx, env, srvs[1].Server.UUID, srvs[1].AgentToken, pingFn, nil)
	defer cancel1()

	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode":         "matrix",
		"source_uuids": []string{srvs[0].Server.UUID, srvs[1].Server.UUID, srvs[2].Server.UUID},
		"probe_type":   "ping",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for 3-node matrix, got %d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	snap := waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	if snap.Total != 6 || snap.Completed != 6 {
		t.Fatalf("expected 6/6 items finished, got %+v", snap)
	}
	var okCnt, offlineCnt int
	for _, it := range snap.Items {
		if it.Status == connectivityItemCompleted {
			okCnt++
		} else if it.Status == connectivityItemError && it.ErrorCode == apierr.CodeAgentOffline {
			offlineCnt++
		}
	}
	if okCnt != 4 || offlineCnt != 2 {
		t.Fatalf("expected 4 ok and 2 offline items, got ok=%d offline=%d items=%+v", okCnt, offlineCnt, snap.Items)
	}

	// Global cross-job per-node concurrency <= 4: launch 2 jobs targeting node 0 with 6 edges each.
	curInFlight.Store(0)
	maxInFlight.Store(0)
	targets6 := []string{
		srvs[1].Server.UUID, srvs[2].Server.UUID, srvs[3].Server.UUID,
		srvs[4].Server.UUID, srvs[5].Server.UUID, srvs[6].Server.UUID,
	}
	r1 := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode": "directional", "source_uuids": []string{srvs[0].Server.UUID}, "target_uuids": targets6, "probe_type": "ping",
	})
	r2 := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode": "directional", "source_uuids": []string{srvs[0].Server.UUID}, "target_uuids": targets6, "probe_type": "ping",
	})
	if r1.Code != http.StatusAccepted || r2.Code != http.StatusAccepted {
		t.Fatalf("expected both jobs accepted (202), got %d and %d", r1.Code, r2.Code)
	}
	var a1, a2 ConnectivityJobAcceptedResponse
	_ = json.Unmarshal(r1.Body.Bytes(), &a1)
	_ = json.Unmarshal(r2.Body.Bytes(), &a2)
	waitForConnectivityJob(t, mux, opTok, a1.JobID, connectivityJobCompleted)
	waitForConnectivityJob(t, mux, opTok, a2.JobID, connectivityJobCompleted)
	if got := maxInFlight.Load(); got > connectivityPerNodeConcurrency {
		t.Fatalf("expected global per-node concurrency <= %d, got %d", connectivityPerNodeConcurrency, got)
	}
}

func TestConnectivityExternalProbeValidationPortAndBackbone(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	env.svc.SetReturnRouteClassifier(&ReturnRouteClassifier{})
	env.svc.SetProbeResolver(&stubProbeResolver{
		records: map[string][]net.IPAddr{
			"dual.example": {{IP: net.ParseIP("93.184.216.34")}, {IP: net.ParseIP("2606:4700:4700::1111")}},
			"v6only.example": {{IP: net.ParseIP("2606:4700:4700::1111")}},
		},
	})
	mux, _, opTok := newConnectivityTestMux(t, env)

	srv1, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Ext-1", IPv4: "1.1.1.1"})
	if err != nil {
		t.Fatalf("create 1: %v", err)
	}
	srv2, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Ext-2", IPv4: "1.1.1.2"})
	if err != nil {
		t.Fatalf("create 2: %v", err)
	}

	var mu sync.Mutex
	var gotTraces []wsproto.NetTracerouteRequest
	traceFn := func(req wsproto.NetTracerouteRequest) wsproto.NetTracerouteResponse {
		mu.Lock()
		gotTraces = append(gotTraces, req)
		mu.Unlock()
		return wsproto.NetTracerouteResponse{
			Target:  req.Target,
			Reached: true,
			Hops: []wsproto.TracerouteHop{
				{TTL: 1, IP: "103.200.1.1", RTTMs: 4, ASN: "AS137409"},
				{TTL: 2, IP: "129.250.2.2", RTTMs: 18, ASN: "AS2914"},
			},
		}
	}
	cancel1 := startMockProbeAgent(t, ctx, env, srv1.Server.UUID, srv1.AgentToken, nil, traceFn)
	defer cancel1()
	cancel2 := startMockProbeAgent(t, ctx, env, srv2.Server.UUID, srv2.AgentToken, nil, traceFn)
	defer cancel2()

	// Private target rejected with 400 SSRF_BLOCKED.
	rec := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/external-probe", opTok, map[string]any{
		"source_uuids": []string{srv1.Server.UUID},
		"target":       "127.0.0.1",
		"probe_type":   "ping",
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), apierr.CodeSSRFBlocked) {
		t.Fatalf("expected 400 SSRF_BLOCKED, got %d body=%s", rec.Code, rec.Body.String())
	}

	// httping with domain rejected with 400 VALIDATION_FAILED (even for probe_type=both).
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/external-probe", opTok, map[string]any{
		"source_uuids": []string{srv1.Server.UUID},
		"target":       "https://dual.example/",
		"probe_type":   "both",
		"ping_mode":    "httping",
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), apierr.CodeValidationFailed) {
		t.Fatalf("expected 400 VALIDATION_FAILED for httping domain, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Multi-source dedup + ip_version: 0 prefers IPv4 + https URL port 443 passthrough + GSL -> NTT backbone.
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/external-probe", opTok, map[string]any{
		"source_uuids":   []string{srv1.Server.UUID, srv2.Server.UUID, srv1.Server.UUID},
		"target":         "https://dual.example/path",
		"ip_version":     0,
		"probe_type":     "both",
		"ping_mode":      "tcping",
		"trace_protocol": "tcp",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for external probe, got %d body=%s", rec.Code, rec.Body.String())
	}
	var accepted ConnectivityJobAcceptedResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted.Total != 2 || accepted.ResolvedIP != "93.184.216.34" || accepted.IPVersion != 4 {
		t.Fatalf("unexpected accepted external probe: %+v", accepted)
	}
	snap := waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	for _, it := range snap.Items {
		if it.Traceroute == nil || !slices.Equal(it.Traceroute.TransitPath, []string{"GSL", "NTT"}) {
			t.Fatalf("expected GSL -> NTT TransitPath, got %+v", it.Traceroute)
		}
	}
	mu.Lock()
	if len(gotTraces) != 2 || gotTraces[0].Port != 443 || gotTraces[1].Port != 443 {
		mu.Unlock()
		t.Fatalf("expected port 443 passed to traceroute, got %+v", gotTraces)
	}
	gotTraces = nil
	mu.Unlock()

	// ip_version: 0 picks IPv6 when IPv6-only, and explicit port overrides resolved port.
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/external-probe", opTok, map[string]any{
		"source_uuids":   []string{srv1.Server.UUID},
		"target":         "https://v6only.example/",
		"ip_version":     0,
		"probe_type":     "traceroute",
		"trace_protocol": "auto",
		"port":           8443,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for v6only external probe, got %d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted.ResolvedIP != "2606:4700:4700::1111" || accepted.IPVersion != 6 {
		t.Fatalf("expected IPv6 selected for v6only host, got %+v", accepted)
	}
	waitForConnectivityJob(t, mux, opTok, accepted.JobID, connectivityJobCompleted)
	mu.Lock()
	if len(gotTraces) != 1 || gotTraces[0].Port != 8443 || gotTraces[0].IPVersion != 6 {
		mu.Unlock()
		t.Fatalf("expected port 8443 and IPv6 traceroute, got %+v", gotTraces)
	}
	mu.Unlock()
}

func TestConnectivityActiveLimitCancelAndShutdown(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	mux, _, opTok := newConnectivityTestMux(t, env)

	var srvs []*CreateServerResult
	for i := 0; i < 6; i++ {
		s, err := env.svc.CreateServer(ctx, CreateServerRequest{
			Name: fmt.Sprintf("Cap-%d", i),
			IPv4: fmt.Sprintf("1.1.2.%d", i+1),
		})
		if err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
		srvs = append(srvs, s)
	}

	blockCh := make(chan struct{})
	var blockOnce sync.Once
	unblock := func() { blockOnce.Do(func() { close(blockCh) }) }
	defer unblock()

	var dispatched atomic.Int32
	cancel0 := startMockProbeAgent(t, ctx, env, srvs[0].Server.UUID, srvs[0].AgentToken, func(r wsproto.NetPingRequest) wsproto.NetPingResponse {
		dispatched.Add(1)
		select {
		case <-blockCh:
		case <-ctx.Done():
		}
		return wsproto.NetPingResponse{Target: r.Target, OK: true, AvgRTTMs: 1}
	}, nil)
	defer cancel0()

	targets := []string{
		srvs[1].Server.UUID, srvs[2].Server.UUID, srvs[3].Server.UUID,
		srvs[4].Server.UUID, srvs[5].Server.UUID,
	}

	r1 := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode": "directional", "source_uuids": []string{srvs[0].Server.UUID}, "target_uuids": targets, "probe_type": "ping",
	})
	r2 := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode": "directional", "source_uuids": []string{srvs[0].Server.UUID}, "target_uuids": targets, "probe_type": "ping",
	})
	if r1.Code != http.StatusAccepted || r2.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for first 2 jobs, got %d and %d", r1.Code, r2.Code)
	}
	var a1, a2 ConnectivityJobAcceptedResponse
	_ = json.Unmarshal(r1.Body.Bytes(), &a1)
	_ = json.Unmarshal(r2.Body.Bytes(), &a2)

	// 3rd concurrent active job returns 429.
	r3 := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode": "directional", "source_uuids": []string{srvs[0].Server.UUID}, "target_uuids": []string{srvs[1].Server.UUID}, "probe_type": "ping",
	})
	if r3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for 3rd active job, got %d body=%s", r3.Code, r3.Body.String())
	}

	// Cancel job 1 -> waits briefly for worker exit to physically release in-flight slot, then accepts replacement.
	delRec := doJSONReq(mux, http.MethodDelete, "/api/v1/monitor/connectivity/jobs/"+a1.JobID, opTok, nil)
	if delRec.Code != http.StatusOK || !strings.Contains(delRec.Body.String(), `"canceled"`) {
		t.Fatalf("expected 200 canceled on DELETE, got %d body=%s", delRec.Code, delRec.Body.String())
	}
	canceledSnap := waitForConnectivityJob(t, mux, opTok, a1.JobID, connectivityJobCanceled)
	for _, it := range canceledSnap.Items {
		if it.Status != connectivityItemCanceled {
			t.Fatalf("expected canceled items, got %+v", it)
		}
	}

	// Poll briefly for physical worker exit to decrement inFlightJobs and open the slot.
	var r4 *httptest.ResponseRecorder
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r4 = doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
			"mode": "directional", "source_uuids": []string{srvs[0].Server.UUID}, "target_uuids": []string{srvs[1].Server.UUID}, "probe_type": "ping",
		})
		if r4.Code == http.StatusAccepted {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if r4 == nil || r4.Code != http.StatusAccepted {
		t.Fatalf("expected 202 after canceling job 1, got %v", r4)
	}
	var a4 ConnectivityJobAcceptedResponse
	_ = json.Unmarshal(r4.Body.Bytes(), &a4)

	// Graceful shutdown cancels active jobs and waits cleanly.
	done := make(chan struct{})
	go func() {
		env.svc.ShutdownConnectivityJobs()
		close(done)
	}()
	unblock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("ShutdownConnectivityJobs did not return in time")
	}

	s2 := waitForConnectivityJob(t, mux, opTok, a2.JobID, connectivityJobCanceled)
	s4 := waitForConnectivityJob(t, mux, opTok, a4.JobID, connectivityJobCanceled)
	if s2.Status != connectivityJobCanceled || s4.Status != connectivityJobCanceled {
		t.Fatalf("expected active jobs canceled after shutdown, got %s and %s", s2.Status, s4.Status)
	}

	// After shutdown, creating new jobs returns 503.
	postShutdown := doJSONReq(mux, http.MethodPost, "/api/v1/monitor/connectivity/server-probe", opTok, map[string]any{
		"mode": "directional", "source_uuids": []string{srvs[0].Server.UUID}, "target_uuids": []string{srvs[1].Server.UUID}, "probe_type": "ping",
	})
	if postShutdown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after shutdown, got %d body=%s", postShutdown.Code, postShutdown.Body.String())
	}
}

func TestConnectivityBodyLimitAndFinishedJobPruning(t *testing.T) {
	env := setupOpsTest(t)
	mux, _, opTok := newConnectivityTestMux(t, env)

	// Oversized JSON body (> 64 KiB) returns 400 INVALID_ARGUMENT on both endpoints.
	huge := `{"mode":"directional","source_uuids":["` + strings.Repeat("a", maxConnectivityJSONBodyBytes+1024) + `"]}`
	for _, path := range []string{"/api/v1/monitor/connectivity/server-probe", "/api/v1/monitor/connectivity/external-probe"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(huge))
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), apierr.CodeInvalidArgument) {
			t.Fatalf("expected 400 INVALID_ARGUMENT for oversized body on %s, got %d body=%s", path, rec.Code, rec.Body.String())
		}
	}

	// pruneLocked evicts oldest finished jobs beyond maxFinishedConnectivityJobs (20).
	mgr := env.svc.getConnectivityJobManager()
	var ids []string
	for i := 0; i < maxFinishedConnectivityJobs+5; i++ {
		*env.now = env.now.Add(time.Second)
		j, _, _, err := mgr.createJob("server", "directional", false, "", "", 4, []ConnectivityJobItem{}, false)
		if err != nil {
			t.Fatalf("create finished job %d: %v", i, err)
		}
		ids = append(ids, j.id)
	}
	for i := 0; i < 5; i++ {
		if _, ok := mgr.getJob(ids[i]); ok {
			t.Fatalf("expected oldest finished job %d (%s) to be pruned", i, ids[i])
		}
	}
	for i := 5; i < len(ids); i++ {
		if _, ok := mgr.getJob(ids[i]); !ok {
			t.Fatalf("expected recent finished job %d (%s) to be retained", i, ids[i])
		}
	}
}
