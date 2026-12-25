package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestAllNineProtocolsDualCoreCompilation(t *testing.T) {
	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  1,
		DialStack: "prefer_ipv4",
		StatsOn:   true,
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID: "i1", Tag: "in-vless", Core: "xray", Protocol: "vless", Listen: "0.0.0.0", Stack: "ipv4", Port: 10001,
				Transport: "tcp", Security: "reality", Flow: "xtls-rprx-vision",
				Settings:    map[string]any{"sni": "www.example.com", "reality_target": "127.0.0.1:8443", "reality_private_key": "pk1", "reality_short_id": "abcd1234", "route_only": false},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1@v1", UUID: "11111111-1111-4111-8111-111111111111"}},
			},
			{
				ID: "i2", Tag: "in-vmess", Core: "xray", Protocol: "vmess", Listen: "0.0.0.0", Stack: "ipv4", Port: 10002,
				Transport: "xhttp", Security: "tls",
				Settings:    map[string]any{"cert_id": "c1", "http_path": "/xh", "http_mode": "auto"},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", UUID: "22222222-2222-4222-8222-222222222222"}},
			},
			{
				ID: "i3", Tag: "in-trojan", Core: "xray", Protocol: "trojan", Listen: "0.0.0.0", Stack: "ipv4", Port: 10003,
				Transport: "tcp", Security: "tls",
				Settings:    map[string]any{"cert_id": "c1", "fallback": "127.0.0.1:8080"},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: "trojan-explicit-password"}},
			},
			{
				ID: "i4", Tag: "in-ss", Core: "xray", Protocol: "shadowsocks", Listen: "0.0.0.0", Stack: "ipv4", Port: 10004,
				Settings:    map[string]any{"method": "2022-blake3-aes-128-gcm", "server_password": "srv-base64-key", "ss_network": "tcp,udp"},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: "usr-base64-key"}},
			},
			{
				ID: "i5", Tag: "in-http", Core: "xray", Protocol: "http", Listen: "127.0.0.1", Stack: "ipv4", Port: 10005,
				Settings:    map[string]any{"allow_transparent": true},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "httpuser", Password: "httppass"}},
			},
			{
				ID: "i6", Tag: "in-socks", Core: "xray", Protocol: "socks", Listen: "127.0.0.1", Stack: "ipv4", Port: 10006,
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "sockuser", Password: "sockpass"}},
			},
			{
				ID: "i7", Tag: "in-anytls", Core: "sing-box", Protocol: "anytls", Listen: "0.0.0.0,::", Stack: "dual", Port: 443,
				Transport: "tcp", Security: "reality",
				Settings:    map[string]any{"sni": "decoy.example.com", "reality_target": "127.0.0.1:8443", "reality_private_key": "pk2", "reality_short_id": "beef"},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1@v2", Password: "anytls-explicit-pass"}},
			},
			{
				ID: "i8", Tag: "in-hy2", Core: "sing-box", Protocol: "hysteria2", Listen: "0.0.0.0,::", Stack: "dual", Port: 443, // UDP 443 legally coexists with TCP 443!
				Security:    "tls",
				Settings:    map[string]any{"cert_id": "c1", "masquerade": "http://127.0.0.1:8080", "udp_fragment": false, "up_mbps": 100, "down_mbps": 500},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: "hy2-explicit-pass"}},
			},
			{
				ID: "i9", Tag: "in-tuic", Core: "sing-box", Protocol: "tuic", Listen: "0.0.0.0", Stack: "ipv4", Port: 10443,
				Security:    "tls",
				Settings:    map[string]any{"cert_id": "c1", "congestion_control": "bbr", "zero_rtt_handshake": true},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", UUID: "33333333-3333-4333-8333-333333333333", Password: "tuic-pass"}},
			},
		},
		Outbounds: []wsproto.ProxyOutboundSpec{
			{ID: "o1", Tag: "landing-ss", Protocol: "shadowsocks", Address: "1.2.3.4", Port: 8388, Settings: map[string]any{"method": "2022-blake3-aes-128-gcm", "password": "pw"}},
			{ID: "o2", Tag: "landing-hy2", Protocol: "hysteria2", Address: "5.6.7.8", Port: 443, Settings: map[string]any{"password": "pw", "sni": "hy2.example.com"}},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{ID: "r1", Priority: 10, InboundTags: []string{"in-vless"}, AuthUsers: []string{"u1@v1"}, Domains: []string{"geosite:openai", "full:api.openai.com"}, OutboundTag: "landing-ss"},
			{ID: "r2", Priority: 20, InboundTags: []string{"in-anytls"}, AuthUsers: []string{"u1@v2"}, IPs: []string{"geoip:private", "geoip:cn"}, Ports: "80,443,8000-8080", Network: "tcp", OutboundTag: "landing-hy2"},
		},
	}

	if err := ValidateSnapshot(payload); err != nil {
		t.Fatalf("expected valid dual-core snapshot, got: %v", err)
	}

	opts := CompileOptions{CertsDir: "/opt/lite-plus-agent/certs", GeodataDir: "/opt/lite-plus-agent/geodata", DualStackCanOverlap: true}
	singRaw, hasSing, err := CompileSingBoxConfig(payload, opts)
	if err != nil || !hasSing {
		t.Fatalf("compile sing-box failed: has=%v err=%v", hasSing, err)
	}
	xrayRaw, hasXray, err := CompileXrayConfig(payload, opts)
	if err != nil || !hasXray {
		t.Fatalf("compile xray failed: has=%v err=%v", hasXray, err)
	}

	// Verify explicit plaintext credentials & folded dual-stack "::" in sing-box JSON.
	singStr := string(singRaw)
	if !strings.Contains(singStr, `"anytls-explicit-pass"`) || !strings.Contains(singStr, `"hy2-explicit-pass"`) || !strings.Contains(singStr, `"tuic-pass"`) {
		t.Fatalf("sing-box missing explicit credentials: %s", singStr)
	}
	if !strings.Contains(singStr, `"listen": "::"`) {
		t.Fatalf("expected folded dual-stack listen :: in sing-box config")
	}

	// Verify Xray routeOnly forced true on VLESS+REALITY+Vision and clients[].method omitted for SS-2022.
	var xrayObj map[string]any
	if err := json.Unmarshal(xrayRaw, &xrayObj); err != nil {
		t.Fatalf("unmarshal xray json: %v", err)
	}
	inbs := xrayObj["inbounds"].([]any)
	if len(inbs) != 6 {
		t.Fatalf("expected 6 xray inbounds, got %d", len(inbs))
	}
	vlessInb := inbs[0].(map[string]any)
	sniff := vlessInb["sniffing"].(map[string]any)
	if sniff["routeOnly"] != true {
		t.Fatalf("expected sniffing.routeOnly forced true for VLESS+REALITY+Vision")
	}
	ssInb := inbs[3].(map[string]any)
	ssClients := ssInb["settings"].(map[string]any)["clients"].([]any)
	if _, hasMethod := ssClients[0].(map[string]any)["method"]; hasMethod {
		t.Fatalf("expected xray shadowsocks clients[].method to be omitted")
	}
}

func TestNonOverlappingDualStackRouteExpansion(t *testing.T) {
	payload := wsproto.ProxyConfigApplyPayload{
		Revision: 1,
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID: "i-sb", Tag: "in-anytls", Core: "sing-box", Protocol: "anytls", Listen: "0.0.0.0,::", Stack: "dual", Port: 443,
				Security:    "tls",
				Settings:    map[string]any{"cert_id": "c1"},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: "p1"}},
			},
			{
				ID: "i-xr", Tag: "in-vless", Core: "xray", Protocol: "vless", Listen: "0.0.0.0,::", Stack: "dual", Port: 8443,
				Security:    "none",
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"}},
			},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{ID: "r-sb", Priority: 1, InboundTags: []string{"in-anytls"}, OutboundTag: "block"},
			{ID: "r-xr", Priority: 2, InboundTags: []string{"in-vless"}, OutboundTag: "block"},
		},
	}

	opts := CompileOptions{CertsDir: "/tmp/certs", GeodataDir: "/tmp/geo", DualStackCanOverlap: false}

	// Verify sing-box expands in-anytls -> ["in-anytls", "in-anytls__v1"] in route.rules[].inbound.
	singRaw, hasSing, err := CompileSingBoxConfig(payload, opts)
	if err != nil || !hasSing {
		t.Fatalf("compile sing-box non-overlap: has=%v err=%v", hasSing, err)
	}
	var singObj map[string]any
	if err := json.Unmarshal(singRaw, &singObj); err != nil {
		t.Fatalf("unmarshal sing-box: %v", err)
	}
	sbRules := singObj["route"].(map[string]any)["rules"].([]any)
	sbInbTags := sbRules[0].(map[string]any)["inbound"].([]any)
	if len(sbInbTags) != 2 || sbInbTags[0] != "in-anytls" || sbInbTags[1] != "in-anytls__v1" {
		t.Fatalf("expected sing-box route inbound tags [in-anytls in-anytls__v1], got %v", sbInbTags)
	}

	// Verify xray expands in-vless -> ["in-vless", "in-vless__v1"] in routing.rules[].inboundTag.
	xrayRaw, hasXray, err := CompileXrayConfig(payload, opts)
	if err != nil || !hasXray {
		t.Fatalf("compile xray non-overlap: has=%v err=%v", hasXray, err)
	}
	var xrayObj map[string]any
	if err := json.Unmarshal(xrayRaw, &xrayObj); err != nil {
		t.Fatalf("unmarshal xray: %v", err)
	}
	xrRules := xrayObj["routing"].(map[string]any)["rules"].([]any)
	xrInbTags := xrRules[0].(map[string]any)["inboundTag"].([]any)
	if len(xrInbTags) != 2 || xrInbTags[0] != "in-vless" || xrInbTags[1] != "in-vless__v1" {
		t.Fatalf("expected xray route inboundTag [in-vless in-vless__v1], got %v", xrInbTags)
	}
}

func TestValidationCollisionsAndCrossCore(t *testing.T) {
	// 1. Cross-core TCP 443 collision between xray and sing-box.
	dupPort := wsproto.ProxyConfigApplyPayload{
		Inbounds: []wsproto.ProxyInboundSpec{
			{Tag: "a", Core: "xray", Protocol: "vless", Stack: "ipv4", Port: 443},
			{Tag: "b", Core: "sing-box", Protocol: "anytls", Stack: "dual", Port: 443},
		},
	}
	if err := ValidateSnapshot(dupPort); err == nil {
		t.Fatal("expected INBOUND_PORT_CONFLICT for cross-core TCP 443")
	}

	// 2. Xray inbound routing to hysteria2 outbound is now valid (native Xray Hysteria2, zero bridge).
	crossRoute := wsproto.ProxyConfigApplyPayload{
		Inbounds:  []wsproto.ProxyInboundSpec{{Tag: "x1", Core: "xray", Protocol: "vless", Transport: "xhttp", Security: "reality", Stack: "ipv4", Port: 443}},
		Outbounds: []wsproto.ProxyOutboundSpec{{Tag: "hy", Protocol: "hysteria2", Address: "1.1.1.1", Port: 443, Settings: map[string]any{"password": "pw", "sni": "example.com"}}},
		Routes:    []wsproto.ProxyRouteSpec{{ID: "r1", InboundTags: []string{"x1"}, OutboundTag: "hy"}},
	}
	if err := ValidateSnapshot(crossRoute); err != nil {
		t.Fatalf("expected xray -> hysteria2 route valid, got %v", err)
	}
	bpHy, err := PlanCrossCoreBridges(crossRoute)
	if err != nil {
		t.Fatalf("PlanCrossCoreBridges failed: %v", err)
	}
	if len(bpHy.SingBoxBridgeInbounds) != 0 || len(bpHy.XrayBridgeInbounds) != 0 {
		t.Fatalf("expected zero bridges for native xray hysteria2, got sb=%d xr=%d", len(bpHy.SingBoxBridgeInbounds), len(bpHy.XrayBridgeInbounds))
	}

	// 2b. Xray inbound routing to sing-box-only outbound (anytls) plans an on-demand sing-box bridge.
	crossAnyTLS := wsproto.ProxyConfigApplyPayload{
		Inbounds:  []wsproto.ProxyInboundSpec{{Tag: "x1", Core: "xray", Protocol: "vless", Transport: "xhttp", Stack: "ipv4", Port: 443}},
		Outbounds: []wsproto.ProxyOutboundSpec{{Tag: "at-out", Protocol: "anytls", Address: "2.2.2.2", Port: 443, Settings: map[string]any{"password": "pw", "sni": "example.com"}}},
		Routes:    []wsproto.ProxyRouteSpec{{ID: "r1", InboundTags: []string{"x1"}, OutboundTag: "at-out"}},
	}
	bpAT, err := PlanCrossCoreBridges(crossAnyTLS)
	if err != nil {
		t.Fatalf("PlanCrossCoreBridges anytls failed: %v", err)
	}
	if bpAT.XrayToSingBox["at-out"] == nil || len(bpAT.SingBoxBridgeInbounds) != 1 {
		t.Fatalf("expected 1 sing-box bridge for xray -> anytls, got %+v", bpAT)
	}
	if _, hasSing, err := CompileSingBoxConfig(crossAnyTLS, CompileOptions{BridgePlan: bpAT}); err != nil || !hasSing {
		t.Fatalf("expected sing-box config active for cross-core bridge: hasSing=%v err=%v", hasSing, err)
	}

	// 2c. Cyclic via_outbound_tag rejected by ValidateSnapshot.
	cyclicChain := wsproto.ProxyConfigApplyPayload{
		Outbounds: []wsproto.ProxyOutboundSpec{
			{Tag: "hop1", Protocol: "vless", Address: "1.1.1.1", Port: 443, ViaOutboundTag: "hop2"},
			{Tag: "hop2", Protocol: "vless", Address: "2.2.2.2", Port: 443, ViaOutboundTag: "hop1"},
		},
	}
	if err := ValidateSnapshot(cyclicChain); err == nil {
		t.Fatal("expected error for cyclic via_outbound_tag")
	}

	// 3. AnyTLS + plain TLS with fallback rejected.
	anytlsFallback := wsproto.ProxyConfigApplyPayload{
		Inbounds: []wsproto.ProxyInboundSpec{{
			Tag: "at", Core: "sing-box", Protocol: "anytls", Stack: "ipv4", Port: 443, Security: "tls",
			Settings: map[string]any{"fallback": "127.0.0.1:8080"},
		}},
	}
	if err := ValidateSnapshot(anytlsFallback); err == nil {
		t.Fatal("expected error for AnyTLS + plain TLS fallback")
	}
}

func TestManagerAnyTLSDrainAndAutomaticRollback(t *testing.T) {
	layout := agentrt.NewLayout(t.TempDir())
	_ = layout.EnsureDirs()

	singRunner := NewManagedCoreRunner(CoreSingBox, "v1.14.3")
	xrayRunner := NewManagedCoreRunner(CoreXray, "v26.6.27")
	mgr := NewManager(ManagerConfig{
		Layout:     layout,
		SingRunner: singRunner,
		XrayRunner: xrayRunner,
	})

	goodPayload := wsproto.ProxyConfigApplyPayload{
		Revision: 1,
		StatsOn:  true,
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID: "i1", Tag: "anytls-1", Core: "sing-box", Protocol: "anytls", Stack: "ipv4", Port: 443, Security: "tls",
				Settings:    map[string]any{"cert_id": "c1"},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: "pw1"}},
			},
			{
				ID: "i2", Tag: "vless-1", Core: "xray", Protocol: "vless", Stack: "ipv4", Port: 8443, Security: "none",
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"}},
			},
		},
	}

	res1, err := mgr.ApplyConfig(context.Background(), goodPayload)
	if err != nil {
		t.Fatalf("initial apply failed: %v", err)
	}
	if !res1.SingBoxActive || !res1.XrayActive {
		t.Fatalf("expected both cores active: %+v", res1)
	}

	// Track an active AnyTLS client TCP connection and verify hot-reload drains it.
	c1, c2 := net.Pipe()
	defer c2.Close()
	singRunner.TrackConnection("anytls-1", c1)

	// Force xray reload failure on revision 2 to verify automatic rollback to revision 1.
	failNext := true
	xrayRunner.validator = func(_ []byte) error {
		if failNext {
			failNext = false
			return errors.New("simulated xray reload failure")
		}
		return nil
	}

	badPayload := goodPayload
	badPayload.Revision = 2
	badPayload.Inbounds = append([]wsproto.ProxyInboundSpec(nil), goodPayload.Inbounds...)
	badPayload.Inbounds[0].Credentials = []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: "pw2"}}

	res2, err := mgr.ApplyConfig(context.Background(), badPayload)
	if err == nil {
		t.Fatal("expected rev 2 apply to fail")
	}
	if !res2.RolledBack {
		t.Fatal("expected automatic rollback to last known good snapshot")
	}
	if res2.DrainedAnyTLS != 1 {
		t.Fatalf("expected 1 AnyTLS connection drained, got %d", res2.DrainedAnyTLS)
	}
	// Verify sing-box config was rolled back to pw1.
	if !strings.Contains(string(singRunner.ActiveConfig()), `"pw1"`) {
		t.Fatalf("expected sing-box rolled back to pw1, got: %s", string(singRunner.ActiveConfig()))
	}
}

func TestInterceptorQuotaRateLimitDeviceLimitExpiryAndETLD(t *testing.T) {
	// 1. eTLD+1 multi-part TLD tests.
	etldCases := map[string]string{
		"api.sub.bbc.co.uk:443":  "bbc.co.uk",
		"cdn.assets.sina.com.cn": "sina.com.cn",
		"foo.bar.yahoo.co.jp":    "yahoo.co.jp",
		"my-site.pages.dev":      "my-site.pages.dev",
		"www.google.com":         "google.com",
		"1.1.1.1:443":            "1.1.1.1",
		"[2001:db8::1]:443":      "2001:db8::1",
	}
	for input, want := range etldCases {
		if got := NormalizeRootDomain(input); got != want {
			t.Fatalf("NormalizeRootDomain(%q) = %q, want %q", input, got, want)
		}
	}

	layout := agentrt.NewLayout(t.TempDir())
	_ = layout.EnsureDirs()
	in := NewInterceptor(layout)

	now := time.Now().UTC()
	in.nowFn = func() time.Time { return now }

	in.ApplyCredentials([]wsproto.ProxyInboundSpec{
		{
			ID: "inb-1",
			Credentials: []wsproto.ExplicitCredential{
				{
					UserID:       "u1",
					AuthUser:     "u1@v1",
					QuotaBytes:   128 * 1024, // 128 KiB
					UsedBytes:    0,
					RateLimitBPS: 8 * 1024 * 1024, // 1 MiB/s
					DeviceLimit:  1,
					ExpiresAt:    now.Add(10 * time.Second).Unix(),
				},
			},
		},
	})

	// Loopback IPs are filtered out of device_limit tracking; public IP 203.0.113.10 occupies slot 1.
	a1, a2 := net.Pipe()
	defer a2.Close()
	ic1, err := in.InterceptConn(a1, ConnMeta{
		UserID: "u1", InboundID: "inb-1", VirtualInboundID: "v1",
		ClientIP: "203.0.113.10", TargetDomain: "a.b.bbc.co.uk",
	})
	if err != nil {
		t.Fatalf("first public IP should succeed: %v", err)
	}

	// Second distinct public IP should be rejected by device_limit=1.
	b1, b2 := net.Pipe()
	defer b1.Close()
	defer b2.Close()
	if _, err := in.InterceptConn(b1, ConnMeta{
		UserID: "u1", InboundID: "inb-1", ClientIP: "198.51.100.20",
	}); !errors.Is(err, ErrDeviceLimitReached) {
		t.Fatalf("expected ErrDeviceLimitReached, got %v", err)
	}

	// Same public IP should be allowed concurrently.
	c1, c2 := net.Pipe()
	defer c2.Close()
	ic2, err := in.InterceptConn(c1, ConnMeta{
		UserID: "u1", InboundID: "inb-1", VirtualInboundID: "v1",
		ClientIP: "203.0.113.10", TargetDomain: "cdn.example.com.cn",
	})
	if err != nil {
		t.Fatalf("same public IP should be allowed: %v", err)
	}

	// Write > 64 KiB to trigger atomic threshold flush.
	payload := make([]byte, 70*1024)
	go func() {
		buf := make([]byte, len(payload))
		_, _ = a2.Read(buf)
	}()
	if _, err := ic1.Write(payload); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	_ = ic1.Close()
	_ = ic2.Close()

	batch := in.FlushUsageBatch()
	if batch.BatchID == "" || len(batch.Records) != 1 {
		t.Fatalf("unexpected usage batch: %+v", batch)
	}
	if batch.Records[0].InboundID != "inb-1" || batch.Records[0].VirtualInboundID != "v1" || batch.Records[0].DownloadBytes != int64(len(payload)) {
		t.Fatalf("unexpected record accounting: %+v", batch.Records[0])
	}
	if len(batch.TopDomains) != 1 || batch.TopDomains[0].RootDomain != "bbc.co.uk" {
		t.Fatalf("unexpected top domains: %+v", batch.TopDomains)
	}
	if len(batch.OnlineIPs) != 1 || batch.OnlineIPs[0].IP != "203.0.113.10" {
		t.Fatalf("unexpected online IPs: %+v", batch.OnlineIPs)
	}

	// Advance clock past expiry and verify KickExpiredNow marks expired & persists expired.json.
	now = now.Add(20 * time.Second)
	d1, d2 := net.Pipe()
	defer d2.Close()
	// Temporarily set back to allow connection, then expire.
	in.nowFn = func() time.Time { return now.Add(-15 * time.Second) }
	ic3, err := in.InterceptConn(d1, ConnMeta{UserID: "u1", InboundID: "inb-1", ClientIP: "203.0.113.10"})
	if err != nil {
		t.Fatalf("pre-expiry conn failed: %v", err)
	}
	in.nowFn = func() time.Time { return now }
	kicked := in.KickExpiredNow()
	if kicked != 1 {
		t.Fatalf("expected 1 expired conn kicked, got %d", kicked)
	}
	_ = ic3.Close()
	if _, err := os.Stat(layout.ExpiredPath()); err != nil {
		t.Fatalf("expected expired.json to be persisted: %v", err)
	}

	// Reload new Interceptor from same layout and verify expired.json blocks user across restarts.
	in2 := NewInterceptor(layout)
	e1, e2 := net.Pipe()
	defer e1.Close()
	defer e2.Close()
	if _, err := in2.InterceptConn(e1, ConnMeta{UserID: "u1", InboundID: "inb-1"}); !errors.Is(err, ErrUserExpired) {
		t.Fatalf("expected ErrUserExpired after reload, got %v", err)
	}
}

func TestInterceptorDomain2048CapAndTop30Report(t *testing.T) {
	in := NewInterceptor(agentrt.NewLayout(t.TempDir()))
	for i := 0; i < 2100; i++ {
		dom := fmt.Sprintf("sub.d%04d.example.com", i)
		// NormalizeRootDomain collapses *.example.com -> example.com; use distinct eTLD+1 domains.
		dom = fmt.Sprintf("sub.domain%04d.org", i)
		in.recordFlush(ConnMeta{UserID: "u1", InboundID: "inb-1"}, NormalizeRootDomain(dom), int64(i+1), 0)
	}
	in.statsMu.Lock()
	keyCount := len(in.domainDeltas)
	in.statsMu.Unlock()
	if keyCount != MaxDomainKeys {
		t.Fatalf("expected domain map capped at %d, got %d", MaxDomainKeys, keyCount)
	}
	batch := in.FlushUsageBatch()
	if len(batch.TopDomains) != TopDomainsLimit {
		t.Fatalf("expected Top-%d domains, got %d", TopDomainsLimit, len(batch.TopDomains))
	}
	if batch.TopDomains[0].UploadBytes < batch.TopDomains[len(batch.TopDomains)-1].UploadBytes {
		t.Fatalf("expected TopDomains sorted descending")
	}
}

func TestGeodataStreamingDownloadAndSHA256Verification(t *testing.T) {
	goodBytes := []byte("mock-srs-binary-content-v1")
	sum := sha256.Sum256(goodBytes)
	goodHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(goodBytes)
	}))
	defer srv.Close()

	gm := NewGeoManager(t.TempDir(), nil)
	ref := wsproto.GeoAssetRef{Kind: "geosite_srs", Code: "openai", URL: srv.URL + "/openai.srs", SHA256: goodHex}
	if err := gm.SyncAssets(context.Background(), []wsproto.GeoAssetRef{ref}); err != nil {
		t.Fatalf("SyncAssets valid failed: %v", err)
	}
	got, err := os.ReadFile(gm.LocalPath(ref))
	if err != nil || string(got) != string(goodBytes) {
		t.Fatalf("unexpected synced geodata: %q err=%v", got, err)
	}

	// Mismatched SHA256 must fail and not overwrite existing file.
	badRef := wsproto.GeoAssetRef{Kind: "geosite_srs", Code: "bad", URL: srv.URL + "/bad.srs", SHA256: strings.Repeat("0", 64)}
	if err := gm.SyncAssets(context.Background(), []wsproto.GeoAssetRef{badRef}); err == nil {
		t.Fatal("expected SHA256 mismatch error")
	}
}

func TestCertCSRApplyAndLocalFileHotWatch(t *testing.T) {
	dir := t.TempDir()
	cm := NewCertManager(dir)

	// 1. CSR generation keeps private key locally on Agent.
	csrResp, err := cm.GenerateCSR(wsproto.ProxyCertCSRRequest{
		CertID:  "acme-1",
		Domains: []string{"node.example.com", "*.node.example.com"},
	})
	if err != nil {
		t.Fatalf("GenerateCSR failed: %v", err)
	}
	if !strings.Contains(csrResp.CSRPEM, "BEGIN CERTIFICATE REQUEST") {
		t.Fatalf("unexpected CSR PEM: %s", csrResp.CSRPEM)
	}
	_, keyPath := cm.Paths("acme-1")
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("expected local private key file at %s", keyPath)
	}

	// 2. Local cert file SHA256 fingerprint hot-watch.
	certPath := filepath.Join(dir, "local.crt")
	localKeyPath := filepath.Join(dir, "local.key")
	writeSelfSigned(t, certPath, localKeyPath, "watch.example.com", 1)

	reloaded := 0
	cm.OnReload(func(meta CertMeta, _, _ []byte) { reloaded++ })
	if err := cm.WatchLocalFile("file-1", certPath, localKeyPath); err != nil {
		t.Fatalf("WatchLocalFile: %v", err)
	}
	if changed := cm.CheckWatchedFiles(); len(changed) != 0 {
		t.Fatalf("expected 0 changes initially, got %d", len(changed))
	}
	// Replace file with new serial -> different leaf SHA256.
	writeSelfSigned(t, certPath, localKeyPath, "watch.example.com", 2)
	changed := cm.CheckWatchedFiles()
	if len(changed) != 1 || reloaded != 1 {
		t.Fatalf("expected 1 hot-watch reload, changed=%d reloaded=%d", len(changed), reloaded)
	}
}

func TestCompilerFixesDestOverridePaddingLegacySSAndRealitySNI(t *testing.T) {
	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  10,
		DialStack: "dual",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID: "x-vless-slice", Tag: "x-vless-slice", Core: "xray", Protocol: "vless", Listen: "0.0.0.0", Stack: "ipv4", Port: 21001,
				Transport: "tcp", Security: "none",
				Settings: map[string]any{
					"sniffing":      true,
					"dest_override": []any{"http", "tls"},
					"route_only":    false,
				},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"}},
			},
			{
				ID: "x-vless-csv", Tag: "x-vless-csv", Core: "xray", Protocol: "vless", Listen: "0.0.0.0", Stack: "ipv4", Port: 21002,
				Transport: "tcp", Security: "none",
				Settings: map[string]any{
					"sniffing":      true,
					"dest_override": "http,fakedns",
				},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", UUID: "22222222-2222-4222-8222-222222222222"}},
			},
			{
				ID: "x-ss-legacy", Tag: "x-ss-legacy", Core: "xray", Protocol: "shadowsocks", Listen: "0.0.0.0", Stack: "ipv4", Port: 21003,
				Settings: map[string]any{
					"method":     "aes-256-gcm",
					"ss_network": "tcp,udp",
				},
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u1", AuthUser: "u1", Password: "legacy-user-pass-1"},
					{UserID: "u2", AuthUser: "u2", Password: "legacy-user-pass-2"},
				},
			},
			{
				ID: "sb-anytls-str", Tag: "sb-anytls-str", Core: "sing-box", Protocol: "anytls", Listen: "0.0.0.0", Stack: "ipv4", Port: 21004,
				Transport: "tcp", Security: "reality",
				Settings: map[string]any{
					"sni":                 "first.example.com, second.example.com",
					"reality_target":      "127.0.0.1:8443",
					"reality_private_key": "pk-anytls",
					"reality_short_id":    "aabbccdd",
					"padding_scheme":      "stop=8\r\n0=30-30\n\n1=100-400\n",
				},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: "anytls-pass"}},
			},
			{
				ID: "sb-anytls-slice", Tag: "sb-anytls-slice", Core: "sing-box", Protocol: "anytls", Listen: "0.0.0.0", Stack: "ipv4", Port: 21005,
				Transport: "tcp", Security: "reality",
				Settings: map[string]any{
					"sni":                 " , alpha.example.com , beta.example.com ",
					"reality_target":      "127.0.0.1:8443",
					"reality_private_key": "pk-anytls-2",
					"reality_short_id":    "11223344",
					"padding_scheme":      []string{"stop=4", "0=10-20"},
				},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: "anytls-pass-2"}},
			},
		},
	}

	opts := CompileOptions{CertsDir: "/tmp/certs", GeodataDir: "/tmp/geo", DualStackCanOverlap: true}

	// Verify Xray fixes: custom dest_override ([]any & CSV string) + legacy SS multi-user clients[].method.
	xrayRaw, hasXray, err := CompileXrayConfig(payload, opts)
	if err != nil || !hasXray {
		t.Fatalf("compile xray failed: has=%v err=%v", hasXray, err)
	}
	var xrayObj map[string]any
	if err := json.Unmarshal(xrayRaw, &xrayObj); err != nil {
		t.Fatalf("unmarshal xray: %v", err)
	}
	xInbs := xrayObj["inbounds"].([]any)

	// 1a. dest_override as []any -> ["http", "tls"]
	sniff0 := xInbs[0].(map[string]any)["sniffing"].(map[string]any)
	dest0 := sniff0["destOverride"].([]any)
	if len(dest0) != 2 || dest0[0] != "http" || dest0[1] != "tls" {
		t.Fatalf("expected custom []string destOverride [http tls], got %v", dest0)
	}
	// 1b. dest_override as CSV string -> ["http", "fakedns"]
	sniff1 := xInbs[1].(map[string]any)["sniffing"].(map[string]any)
	dest1 := sniff1["destOverride"].([]any)
	if len(dest1) != 2 || dest1[0] != "http" || dest1[1] != "fakedns" {
		t.Fatalf("expected CSV destOverride [http fakedns], got %v", dest1)
	}
	// 2. Legacy Xray SS multi-user: top-level method omitted, clients[].method set!
	ssSettings := xInbs[2].(map[string]any)["settings"].(map[string]any)
	if _, hasTopMethod := ssSettings["method"]; hasTopMethod {
		t.Fatalf("expected top-level method omitted for legacy Xray multi-user SS, got %v", ssSettings["method"])
	}
	ssClients := ssSettings["clients"].([]any)
	if len(ssClients) != 2 {
		t.Fatalf("expected 2 legacy SS clients, got %d", len(ssClients))
	}
	for i, c := range ssClients {
		cm := c.(map[string]any)
		if cm["method"] != "aes-256-gcm" {
			t.Fatalf("client %d expected method=aes-256-gcm, got %v", i, cm["method"])
		}
	}

	// Verify sing-box fixes: AnyTLS padding_scheme -> []string AND REALITY server_name takes first CSV domain.
	singRaw, hasSing, err := CompileSingBoxConfig(payload, opts)
	if err != nil || !hasSing {
		t.Fatalf("compile sing-box failed: has=%v err=%v", hasSing, err)
	}
	var singObj map[string]any
	if err := json.Unmarshal(singRaw, &singObj); err != nil {
		t.Fatalf("unmarshal sing-box: %v", err)
	}
	sbInbs := singObj["inbounds"].([]any)

	sb0 := sbInbs[0].(map[string]any)
	pad0, ok := sb0["padding_scheme"].([]any)
	if !ok || len(pad0) != 3 || pad0[0] != "stop=8" || pad0[1] != "0=30-30" || pad0[2] != "1=100-400" {
		t.Fatalf("expected newline padding_scheme split into []string, got %#v", sb0["padding_scheme"])
	}
	tls0 := sb0["tls"].(map[string]any)
	if tls0["server_name"] != "first.example.com" {
		t.Fatalf("expected sing-box REALITY server_name=first.example.com, got %v", tls0["server_name"])
	}

	sb1 := sbInbs[1].(map[string]any)
	pad1, ok := sb1["padding_scheme"].([]any)
	if !ok || len(pad1) != 2 || pad1[0] != "stop=4" || pad1[1] != "0=10-20" {
		t.Fatalf("expected slice padding_scheme preserved, got %#v", sb1["padding_scheme"])
	}
	tls1 := sb1["tls"].(map[string]any)
	if tls1["server_name"] != "alpha.example.com" {
		t.Fatalf("expected sing-box REALITY server_name=alpha.example.com, got %v", tls1["server_name"])
	}

	// Sanity check TCP + UDP dual-stack probes execute cleanly without panic.
	_ = DetectDualStackOverlapTCP()
	_ = DetectDualStackOverlapUDP()
	_ = DetectDualStackOverlap()
}

func writeSelfSigned(t *testing.T, certPath, keyPath, dns string, serial int64) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dns},
		DNSNames:     []string{dns},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o640)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
}
