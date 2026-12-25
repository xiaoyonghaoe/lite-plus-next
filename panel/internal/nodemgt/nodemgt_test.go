package nodemgt_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type mockHub struct {
	mu          sync.Mutex
	online      map[string]bool
	sent        []sentFrame
	rpcHandler  func(nodeUUID, frameType string, payload any) (wsproto.Frame, error)
	handlers    map[string]ws.FrameHandler
	stateHooks  []ws.NodeStateHook
}

type sentFrame struct {
	NodeUUID string
	Frame    wsproto.Frame
}

func newMockHub(onlineNodes ...string) *mockHub {
	m := &mockHub{
		online:   make(map[string]bool),
		handlers: make(map[string]ws.FrameHandler),
	}
	for _, n := range onlineNodes {
		m.online[n] = true
	}
	return m
}

func (m *mockHub) SendFrame(nodeUUID string, frame wsproto.Frame) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.online[nodeUUID] {
		return apierr.New(503, apierr.CodeAgentOffline, "offline")
	}
	m.sent = append(m.sent, sentFrame{NodeUUID: nodeUUID, Frame: frame})
	return nil
}

func (m *mockHub) CallRPC(_ context.Context, nodeUUID, frameType string, payload any) (wsproto.Frame, error) {
	m.mu.Lock()
	online := m.online[nodeUUID]
	fn := m.rpcHandler
	if online {
		if reqFrame, err := wsproto.NewFrame(frameType, "req", 1, payload); err == nil {
			m.sent = append(m.sent, sentFrame{NodeUUID: nodeUUID, Frame: reqFrame})
		}
	}
	m.mu.Unlock()
	if !online {
		return wsproto.Frame{}, apierr.New(503, apierr.CodeAgentOffline, "offline")
	}
	if fn != nil {
		return fn(nodeUUID, frameType, payload)
	}
	return wsproto.NewFrame(frameType, "req", 1, wsproto.GenericAckResponse{OK: true})
}

func (m *mockHub) OnlineNodes() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for k, v := range m.online {
		if v {
			out = append(out, k)
		}
	}
	return out
}

func (m *mockHub) RegisterHandler(frameType string, handler ws.FrameHandler) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.handlers[frameType] = handler
}

func (m *mockHub) OnNodeState(fn ws.NodeStateHook) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stateHooks = append(m.stateHooks, fn)
}

func (m *mockHub) countFrames(nodeUUID, frameType string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := 0
	for _, sf := range m.sent {
		if (nodeUUID == "" || sf.NodeUUID == nodeUUID) && sf.Frame.Type == frameType {
			c++
		}
	}
	return c
}

type stubCFAPI struct {
	mu      sync.Mutex
	records map[string][]cf.DNSRecord
}

func (s *stubCFAPI) VerifyToken(context.Context, string, string) (cf.VerifyResult, error) {
	return cf.VerifyResult{Valid: true, Status: "active"}, nil
}
func (s *stubCFAPI) ListDNSRecords(_ context.Context, _, zoneID, recType, name string) ([]cf.DNSRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []cf.DNSRecord
	for _, r := range s.records[zoneID] {
		if (recType == "" || r.Type == recType) && (name == "" || r.Name == name) {
			out = append(out, r)
		}
	}
	return out, nil
}
func (s *stubCFAPI) CreateDNSRecord(_ context.Context, _, zoneID string, rec cf.DNSRecord) (cf.DNSRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records == nil {
		s.records = make(map[string][]cf.DNSRecord)
	}
	rec.ID = "id-" + rec.Name + "-" + rec.Type
	s.records[zoneID] = append(s.records[zoneID], rec)
	return rec, nil
}
func (s *stubCFAPI) UpdateDNSRecord(_ context.Context, _, zoneID, id string, rec cf.DNSRecord) (cf.DNSRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec.ID = id
	for i := range s.records[zoneID] {
		if s.records[zoneID][i].ID == id {
			s.records[zoneID][i] = rec
		}
	}
	return rec, nil
}
func (s *stubCFAPI) DeleteDNSRecord(_ context.Context, _, zoneID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var kept []cf.DNSRecord
	for _, r := range s.records[zoneID] {
		if r.ID != id {
			kept = append(kept, r)
		}
	}
	s.records[zoneID] = kept
	return nil
}
func (s *stubCFAPI) PutKV(context.Context, string, string, string, string, []byte) error { return nil }
func (s *stubCFAPI) GetKV(context.Context, string, string, string, string) ([]byte, bool, error) {
	return nil, false, nil
}
func (s *stubCFAPI) DeleteKV(context.Context, string, string, string, string) error { return nil }

type stubTXT struct {
	mu  sync.Mutex
	val string
}

func (t *stubTXT) LookupTXT(_ context.Context, _ string) ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return []string{t.val}, nil
}

type mockACME struct {
	mu        sync.Mutex
	expiresIn time.Duration
	calls     int
}

func (m *mockACME) IssueDNS01(ctx context.Context, domains []string, csrDER []byte, present func(ctx context.Context, domain, txtValue string) (func(context.Context) error, error)) (nodemgt.ACMEIssueResult, error) {
	m.mu.Lock()
	m.calls++
	expIn := m.expiresIn
	if expIn == 0 {
		expIn = 90 * 24 * time.Hour
	}
	m.mu.Unlock()
	if present != nil && len(domains) > 0 {
		cleanup, err := present(ctx, strings.TrimPrefix(domains[0], "*."), "acme-test-val")
		if err != nil {
			return nodemgt.ACMEIssueResult{}, err
		}
		if cleanup != nil {
			defer func() { _ = cleanup(context.Background()) }()
		}
	}
	return nodemgt.ACMEIssueResult{
		CertPEM:           "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
		Issuer:            "Let's Encrypt Test",
		FingerprintSHA256: "deadbeef",
		ExpiresAt:         time.Now().UTC().Add(expIn),
	}, nil
}

func setupTestEnv(t *testing.T) (*db.Store, *crypto.KeyRing, *mockHub, *cf.Service, *nodemgt.Service) {
	t.Helper()
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "nodemgt.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x77}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	hub := newMockHub("node-relay", "node-land")
	cfAPI := &stubCFAPI{}
	cfSvc := cf.NewService(store.DB, kr, cfAPI)
	cfSvc.SetTXTResolver(&stubTXT{val: "acme-test-val"}, time.Millisecond, 0)

	svc := nodemgt.NewService(store.DB, kr, hub, cfSvc)
	svc.SetACMEIssuer(&mockACME{})

	// Seed two servers: node-relay (dual-stack, firewall capable) & node-land (IPv4 only, firewall capable).
	insertServer(t, store.DB, "node-relay", "US-Relay", "1.1.1.10", "2001:db8::10", true, true)
	insertServer(t, store.DB, "node-land", "US-Landing", "2.2.2.20", "", true, true)
	insertServer(t, store.DB, "node-nocap", "NoFW-Node", "3.3.3.30", "", true, false)

	return store, kr, hub, cfSvc, svc
}

func insertServer(t *testing.T, sqlDB *sql.DB, uuid, name, ipv4, ipv6 string, online, fwCap bool) {
	t.Helper()
	now := db.FormatUTC(db.NowUTC())
	caps := `{}`
	if fwCap {
		caps = `{"remote_protocol":2,"firewall":true,"firewall_version":1,"protection":true}`
	}
	on := 0
	if online {
		on = 1
	}
	_, err := sqlDB.Exec(`
		INSERT INTO servers(uuid, name, token_hash, ipv4, ipv6, online, capabilities_json, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, uuid, name, "hash-"+uuid, ipv4, ipv6, on, caps, now, now)
	if err != nil {
		t.Fatalf("insert server %s: %v", uuid, err)
	}
}

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }
func strPtr(s string) *string { return &s }

func TestInboundProtocolMatrixFallbackAndPortCollision(t *testing.T) {
	ctx := context.Background()
	_, _, _, cfSvc, svc := setupTestEnv(t)

	// Create a local file cert for TLS tests.
	cert, _, err := svc.CreateCert(ctx, nodemgt.CertInput{
		Mode:     "file",
		Domain:   "us1.example.com",
		NodeUUID: "node-relay",
		CertPath: "/opt/lite-plus-agent/certs/us1.crt",
		KeyPath:  "/opt/lite-plus-agent/certs/us1.key",
	})
	if err != nil {
		t.Fatalf("create file cert: %v", err)
	}
	_ = cfSvc

	// 1. Reject wireguard protocol
	if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "wg", Protocol: "wireguard", Port: 51820,
	}); err == nil {
		t.Fatalf("expected wireguard to be rejected")
	}

	// 2. Core lock: anytls/hysteria2/tuic reject xray
	for _, proto := range []string{"anytls", "hysteria2", "tuic"} {
		if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
			NodeUUID: "node-relay", Name: proto, Protocol: proto, Core: "xray", Port: 443,
		}); err == nil {
			t.Fatalf("expected %s on xray to be rejected", proto)
		}
	}

	// 3. xhttp & http.allow_transparent rejected on sing-box
	if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "vless-xhttp-sb", Protocol: "vless", Core: "sing-box",
		Port: 8443, Transport: "xhttp", Security: "tls", CertID: cert.ID,
	}); err == nil {
		t.Fatalf("expected xhttp on sing-box to be rejected")
	}
	if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "http-tr-sb", Protocol: "http", Core: "sing-box",
		Port: 8081, Settings: nodemgt.InboundSettings{AllowTransparent: true},
	}); err == nil {
		t.Fatalf("expected allow_transparent on sing-box to be rejected")
	}

	// 4. VLESS + TCP + REALITY auto-defaults flow="xtls-rprx-vision", forces sniffing route_only=true, auto-generates X25519 + shortId.
	vlessReality, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "VLESS-REALITY", Protocol: "vless", Core: "xray",
		Port: 443, Stack: "ipv4", Transport: "tcp", Security: "reality",
		Settings: nodemgt.InboundSettings{
			RealityDest: "127.0.0.1:8443",
			SNI:         "us1.example.com",
			Sniffing:    boolPtr(true),
			RouteOnly:   boolPtr(false), // MUST be overridden to true!
		},
	})
	if err != nil {
		t.Fatalf("create vless+reality failed: %v", err)
	}
	if vlessReality.Flow != "xtls-rprx-vision" {
		t.Fatalf("expected auto-default flow=xtls-rprx-vision, got %q", vlessReality.Flow)
	}
	if vlessReality.Settings.RouteOnly == nil || !*vlessReality.Settings.RouteOnly {
		t.Fatalf("expected sniffing route_only forced to true on REALITY/Vision")
	}
	if vlessReality.Settings.RealityPublicKey == "" || len(vlessReality.Settings.RealityShortID) != 8 {
		t.Fatalf("expected auto-generated X25519 pubkey and 8-hex shortId, got %+v", vlessReality.Settings)
	}

	// 5. Reject udp443 flow on sing-box
	if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "sb-vless-udp443", Protocol: "vless", Core: "sing-box",
		Port: 1443, Transport: "tcp", Security: "tls", CertID: cert.ID, Flow: strPtr("xtls-rprx-vision-udp443"),
	}); err == nil {
		t.Fatalf("expected xtls-rprx-vision-udp443 to be rejected on sing-box")
	}

	// 6. Dual-loopback fallback strict validation:
	// 6a. Forbid fallback on AnyTLS+TLS, sing-box VLESS+TLS, VMess+TLS, TUIC, SS, HTTP, SOCKS
	forbiddenFallbackCases := []nodemgt.InboundInput{
		{NodeUUID: "node-relay", Name: "anytls-tls-fb", Protocol: "anytls", Core: "sing-box", Port: 2001, Security: "tls", CertID: cert.ID, Settings: nodemgt.InboundSettings{Fallback: "127.0.0.1:8080"}},
		{NodeUUID: "node-relay", Name: "sb-vless-tls-fb", Protocol: "vless", Core: "sing-box", Port: 2002, Security: "tls", CertID: cert.ID, Settings: nodemgt.InboundSettings{Fallback: "127.0.0.1:8080"}},
		{NodeUUID: "node-relay", Name: "vmess-tls-fb", Protocol: "vmess", Core: "xray", Port: 2003, Security: "tls", CertID: cert.ID, Settings: nodemgt.InboundSettings{Fallback: "127.0.0.1:8080"}},
		{NodeUUID: "node-relay", Name: "tuic-fb", Protocol: "tuic", Core: "sing-box", Port: 2004, Security: "tls", CertID: cert.ID, Settings: nodemgt.InboundSettings{Fallback: "127.0.0.1:8080"}},
		{NodeUUID: "node-relay", Name: "ss-fb", Protocol: "shadowsocks", Core: "xray", Port: 2005, Settings: nodemgt.InboundSettings{Fallback: "127.0.0.1:8080"}},
		{NodeUUID: "node-relay", Name: "http-fb", Protocol: "http", Core: "xray", Port: 2006, Settings: nodemgt.InboundSettings{Fallback: "127.0.0.1:8080"}},
		{NodeUUID: "node-relay", Name: "socks-fb", Protocol: "socks", Core: "xray", Port: 2007, Settings: nodemgt.InboundSettings{Fallback: "127.0.0.1:8080"}},
		// Wrong loopback port: REALITY -> 8080 or Trojan+TLS -> 8443
		{NodeUUID: "node-relay", Name: "anytls-reality-8080", Protocol: "anytls", Core: "sing-box", Port: 2008, Security: "reality", Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8080"}},
		{NodeUUID: "node-relay", Name: "trojan-8443", Protocol: "trojan", Core: "xray", Port: 2009, Security: "tls", CertID: cert.ID, Settings: nodemgt.InboundSettings{Fallback: "127.0.0.1:8443"}},
		{NodeUUID: "node-relay", Name: "hy2-8443", Protocol: "hysteria2", Core: "sing-box", Port: 2010, Security: "tls", CertID: cert.ID, Settings: nodemgt.InboundSettings{Masquerade: "http://127.0.0.1:8443"}},
	}
	for _, tc := range forbiddenFallbackCases {
		if _, _, err := svc.CreateInbound(ctx, tc); err == nil {
			t.Fatalf("expected fallback validation error for %s", tc.Name)
		}
	}

	// 6b. Valid plaintext fallback on Trojan+TLS, Xray VLESS+TLS, and Hysteria2 masquerade on UDP 443 (coexists with TCP 443!).
	hy2, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "HY2-443", Protocol: "hysteria2", Core: "sing-box",
		Port: 443, Stack: "ipv4", Security: "tls", CertID: cert.ID,
		Settings: nodemgt.InboundSettings{Masquerade: "http://127.0.0.1:8080"},
	})
	if err != nil {
		t.Fatalf("expected UDP 443 hysteria2 to coexist with TCP 443 VLESS: %v", err)
	}
	if hy2.Core != "sing-box" || hy2.Transport != "quic" {
		t.Fatalf("unexpected hy2 normalization: %+v", hy2)
	}

	// 7. Same-node (l4_proto, stack, port) collision across xray & sing-box:
	// AnyTLS (sing-box TCP 443 ipv4) MUST conflict with VLESS-REALITY (xray TCP 443 ipv4)!
	_, _, err = svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "AnyTLS-Conflict", Protocol: "anytls", Core: "sing-box",
		Port: 443, Stack: "ipv4", Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443"},
	})
	apiErr, ok := err.(*apierr.Error)
	if !ok || apiErr.Code != apierr.CodeInboundPortConflict || !strings.Contains(apiErr.Message, "VLESS-REALITY") {
		t.Fatalf("expected INBOUND_PORT_CONFLICT naming VLESS-REALITY, got %v", err)
	}

	// 8. SS-2022 multi-user forbids chacha20-poly1305; allows aes-128-gcm and aes-256-gcm.
	if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "ss-bad", Protocol: "shadowsocks", Port: 9001,
		Settings: nodemgt.InboundSettings{SSMethod: "2022-blake3-chacha20-poly1305"},
	}); err == nil {
		t.Fatalf("expected 2022-blake3-chacha20-poly1305 to be rejected")
	}

	// 9. Stack validation against target server's actual public IPv4/IPv6 (node-land has no IPv6!).
	if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-land", Name: "dual-fail", Protocol: "shadowsocks", Port: 9002, Stack: "dual",
	}); err == nil {
		t.Fatalf("expected stack=dual to fail on IPv4-only server node-land")
	}

	// 10. Atomic reorder
	if err := svc.ReorderInbounds(ctx, []string{hy2.ID, vlessReality.ID}); err != nil {
		t.Fatalf("reorder failed: %v", err)
	}
	list, _ := svc.ListInbounds(ctx, "node-relay", "")
	if len(list) != 2 || list[0].ID != hy2.ID || list[1].ID != vlessReality.ID {
		t.Fatalf("expected reordered list [hy2, vless], got %+v", list)
	}
}

func TestFirewallLinkageDenyOthersRelayWhitelistAndIPChange(t *testing.T) {
	ctx := context.Background()
	store, _, _, _, svc := setupTestEnv(t)

	// 1. Firewall capability check rejects node without firewall capability when enabling linkage.
	_, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-nocap", Name: "no-cap", Protocol: "shadowsocks", Port: 8388,
		FirewallAllow: boolPtr(true),
	})
	if apiErr, ok := err.(*apierr.Error); !ok || apiErr.Code != apierr.CodeFirewallCapabilityRequired {
		t.Fatalf("expected FIREWALL_CAPABILITY_REQUIRED, got %v", err)
	}

	// 2. Landing inbound with firewall_allow_nodes=["node-relay"]:
	//    - Generates /32 allow rule for node-relay + automatic [deny-others] catch-all deny rule at next priority!
	//    - Auto-sets max_conns_per_ip=0 when omitted so relay traffic is never throttled!
	landInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:           "node-land",
		Name:               "Chicago-Landing",
		Protocol:           "shadowsocks",
		Port:               18388,
		Stack:              "ipv4",
		FirewallAllow:      boolPtr(true),
		FirewallAllowNodes: []string{"node-relay"},
		Settings:           nodemgt.InboundSettings{SSNetwork: "tcp"},
	})
	if err != nil {
		t.Fatalf("create landing inbound: %v", err)
	}
	if landInb.MaxConnsPerIP != 0 {
		t.Fatalf("expected max_conns_per_ip auto-set to 0 when firewall_allow_nodes is non-empty, got %d", landInb.MaxConnsPerIP)
	}

	type fwRule struct {
		Action, Proto, Source, Comment string
		Priority                       int
	}
	loadRules := func(inboundID string) []fwRule {
		rows, _ := store.DB.Query(`SELECT action, protocol, source, comment, priority FROM firewall_rules WHERE inbound_id = ? ORDER BY priority ASC`, inboundID)
		defer rows.Close()
		var out []fwRule
		for rows.Next() {
			var r fwRule
			_ = rows.Scan(&r.Action, &r.Proto, &r.Source, &r.Comment, &r.Priority)
			out = append(out, r)
		}
		return out
	}
	rules := loadRules(landInb.ID)
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules (allow relay + [deny-others]), got %+v", rules)
	}
	if rules[0].Action != "allow" || rules[0].Source != "1.1.1.10/32" || rules[1].Action != "deny" || !strings.Contains(rules[1].Comment, "[deny-others]") || rules[1].Priority != rules[0].Priority+1 {
		t.Fatalf("unexpected firewall rules: %+v", rules)
	}

	// 3. When explicit max_conns_per_ip > 0 with firewall_allow_nodes, relay IP MUST be added to protection whitelist!
	_, _, err = svc.UpdateInbound(ctx, landInb.ID, nodemgt.InboundInput{
		MaxConnsPerIP: intPtr(60),
	})
	if err != nil {
		t.Fatalf("update max_conns_per_ip: %v", err)
	}
	var wlJSON string
	if err := store.DB.QueryRow(`SELECT whitelist_json FROM protection_node_configs WHERE node_uuid = 'node-land'`).Scan(&wlJSON); err != nil {
		t.Fatalf("load protection config: %v", err)
	}
	if !strings.Contains(wlJSON, "1.1.1.10/32") {
		t.Fatalf("expected relay IP 1.1.1.10/32 whitelisted in dynamic protection, got %s", wlJSON)
	}

	// 4. OnServerIPChanged recomputes landing firewall rule & protection whitelist when relay changes IP!
	_, _ = store.DB.Exec(`UPDATE servers SET ipv4 = '9.9.9.9' WHERE uuid = 'node-relay'`)
	if err := svc.OnServerIPChanged(ctx, "node-relay"); err != nil {
		t.Fatalf("OnServerIPChanged: %v", err)
	}
	rulesAfter := loadRules(landInb.ID)
	if len(rulesAfter) != 2 || rulesAfter[0].Source != "9.9.9.9/32" {
		t.Fatalf("expected recomputed allow rule for 9.9.9.9/32, got %+v", rulesAfter)
	}

	// 5. DeleteInbound unlinks firewall rules and removes inb-<id> protection policy.
	if _, err := svc.DeleteInbound(ctx, landInb.ID, false); err != nil {
		t.Fatalf("delete inbound: %v", err)
	}
	if left := loadRules(landInb.ID); len(left) != 0 {
		t.Fatalf("expected firewall rules unlinked before delete, got %+v", left)
	}
}

func TestVirtualInboundsThreeTableSeparationAndSnapshot(t *testing.T) {
	ctx := context.Background()
	store, _, _, _, svc := setupTestEnv(t)

	inb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "US-Entry", Protocol: "vless", Core: "xray",
		Port: 8443, Stack: "ipv4", Transport: "tcp", Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443"},
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	// Virtual inbound rejects empty, '#', ',' and duplicates, accepts arbitrary Chinese!
	for _, bad := range []string{"", "   ", "bad#name", "bad,name"} {
		if _, err := svc.CreateVirtualInbound(ctx, inb.ID, bad); err == nil {
			t.Fatalf("expected invalid virtual inbound name %q rejected", bad)
		}
	}
	vinb, err := svc.CreateVirtualInbound(ctx, inb.ID, "芝加哥家宽")
	if err != nil {
		t.Fatalf("create Chinese virtual inbound: %v", err)
	}

	// Create user granted BOTH physical inbound & virtual inbound.
	user, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username:   "alice",
		QuotaBytes: func() *int64 { v := int64(1024 * 1024 * 100); return &v }(),
		Grants: &[]nodemgt.GrantRef{
			{InboundID: inb.ID},
			{InboundID: inb.ID, VirtualInboundID: &vinb.ID},
		},
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if len(user.Subscriptions) != 1 || len(user.Subscriptions[0].Token) != 32 {
		t.Fatalf("expected default 32-hex subscription token, got %+v", user.Subscriptions)
	}

	snap1, err := svc.CompileNodeSnapshot(ctx, "node-relay")
	if err != nil {
		t.Fatalf("compile snapshot: %v", err)
	}
	if len(snap1.Inbounds) != 1 || len(snap1.Inbounds[0].Credentials) != 2 {
		t.Fatalf("expected 2 explicit credentials in snapshot, got %+v", snap1.Inbounds)
	}
	var origVirtUUID, origAuthUser string
	for _, c := range snap1.Inbounds[0].Credentials {
		if c.VirtualInboundID != "" {
			origVirtUUID = c.UUID
			origAuthUser = c.AuthUser
		}
	}
	if origVirtUUID == "" || origAuthUser != nodemgt.AuthUserKey(user.ID, &vinb.ID) {
		t.Fatalf("unexpected virtual credential: uuid=%q auth_user=%q", origVirtUUID, origAuthUser)
	}

	// In-place rename virtual inbound -> auth_user & UUID stay 100% identical (zero disconnect!).
	renamed, err := svc.RenameVirtualInbound(ctx, inb.ID, vinb.ID, "纽约家宽-新名")
	if err != nil || renamed.ID != vinb.ID || renamed.Name != "纽约家宽-新名" {
		t.Fatalf("rename virtual inbound failed: %+v err=%v", renamed, err)
	}

	// Three-table separation: revoking grant keeps user_inbound_credentials intact!
	_, _, err = svc.UpdateUser(ctx, user.ID, nodemgt.ProxyUserInput{
		Grants: &[]nodemgt.GrantRef{{InboundID: inb.ID}}, // revoked virtual inbound grant
	})
	if err != nil {
		t.Fatalf("revoke grant: %v", err)
	}
	// Re-grant virtual inbound -> MUST restore the EXACT same UUID without rotation!
	_, _, err = svc.UpdateUser(ctx, user.ID, nodemgt.ProxyUserInput{
		Grants: &[]nodemgt.GrantRef{
			{InboundID: inb.ID},
			{InboundID: inb.ID, VirtualInboundID: &vinb.ID},
		},
	})
	if err != nil {
		t.Fatalf("re-grant: %v", err)
	}
	snap2, _ := svc.CompileNodeSnapshot(ctx, "node-relay")
	for _, c := range snap2.Inbounds[0].Credentials {
		if c.VirtualInboundID != "" && c.UUID != origVirtUUID {
			t.Fatalf("expected credential preserved across grant revoke/re-grant: want %q, got %q", origVirtUUID, c.UUID)
		}
	}

	// Deleting virtual inbound cascades user_grants and user_inbound_credentials!
	if err := svc.DeleteVirtualInbound(ctx, inb.ID, vinb.ID); err != nil {
		t.Fatalf("delete virtual inbound: %v", err)
	}
	var remCreds int
	_ = store.DB.QueryRow(`SELECT COUNT(1) FROM user_inbound_credentials WHERE virtual_inbound_id = ?`, vinb.ID).Scan(&remCreds)
	if remCreds != 0 {
		t.Fatalf("expected cascade delete of virtual inbound credentials, got %d remaining", remCreds)
	}
}

func TestCertsDecoysOutboundsCrossCoreRoutesAndSRSTest(t *testing.T) {
	ctx := context.Background()
	store, _, hub, cfSvc, svc := setupTestEnv(t)

	// 1. CF credential + Root wildcard cert + single-level share_domain check + CERT_IN_USE + auto-renew sweep.
	cred, err := cfSvc.CreateCredential(ctx, cf.CredentialInput{
		Name: "Main", RootDomain: "example.com", ZoneID: "z1", Token: "cf_token_secret_0001",
	})
	if err != nil {
		t.Fatalf("create cf cred: %v", err)
	}
	rootCert, _, err := svc.CreateCert(ctx, nodemgt.CertInput{
		Mode: "root", Domain: "*.example.com", CFCredentialID: cred.ID,
	})
	if err != nil || rootCert.Status != "issued" {
		t.Fatalf("create root cert failed: %+v err=%v", rootCert, err)
	}
	// Reject multi-level subdomain a.b.example.com!
	if _, err := svc.BindRootCertToNode(ctx, rootCert.ID, nodemgt.BindRootCertInput{
		NodeUUID: "node-relay", ShareDomain: "a.b.example.com",
	}); err == nil {
		t.Fatalf("expected multi-level subdomain a.b.example.com rejected")
	}
	// Accept single-level subdomain us1.example.com!
	nodeCert, err := svc.BindRootCertToNode(ctx, rootCert.ID, nodemgt.BindRootCertInput{
		NodeUUID: "node-relay", ShareDomain: "us1.example.com",
	})
	if err != nil {
		t.Fatalf("bind root cert: %v", err)
	}
	// Deleting rootCert while child nodeCert exists MUST return CERT_IN_USE!
	if err := svc.DeleteCert(ctx, rootCert.ID); err == nil {
		t.Fatalf("expected CERT_IN_USE deleting referenced root cert")
	} else if ae, ok := err.(*apierr.Error); !ok || ae.Code != apierr.CodeCertInUse {
		t.Fatalf("expected CERT_IN_USE, got %v", err)
	}

	// Test ACME CSR-on-agent issuance with CN/SAN verification.
	hub.rpcHandler = func(nodeUUID, frameType string, payload any) (wsproto.Frame, error) {
		if frameType == wsproto.TypeProxyCertCSR {
			req := payload.(wsproto.ProxyCertCSRRequest)
			key, _ := rsa.GenerateKey(rand.Reader, 2048)
			csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: req.Domains[0]},
				DNSNames: req.Domains,
			}, key)
			csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
			return wsproto.NewFrame(frameType, "r", 1, wsproto.ProxyCertCSRResponse{CertID: req.CertID, CSRPEM: csrPEM})
		}
		if frameType == wsproto.TypeProxyOutboundProbe {
			tcpMs, httpMs := 21.5, 88.2
			return wsproto.NewFrame(frameType, "r", 1, wsproto.ProxyOutboundProbeResponse{
				OK: true, TCPRTTMs: &tcpMs, HTTPRTTMs: &httpMs, EgressIP: "203.0.113.5",
			})
		}
		return wsproto.NewFrame(frameType, "r", 1, wsproto.GenericAckResponse{OK: true})
	}
	acmeCert, _, err := svc.CreateCert(ctx, nodemgt.CertInput{
		Mode: "acme", Domain: "node.example.com", NodeUUID: "node-relay",
	})
	if err != nil || acmeCert.Status != "issued" {
		t.Fatalf("acme cert failed: %+v err=%v", acmeCert, err)
	}

	// Force rootCert near expiry (10 days left) and verify RunCertRenewSweep renews & fans out.
	_, _ = store.DB.Exec(`UPDATE certs SET expires_at = ? WHERE id = ?`,
		db.FormatUTC(time.Now().UTC().Add(10*24*time.Hour)), rootCert.ID)
	renewed, err := svc.RunCertRenewSweep(ctx)
	if err != nil || renewed < 1 {
		t.Fatalf("expected >=1 cert renewed, got %d err=%v", renewed, err)
	}

	// 2. Decoy site auto-matches CF credential by domain suffix & never leaks CF Token in snapshot!
	decoy, _, err := svc.CreateDecoySite(ctx, nodemgt.DecoySiteInput{
		NodeUUID: "node-relay", Domain: "web.example.com", CertID: nodeCert.ID, SyncDNS: true,
	})
	if err != nil || decoy.CFCredentialID != cred.ID || decoy.Baseline.DisableKeepAlives != true || decoy.Baseline.HTTPSListen != "127.0.0.1:8443" {
		t.Fatalf("unexpected decoy site: %+v err=%v", decoy, err)
	}
	snap, _ := svc.CompileNodeSnapshot(ctx, "node-relay")
	snapRaw, _ := json.Marshal(snap)
	if strings.Contains(string(snapRaw), "cf_token_secret") {
		t.Fatalf("SECURITY VIOLATION: CF API token leaked into Agent snapshot!")
	}

	// 3. Outbounds: reserve direct/block, multi-hop via_outbound_id DAG + cycle detection, parse share URI, parallel probe.
	if _, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag: "direct", Protocol: "freedom", NodeUUIDs: []string{"node-relay"},
	}); err == nil {
		t.Fatalf("expected reserved tag 'direct' rejected")
	}

	parsed, err := nodemgt.ParseShareURI("anytls://mysecret@hk.example.com:443?sni=hk.example.com#HK-AnyTLS")
	if err != nil || parsed.Protocol != "anytls" || parsed.Port != 443 || parsed.Tag != "HK-AnyTLS" {
		t.Fatalf("parse share uri failed: %+v err=%v", parsed, err)
	}

	// Probe unsaved draft across online node-relay + offline node-offline ("probe before save").
	insertServer(t, store.DB, "node-offline", "Offline-Node", "4.4.4.40", "", false, false)
	probeRes, err := svc.ProbeOutbound(ctx, nodemgt.OutboundProbeRequest{
		Draft:     parsed,
		NodeUUIDs: []string{"node-relay", "node-offline"},
	})
	if err != nil || len(probeRes) != 2 {
		t.Fatalf("probe draft failed: %+v err=%v", probeRes, err)
	}
	if !probeRes[0].OK || probeRes[0].EgressIP != "203.0.113.5" || probeRes[1].OK || probeRes[1].ErrorCategory != wsproto.ProbeErrAgentOffline {
		t.Fatalf("unexpected probe matrix: %+v", probeRes)
	}

	// Create AnyTLS outbound on node-relay
	anytlsOB, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag: "HK-AnyTLS", Protocol: "anytls", Address: "hk.example.com", Port: 443,
		NodeUUIDs: []string{"node-relay"}, Secrets: map[string]any{"password": "pw"},
	})
	if err != nil {
		t.Fatalf("create anytls outbound: %v", err)
	}

	// Multi-hop 2-hop outbound: TW-Hy2 chaining via HK-AnyTLS
	viaID := anytlsOB.ID
	twHy2OB, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag: "TW-Hy2", Protocol: "hysteria2", Address: "tw.example.com", Port: 8443,
		ViaOutboundID: &viaID,
		NodeUUIDs:     []string{"node-relay"}, Secrets: map[string]any{"password": "hypw"},
	})
	if err != nil || twHy2OB.ViaOutboundID != anytlsOB.ID || twHy2OB.ViaOutboundTag != anytlsOB.Tag {
		t.Fatalf("create 2-hop outbound failed: %+v err=%v", twHy2OB, err)
	}
	// Reject cycle: updating HK-AnyTLS to point back to TW-Hy2 must fail.
	cycVia := twHy2OB.ID
	if _, _, err := svc.UpdateOutbound(ctx, anytlsOB.ID, nodemgt.OutboundInput{
		ViaOutboundID: &cycVia,
	}); err == nil {
		t.Fatalf("expected cyclic via_outbound_id rejected")
	}
	// Reject deleting upstream hop while referenced.
	if err := svc.DeleteOutbound(ctx, anytlsOB.ID); err == nil {
		t.Fatalf("expected deleting referenced upstream outbound rejected")
	}

	// 4. REALITY + XHTTP inbound + MTProto Fake-TLS inbound + Cross-core routing (now supported!).
	xrayInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "Xray-XHTTP-Reality", Protocol: "vless", Core: "xray",
		Port: 2443, Transport: "xhttp", Security: "reality",
		Settings: nodemgt.InboundSettings{HTTPPath: "/xh", HTTPMode: "auto", RealityDest: "www.apple.com:443"},
	})
	if err != nil {
		t.Fatalf("create xray xhttp+reality inbound: %v", err)
	}
	if xrayInb.Transport != "xhttp" || xrayInb.Security != "reality" || xrayInb.Flow != "" {
		t.Fatalf("expected xhttp+reality with empty flow, got transport=%q security=%q flow=%q", xrayInb.Transport, xrayInb.Security, xrayInb.Flow)
	}

	mtInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "TG-MTProto", Protocol: "mtproto",
		Port: 2444,
		Settings: nodemgt.InboundSettings{MTProtoDomain: "www.cloudflare.com", MTProtoOutboundTag: twHy2OB.Tag},
	})
	if err != nil {
		t.Fatalf("create mtproto inbound: %v", err)
	}
	if mtInb.Core != "mtproto" || !strings.HasPrefix(mtInb.MTProtoSecret, "ee") {
		t.Fatalf("expected mtproto core with ee secret, got core=%q secret=%q", mtInb.Core, mtInb.MTProtoSecret)
	}

	// Cross-core route: Xray XHTTP inbound -> AnyTLS / Hysteria2 outbound succeeds!
	if _, _, err = svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name:              "Xray-To-AnyTLS",
		NodeUUIDs:         []string{"node-relay"},
		Sources:           []nodemgt.RouteSourceRef{{InboundID: xrayInb.ID}},
		TargetOutboundTag: anytlsOB.Tag,
	}); err != nil {
		t.Fatalf("expected cross-core route to succeed, got %v", err)
	}

	// Valid sing-box source inbound -> AnyTLS outbound succeeds + pure-Go binary .srs route hit test!
	sbInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "SB-Inb", Protocol: "anytls", Core: "sing-box", Port: 3443, Security: "tls", CertID: nodeCert.ID,
	})
	if err != nil {
		t.Fatalf("create sing-box inbound: %v", err)
	}
	// Encode and verify binary .srs + manifest sync
	srsBytes, err := nodemgt.EncodeBinarySRS([]string{"chat.openai.com"}, []string{"openai.com"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("encode binary srs: %v", err)
	}
	srsSum := sha256.Sum256(srsBytes)
	srsHex := hex.EncodeToString(srsSum[:])

	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "manifest.json"):
			_ = json.NewEncoder(w).Encode(nodemgt.GeoManifest{
				Version: "r-2026.12.21", ContentSHA256: "abc123", StrictParity: true,
				Assets: []wsproto.GeoAssetRef{
					{Kind: "geosite_srs", Code: "openai", URL: "srs/geosite/openai.srs", SHA256: srsHex},
				},
			})
		case strings.HasSuffix(r.URL.Path, "openai.srs"):
			_, _ = w.Write(srsBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer geoSrv.Close()

	_, err = svc.UpdateGeoDataConfig(ctx, nodemgt.GeoDataConfig{
		OwnerRepo: "lite-plus/geo-rules", Branch: "release", MirrorBaseURL: geoSrv.URL + "/{path}", RefreshIntervalHours: 24,
	})
	if err != nil {
		t.Fatalf("update geodata config: %v", err)
	}
	manifest, changed, err := svc.SyncGeoManifest(ctx)
	if err != nil || !changed || manifest.Version != "r-2026.12.21" {
		t.Fatalf("sync geo manifest failed: %+v changed=%v err=%v", manifest, changed, err)
	}
	srExport, err := svc.ExportShadowrocketRules(ctx, "ruleset")
	if err != nil || !strings.Contains(srExport, "RULE-SET,") {
		t.Fatalf("shadowrocket export failed: %v", err)
	}

	_, _, err = svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name:              "AI-to-HK",
		Priority:          intPtr(10),
		NodeUUIDs:         []string{"node-relay"},
		Sources:           []nodemgt.RouteSourceRef{{InboundID: sbInb.ID}},
		Domains:           []string{"geosite:openai"},
		TargetOutboundTag: anytlsOB.Tag,
		BackupDirect:      true,
	})
	if err != nil {
		t.Fatalf("create valid sing-box route: %v", err)
	}

	testRes, err := svc.TestRoute(ctx, nodemgt.RouteTestRequest{
		NodeUUID:  "node-relay",
		InboundID: sbInb.ID,
		Target:    "https://api.openai.com/v1/chat",
		Network:   "tcp",
	})
	if err != nil || testRes.FinalOutbound != "HK-AnyTLS" || len(testRes.Trace) < 1 || !testRes.Trace[0].Matched {
		t.Fatalf("route hit test failed: %+v err=%v", testRes, err)
	}
}

func TestUsersQuotasRenewMonthlyResetAndMetricsUsageStats(t *testing.T) {
	ctx := context.Background()
	_, _, hub, _, svc := setupTestEnv(t)

	// Verify Beijing end-of-month clamping (day=31 in Feb 2026 non-leap -> Feb 28; Feb 2028 leap -> Feb 29).
	if k := nodemgt.BeijingResetCycleKey(time.Date(2026, 2, 28, 1, 0, 0, 0, time.UTC), 31); k != "2026-02-28" {
		t.Fatalf("expected 2026-02-28, got %s", k)
	}
	if k := nodemgt.BeijingResetCycleKey(time.Date(2028, 2, 29, 1, 0, 0, 0, time.UTC), 31); k != "2028-02-29" {
		t.Fatalf("expected 2028-02-29, got %s", k)
	}

	// Setup clock at 2026-02-27 10:00 UTC (Beijing 18:00 on Feb 27)
	curNow := time.Date(2026, 2, 27, 10, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return curNow })

	inb1, _, _ := svc.CreateInbound(ctx, nodemgt.InboundInput{NodeUUID: "node-relay", Name: "Inb-1", Protocol: "vless", Port: 4431})
	inb2, _, _ := svc.CreateInbound(ctx, nodemgt.InboundInput{NodeUUID: "node-land", Name: "Inb-2", Protocol: "vless", Port: 4432})

	quota := int64(1000)
	resetDay := 31
	expiredTime := db.FormatUTC(curNow.Add(-24 * time.Hour))
	user, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username:        "bob",
		Status:          "expired",
		QuotaBytes:      &quota,
		UsedBytes:       func() *int64 { v := int64(50); return &v }(),
		TrafficResetDay: &resetDay,
		ExpiresAt:       &expiredTime,
		Grants: &[]nodemgt.GrantRef{
			{InboundID: inb1.ID},
			{InboundID: inb2.ID},
		},
	})
	if err != nil {
		t.Fatalf("create user bob: %v", err)
	}

	// Idempotent Renew: promotes expired -> active, extends expires_at, does NOT reset used_bytes!
	r1, err := svc.RenewUser(ctx, user.ID, nodemgt.RenewUserInput{OperationID: "op-1", ExtendDays: 30})
	if err != nil || r1.Status != "active" || r1.UsedBytes != 50 {
		t.Fatalf("renew failed: %+v err=%v", r1, err)
	}
	r2, err := svc.RenewUser(ctx, user.ID, nodemgt.RenewUserInput{OperationID: "op-1", ExtendDays: 30})
	if err != nil || *r2.ExpiresAt != *r1.ExpiresAt {
		t.Fatalf("renew was not idempotent: %+v vs %+v", r1.ExpiresAt, r2.ExpiresAt)
	}

	// HandleMetricsUsage: adds 100 bytes (crosses 10% bucket: 50->150 out of 1000 => bucket 0 -> 1!)
	// -> MUST ack(batch_id), push proxy.user.sync_quota to OTHER node (node-land), track public IP (ignoring 127.0.0.1), and populate 3-tier stats!
	frame, _ := wsproto.NewFrame(wsproto.TypeMetricsUsage, "req-u1", 1, wsproto.UsageMetricsPayload{
		BatchID:    "batch-001",
		WindowFrom: curNow.Add(-15 * time.Second).Unix(),
		WindowTo:   curNow.Unix(),
		Records: []wsproto.UsageDeltaRecord{
			{UserID: user.ID, InboundID: inb1.ID, UploadBytes: 40, DownloadBytes: 60},
		},
		TopDomains: []wsproto.DomainUsageEntry{
			{UserID: user.ID, InboundID: inb1.ID, RootDomain: "openai.com", UploadBytes: 20, DownloadBytes: 40},
		},
		OnlineIPs: []wsproto.UserOnlineIP{
			{UserID: user.ID, IP: "127.0.0.1", SeenAt: curNow.Unix()}, // filtered out
			{UserID: user.ID, IP: "8.8.4.4", SeenAt: curNow.Unix()},
		},
	})
	reply, err := svc.HandleMetricsUsage(ctx, "node-relay", frame)
	if err != nil || reply == nil || reply.Type != wsproto.TypeMetricsUsageAck {
		t.Fatalf("expected metrics.usage.ack, got %+v err=%v", reply, err)
	}
	var ack wsproto.UsageAckPayload
	_ = reply.DecodePayload(&ack)
	if !ack.OK || ack.BatchID != "batch-001" {
		t.Fatalf("unexpected ack payload: %+v", ack)
	}
	if hub.countFrames("node-land", wsproto.TypeProxyUserSyncQuota) == 0 {
		t.Fatalf("expected cross-node proxy.user.sync_quota pushed to node-land on 10%% bucket crossing")
	}

	// Replaying the EXACT same batch_id MUST be deduplicated by QuotaLedger!
	_, err = svc.HandleMetricsUsage(ctx, "node-relay", frame)
	if err != nil {
		t.Fatalf("replayed usage batch errored: %v", err)
	}
	bobAfter, _ := svc.GetUser(ctx, user.ID)
	if bobAfter.UsedBytes != 150 {
		t.Fatalf("expected deduped used_bytes=150 (50+100), got %d", bobAfter.UsedBytes)
	}

	// Online IPs (only 8.8.4.4, loopback filtered) + clear-ips sends proxy.user.clear_ips.
	ips, _ := svc.ListOnlineIPs(ctx, user.ID)
	if len(ips) != 1 || ips[0].IP != "8.8.4.4" {
		t.Fatalf("unexpected online IPs: %+v", ips)
	}
	if err := svc.ClearOnlineIPs(ctx, user.ID); err != nil {
		t.Fatalf("clear online IPs: %v", err)
	}
	if hub.countFrames("node-relay", wsproto.TypeProxyUserClearIPs) == 0 {
		t.Fatalf("expected proxy.user.clear_ips pushed")
	}

	// Query 3-tier node usage & domain heatmap stats.
	nodeStats, err := svc.QueryNodeUsageStats(ctx, "7d", user.ID)
	if err != nil || nodeStats.TotalBytes != 100 || len(nodeStats.Items) != 1 {
		t.Fatalf("unexpected node usage stats: %+v err=%v", nodeStats, err)
	}
	domStats, err := svc.QueryDomainStats(ctx, "30m", "node-relay", user.ID, "openai", "", "")
	if err != nil || domStats.Granularity != "5m" || len(domStats.TopDomains) != 1 || domStats.TopDomains[0].RootDomain != "openai.com" {
		t.Fatalf("unexpected domain stats: %+v err=%v", domStats, err)
	}

	// Advance clock to Beijing 2026-02-28 00:00:05 (UTC 2026-02-27 16:00:05) -> monthly clamped reset clears used_bytes!
	curNow = time.Date(2026, 2, 27, 16, 0, 5, 0, time.UTC)
	resetCnt, err := svc.CheckMonthlyResets(ctx)
	if err != nil || resetCnt != 1 {
		t.Fatalf("expected 1 user monthly reset on Feb 28 Beijing midnight, got %d err=%v", resetCnt, err)
	}
	bobReset, _ := svc.GetUser(ctx, user.ID)
	if bobReset.UsedBytes != 0 {
		t.Fatalf("expected used_bytes=0 after monthly reset, got %d", bobReset.UsedBytes)
	}

	// Disabling user sends proxy.user.revoke immediately!
	_, _, err = svc.UpdateUser(ctx, user.ID, nodemgt.ProxyUserInput{Status: "disabled"})
	if err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if hub.countFrames("node-relay", wsproto.TypeProxyUserRevoke) == 0 {
		t.Fatalf("expected proxy.user.revoke sent on user disable")
	}
}

func TestNodeMgtHTTPDryRunAndIdempotency(t *testing.T) {
	ctx := context.Background()
	store, kr, _, cfSvc, svc := setupTestEnv(t)

	cfg := config.Config{
		RPID: "localhost", RPDisplayName: "Lite-Plus",
		SessionTTL: 24 * time.Hour, SessionIdleTTL: 4 * time.Hour, StepUpTTL: 10 * time.Minute,
	}
	auditSvc := audit.NewService(store.DB)
	authSvc := auth.NewService(store.DB, kr, cfg)
	realHub := ws.NewHub(store.DB, kr, nil)

	srv := api.NewServer(cfg, authSvc, auditSvc, realHub, cfSvc.RegisterRoutes, svc.RegisterRoutes)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Setup admin & session cookie
	resp, _ := ts.Client().Post(ts.URL+"/api/v1/install/setup", "application/json",
		bytes.NewReader([]byte(`{"username":"admin","password":"StrongPassword123"}`)))
	cookie := resp.Cookies()[0]
	_ = resp.Body.Close()

	// 1. Dry-run inbound creation does not persist to DB.
	reqDry, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/inbounds", bytes.NewReader([]byte(`{
		"node_uuid":"node-relay","name":"dry-test","protocol":"vless","port":9443,"dry_run":true
	}`)))
	reqDry.AddCookie(cookie)
	rDry, err := ts.Client().Do(reqDry)
	if err != nil || rDry.StatusCode != http.StatusOK {
		t.Fatalf("dry run failed: %v %v", rDry, err)
	}
	_ = rDry.Body.Close()
	list, _ := svc.ListInbounds(ctx, "node-relay", "")
	if len(list) != 0 {
		t.Fatalf("dry_run should not persist inbound")
	}

	// 2. Idempotency-Key replays identical response and rejects different payload with 409 IDEMPOTENCY_CONFLICT.
	body1 := `{"node_uuid":"node-relay","name":"idem-inb","protocol":"vless","port":9444}`
	doCreate := func(body, key string) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/inbounds", bytes.NewReader([]byte(body)))
		req.AddCookie(cookie)
		req.Header.Set("Idempotency-Key", key)
		r, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("doCreate: %v", err)
		}
		defer r.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		return r, buf.Bytes()
	}

	r1, b1 := doCreate(body1, "idem-key-1")
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("first create expected 201, got %d: %s", r1.StatusCode, string(b1))
	}
	r2, b2 := doCreate(body1, "idem-key-1")
	if r2.StatusCode != http.StatusCreated || string(b1) != string(b2) {
		t.Fatalf("idempotent replay mismatch: status=%d b1=%s b2=%s", r2.StatusCode, string(b1), string(b2))
	}
	r3, b3 := doCreate(`{"node_uuid":"node-relay","name":"different","protocol":"vless","port":9445}`, "idem-key-1")
	if r3.StatusCode != http.StatusConflict || !strings.Contains(string(b3), apierr.CodeIdempotencyConflict) {
		t.Fatalf("expected 409 IDEMPOTENCY_CONFLICT, got %d: %s", r3.StatusCode, string(b3))
	}
}

func TestAgentSnapshotContractAlignment(t *testing.T) {
	ctx := context.Background()
	_, _, _, _, svc := setupTestEnv(t)

	// 1. REALITY inbound with external steal target
	_, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "Reality-Ext", Protocol: "vless", Core: "xray",
		Port: 7443, Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "www.apple.com:443", SNI: "www.apple.com"},
	})
	if err != nil {
		t.Fatalf("create reality inbound: %v", err)
	}

	// 2. SS-2022 256-GCM inbound
	ssInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "SS-256", Protocol: "shadowsocks", Core: "sing-box",
		Port: 7388, Settings: nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-256-gcm"},
	})
	if err != nil {
		t.Fatalf("create ss inbound: %v", err)
	}

	// 3. SOCKS5 inbound with static accounts
	_, _, err = svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "Socks-Static", Protocol: "socks", Core: "xray",
		Port: 7080, Accounts: []nodemgt.StaticAccount{{User: "suser", Pass: "spass"}},
	})
	if err != nil {
		t.Fatalf("create socks inbound: %v", err)
	}

	// 4. Outbound built from SS-2022 inbound
	draft, err := svc.BuildOutboundFromInbound(ctx, ssInb.ID)
	if err != nil {
		t.Fatalf("build outbound from inbound: %v", err)
	}
	if draft.Settings["method"] != "2022-blake3-aes-256-gcm" || draft.Secrets["password"] == "" {
		t.Fatalf("expected method & password in outbound draft, got settings=%+v secrets=%+v", draft.Settings, draft.Secrets)
	}
	draft.Tag = "SS-Out"
	draft.NodeUUIDs = []string{"node-relay"}
	if _, _, err := svc.CreateOutbound(ctx, *draft); err != nil {
		t.Fatalf("create ss outbound: %v", err)
	}

	// 5. Decoy templates normalized to Agent enum ("saas", "status")
	if _, _, err := svc.CreateDecoySite(ctx, nodemgt.DecoySiteInput{
		NodeUUID: "node-relay", Domain: "docs.example.com", Template: "saas_docs",
	}); err != nil {
		t.Fatalf("create saas_docs decoy: %v", err)
	}
	if _, _, err := svc.CreateDecoySite(ctx, nodemgt.DecoySiteInput{
		NodeUUID: "node-relay", Domain: "status.example.com", Template: "api_status",
	}); err != nil {
		t.Fatalf("create api_status decoy: %v", err)
	}

	snap, err := svc.CompileNodeSnapshot(ctx, "node-relay")
	if err != nil {
		t.Fatalf("compile snapshot: %v", err)
	}

	var foundReality, foundSS, foundSocks bool
	for _, inb := range snap.Inbounds {
		switch inb.Protocol {
		case "vless":
			foundReality = true
			if inb.Settings["reality_target"] != "www.apple.com:443" {
				t.Fatalf("expected reality_target=www.apple.com:443, got %v", inb.Settings["reality_target"])
			}
		case "shadowsocks":
			foundSS = true
			if inb.Settings["method"] != "2022-blake3-aes-256-gcm" {
				t.Fatalf("expected method=2022-blake3-aes-256-gcm, got %v", inb.Settings["method"])
			}
			if pw, _ := inb.Settings["server_password"].(string); pw == "" {
				t.Fatalf("expected non-empty server_password in SS inbound snapshot")
			}
		case "socks":
			foundSocks = true
			if len(inb.Credentials) != 1 || inb.Credentials[0].AuthUser != "suser" || inb.Credentials[0].Password != "spass" {
				t.Fatalf("expected static socks account in inb.Credentials, got %+v", inb.Credentials)
			}
		}
	}
	if !foundReality || !foundSS || !foundSocks {
		t.Fatalf("missing inbounds in snapshot: reality=%v ss=%v socks=%v", foundReality, foundSS, foundSocks)
	}

	if len(snap.Outbounds) != 1 || snap.Outbounds[0].Settings["method"] != "2022-blake3-aes-256-gcm" || snap.Outbounds[0].Settings["password"] == "" {
		t.Fatalf("expected outbound snapshot method & password, got %+v", snap.Outbounds)
	}

	tmplSet := map[string]bool{}
	for _, dc := range snap.Decoys {
		tmplSet[dc.Template] = true
	}
	if !tmplSet["saas"] || !tmplSet["status"] {
		t.Fatalf("expected decoy templates normalized to 'saas' and 'status', got %+v", snap.Decoys)
	}
}
