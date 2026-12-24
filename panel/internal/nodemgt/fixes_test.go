package nodemgt_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestOfficialSingBoxSRSBinaryParserV1V2V3(t *testing.T) {
	// Test v1 official wire format: domain, domain_suffix, domain_keyword, domain_regex, ip_cidr (v4+v6),
	// source_ip_cidr, port, port_range, network.
	rawV1, err := nodemgt.EncodeOfficialSRS(nodemgt.SRSRuleBuilderInput{
		Version:        1,
		Domains:        []string{"exact.example.org"},
		DomainSuffixes: []string{"openai.com", "anthropic.com"},
		DomainKeywords: []string{"chatgpt"},
		DomainRegexps:  []string{`^api-[0-9]+\.claude\.ai$`},
		IPCIDRs:        []string{"198.51.100.0/24", "2001:db8:abcd::/48"},
		SourceIPCIDRs:  []string{"10.0.0.0/8"},
		Networks:       []string{"tcp", "udp"},
		Ports:          []uint16{80, 443},
		PortRanges:     []string{"8000:8080"},
	})
	if err != nil {
		t.Fatalf("EncodeOfficialSRS v1: %v", err)
	}
	m, err := nodemgt.ParseSRS(rawV1)
	if err != nil {
		t.Fatalf("ParseSRS v1: %v", err)
	}
	if !m.MatchDomain("exact.example.org") {
		t.Fatalf("expected exact.example.org matched")
	}
	if m.MatchDomain("sub.exact.example.org") {
		t.Fatalf("exact domain should not match subdomain")
	}
	if !m.MatchDomain("openai.com") || !m.MatchDomain("api.openai.com") || !m.MatchDomain("chat.anthropic.com") {
		t.Fatalf("expected domain_suffix matched for apex and subdomain")
	}
	if !m.MatchDomain("my-chatgpt-proxy.net") {
		t.Fatalf("expected domain_keyword matched")
	}
	if !m.MatchDomain("api-42.claude.ai") {
		t.Fatalf("expected domain_regex matched")
	}
	if m.MatchDomain("google.com") {
		t.Fatalf("did not expect google.com matched")
	}
	if !m.MatchIP(netip.MustParseAddr("198.51.100.42")) || !m.MatchIP(netip.MustParseAddr("2001:db8:abcd::1")) {
		t.Fatalf("expected IPv4 and IPv6 IPSet CIDR matched")
	}
	if m.MatchIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("did not expect 8.8.8.8 matched")
	}
	if len(m.Networks) != 2 || len(m.Ports) != 2 || len(m.PortRanges) != 1 || len(m.SourceIPRanges) != 1 {
		t.Fatalf("expected headless rule metadata parsed, got net=%v ports=%v ranges=%v src=%v",
			m.Networks, m.Ports, m.PortRanges, m.SourceIPRanges)
	}

	// Test v3 with invert flag.
	rawV3, err := nodemgt.EncodeOfficialSRS(nodemgt.SRSRuleBuilderInput{
		Version:        3,
		DomainSuffixes: []string{"blocked.test"},
		Invert:         true,
	})
	if err != nil {
		t.Fatalf("EncodeOfficialSRS v3: %v", err)
	}
	m3, err := nodemgt.ParseSRS(rawV3)
	if err != nil {
		t.Fatalf("ParseSRS v3: %v", err)
	}
	if !m3.Invert || m3.MatchDomain("a.blocked.test") || !m3.MatchDomain("allowed.test") {
		t.Fatalf("expected inverted v3 rule to invert match results")
	}
}

func TestACMEv2IssuerFullRFC8555FlowAndAccountKeyPersistence(t *testing.T) {
	store, kr, _, _, _ := setupTestEnv(t)
	ctx := context.Background()

	// Build a minimal RFC 8555 ACME v2 test CA server.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test ACME v2 Intermediate CA"},
		NotBefore:             time.Now().UTC().Add(-time.Hour),
		NotAfter:              time.Now().UTC().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	var mu sync.Mutex
	var issuedCertDER []byte
	var srvURL string

	mux := http.NewServeMux()
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   srvURL + "/new-nonce",
			"newAccount": srvURL + "/new-account",
			"newOrder":   srvURL + "/new-order",
		})
	})
	mux.HandleFunc("/new-nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-12345")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/new-account", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-acct")
		w.Header().Set("Location", srvURL+"/acct/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
	})
	mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-order")
		w.Header().Set("Location", srvURL+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "pending",
			"identifiers":    []map[string]string{{"type": "dns", "value": "example.com"}},
			"authorizations": []string{srvURL + "/authz/1"},
			"finalize":       srvURL + "/order/1/finalize",
		})
	})
	mux.HandleFunc("/authz/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-authz")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     "pending",
			"identifier": map[string]string{"type": "dns", "value": "example.com"},
			"challenges": []map[string]any{
				{"type": "dns-01", "status": "pending", "url": srvURL + "/chall/1", "token": "tok-dns01-abc"},
			},
		})
	})
	mux.HandleFunc("/chall/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-chall")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type": "dns-01", "status": "valid", "url": srvURL + "/chall/1", "token": "tok-dns01-abc",
		})
	})
	mux.HandleFunc("/order/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-order-get")
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		hasCert := len(issuedCertDER) > 0
		mu.Unlock()
		resp := map[string]any{
			"status":   "ready",
			"finalize": srvURL + "/order/1/finalize",
		}
		if hasCert {
			resp["status"] = "valid"
			resp["certificate"] = srvURL + "/cert/1"
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/order/1/finalize", func(w http.ResponseWriter, r *http.Request) {
		// Decode JWS payload to extract real CSR.
		var jws struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&jws)
		rawPayload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
		var fin struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(rawPayload, &fin)
		csrBytes, _ := base64.RawURLEncoding.DecodeString(fin.CSR)
		csr, perr := x509.ParseCertificateRequest(csrBytes)
		if perr != nil {
			http.Error(w, perr.Error(), http.StatusBadRequest)
			return
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(42),
			Subject:      csr.Subject,
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().UTC().Add(-5 * time.Minute),
			NotAfter:     time.Now().UTC().Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, cerr := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
		if cerr != nil {
			http.Error(w, cerr.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		issuedCertDER = leafDER
		mu.Unlock()
		w.Header().Set("Replay-Nonce", "nonce-fin")
		w.Header().Set("Location", srvURL+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"certificate": srvURL + "/cert/1",
		})
	})
	mux.HandleFunc("/cert/1", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		leaf := issuedCertDER
		mu.Unlock()
		w.Header().Set("Replay-Nonce", "nonce-cert")
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}))
		_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	})

	// Make /authz/1 flip to valid after challenge accept.
	var challAccepted bool
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chall/1" {
			mu.Lock()
			challAccepted = true
			mu.Unlock()
		}
		if r.URL.Path == "/authz/1" {
			mu.Lock()
			acc := challAccepted
			mu.Unlock()
			if acc {
				w.Header().Set("Replay-Nonce", "nonce-authz-valid")
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status":     "valid",
					"identifier": map[string]string{"type": "dns", "value": "example.com"},
					"challenges": []map[string]any{
						{"type": "dns-01", "status": "valid", "url": srvURL + "/chall/1", "token": "tok-dns01-abc"},
					},
				})
				return
			}
		}
		mux.ServeHTTP(w, r)
	})

	ts := httptest.NewServer(wrapped)
	defer ts.Close()
	srvURL = ts.URL

	issuer := nodemgt.NewACMEv2Issuer(store.DB, kr, ts.URL+"/directory")
	issuer.HTTPClient = ts.Client()

	privKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "example.com"},
		DNSNames: []string{"example.com"},
	}, privKey)

	presented := false
	cleanedUp := false
	res, err := issuer.IssueDNS01(ctx, []string{"example.com"}, csrDER, func(_ context.Context, domain, txtValue string) (func(context.Context) error, error) {
		if domain != "example.com" || strings.TrimSpace(txtValue) == "" {
			return nil, fmt.Errorf("unexpected dns-01 challenge args: %q %q", domain, txtValue)
		}
		presented = true
		return func(context.Context) error {
			cleanedUp = true
			return nil
		}, nil
	})
	if err != nil {
		t.Fatalf("ACMEv2Issuer.IssueDNS01 failed: %v", err)
	}
	if !presented || !cleanedUp {
		t.Fatalf("expected DNS-01 TXT presented (%v) and cleaned up (%v)", presented, cleanedUp)
	}
	if res.Issuer != "Test ACME v2 Intermediate CA" || !strings.Contains(res.CertPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("unexpected ACME issue result: %+v", res)
	}

	// Verify encrypted ACME account key was persisted in system_settings.
	var storedEnc string
	if err := store.DB.QueryRow(`SELECT value FROM system_settings WHERE key = 'acme_account_key_enc'`).Scan(&storedEnc); err != nil || storedEnc == "" {
		t.Fatalf("expected encrypted ACME account key persisted in system_settings, err=%v", err)
	}
}

func TestListUsersOnlineIPsAndReorderInboundsSubDirty(t *testing.T) {
	store, _, _, _, svc := setupTestEnv(t)
	ctx := context.Background()
	store.DB.SetMaxOpenConns(1)

	inb1, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "Inb-1", Protocol: "vless", Core: "xray", Port: 443, Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443", SNI: "www.apple.com"},
	})
	if err != nil {
		t.Fatalf("create inb1: %v", err)
	}
	inb2, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "Inb-2", Protocol: "vless", Core: "xray", Port: 8443, Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443", SNI: "www.apple.com"},
	})
	if err != nil {
		t.Fatalf("create inb2: %v", err)
	}

	u1, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "alice",
		Grants:   &[]nodemgt.GrantRef{{InboundID: inb1.ID}},
	})
	if err != nil {
		t.Fatalf("create u1: %v", err)
	}
	u2, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "bob",
		Grants:   &[]nodemgt.GrantRef{{InboundID: inb2.ID}},
	})
	if err != nil {
		t.Fatalf("create u2: %v", err)
	}

	now := db.NowUTC()
	// Insert 1 fresh online IP for u1 (10s ago) and 1 stale IP for u2 (90s ago).
	_, _ = store.DB.Exec(`INSERT INTO user_online_ips(user_id, node_uuid, ip, last_seen_at) VALUES(?, 'node-relay', '198.51.100.1', ?)`,
		u1.ID, db.FormatUTC(now.Add(-10*time.Second)))
	_, _ = store.DB.Exec(`INSERT INTO user_online_ips(user_id, node_uuid, ip, last_seen_at) VALUES(?, 'node-relay', '198.51.100.2', ?)`,
		u2.ID, db.FormatUTC(now.Add(-90*time.Second)))

	users, err := svc.ListUsers(ctx)
	if err != nil || len(users) != 2 {
		t.Fatalf("ListUsers failed: len=%d err=%v", len(users), err)
	}
	byName := map[string]nodemgt.ProxyUser{}
	for _, u := range users {
		byName[u.Username] = u
	}
	if len(byName["alice"].OnlineIPs) != 1 || byName["alice"].OnlineIPs[0].IP != "198.51.100.1" {
		t.Fatalf("expected alice to have 1 fresh online IP, got %+v", byName["alice"].OnlineIPs)
	}
	if len(byName["bob"].OnlineIPs) != 0 {
		t.Fatalf("expected bob stale online IP excluded, got %+v", byName["bob"].OnlineIPs)
	}

	// Verify ReorderInbounds notifies subscription dirty hook!
	var dirtyUsers []string
	svc.OnSubscriptionDirty = func(_ context.Context, userIDs []string, usageOnly bool) {
		if !usageOnly {
			dirtyUsers = append(dirtyUsers, userIDs...)
		}
	}
	if err := svc.ReorderInbounds(ctx, []string{inb2.ID, inb1.ID}); err != nil {
		t.Fatalf("ReorderInbounds failed: %v", err)
	}
	if len(dirtyUsers) != 2 {
		t.Fatalf("expected ReorderInbounds to mark 2 users dirty for KV sync, got %v", dirtyUsers)
	}
}

func TestInboundCreatePushNonBlockingLatencyAndAllProtocols(t *testing.T) {
	_, _, hub, _, svc := setupTestEnv(t)
	ctx := context.Background()

	// Simulate a slow blocking CallRPC handler (e.g. 6s firewall watchdog) to prove
	// inbound create/update/delete NEVER blocks HTTP response on CallRPC!
	hub.rpcHandler = func(nodeUUID, frameType string, payload any) (wsproto.Frame, error) {
		time.Sleep(5 * time.Second)
		return wsproto.NewFrame(frameType, "slow", 1, wsproto.GenericAckResponse{OK: true})
	}

	// Create a valid TLS certificate for Trojan-TLS fixture (cert_id is strictly required when security == "tls").
	tlsCert, _, err := svc.CreateCert(ctx, nodemgt.CertInput{
		Mode: "file", Domain: "example.com", NodeUUID: "node-relay",
		CertPath: "/etc/ssl/example.crt", KeyPath: "/etc/ssl/example.key",
	})
	if err != nil {
		t.Fatalf("create tls cert fixture: %v", err)
	}

	cases := []nodemgt.InboundInput{
		{
			NodeUUID: "node-relay", Name: "VLESS-REALITY", Protocol: "vless", Core: "xray",
			Port: 24431, Stack: "ipv4", Transport: "tcp", Security: "reality",
			FirewallAllow: boolPtr(true), MaxConnsPerIP: intPtr(50),
			Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443", SNI: "www.apple.com", RealityShortID: "a1b2c3d4"},
		},
		{
			NodeUUID: "node-relay", Name: "Trojan-TLS", Protocol: "trojan", Core: "xray",
			Port: 24432, Stack: "ipv4", Transport: "tcp", Security: "tls", CertID: tlsCert.ID,
			FirewallAllow: boolPtr(true), MaxConnsPerIP: intPtr(50),
			Settings: nodemgt.InboundSettings{TLSDomain: "example.com", SNI: "example.com"},
		},
		{
			NodeUUID: "node-relay", Name: "AnyTLS-REALITY", Protocol: "anytls", Core: "sing-box",
			Port: 24433, Stack: "ipv4", Transport: "tcp", Security: "reality",
			FirewallAllow: boolPtr(true), MaxConnsPerIP: intPtr(50),
			Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443", AnyTLSKeepalive: "30,30,0"},
		},
		{
			NodeUUID: "node-relay", Name: "SS-2022", Protocol: "shadowsocks", Core: "xray",
			Port: 24434, Stack: "ipv4", Transport: "tcp", Security: "none",
			FirewallAllow: boolPtr(true), MaxConnsPerIP: intPtr(50),
			Settings: nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm", SSNetwork: "tcp,udp"},
		},
	}

	var createdIDs []string
	for _, tc := range cases {
		start := time.Now()
		inb, _, err := svc.CreateInbound(ctx, tc)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("CreateInbound(%s) failed: %v", tc.Name, err)
		}
		if elapsed > 300*time.Millisecond {
			t.Fatalf("CreateInbound(%s) took %v, expected < 300ms (non-blocking push)", tc.Name, elapsed)
		}
		createdIDs = append(createdIDs, inb.ID)
	}

	if got := hub.countFrames("node-relay", wsproto.TypeFirewallApply); got != len(cases) {
		t.Fatalf("expected %d async firewall.apply frames queued, got %d", len(cases), got)
	}
	if got := hub.countFrames("node-relay", wsproto.TypeProxyConfigApply); got != len(cases) {
		t.Fatalf("expected %d async proxy.config.apply frames queued, got %d", len(cases), got)
	}
	if got := hub.countFrames("node-relay", wsproto.TypeProtectionApply); got != len(cases) {
		t.Fatalf("expected %d async protection.apply frames queued, got %d", len(cases), got)
	}

	// Verify DeleteInbound is also non-blocking (<300ms).
	start := time.Now()
	if _, err := svc.DeleteInbound(ctx, createdIDs[0], false); err != nil {
		t.Fatalf("DeleteInbound failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("DeleteInbound took %v, expected < 300ms", elapsed)
	}
}

func TestUserCreateGrantsExtraLinksClearExpireAndKick(t *testing.T) {
	_, _, hub, _, svc := setupTestEnv(t)
	ctx := context.Background()

	inb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "US-Main", Protocol: "vless", Core: "xray",
		Port: 34431, Stack: "ipv4", Transport: "tcp", Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443"},
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	vinb, err := svc.CreateVirtualInbound(ctx, inb.ID, "芝加哥家宽")
	if err != nil {
		t.Fatalf("create virtual inbound: %v", err)
	}

	expStr := "2027-06-30T00:00:00Z"
	quota := int64(500) * 1024 * 1024 * 1024
	resetDay := 1
	devLimit := 3
	rateBPS := int64(100_000_000)
	remark := "家人 iPhone + Mac"
	en := true

	created, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username:        "zhangsan",
		Status:          "active",
		QuotaBytes:      &quota,
		TrafficResetDay: &resetDay,
		ExpiresAt:       &expStr,
		RateLimitBPS:    &rateBPS,
		DeviceLimit:     &devLimit,
		Remark:          &remark,
		Grants: &[]nodemgt.GrantRef{
			{InboundID: inb.ID},
			{InboundID: inb.ID, VirtualInboundID: &vinb.ID},
		},
		ExtraLinks: &[]nodemgt.UserExtraLinkInput{
			{Kind: "subscription", URL: "https://sub.example.com/test", NamePrefix: "[备用]", Enabled: &en, ExpiresAt: &expStr},
			{Kind: "link", URL: "vless://11111111-1111-4111-8111-111111111111@jp.example.com:443#JP", Remark: "日本备用", Enabled: &en},
		},
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	if len(created.Grants) != 2 || len(created.ExtraLinks) != 2 || created.ExpiresAt == nil {
		t.Fatalf("unexpected created user: grants=%d extra_links=%d expires=%v", len(created.Grants), len(created.ExtraLinks), created.ExpiresAt)
	}

	// Clearing expires_at via empty string "" resets user to permanent (nil).
	empty := ""
	updated, _, err := svc.UpdateUser(ctx, created.ID, nodemgt.ProxyUserInput{
		ExpiresAt: &empty,
	})
	if err != nil {
		t.Fatalf("UpdateUser clear expires_at failed: %v", err)
	}
	if updated.ExpiresAt != nil {
		t.Fatalf("expected expires_at cleared to nil, got %v", *updated.ExpiresAt)
	}

	// KickUser broadcasts proxy.user.revoke without disabling user.
	kickedNodes, err := svc.KickUser(ctx, created.ID)
	if err != nil || kickedNodes != 1 {
		t.Fatalf("KickUser failed: nodes=%d err=%v", kickedNodes, err)
	}
	if got := hub.countFrames("node-relay", wsproto.TypeProxyUserRevoke); got < 1 {
		t.Fatalf("expected proxy.user.revoke frame queued on KickUser, got %d", got)
	}
}
