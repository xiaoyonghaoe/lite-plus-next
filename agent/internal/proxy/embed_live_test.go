package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free tcp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func dialThroughSingBoxClient(t *testing.T, outboundCfg map[string]any, targetURL string) (int, string) {
	t.Helper()
	cfg := map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": []map[string]any{outboundCfg},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal client cfg: %v", err)
	}
	ctx, cancel := context.WithCancel(NewSingBoxContext(context.Background()))
	defer cancel()
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		t.Fatalf("parse client cfg: %v", err)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("init client box: %v", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatalf("start client box: %v", err)
	}
	defer inst.Close()

	out, ok := inst.Outbound().Outbound("client")
	if !ok {
		t.Fatal("client outbound not found")
	}

	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
				return out.DialContext(dctx, N.NetworkTCP, M.ParseSocksaddr(addr))
			},
		},
	}
	resp, err := httpClient.Get(targetURL)
	if err != nil {
		t.Fatalf("HTTP GET via embedded proxy failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func writeSelfSignedLocalhostCert(t *testing.T, certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o640); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

func TestEmbeddedDualCoreLiveSocketsTrafficAndAccounting(t *testing.T) {
	// Target HTTP server to verify real end-to-end traffic passes through BOTH embedded cores.
	targetPayload := strings.Repeat("LITE-PLUS-NEXT-LIVE-DATA-", 64)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(targetPayload))
	}))
	defer targetSrv.Close()

	dir := t.TempDir()
	layout := agentrt.NewLayout(dir)
	if err := layout.EnsureDirs(); err != nil {
		t.Fatalf("ensure dirs: %v", err)
	}

	// Write a self-signed cert for AnyTLS TLS inbound.
	certPath := filepath.Join(layout.CertsDir(), "live-anytls.crt")
	keyPath := filepath.Join(layout.CertsDir(), "live-anytls.key")
	writeSelfSignedLocalhostCert(t, certPath, keyPath)

	xrayPort := reserveFreeTCPPort(t)
	ssPort := reserveFreeTCPPort(t)
	anytlsPort := reserveFreeTCPPort(t)

	// Use default NewManager (REAL embedded SingBoxRunner + REAL embedded XrayRunner).
	mgr := NewManager(ManagerConfig{Layout: layout})
	defer mgr.Stop(context.Background())

	if !strings.HasPrefix(mgr.XrayVersion(), "v26.") {
		t.Fatalf("expected real embedded xray-core version v26.x, got %q", mgr.XrayVersion())
	}
	if mgr.SingVersion() == "" || mgr.SingVersion() == "unknown" {
		t.Fatalf("expected real embedded sing-box version, got %q", mgr.SingVersion())
	}

	vlessUUID := "11111111-1111-4111-8111-111111111111"
	ssServerKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	ssUserKey := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210"))
	anytlsPass := "live-anytls-secret-password"

	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  1,
		DialStack: "ipv4",
		StatsOn:   true,
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "inb-xray-vless",
				Tag:       "xray-vless-live",
				Core:      CoreXray,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      xrayPort,
				Transport: "tcp",
				Security:  "none",
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u-xray", AuthUser: "u-xray@v1", VirtualInboundID: "v1", UUID: vlessUUID},
				},
			},
			{
				ID:       "inb-sb-ss",
				Tag:      "sb-ss-live",
				Core:     CoreSingBox,
				Protocol: "shadowsocks",
				Listen:   "127.0.0.1",
				Stack:    "ipv4",
				Port:     ssPort,
				Settings: map[string]any{
					"method":          "2022-blake3-aes-128-gcm",
					"server_password": ssServerKey,
					"ss_network":      "tcp",
				},
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u-sb-ss", AuthUser: "u-sb-ss", Password: ssUserKey},
				},
			},
			{
				ID:       "inb-sb-anytls",
				Tag:      "sb-anytls-live",
				Core:     CoreSingBox,
				Protocol: "anytls",
				Listen:   "127.0.0.1",
				Stack:    "ipv4",
				Port:     anytlsPort,
				Security: "tls",
				Settings: map[string]any{
					"cert_path": certPath,
					"key_path":  keyPath,
				},
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u-sb-anytls", AuthUser: "u-sb-anytls", Password: anytlsPass},
				},
			},
		},
	}

	res, err := mgr.ApplyConfig(context.Background(), payload)
	if err != nil {
		t.Fatalf("ApplyConfig real dual-core failed: %v", err)
	}
	if !res.SingBoxActive || !res.XrayActive || res.ActiveInbounds != 3 {
		t.Fatalf("unexpected ApplyResult: %+v", res)
	}

	// 1. Verify all 3 real OS TCP ports are genuinely listening.
	for _, p := range []int{xrayPort, ssPort, anytlsPort} {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 2*time.Second)
		if err != nil {
			t.Fatalf("expected embedded core listening on 127.0.0.1:%d, got: %v", p, err)
		}
		_ = conn.Close()
	}

	// 2. Pass real HTTP traffic through embedded Xray VLESS inbound.
	code, body := dialThroughSingBoxClient(t, map[string]any{
		"type":        "vless",
		"tag":         "client",
		"server":      "127.0.0.1",
		"server_port": xrayPort,
		"uuid":        vlessUUID,
	}, targetSrv.URL)
	if code != http.StatusOK || body != targetPayload {
		t.Fatalf("Xray VLESS live traffic mismatch: code=%d bodyLen=%d", code, len(body))
	}

	// 3. Pass real HTTP traffic through embedded sing-box Shadowsocks-2022 inbound.
	code, body = dialThroughSingBoxClient(t, map[string]any{
		"type":        "shadowsocks",
		"tag":         "client",
		"server":      "127.0.0.1",
		"server_port": ssPort,
		"method":      "2022-blake3-aes-128-gcm",
		"password":    ssServerKey + ":" + ssUserKey,
	}, targetSrv.URL)
	if code != http.StatusOK || body != targetPayload {
		t.Fatalf("sing-box Shadowsocks-2022 live traffic mismatch: code=%d bodyLen=%d", code, len(body))
	}

	// 4. Pass real HTTP traffic through embedded sing-box AnyTLS+TLS inbound.
	code, body = dialThroughSingBoxClient(t, map[string]any{
		"type":        "anytls",
		"tag":         "client",
		"server":      "127.0.0.1",
		"server_port": anytlsPort,
		"password":    anytlsPass,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": "localhost",
			"insecure":    true,
		},
	}, targetSrv.URL)
	if code != http.StatusOK || body != targetPayload {
		t.Fatalf("sing-box AnyTLS live traffic mismatch: code=%d bodyLen=%d", code, len(body))
	}

	// 5. Verify Interceptor captured REAL traffic deltas from BOTH Xray and sing-box!
	batch := mgr.Interceptor().FlushUsageBatch()
	seenUsers := make(map[string]wsproto.UsageDeltaRecord)
	for _, rec := range batch.Records {
		seenUsers[rec.UserID] = rec
	}
	for _, uid := range []string{"u-xray", "u-sb-ss", "u-sb-anytls"} {
		rec, ok := seenUsers[uid]
		if !ok {
			t.Fatalf("expected real usage accounting for user %q, got records=%+v", uid, batch.Records)
		}
		if rec.UploadBytes <= 0 || rec.DownloadBytes < int64(len(targetPayload)) {
			t.Fatalf("expected real up/down bytes for %q, got %+v", uid, rec)
		}
	}
	if seenUsers["u-xray"].InboundID != "inb-xray-vless" || seenUsers["u-xray"].VirtualInboundID != "v1" {
		t.Fatalf("expected Xray virtual inbound metadata preserved, got %+v", seenUsers["u-xray"])
	}

	// 6. Verify runner reload rollback: reloading XrayRunner with invalid JSON preserves the live VLESS listener!
	if err := mgr.xrayRunner.Reload(context.Background(), []byte(`{"inbounds": "invalid"}`)); err == nil {
		t.Fatal("expected invalid Xray JSON reload to fail")
	}
	if !mgr.xrayRunner.Running() {
		t.Fatal("expected XrayRunner to remain running after failed reload")
	}
	code, body = dialThroughSingBoxClient(t, map[string]any{
		"type":        "vless",
		"tag":         "client",
		"server":      "127.0.0.1",
		"server_port": xrayPort,
		"uuid":        vlessUUID,
	}, targetSrv.URL)
	if code != http.StatusOK || body != targetPayload {
		t.Fatalf("expected Xray VLESS to keep serving after failed reload, code=%d", code)
	}
}
