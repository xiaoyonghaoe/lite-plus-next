package tlsutil_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/tlsutil"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func generateTestCertPEM(t *testing.T, cn string, dnsNames []string, serial int64, validFor time.Duration) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create test cert: %v", err)
	}
	kder, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal test key: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	return certPEM, keyPEM
}

func TestConfigTLSDefaultsAndPasskeyOrigins(t *testing.T) {
	// 1. Loopback defaults to TLSEnabled=false.
	t.Setenv("LITE_LISTEN_ADDR", "127.0.0.1:8080")
	t.Setenv("LITE_TLS_ENABLED", "")
	t.Setenv("LITE_TLS_DOMAIN", "")
	t.Setenv("LITE_TLS_PUBLIC_IP", "")
	t.Setenv("LITE_RP_ID", "")
	t.Setenv("LITE_COOKIE_SECURE", "")

	cfgLocal := config.LoadFromEnv()
	if cfgLocal.TLSEnabled {
		t.Fatalf("expected loopback listen addr to default TLSEnabled=false")
	}

	// 2. Production wildcard bind defaults to TLSEnabled=true, CookieSecure=true, RPID=TLSDomain, HTTPS RPOrigins.
	t.Setenv("LITE_LISTEN_ADDR", ":37888")
	t.Setenv("LITE_TLS_ENABLED", "")
	t.Setenv("LITE_TLS_DOMAIN", "node1.example.com")
	t.Setenv("LITE_TLS_PUBLIC_IP", "203.0.113.10")
	t.Setenv("LITE_RP_ID", "")
	t.Setenv("LITE_COOKIE_SECURE", "false")

	cfgProd := config.LoadFromEnv()
	if !cfgProd.TLSEnabled {
		t.Fatalf("expected non-loopback :37888 to default TLSEnabled=true")
	}
	if !cfgProd.CookieSecure {
		t.Fatalf("expected CookieSecure auto-enforced to true when TLSEnabled=true")
	}
	if cfgProd.RPID != "node1.example.com" {
		t.Fatalf("expected RPID derived from TLSDomain, got %q", cfgProd.RPID)
	}
	for _, want := range []string{
		"https://node1.example.com:37888",
		"https://node1.example.com",
		"https://203.0.113.10:37888",
	} {
		if !slices.Contains(cfgProd.RPOrigins, want) {
			t.Fatalf("expected RPOrigins to include %q, got %v", want, cfgProd.RPOrigins)
		}
	}

	// 3. Explicit LITE_RP_ID is respected and LITE_TLS_ENABLED=true forces HTTPS even on loopback.
	t.Setenv("LITE_LISTEN_ADDR", "127.0.0.1:8443")
	t.Setenv("LITE_TLS_ENABLED", "true")
	t.Setenv("LITE_RP_ID", "custom.rp.example")
	cfgExplicit := config.LoadFromEnv()
	if !cfgExplicit.TLSEnabled || !cfgExplicit.CookieSecure {
		t.Fatalf("expected LITE_TLS_ENABLED=true to force TLS + CookieSecure")
	}
	if cfgExplicit.RPID != "custom.rp.example" {
		t.Fatalf("expected explicit LITE_RP_ID preserved, got %q", cfgExplicit.RPID)
	}
}

func TestSelfSignedAutoGenerationSANsPermissionsAndReuse(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	cfg := config.Config{
		ListenAddr:  ":37888",
		DataDir:     dataDir,
		TLSEnabled:  true,
		TLSDomain:   "node1.example.com",
		TLSPublicIP: "203.0.113.10",
	}

	mgr, err := tlsutil.NewManager(ctx, tlsutil.Options{Config: cfg})
	if err != nil {
		t.Fatalf("NewManager self-signed: %v", err)
	}
	if mgr.Source() != tlsutil.SourceSelfSigned {
		t.Fatalf("expected SourceSelfSigned, got %s", mgr.Source())
	}

	certPath := filepath.Join(dataDir, "panel-tls.crt")
	keyPath := filepath.Join(dataDir, "panel-tls.key")

	ci, err := os.Stat(certPath)
	if err != nil {
		t.Fatalf("expected persisted cert file: %v", err)
	}
	if ci.Mode().Perm() != 0o644 {
		t.Fatalf("expected cert mode 0644, got %o", ci.Mode().Perm())
	}
	ki, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("expected persisted key file: %v", err)
	}
	if ki.Mode().Perm() != 0o600 {
		t.Fatalf("expected key mode 0600, got %o", ki.Mode().Perm())
	}

	cert, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "node1.example.com"})
	if err != nil || cert == nil || cert.Leaf == nil {
		t.Fatalf("GetCertificate failed: cert=%v err=%v", cert, err)
	}
	leaf := cert.Leaf

	// Verify ECDSA P-256 key, ~365d validity, and all required SANs.
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("expected ECDSA P-256 key, got %T", leaf.PublicKey)
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) < 364*24*time.Hour {
		t.Fatalf("expected ~365d validity, got %v", leaf.NotAfter.Sub(leaf.NotBefore))
	}
	for _, wantDNS := range []string{"node1.example.com", "localhost"} {
		if !slices.Contains(leaf.DNSNames, wantDNS) {
			t.Fatalf("missing DNS SAN %q in %v", wantDNS, leaf.DNSNames)
		}
	}
	var gotIPs []string
	for _, ip := range leaf.IPAddresses {
		gotIPs = append(gotIPs, ip.String())
	}
	for _, wantIP := range []string{"203.0.113.10", "127.0.0.1", "::1"} {
		if !slices.Contains(gotIPs, wantIP) {
			t.Fatalf("missing IP SAN %q in %v", wantIP, gotIPs)
		}
	}

	// Verify real TLS handshake works end-to-end with mgr.TLSConfig() (GetCertificate path).
	ln, err := tls.Listen("tcp", "127.0.0.1:0", mgr.TLSConfig())
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("https-ok"))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	pool := x509.NewCertPool()
	certBytes, _ := os.ReadFile(certPath)
	pool.AppendCertsFromPEM(certBytes)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
	resp, err := client.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("HTTPS handshake against Manager TLSConfig failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "https-ok" {
		t.Fatalf("unexpected HTTPS body: %q", string(body))
	}

	// Restarting Manager with identical config reuses persisted self-signed cert (same serial).
	mgr2, err := tlsutil.NewManager(ctx, tlsutil.Options{Config: cfg})
	if err != nil {
		t.Fatalf("second NewManager failed: %v", err)
	}
	cert2, _ := mgr2.GetCertificate(nil)
	if cert2.Leaf.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatalf("expected persisted cert reuse across restart, serial changed %v -> %v", leaf.SerialNumber, cert2.Leaf.SerialNumber)
	}

	// Changing TLSPublicIP triggers automatic regeneration with updated SAN.
	cfg.TLSPublicIP = "198.51.100.77"
	mgr3, err := tlsutil.NewManager(ctx, tlsutil.Options{Config: cfg})
	if err != nil {
		t.Fatalf("third NewManager failed: %v", err)
	}
	cert3, _ := mgr3.GetCertificate(nil)
	foundNewIP := false
	for _, ip := range cert3.Leaf.IPAddresses {
		if ip.Equal(net.ParseIP("198.51.100.77")) {
			foundNewIP = true
		}
	}
	if !foundNewIP {
		t.Fatalf("expected regenerated cert to contain new TLSPublicIP 198.51.100.77, got %v", cert3.Leaf.IPAddresses)
	}
}

func TestDBIssuedRootCertReuseAndHotReload(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	store, err := db.Open(ctx, filepath.Join(tmpDir, "tls.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x55}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}

	now := time.Now().UTC()
	nowFn := func() time.Time { return now }

	certID := "root-cert-1"
	certPEM1, keyPEM1 := generateTestCertPEM(t, "example.com", []string{"example.com", "*.example.com"}, 1001, 90*24*time.Hour)
	keyEnc1, err := kr.Encrypt(crypto.PurposeCertPrivKey, keyPEM1, []byte("certs:key_pem:"+certID))
	if err != nil {
		t.Fatalf("encrypt key1: %v", err)
	}

	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO certs(id, mode, domain, cert_pem, key_pem_enc, fingerprint_sha256, issuer, status, auto_renew, expires_at, created_at, updated_at)
		VALUES(?, 'root', 'example.com', ?, ?, 'fp1', 'TestCA', 'issued', 1, ?, ?, ?)
	`, certID, string(certPEM1), keyEnc1, db.FormatUTC(now.Add(90*24*time.Hour)), db.FormatUTC(now), db.FormatUTC(now))
	if err != nil {
		t.Fatalf("insert root cert: %v", err)
	}

	mgr, err := tlsutil.NewManager(ctx, tlsutil.Options{
		Config: config.Config{
			DataDir:    tmpDir,
			TLSEnabled: true,
			TLSDomain:  "node1.example.com",
		},
		DB:            store.DB,
		Keys:          kr,
		CheckInterval: 30 * time.Second,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewManager db cert: %v", err)
	}
	if mgr.Source() != tlsutil.SourceDB {
		t.Fatalf("expected SourceDB for matching root wildcard cert, got %s", mgr.Source())
	}
	c1, err := mgr.GetCertificate(nil)
	if err != nil || c1.Leaf.SerialNumber.Int64() != 1001 {
		t.Fatalf("expected serial 1001 from DB root cert, got %v err=%v", c1, err)
	}

	// Simulate certificate renewal in SQLite and verify automatic 30s hot-reload.
	certPEM2, keyPEM2 := generateTestCertPEM(t, "example.com", []string{"example.com", "*.example.com"}, 2002, 90*24*time.Hour)
	keyEnc2, _ := kr.Encrypt(crypto.PurposeCertPrivKey, keyPEM2, []byte("certs:key_pem:"+certID))
	now = now.Add(35 * time.Second)
	_, err = store.DB.ExecContext(ctx, `
		UPDATE certs SET cert_pem = ?, key_pem_enc = ?, fingerprint_sha256 = 'fp2', updated_at = ? WHERE id = ?
	`, string(certPEM2), keyEnc2, db.FormatUTC(now), certID)
	if err != nil {
		t.Fatalf("update renewed cert: %v", err)
	}

	c2, err := mgr.GetCertificate(nil)
	if err != nil || c2.Leaf.SerialNumber.Int64() != 2002 {
		t.Fatalf("expected hot-reloaded serial 2002 from DB, got %v err=%v", c2.Leaf.SerialNumber, err)
	}
}

func TestExplicitFilePriorityAndMtimeHotReload(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	certFile := filepath.Join(tmpDir, "explicit.crt")
	keyFile := filepath.Join(tmpDir, "explicit.key")

	certPEM1, keyPEM1 := generateTestCertPEM(t, "explicit.example.com", []string{"explicit.example.com"}, 3001, 30*24*time.Hour)
	if err := os.WriteFile(certFile, certPEM1, 0o644); err != nil {
		t.Fatalf("write cert1: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM1, 0o600); err != nil {
		t.Fatalf("write key1: %v", err)
	}

	now := time.Now().UTC()
	mgr, err := tlsutil.NewManager(ctx, tlsutil.Options{
		Config: config.Config{
			DataDir:     tmpDir,
			TLSEnabled:  true,
			TLSDomain:   "explicit.example.com",
			TLSCertFile: certFile,
			TLSKeyFile:  keyFile,
		},
		CheckInterval: 30 * time.Second,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager explicit file: %v", err)
	}
	if mgr.Source() != tlsutil.SourceFile {
		t.Fatalf("expected SourceFile priority 1, got %s", mgr.Source())
	}
	c1, _ := mgr.GetCertificate(nil)
	if c1.Leaf.SerialNumber.Int64() != 3001 {
		t.Fatalf("expected serial 3001, got %v", c1.Leaf.SerialNumber)
	}

	// Replace files with bumped mtime & advance clock past 30s -> hot-reloads without downtime.
	certPEM2, keyPEM2 := generateTestCertPEM(t, "explicit.example.com", []string{"explicit.example.com"}, 3002, 60*24*time.Hour)
	if err := os.WriteFile(certFile, certPEM2, 0o644); err != nil {
		t.Fatalf("write cert2: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM2, 0o600); err != nil {
		t.Fatalf("write key2: %v", err)
	}
	futureMtime := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certFile, futureMtime, futureMtime)
	_ = os.Chtimes(keyFile, futureMtime, futureMtime)

	now = now.Add(31 * time.Second)
	c2, err := mgr.GetCertificate(nil)
	if err != nil || c2.Leaf.SerialNumber.Int64() != 3002 {
		t.Fatalf("expected hot-reloaded file cert serial 3002, got %v err=%v", c2.Leaf.SerialNumber, err)
	}
}

func TestHTTPRedirectAndACMEWebroot(t *testing.T) {
	webroot := t.TempDir()
	challengeDir := filepath.Join(webroot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challengeDir, 0o755); err != nil {
		t.Fatalf("mkdir challenge: %v", err)
	}
	if err := os.WriteFile(filepath.Join(challengeDir, "tok_ABC-123"), []byte("tok_ABC-123.thumbprint"), 0o644); err != nil {
		t.Fatalf("write challenge: %v", err)
	}

	h := tlsutil.NewHTTPRedirectHandler(":37888", webroot)

	// 1. Valid ACME HTTP-01 challenge served with 200.
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "http://node1.example.com/.well-known/acme-challenge/tok_ABC-123", nil)
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK || strings.TrimSpace(rec1.Body.String()) != "tok_ABC-123.thumbprint" {
		t.Fatalf("expected 200 ACME challenge response, got %d %q", rec1.Code, rec1.Body.String())
	}

	// 2. Path traversal under challenge path blocked with 404.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "http://node1.example.com/.well-known/acme-challenge/..%2f..%2fsecret", nil)
	req2.URL.Path = "/.well-known/acme-challenge/../../secret"
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for traversal challenge path, got %d", rec2.Code)
	}

	// 3. Normal HTTP request gets 301 redirect to HTTPS on custom port.
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "http://node1.example.com/s/mytoken?target=mihomo", nil)
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusMovedPermanently {
		t.Fatalf("expected 301 redirect, got %d", rec3.Code)
	}
	if loc := rec3.Header().Get("Location"); loc != "https://node1.example.com:37888/s/mytoken?target=mihomo" {
		t.Fatalf("unexpected redirect location: %q", loc)
	}

	// 4. Standard HTTPS port :443 omits :443 in Location header.
	h443 := tlsutil.NewHTTPRedirectHandler(":443", webroot)
	rec4 := httptest.NewRecorder()
	req4 := httptest.NewRequest(http.MethodGet, "http://node1.example.com/servers", nil)
	h443.ServeHTTP(rec4, req4)
	if loc := rec4.Header().Get("Location"); loc != "https://node1.example.com/servers" {
		t.Fatalf("expected :443 omitted in redirect location, got %q", loc)
	}
}
