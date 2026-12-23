package decoy

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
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

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func generateTestCert(t *testing.T, dnsName string, serial int64) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestDecoyDualLoopbackHotSwapAndSecurityHeaders(t *testing.T) {
	mgr := NewManager(Config{
		HTTPSAddr:      "127.0.0.1:0",
		HTTPAddr:       "127.0.0.1:0",
		PublicHTTPAddr: "127.0.0.1:0",
	})
	defer mgr.Stop()

	cert1, key1 := generateTestCert(t, "decoy.example.com", 101)
	if err := mgr.UpsertCertificate("c1", "decoy.example.com", cert1, key1); err != nil {
		t.Fatalf("upsert cert1: %v", err)
	}

	err := mgr.Apply(context.Background(), []wsproto.DecoySiteSpec{
		{
			ID:           "d1",
			Domain:       "decoy.example.com",
			CertID:       "c1",
			Template:     TemplateStatus,
			EnableHTTP80: true,
			MaxConns:     128,
		},
	})
	if err != nil {
		t.Fatalf("apply decoy: %v", err)
	}

	// 1. Plain HTTP loopback (127.0.0.1:8080 equivalent)
	httpClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "decoy.example.com"}},
	}
	resp, err := httpClient.Get("http://" + mgr.HTTPAddr() + "/")
	if err != nil {
		t.Fatalf("http get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "All Systems Operational") {
		t.Fatalf("unexpected template body: %s", body)
	}
	// Verify Go HTTP client saw Connection: close (SetKeepAlivesEnabled(false) + Connection: close).
	if !resp.Close {
		t.Fatal("expected resp.Close == true (Connection: close enforced)")
	}
	// Verify all Appendix A.1 headers.
	checks := map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "same-origin",
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": HeaderCSP,
		"Permissions-Policy":      HeaderPermissions,
	}
	for k, want := range checks {
		if got := resp.Header.Get(k); got != want {
			t.Fatalf("header %s: got %q want %q", k, got, want)
		}
	}
	// Also verify direct handler emits explicit Connection: close header.
	hdrRec := httptest.NewRecorder()
	mgr.Handler().ServeHTTP(hdrRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if hdrRec.Header().Get("Connection") != "close" {
		t.Fatalf("expected direct handler Connection: close, got %q", hdrRec.Header().Get("Connection"))
	}

	// Verify /assets/style.css has Cache-Control.
	assetResp, err := httpClient.Get("http://" + mgr.HTTPAddr() + "/assets/style.css")
	if err != nil {
		t.Fatalf("get asset: %v", err)
	}
	assetResp.Body.Close()
	if assetResp.Header.Get("Cache-Control") != HeaderAssetsCacheCtrl {
		t.Fatalf("expected asset cache-control %q, got %q", HeaderAssetsCacheCtrl, assetResp.Header.Get("Cache-Control"))
	}

	// Verify non-GET/HEAD returns 405 Method Not Allowed.
	postResp, err := httpClient.Post("http://"+mgr.HTTPAddr()+"/", "text/plain", strings.NewReader("hi"))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST, got %d", postResp.StatusCode)
	}

	// 2. HTTPS loopback + zero-downtime certificate hot-swap
	httpsResp1, err := httpClient.Get("https://" + mgr.HTTPSAddr() + "/")
	if err != nil {
		t.Fatalf("https get 1: %v", err)
	}
	serial1 := httpsResp1.TLS.PeerCertificates[0].SerialNumber.Int64()
	httpsResp1.Body.Close()
	if serial1 != 101 {
		t.Fatalf("expected serial 101, got %d", serial1)
	}

	cert2, key2 := generateTestCert(t, "decoy.example.com", 202)
	if err := mgr.UpsertCertificate("c1", "decoy.example.com", cert2, key2); err != nil {
		t.Fatalf("upsert cert2: %v", err)
	}
	httpsResp2, err := httpClient.Get("https://" + mgr.HTTPSAddr() + "/")
	if err != nil {
		t.Fatalf("https get 2: %v", err)
	}
	serial2 := httpsResp2.TLS.PeerCertificates[0].SerialNumber.Int64()
	httpsResp2.Body.Close()
	if serial2 != 202 {
		t.Fatalf("expected hot-swapped serial 202 without restart, got %d", serial2)
	}

	// 3. Stalled raw TCP scanner must NOT head-of-line block concurrent HTTPS requests.
	stalledConn, err := net.DialTimeout("tcp", mgr.HTTPSAddr(), time.Second)
	if err != nil {
		t.Fatalf("dial stalled tcp: %v", err)
	}
	defer stalledConn.Close()
	t0 := time.Now()
	httpsResp3, err := httpClient.Get("https://" + mgr.HTTPSAddr() + "/")
	if err != nil {
		t.Fatalf("https get while slowloris connected failed: %v", err)
	}
	httpsResp3.Body.Close()
	if time.Since(t0) > time.Second {
		t.Fatalf("slowloris TCP connection head-of-line blocked HTTPS request (%v)", time.Since(t0))
	}

	// 4. Optional public :80 301 redirect
	redResp, err := httpClient.Get("http://" + mgr.PublicHTTP80Addr() + "/hello?a=1")
	if err != nil {
		t.Fatalf("public 80 get: %v", err)
	}
	redResp.Body.Close()
	if redResp.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("expected 301, got %d", redResp.StatusCode)
	}
	if loc := redResp.Header.Get("Location"); loc != "https://decoy.example.com/hello?a=1" {
		t.Fatalf("unexpected redirect location: %q", loc)
	}
}

func TestDecoyConcurrencyCapAndCustomZip(t *testing.T) {
	mgr := NewManager(Config{})
	mgr.mu.Lock()
	mgr.maxConns = 1
	mgr.sem = make(chan struct{}, 1)
	mgr.sem <- struct{}{} // occupy the sole slot
	mgr.mu.Unlock()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	mgr.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when concurrency cap reached, got %d", rec.Code)
	}
	// RedirectHandler must also enforce the same concurrency cap.
	recRedir := httptest.NewRecorder()
	mgr.RedirectHandler().ServeHTTP(recRedir, httptest.NewRequest(http.MethodGet, "/", nil))
	if recRedir.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on RedirectHandler when concurrency cap reached, got %d", recRedir.Code)
	}
	<-mgr.sem

	// Test custom zip extraction + zip-slip blocking.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create("index.html")
	_, _ = f.Write([]byte("<h1>Custom Decoy</h1>"))
	_ = zw.Close()

	dir := t.TempDir()
	if err := ExtractCustomZip(buf.Bytes(), dir); err != nil {
		t.Fatalf("ExtractCustomZip valid: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "index.html"))
	if err != nil || string(data) != "<h1>Custom Decoy</h1>" {
		t.Fatalf("unexpected extracted index.html: %q err=%v", data, err)
	}

	// Test serving custom template.
	mgr.SetCustomRootDir(dir)
	mgr.mu.Lock()
	mgr.sites = []wsproto.DecoySiteSpec{{Domain: "custom.example.com", Template: "custom"}}
	mgr.mu.Unlock()
	rec2 := httptest.NewRecorder()
	mgr.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "Custom Decoy") {
		t.Fatalf("expected custom html response, got code=%d body=%q", rec2.Code, rec2.Body.String())
	}

	// Zip-slip rejection test.
	var evil bytes.Buffer
	ezw := zip.NewWriter(&evil)
	ef, _ := ezw.Create("../../etc/passwd")
	_, _ = ef.Write([]byte("bad"))
	_ = ezw.Close()
	if err := ExtractCustomZip(evil.Bytes(), t.TempDir()); err == nil {
		t.Fatal("expected zip-slip traversal to fail")
	}
}

func TestCustomUploadedBundleDownloadCacheAndServe(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f1, _ := zw.Create("index.html")
	_, _ = f1.Write([]byte(`<html><link rel="stylesheet" href="/assets/style.css"><body>UPLOADED_TPL_OK</body></html>`))
	f2, _ := zw.Create("assets/style.css")
	_, _ = f2.Write([]byte(`body{background:#fafafa}`))
	_ = zw.Close()
	zipBytes := buf.Bytes()

	sum := sha256.Sum256(zipBytes)
	shaHex := hex.EncodeToString(sum[:])

	downloads := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-agent-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		downloads++
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipBytes)
	}))
	defer ts.Close()

	mgr := NewManager(Config{
		HTTPSAddr:     "127.0.0.1:0",
		HTTPAddr:      "127.0.0.1:0",
		CustomRootDir: t.TempDir(),
		PanelBaseURL:  ts.URL,
		BearerToken:   "test-agent-tok",
		HTTPClient:    ts.Client(),
	})
	defer mgr.Stop()

	site := wsproto.DecoySiteSpec{
		ID:           "d1",
		Domain:       "tpl.example.com",
		Template:     "custom",
		TemplateID:   "my-site",
		BundleURL:    "/api/agent/decoy-templates/my-site/bundle.zip",
		BundleSHA256: shaHex,
	}
	if err := mgr.ensureCustomTemplateBundle(context.Background(), site.TemplateID, site.BundleURL, site.BundleSHA256); err != nil {
		t.Fatalf("first bundle sync: %v", err)
	}
	// Second sync with matching SHA256 must hit local cache (0 extra HTTP downloads)
	if err := mgr.ensureCustomTemplateBundle(context.Background(), site.TemplateID, site.BundleURL, site.BundleSHA256); err != nil {
		t.Fatalf("second bundle sync: %v", err)
	}
	if downloads != 1 {
		t.Fatalf("expected exactly 1 HTTP download (cached on 2nd), got %d", downloads)
	}

	mgr.mu.Lock()
	mgr.sites = []wsproto.DecoySiteSpec{site}
	mgr.mu.Unlock()

	recIndex := httptest.NewRecorder()
	reqIndex := httptest.NewRequest(http.MethodGet, "/", nil)
	reqIndex.Host = "tpl.example.com"
	mgr.Handler().ServeHTTP(recIndex, reqIndex)
	if recIndex.Code != http.StatusOK || !strings.Contains(recIndex.Body.String(), "UPLOADED_TPL_OK") {
		t.Fatalf("expected uploaded custom index.html, got code=%d body=%q", recIndex.Code, recIndex.Body.String())
	}

	recCSS := httptest.NewRecorder()
	reqCSS := httptest.NewRequest(http.MethodGet, "/assets/style.css", nil)
	reqCSS.Host = "tpl.example.com"
	mgr.Handler().ServeHTTP(recCSS, reqCSS)
	if recCSS.Code != http.StatusOK || !strings.Contains(recCSS.Body.String(), "background:#fafafa") {
		t.Fatalf("expected uploaded custom /assets/style.css to override built-in css, got code=%d body=%q", recCSS.Code, recCSS.Body.String())
	}
}
