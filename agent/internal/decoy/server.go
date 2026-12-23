package decoy

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// Locked Appendix A.1 anti-slowloris / fast-disconnect constants.
const (
	DefaultHTTPSAddr      = "127.0.0.1:8443"
	DefaultHTTPAddr       = "127.0.0.1:8080"
	DefaultPublicHTTP80   = ":80"
	TLSHandshakeTimeout   = 3 * time.Second
	ReadHeaderTimeout     = 3 * time.Second
	ReadTimeout           = 5 * time.Second
	WriteTimeout          = 5 * time.Second
	IdleTimeout           = 5 * time.Second
	MaxHeaderBytes        = 8192 // 8 KiB
	DefaultMaxConns       = 128
	ShutdownDeadline      = 500 * time.Millisecond
	HeaderCSP             = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
	HeaderCustomCSP       = "default-src 'self' data: blob:; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
	HeaderPermissions     = "camera=(), microphone=(), geolocation=()"
	HeaderAssetsCacheCtrl = "public, max-age=86400"

	maxBundleDownloadBytes    = 25 << 20
	maxBundleExtractBytes     = 60 << 20
	maxBundleExtractFiles     = 1000
	maxCustomServeFileBytes   = 16 << 20
)

var safeTemplateIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

// Config configures listener addresses and directories for the built-in decoy web server.
type Config struct {
	HTTPSAddr      string
	HTTPAddr       string
	PublicHTTPAddr string
	CustomRootDir  string
	PanelBaseURL   string
	BearerToken    string
	HTTPClient     *http.Client
	Logger         *slog.Logger
}

// Manager runs the in-process dual-loopback decoy web server (127.0.0.1:8443 HTTPS + 127.0.0.1:8080 HTTP)
// plus optional public :80 301 redirect, with zero-downtime certificate hot-swap via GetCertificate.
// ZERO Cloudflare API Tokens are ever stored or used here.
type Manager struct {
	cfg Config

	mu            sync.RWMutex
	sites         []wsproto.DecoySiteSpec
	certsByID     map[string]*tls.Certificate
	certsByDomain map[string]*tls.Certificate
	defaultCert   *tls.Certificate
	customRoot    string
	maxConns      int
	sem           chan struct{}

	httpsSrv *http.Server
	httpSrv  *http.Server
	pub80Srv *http.Server
	httpsLn  net.Listener
	httpLn   net.Listener
	pub80Ln  net.Listener
	running  bool
}

// NewManager creates a decoy web server Manager.
func NewManager(cfg Config) *Manager {
	if cfg.HTTPSAddr == "" {
		cfg.HTTPSAddr = DefaultHTTPSAddr
	}
	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = DefaultHTTPAddr
	}
	if cfg.PublicHTTPAddr == "" {
		cfg.PublicHTTPAddr = DefaultPublicHTTP80
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Manager{
		cfg:           cfg,
		certsByID:     make(map[string]*tls.Certificate),
		certsByDomain: make(map[string]*tls.Certificate),
		customRoot:    cfg.CustomRootDir,
		maxConns:      DefaultMaxConns,
		sem:           make(chan struct{}, DefaultMaxConns),
	}
}

// UpsertCertificate hot-swaps a TLS certificate in memory with zero downtime or restarts.
func (m *Manager) UpsertCertificate(certID, domain string, certPEM, keyPEM []byte) error {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse decoy tls keypair: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if certID != "" {
		m.certsByID[certID] = &cert
	}
	if domain != "" {
		m.certsByDomain[strings.ToLower(strings.TrimSpace(domain))] = &cert
	}
	m.defaultCert = &cert
	return nil
}

// SetCustomRootDir updates the custom static HTML directory served when template == "custom".
func (m *Manager) SetCustomRootDir(dir string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.customRoot = dir
}

// GetCertificate implements crypto/tls.Config.GetCertificate for zero-downtime hot-swap.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sni := strings.ToLower(strings.TrimSpace(hello.ServerName))
	if sni != "" {
		if cert, ok := m.certsByDomain[sni]; ok {
			return cert, nil
		}
		// Match wildcard cert *.example.com for single-level sub.example.com.
		if idx := strings.IndexByte(sni, '.'); idx > 0 {
			wild := "*" + sni[idx:]
			if cert, ok := m.certsByDomain[wild]; ok {
				return cert, nil
			}
		}
		for _, s := range m.sites {
			if strings.EqualFold(s.Domain, sni) {
				if cert, ok := m.certsByID[s.CertID]; ok {
					return cert, nil
				}
			}
		}
	}
	if m.defaultCert != nil {
		return m.defaultCert, nil
	}
	return nil, fmt.Errorf("no decoy tls certificate loaded for %q", sni)
}

// Apply updates active decoy site configurations and starts/reconciles the listeners.
func (m *Manager) Apply(ctx context.Context, sites []wsproto.DecoySiteSpec) error {
	m.mu.Lock()
	m.sites = append([]wsproto.DecoySiteSpec(nil), sites...)
	maxConns := DefaultMaxConns
	enableHTTP80 := false
	for _, s := range sites {
		if s.MaxConns > 0 && s.MaxConns < maxConns {
			maxConns = s.MaxConns
		} else if s.MaxConns > 0 && len(sites) == 1 {
			maxConns = s.MaxConns
		}
		if s.EnableHTTP80 {
			enableHTTP80 = true
		}
	}
	if maxConns <= 0 {
		maxConns = DefaultMaxConns
	}
	if maxConns != m.maxConns {
		m.maxConns = maxConns
		m.sem = make(chan struct{}, maxConns)
	}
	alreadyRunning := m.running
	m.mu.Unlock()

	if len(sites) == 0 {
		return m.Stop()
	}

	// Sync any uploaded custom template bundles before serving requests (cached by SHA256).
	for _, s := range sites {
		if strings.EqualFold(s.Template, "custom") && s.TemplateID != "" && s.BundleURL != "" && s.BundleSHA256 != "" {
			if err := m.ensureCustomTemplateBundle(ctx, s.TemplateID, s.BundleURL, s.BundleSHA256); err != nil {
				m.cfg.Logger.Warn("sync custom decoy template bundle failed", "template_id", s.TemplateID, "err", err)
			}
		}
	}

	if !alreadyRunning {
		if err := m.startLoopbackServers(); err != nil {
			return err
		}
	}

	if enableHTTP80 {
		if err := m.ensurePublicHTTP80(); err != nil {
			m.cfg.Logger.Warn("failed starting optional public :80 redirect listener", "addr", m.cfg.PublicHTTPAddr, "err", err)
		}
	} else {
		m.stopPublicHTTP80()
	}
	return nil
}

// HTTPSAddr returns the bound HTTPS listener address (useful when binding :0 in tests).
func (m *Manager) HTTPSAddr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.httpsLn != nil {
		return m.httpsLn.Addr().String()
	}
	return ""
}

// HTTPAddr returns the bound plain HTTP listener address.
func (m *Manager) HTTPAddr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.httpLn != nil {
		return m.httpLn.Addr().String()
	}
	return ""
}

// PublicHTTP80Addr returns the bound public :80 redirect listener address if enabled.
func (m *Manager) PublicHTTP80Addr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.pub80Ln != nil {
		return m.pub80Ln.Addr().String()
	}
	return ""
}

func (m *Manager) startLoopbackServers() error {
	httpsRawLn, err := net.Listen("tcp", m.cfg.HTTPSAddr)
	if err != nil {
		return fmt.Errorf("listen decoy https %s: %w", m.cfg.HTTPSAddr, err)
	}
	httpLn, err := net.Listen("tcp", m.cfg.HTTPAddr)
	if err != nil {
		_ = httpsRawLn.Close()
		return fmt.Errorf("listen decoy http %s: %w", m.cfg.HTTPAddr, err)
	}

	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"}, // h1/h2 only; strictly NO h3/QUIC
	}

	httpsSrv := m.newHardenedServer(m.Handler())
	httpsSrv.TLSConfig = tlsCfg
	httpSrv := m.newHardenedServer(m.Handler())

	m.mu.Lock()
	m.httpsLn = httpsRawLn
	m.httpLn = httpLn
	m.httpsSrv = httpsSrv
	m.httpSrv = httpSrv
	m.running = true
	m.mu.Unlock()

	// ServeTLS runs TLS handshake per-connection goroutine (bounded by ReadHeaderTimeout = 3s)
	// and configures net/http h2 + h1 cleanly without Accept() head-of-line blocking.
	go func() { _ = httpsSrv.ServeTLS(httpsRawLn, "", "") }()
	go func() { _ = httpSrv.Serve(httpLn) }()
	return nil
}

func (m *Manager) ensurePublicHTTP80() error {
	m.mu.Lock()
	if m.pub80Srv != nil {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	ln, err := net.Listen("tcp", m.cfg.PublicHTTPAddr)
	if err != nil {
		return err
	}
	srv := m.newHardenedServer(m.RedirectHandler())

	m.mu.Lock()
	m.pub80Ln = ln
	m.pub80Srv = srv
	m.mu.Unlock()

	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (m *Manager) stopPublicHTTP80() {
	m.mu.Lock()
	srv := m.pub80Srv
	m.pub80Srv = nil
	m.pub80Ln = nil
	m.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), ShutdownDeadline)
		_ = srv.Shutdown(ctx)
		cancel()
	}
}

// Stop gracefully shuts down all decoy servers within the strict 500ms Appendix A.1 deadline.
func (m *Manager) Stop() error {
	m.mu.Lock()
	httpsSrv := m.httpsSrv
	httpSrv := m.httpSrv
	pub80Srv := m.pub80Srv
	m.httpsSrv = nil
	m.httpSrv = nil
	m.pub80Srv = nil
	m.httpsLn = nil
	m.httpLn = nil
	m.pub80Ln = nil
	m.running = false
	m.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), ShutdownDeadline)
	defer cancel()

	var wg sync.WaitGroup
	for _, srv := range []*http.Server{httpsSrv, httpSrv, pub80Srv} {
		if srv == nil {
			continue
		}
		wg.Add(1)
		go func(s *http.Server) {
			defer wg.Done()
			if err := s.Shutdown(ctx); err != nil {
				_ = s.Close()
			}
		}(srv)
	}
	wg.Wait()
	return nil
}

func (m *Manager) newHardenedServer(h http.Handler) *http.Server {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: ReadHeaderTimeout,
		ReadTimeout:       ReadTimeout,
		WriteTimeout:      WriteTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
	}
	srv.SetKeepAlivesEnabled(false)
	return srv
}

// Handler returns the hardened HTTP handler serving decoy pages and static assets.
func (m *Manager) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.writeSecurityHeaders(w, r.URL.Path)

		// Concurrency cap enforcement (independent of proxy FDs, default 128).
		m.mu.RLock()
		sem := m.sem
		m.mu.RUnlock()
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}

		// Method restriction: GET and HEAD only; everything else 405 + immediate close.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		site := m.matchSite(r.Host)

		// Custom static HTML / uploaded ZIP template directory takes precedence over built-in CSS/templates.
		if strings.EqualFold(site.Template, "custom") {
			if m.serveCustomFile(w, r, site) {
				return
			}
		}

		// Serve built-in CSS asset with Cache-Control: public, max-age=86400.
		if r.URL.Path == "/assets/style.css" {
			m.writeCompressed(w, r, "text/css; charset=utf-8", []byte(sharedAssetsCSS))
			return
		}

		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			w.WriteHeader(http.StatusNotFound)
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte("404 page not found\n"))
			}
			return
		}

		body, contentType := RenderTemplate(site.Template, site.Domain)
		m.writeCompressed(w, r, contentType, []byte(body))
	})
}

// RedirectHandler returns the optional public :80 301 redirect handler to https://<domain>.
func (m *Manager) RedirectHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.writeSecurityHeaders(w, r.URL.Path)

		// Enforce the same independent concurrency cap on optional public :80.
		m.mu.RLock()
		sem := m.sem
		m.mu.RUnlock()
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		site := m.matchSite(r.Host)
		targetDomain := site.Domain
		if targetDomain == "" {
			host := r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			targetDomain = host
		}
		if targetDomain == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		target := "https://" + targetDomain + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})
}

func (m *Manager) writeSecurityHeaders(w http.ResponseWriter, reqPath string) {
	h := w.Header()
	h.Set("Connection", "close")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", HeaderCSP)
	h.Set("Permissions-Policy", HeaderPermissions)
	if strings.HasPrefix(reqPath, "/assets/") {
		h.Set("Cache-Control", HeaderAssetsCacheCtrl)
	}
}

func (m *Manager) writeCompressed(w http.ResponseWriter, r *http.Request, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Accept-Encoding")), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusOK)
		gz := gzip.NewWriter(w)
		_, _ = gz.Write(body)
		_ = gz.Close()
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (m *Manager) matchSite(hostHeader string) wsproto.DecoySiteSpec {
	host := strings.ToLower(strings.TrimSpace(hostHeader))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, s := range m.sites {
		if strings.EqualFold(s.Domain, host) {
			return s
		}
	}
	if len(m.sites) > 0 {
		return m.sites[0]
	}
	return wsproto.DecoySiteSpec{Template: TemplateCorporate}
}

func (m *Manager) ensureCustomTemplateBundle(ctx context.Context, templateID, bundleURL, expectedSHA string) error {
	templateID = strings.ToLower(strings.TrimSpace(templateID))
	expectedSHA = strings.ToLower(strings.TrimSpace(expectedSHA))
	if !safeTemplateIDRe.MatchString(templateID) || len(expectedSHA) != 64 {
		return fmt.Errorf("invalid custom template metadata")
	}
	m.mu.RLock()
	root := m.customRoot
	m.mu.RUnlock()
	if root == "" {
		return fmt.Errorf("custom decoy root dir is not configured")
	}

	templatesRoot := filepath.Join(root, "templates")
	targetDir := filepath.Join(templatesRoot, templateID)
	shaPath := filepath.Join(targetDir, ".sha256")
	if existingSHA, err := os.ReadFile(shaPath); err == nil {
		if strings.EqualFold(strings.TrimSpace(string(existingSHA)), expectedSHA) {
			if _, ierr := os.Stat(filepath.Join(targetDir, "index.html")); ierr == nil {
				return nil
			}
		}
	}

	downloadURL := strings.TrimSpace(bundleURL)
	if strings.HasPrefix(downloadURL, "/") {
		base := strings.TrimRight(strings.TrimSpace(m.cfg.PanelBaseURL), "/")
		if base == "" {
			return fmt.Errorf("panel base URL not configured for relative bundle URL %s", downloadURL)
		}
		downloadURL = base + downloadURL
	}

	client := m.cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	if tok := strings.TrimSpace(m.cfg.BearerToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download decoy template bundle status %d", resp.StatusCode)
	}
	zipBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxBundleDownloadBytes+1))
	if err != nil {
		return err
	}
	if len(zipBytes) > maxBundleDownloadBytes {
		return fmt.Errorf("decoy template bundle exceeds 25MiB limit")
	}
	gotSum := sha256.Sum256(zipBytes)
	if !strings.EqualFold(hex.EncodeToString(gotSum[:]), expectedSHA) {
		return fmt.Errorf("decoy template bundle sha256 mismatch")
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return fmt.Errorf("open decoy template zip: %w", err)
	}
	if err := os.MkdirAll(templatesRoot, 0o755); err != nil {
		return err
	}
	stageDir, err := os.MkdirTemp(templatesRoot, ".stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)

	var totalExtracted int64
	fileCount := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		raw := filepath.ToSlash(f.Name)
		if strings.Contains(raw, "..") || strings.Contains(raw, "\\") {
			continue
		}
		clean := strings.TrimPrefix(path.Clean("/"+raw), "/")
		if clean == "" || strings.HasPrefix(clean, "..") {
			continue
		}
		fileCount++
		if fileCount > maxBundleExtractFiles {
			return fmt.Errorf("decoy template zip exceeds file count limit")
		}
		dst := filepath.Join(stageDir, filepath.FromSlash(clean))
		rel, rerr := filepath.Rel(stageDir, dst)
		if rerr != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		rc, oerr := f.Open()
		if oerr != nil {
			return oerr
		}
		data, rerr := io.ReadAll(io.LimitReader(rc, maxBundleExtractBytes-totalExtracted+1))
		_ = rc.Close()
		if rerr != nil {
			return rerr
		}
		totalExtracted += int64(len(data))
		if totalExtracted > maxBundleExtractBytes {
			return fmt.Errorf("decoy template extracted size exceeds 60MiB limit")
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(stageDir, ".sha256"), []byte(expectedSHA+"\n"), 0o644); err != nil {
		return err
	}

	_ = os.RemoveAll(targetDir)
	return os.Rename(stageDir, targetDir)
}

func (m *Manager) serveCustomFile(w http.ResponseWriter, r *http.Request, site wsproto.DecoySiteSpec) bool {
	m.mu.RLock()
	baseRoot := m.customRoot
	m.mu.RUnlock()
	if baseRoot == "" {
		return false
	}

	root := baseRoot
	if site.TemplateID != "" && safeTemplateIDRe.MatchString(site.TemplateID) {
		perTpl := filepath.Join(baseRoot, "templates", site.TemplateID)
		if info, err := os.Stat(perTpl); err == nil && info.IsDir() {
			root = perTpl
		}
	}

	reqPath := path.Clean("/" + r.URL.Path)
	if reqPath == "/" {
		reqPath = "/index.html"
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	fullPath := filepath.Join(absRoot, filepath.FromSlash(strings.TrimPrefix(reqPath, "/")))
	if !strings.HasPrefix(fullPath, absRoot+string(os.PathSeparator)) {
		return false
	}
	st, err := os.Stat(fullPath)
	if err == nil && st.IsDir() {
		fullPath = filepath.Join(fullPath, "index.html")
		st, err = os.Stat(fullPath)
	}
	if err != nil || st.IsDir() {
		return false
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCustomServeFileBytes))
	if err != nil {
		return false
	}
	ct := http.DetectContentType(data)
	switch strings.ToLower(filepath.Ext(fullPath)) {
	case ".css":
		ct = "text/css; charset=utf-8"
	case ".js", ".mjs":
		ct = "application/javascript; charset=utf-8"
	case ".html", ".htm":
		ct = "text/html; charset=utf-8"
	case ".json":
		ct = "application/json; charset=utf-8"
	case ".svg":
		ct = "image/svg+xml"
	case ".png":
		ct = "image/png"
	case ".jpg", ".jpeg":
		ct = "image/jpeg"
	case ".webp":
		ct = "image/webp"
	case ".gif":
		ct = "image/gif"
	case ".ico":
		ct = "image/x-icon"
	case ".woff2":
		ct = "font/woff2"
	case ".woff":
		ct = "font/woff"
	case ".ttf":
		ct = "font/ttf"
	case ".otf":
		ct = "font/otf"
	case ".avif":
		ct = "image/avif"
	case ".xml":
		ct = "application/xml; charset=utf-8"
	case ".txt":
		ct = "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Security-Policy", HeaderCustomCSP)
	m.writeCompressed(w, r, ct, data)
	return true
}
