package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const (
	defaultCheckInterval = 30 * time.Second
	selfSignedValidDays  = 365
	selfSignedRenewLead  = 7 * 24 * time.Hour
	selfSignedCertName   = "panel-tls.crt"
	selfSignedKeyName    = "panel-tls.key"
)

// Source identifies where the currently active TLS certificate was loaded from.
type Source string

const (
	SourceFile       Source = "file"
	SourceDB         Source = "db"
	SourceSelfSigned Source = "self-signed"
)

// Options configures the dynamic TLS certificate Manager.
type Options struct {
	Config        config.Config
	DB            *sql.DB
	Keys          *crypto.KeyRing
	Logger        *slog.Logger
	CheckInterval time.Duration
	Now           func() time.Time
}

// Manager provides dynamic TLS certificate resolution and zero-downtime hot-reload
// for lite-panel HTTPS serving.
//
// Resolution priority:
//  1. Explicit TLSCertFile + TLSKeyFile on disk
//  2. Issued `certs` row in SQLite matching TLSDomain (including root wildcard certs)
//  3. Auto-generated ECDSA P-256 certificate persisted in <DataDir>/panel-tls.{crt,key}
type Manager struct {
	cfg           config.Config
	db            *sql.DB
	keys          *crypto.KeyRing
	logger        *slog.Logger
	checkInterval time.Duration
	now           func() time.Time

	reloadMu sync.Mutex

	mu         sync.RWMutex
	cert       *tls.Certificate
	source     Source
	versionKey string
	lastCheck  time.Time
}

// NewManager initializes a TLS Manager and immediately resolves the initial certificate.
func NewManager(ctx context.Context, opts Options) (*Manager, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	interval := opts.CheckInterval
	if interval <= 0 {
		interval = defaultCheckInterval
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	cfg := opts.Config
	cfg.ApplyTLSDefaults(true)

	m := &Manager{
		cfg:           cfg,
		db:            opts.DB,
		keys:          opts.Keys,
		logger:        logger,
		checkInterval: interval,
		now:           nowFn,
	}
	if err := m.Reload(ctx); err != nil {
		return nil, err
	}
	return m, nil
}

// TLSConfig returns a hardened *tls.Config wired to dynamic GetCertificate.
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}
}

// Source returns the active certificate source (file, db, or self-signed).
func (m *Manager) Source() Source {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.source
}

// StartAutoReload launches a background ticker checking for cert file/DB updates until ctx is canceled.
func (m *Manager) StartAutoReload(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(m.checkInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := m.Reload(ctx); err != nil {
					m.logger.Warn("tls cert auto-reload check failed", "err", err)
				}
			}
		}
	}()
}

// GetCertificate satisfies tls.Config.GetCertificate with automatic 30s hot-reload checks.
func (m *Manager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := m.now()
	m.mu.RLock()
	cert := m.cert
	stale := cert == nil || now.Sub(m.lastCheck) >= m.checkInterval
	m.mu.RUnlock()

	if !stale {
		return cert, nil
	}

	if err := m.Reload(context.Background()); err != nil {
		m.mu.RLock()
		fallback := m.cert
		m.mu.RUnlock()
		if fallback != nil {
			m.logger.Warn("tls cert hot-reload failed; keeping active certificate", "err", err)
			return fallback, nil
		}
		return nil, err
	}

	m.mu.RLock()
	cert = m.cert
	m.mu.RUnlock()
	if cert == nil {
		return nil, errors.New("no tls certificate available")
	}
	return cert, nil
}

// Reload immediately evaluates the 3-tier certificate resolution order and hot-swaps the
// in-memory certificate whenever the source, file mtime, or DB record has changed.
func (m *Manager) Reload(ctx context.Context) error {
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()

	now := m.now()

	m.mu.RLock()
	curSource := m.source
	curVersion := m.versionKey
	curCert := m.cert
	m.mu.RUnlock()

	// Priority 1: Explicit TLSCertFile + TLSKeyFile on disk.
	if m.cfg.TLSCertFile != "" && m.cfg.TLSKeyFile != "" {
		if ver, ok := statPairVersion(m.cfg.TLSCertFile, m.cfg.TLSKeyFile); ok {
			if curCert != nil && curSource == SourceFile && curVersion == ver {
				m.touchLastCheck(now)
				return nil
			}
			cert, err := loadPairWithLeaf(m.cfg.TLSCertFile, m.cfg.TLSKeyFile)
			if err == nil {
				m.swapCert(cert, SourceFile, ver, now)
				return nil
			}
			m.logger.Warn("failed loading explicit TLS cert/key files; falling back", "cert", m.cfg.TLSCertFile, "err", err)
		}
	}

	// Priority 2: Issued `certs` row in SQLite matching TLSDomain.
	if m.db != nil && m.cfg.TLSDomain != "" {
		cert, ver, err := m.loadFromDB(ctx, now, curSource == SourceDB, curVersion)
		if err == nil && ver != "" {
			if cert == nil && curCert != nil && curSource == SourceDB && curVersion == ver {
				m.touchLastCheck(now)
				return nil
			}
			if cert != nil {
				m.swapCert(cert, SourceDB, ver, now)
				return nil
			}
		} else if err != nil {
			m.logger.Warn("failed loading panel TLS cert from SQLite certs table; falling back", "domain", m.cfg.TLSDomain, "err", err)
		}
	}

	// Priority 3: Auto-generated ECDSA P-256 certificate persisted in <DataDir>/panel-tls.{crt,key}.
	certPath, keyPath := m.selfSignedPaths()
	if ver, ok := statPairVersion(certPath, keyPath); ok {
		if curCert != nil && curSource == SourceSelfSigned && curVersion == ver && !m.needsSelfSignedRegen(curCert.Leaf, now) {
			m.touchLastCheck(now)
			return nil
		}
		if loaded, err := loadPairWithLeaf(certPath, keyPath); err == nil && !m.needsSelfSignedRegen(loaded.Leaf, now) {
			m.swapCert(loaded, SourceSelfSigned, ver, now)
			return nil
		}
	}

	generated, ver, err := m.generateAndPersistSelfSigned(certPath, keyPath, now)
	if err != nil {
		return fmt.Errorf("generate fallback self-signed panel cert: %w", err)
	}
	m.swapCert(generated, SourceSelfSigned, ver, now)
	return nil
}

func (m *Manager) touchLastCheck(now time.Time) {
	m.mu.Lock()
	m.lastCheck = now
	m.mu.Unlock()
}

func (m *Manager) swapCert(cert *tls.Certificate, src Source, ver string, now time.Time) {
	m.mu.Lock()
	changed := m.source != src || m.versionKey != ver
	m.cert = cert
	m.source = src
	m.versionKey = ver
	m.lastCheck = now
	m.mu.Unlock()

	if changed {
		var notAfter string
		if cert != nil && cert.Leaf != nil {
			notAfter = cert.Leaf.NotAfter.UTC().Format(time.RFC3339)
		}
		m.logger.Info("panel TLS certificate active", "source", string(src), "domain", m.cfg.TLSDomain, "public_ip", m.cfg.TLSPublicIP, "expires_at", notAfter)
	}
}

func (m *Manager) selfSignedPaths() (string, string) {
	dir := strings.TrimSpace(m.cfg.DataDir)
	if dir == "" {
		dir = "./data"
	}
	return filepath.Join(dir, selfSignedCertName), filepath.Join(dir, selfSignedKeyName)
}

func statPairVersion(certPath, keyPath string) (string, bool) {
	ci, err := os.Stat(certPath)
	if err != nil || ci.IsDir() {
		return "", false
	}
	ki, err := os.Stat(keyPath)
	if err != nil || ki.IsDir() {
		return "", false
	}
	return fmt.Sprintf("file:%s:%d:%d|%s:%d:%d",
		certPath, ci.ModTime().UnixNano(), ci.Size(),
		keyPath, ki.ModTime().UnixNano(), ki.Size()), true
}

func loadPairWithLeaf(certPath, keyPath string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil {
			cert.Leaf = leaf
		}
	}
	return &cert, nil
}

type dbCertCandidate struct {
	id          string
	mode        string
	domain      string
	shareDomain string
	certPath    string
	keyPath     string
	certPEM     string
	keyPEMEnc   string
	fingerprint string
	expiresAt   sql.NullString
	updatedAt   string
	score       int
}

func (m *Manager) loadFromDB(ctx context.Context, now time.Time, currentlyDB bool, curVersion string) (*tls.Certificate, string, error) {
	rows, err := m.db.QueryContext(ctx, `
		SELECT id, mode, domain, share_domain, cert_path, key_path,
		       cert_pem, key_pem_enc, fingerprint_sha256, expires_at, updated_at
		FROM certs
		WHERE status = 'issued'
		ORDER BY updated_at DESC
	`)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()

	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(m.cfg.TLSDomain), "."))
	var best *dbCertCandidate

	for rows.Next() {
		var c dbCertCandidate
		if err := rows.Scan(
			&c.id, &c.mode, &c.domain, &c.shareDomain, &c.certPath, &c.keyPath,
			&c.certPEM, &c.keyPEMEnc, &c.fingerprint, &c.expiresAt, &c.updatedAt,
		); err != nil {
			return nil, "", err
		}
		if c.expiresAt.Valid && strings.TrimSpace(c.expiresAt.String) != "" {
			if exp, perr := db.ParseUTC(c.expiresAt.String); perr == nil && !exp.After(now.UTC()) {
				continue
			}
		}
		score := matchCertDomainScore(target, c.mode, c.domain, c.shareDomain)
		if score == 0 {
			continue
		}
		c.score = score
		// Must actually have key material accessible to panel (encrypted key in DB or local files).
		hasDBKey := strings.TrimSpace(c.certPEM) != "" && strings.TrimSpace(c.keyPEMEnc) != "" && m.keys != nil
		hasFileKey := c.mode == "file" && c.certPath != "" && c.keyPath != ""
		if !hasDBKey && !hasFileKey {
			continue
		}
		if best == nil || c.score > best.score {
			copyC := c
			best = &copyC
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	if best == nil {
		return nil, "", nil
	}

	if strings.TrimSpace(best.certPEM) != "" && strings.TrimSpace(best.keyPEMEnc) != "" && m.keys != nil {
		ver := fmt.Sprintf("db:%s:%s:%s", best.id, best.updatedAt, best.fingerprint)
		if currentlyDB && curVersion == ver {
			return nil, ver, nil
		}
		keyPEM, err := m.keys.Decrypt(crypto.PurposeCertPrivKey, best.keyPEMEnc, []byte("certs:key_pem:"+best.id))
		if err != nil {
			return nil, "", fmt.Errorf("decrypt db cert %s key: %w", best.id, err)
		}
		pair, err := tls.X509KeyPair([]byte(best.certPEM), keyPEM)
		if err != nil {
			return nil, "", fmt.Errorf("parse db cert %s keypair: %w", best.id, err)
		}
		if pair.Leaf == nil && len(pair.Certificate) > 0 {
			if leaf, perr := x509.ParseCertificate(pair.Certificate[0]); perr == nil {
				pair.Leaf = leaf
			}
		}
		if pair.Leaf != nil && !pair.Leaf.NotAfter.After(now) {
			return nil, "", nil
		}
		return &pair, ver, nil
	}

	if best.mode == "file" {
		if fver, ok := statPairVersion(best.certPath, best.keyPath); ok {
			ver := fmt.Sprintf("dbfile:%s:%s", best.id, fver)
			if currentlyDB && curVersion == ver {
				return nil, ver, nil
			}
			pair, err := loadPairWithLeaf(best.certPath, best.keyPath)
			if err != nil {
				return nil, "", err
			}
			if pair.Leaf != nil && !pair.Leaf.NotAfter.After(now) {
				return nil, "", nil
			}
			return pair, ver, nil
		}
	}

	return nil, "", nil
}

// matchCertDomainScore returns 2 for an exact domain/share_domain match, 1 for a single-level
// wildcard match (root cert covering *.baseDomain), and 0 if not matching.
func matchCertDomainScore(target, mode, domain, shareDomain string) int {
	if target == "" {
		return 0
	}
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	sd := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(shareDomain), "."))
	if sd != "" && sd == target {
		return 2
	}
	if d == target {
		return 2
	}
	base := strings.TrimPrefix(d, "*.")
	isWildcardCapable := strings.HasPrefix(d, "*.") || mode == "root"
	if isWildcardCapable && base != "" {
		if target == base {
			return 2
		}
		suffix := "." + base
		if strings.HasSuffix(target, suffix) {
			prefix := strings.TrimSuffix(target, suffix)
			if prefix != "" && !strings.Contains(prefix, ".") {
				return 1
			}
		}
	}
	return 0
}

func (m *Manager) desiredSANs() (dnsNames []string, ipAddrs []net.IP) {
	dnsSeen := make(map[string]struct{})
	addDNS := func(name string) {
		n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if n == "" {
			return
		}
		if ip := net.ParseIP(n); ip != nil {
			return
		}
		if _, exists := dnsSeen[n]; !exists {
			dnsSeen[n] = struct{}{}
			dnsNames = append(dnsNames, n)
		}
	}

	ipSeen := make(map[string]struct{})
	addIP := func(raw string) {
		ip := net.ParseIP(strings.TrimSpace(strings.Trim(raw, "[]")))
		if ip == nil {
			return
		}
		key := ip.String()
		if _, exists := ipSeen[key]; !exists {
			ipSeen[key] = struct{}{}
			ipAddrs = append(ipAddrs, ip)
		}
	}

	if m.cfg.TLSDomain != "" {
		if net.ParseIP(m.cfg.TLSDomain) != nil {
			addIP(m.cfg.TLSDomain)
		} else {
			addDNS(m.cfg.TLSDomain)
		}
	}
	addDNS("localhost")

	if m.cfg.TLSPublicIP != "" {
		addIP(m.cfg.TLSPublicIP)
	}
	addIP("127.0.0.1")
	addIP("::1")
	return dnsNames, ipAddrs
}

func (m *Manager) needsSelfSignedRegen(leaf *x509.Certificate, now time.Time) bool {
	if leaf == nil {
		return true
	}
	if now.Before(leaf.NotBefore) || !leaf.NotAfter.After(now.Add(selfSignedRenewLead)) {
		return true
	}
	wantDNS, wantIPs := m.desiredSANs()
	haveDNS := make(map[string]struct{}, len(leaf.DNSNames))
	for _, d := range leaf.DNSNames {
		haveDNS[strings.ToLower(d)] = struct{}{}
	}
	for _, d := range wantDNS {
		if _, ok := haveDNS[d]; !ok {
			return true
		}
	}
	haveIPs := make(map[string]struct{}, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		haveIPs[ip.String()] = struct{}{}
	}
	for _, ip := range wantIPs {
		if _, ok := haveIPs[ip.String()]; !ok {
			return true
		}
	}
	return false
}

func (m *Manager) generateAndPersistSelfSigned(certPath, keyPath string, now time.Time) (*tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate ecdsa p-256 key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, "", fmt.Errorf("generate serial number: %w", err)
	}

	dnsNames, ipAddrs := m.desiredSANs()
	cn := "localhost"
	if m.cfg.TLSDomain != "" {
		cn = m.cfg.TLSDomain
	} else if m.cfg.TLSPublicIP != "" {
		cn = m.cfg.TLSPublicIP
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Lite-Plus Next"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(selfSignedValidDays * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, "", fmt.Errorf("create x509 certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, "", fmt.Errorf("marshal ecdsa private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		return nil, "", fmt.Errorf("create tls cert directory: %w", err)
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, "", fmt.Errorf("write panel tls key: %w", err)
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, "", fmt.Errorf("write panel tls cert: %w", err)
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, "", fmt.Errorf("parse generated keypair: %w", err)
	}
	if leaf, perr := x509.ParseCertificate(derBytes); perr == nil {
		pair.Leaf = leaf
	}
	ver, _ := statPairVersion(certPath, keyPath)
	return &pair, ver, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-tls-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	// Ensure exact final permissions regardless of umask.
	_ = os.Chmod(path, perm)
	cleanup = false
	return nil
}

// NewHTTPRedirectHandler returns an HTTP handler for LITE_HTTP_REDIRECT_ADDR (e.g. :80) that:
//  1. Serves ACME HTTP-01 challenges directly from <acmeWebrootDir>/.well-known/acme-challenge/<token>
//  2. Permanently redirects (301) all other HTTP requests to HTTPS on the panel's HTTPS listen port.
func NewHTTPRedirectHandler(httpsListenAddr, acmeWebrootDir string) http.Handler {
	httpsPort := config.ExtractListenPort(httpsListenAddr)
	challengeDir := filepath.Join(acmeWebrootDir, ".well-known", "acme-challenge")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const challengePrefix = "/.well-known/acme-challenge/"
		if strings.HasPrefix(r.URL.Path, challengePrefix) && acmeWebrootDir != "" {
			token := strings.TrimPrefix(r.URL.Path, challengePrefix)
			if isSafeACMEToken(token) {
				fullPath := filepath.Join(challengeDir, token)
				if info, err := os.Stat(fullPath); err == nil && !info.IsDir() {
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
					w.Header().Set("Cache-Control", "no-store")
					http.ServeFile(w, r, fullPath)
					return
				}
			}
			http.NotFound(w, r)
			return
		}

		host := stripHostPort(r.Host)
		if host == "" {
			host = "localhost"
		}
		targetHost := formatHostWithHTTPSPort(host, httpsPort)
		target := "https://" + targetHost + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})
}

func isSafeACMEToken(token string) bool {
	if token == "" || len(token) > 256 || strings.Contains(token, "/") || strings.Contains(token, "\\") || strings.Contains(token, "..") {
		return false
	}
	for _, r := range token {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func stripHostPort(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(h, "[]")
}

func formatHostWithHTTPSPort(host, httpsPort string) string {
	formatted := host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		formatted = "[" + host + "]"
	}
	if httpsPort == "" || httpsPort == "443" {
		return formatted
	}
	return formatted + ":" + httpsPort
}
