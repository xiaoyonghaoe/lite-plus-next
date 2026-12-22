package proxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// CertMeta captures parsed leaf certificate metadata.
type CertMeta struct {
	CertID    string
	CertPath  string
	KeyPath   string
	SHA256    string
	Issuer    string
	ExpiresAt int64
	DNSNames  []string
}

// ExpiresAtRFC3339 formats ExpiresAt as a canonical UTC RFC3339 timestamp string.
func (m CertMeta) ExpiresAtRFC3339() string {
	if m.ExpiresAt <= 0 {
		return ""
	}
	return time.Unix(m.ExpiresAt, 0).UTC().Format(time.RFC3339)
}

// CertReloadHook is invoked whenever a managed or watched local certificate changes.
type CertReloadHook func(meta CertMeta, certPEM, keyPEM []byte)

// CertManager manages Agent-local certificates in AGENT_DATA_DIR/certs (0600, non-root),
// generates RSA-2048 CSRs whose private keys never leave the node, and watches local file
// certificates every minute for leaf SHA256 fingerprint changes.
type CertManager struct {
	certsDir string

	mu        sync.RWMutex
	watched   map[string]*CertMeta // key: certPath
	onReload  []CertReloadHook
	pollEvery time.Duration
}

// NewCertManager creates a CertManager rooted at certsDir.
func NewCertManager(certsDir string) *CertManager {
	return &CertManager{
		certsDir:  certsDir,
		watched:   make(map[string]*CertMeta),
		pollEvery: time.Minute,
	}
}

// OnReload registers a callback triggered when a cert is applied or a local cert file changes.
func (cm *CertManager) OnReload(fn CertReloadHook) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	cm.onReload = append(cm.onReload, fn)
}

// Paths returns the canonical local paths for a managed certID.
func (cm *CertManager) Paths(certID string) (certPath, keyPath string) {
	safe := sanitizeCode(certID)
	return filepath.Join(cm.certsDir, safe+".crt"), filepath.Join(cm.certsDir, safe+".key")
}

// GenerateCSR creates a local RSA-2048 private key (saved 0600 inside certsDir, never sent to Panel)
// and returns a PEM-encoded Certificate Signing Request covering domains.
func (cm *CertManager) GenerateCSR(req wsproto.ProxyCertCSRRequest) (wsproto.ProxyCertCSRResponse, error) {
	if req.CertID == "" {
		return wsproto.ProxyCertCSRResponse{}, fmt.Errorf("cert_id is required")
	}
	if len(req.Domains) == 0 {
		return wsproto.ProxyCertCSRResponse{}, fmt.Errorf("at least one domain is required")
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return wsproto.ProxyCertCSRResponse{}, fmt.Errorf("generate rsa-2048 key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
	_, keyPath := cm.Paths(req.CertID)
	if err := agentrt.AtomicWriteFile(keyPath, keyPEM, 0o600); err != nil {
		return wsproto.ProxyCertCSRResponse{}, fmt.Errorf("write local private key: %w", err)
	}

	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: req.Domains[0]},
		DNSNames: req.Domains,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		return wsproto.ProxyCertCSRResponse{}, fmt.Errorf("create csr: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: csrDER,
	})
	return wsproto.ProxyCertCSRResponse{
		CertID: req.CertID,
		CSRPEM: string(csrPEM),
	}, nil
}

// ApplyCert writes a Panel-pushed certificate (and optional key) atomically to certsDir
// and notifies registered hot-reload hooks (e.g., Decoy server + Proxy core).
func (cm *CertManager) ApplyCert(p wsproto.ProxyCertApplyPayload) (CertMeta, error) {
	if p.CertID == "" || strings.TrimSpace(p.CertPEM) == "" {
		return CertMeta{}, fmt.Errorf("cert_id and cert_pem are required")
	}
	certPath, keyPath := cm.Paths(p.CertID)
	certBytes := []byte(p.CertPEM)
	meta, err := ParseLeafCertPEM(certBytes)
	if err != nil {
		return CertMeta{}, fmt.Errorf("parse cert_pem: %w", err)
	}
	if p.SHA256 != "" && !strings.EqualFold(p.SHA256, meta.SHA256) {
		return CertMeta{}, fmt.Errorf("cert sha256 mismatch: got %s want %s", meta.SHA256, p.SHA256)
	}
	if err := agentrt.AtomicWriteFile(certPath, certBytes, 0o640); err != nil {
		return CertMeta{}, fmt.Errorf("write cert file: %w", err)
	}

	var keyBytes []byte
	if strings.TrimSpace(p.KeyPEM) != "" {
		keyBytes = []byte(p.KeyPEM)
		if err := agentrt.AtomicWriteFile(keyPath, keyBytes, 0o600); err != nil {
			return CertMeta{}, fmt.Errorf("write key file: %w", err)
		}
	} else {
		// Node-local acme key already stored locally.
		keyBytes, _ = os.ReadFile(keyPath)
	}

	meta.CertID = p.CertID
	meta.CertPath = certPath
	meta.KeyPath = keyPath

	cm.notifyHooks(meta, certBytes, keyBytes)
	return meta, nil
}

// WatchLocalFile registers a local disk certificate file pair for 1-minute SHA256 fingerprint hot-watching.
func (cm *CertManager) WatchLocalFile(certID, certPath, keyPath string) error {
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	meta, err := ParseLeafCertPEM(certBytes)
	if err != nil {
		return err
	}
	meta.CertID = certID
	meta.CertPath = certPath
	meta.KeyPath = keyPath

	cm.mu.Lock()
	cm.watched[certPath] = &meta
	cm.mu.Unlock()
	return nil
}

// CheckWatchedFiles scans all registered local cert files and triggers hot-reload hooks on SHA256 change.
func (cm *CertManager) CheckWatchedFiles() []CertMeta {
	cm.mu.RLock()
	entries := make([]CertMeta, 0, len(cm.watched))
	for _, m := range cm.watched {
		entries = append(entries, *m)
	}
	cm.mu.RUnlock()

	var changed []CertMeta
	for _, prev := range entries {
		certBytes, err := os.ReadFile(prev.CertPath)
		if err != nil {
			continue
		}
		curr, err := ParseLeafCertPEM(certBytes)
		if err != nil {
			continue
		}
		if curr.SHA256 == prev.SHA256 {
			continue
		}
		curr.CertID = prev.CertID
		curr.CertPath = prev.CertPath
		curr.KeyPath = prev.KeyPath

		cm.mu.Lock()
		if w, ok := cm.watched[prev.CertPath]; ok {
			*w = curr
		}
		cm.mu.Unlock()

		keyBytes, _ := os.ReadFile(prev.KeyPath)
		cm.notifyHooks(curr, certBytes, keyBytes)
		changed = append(changed, curr)
	}
	return changed
}

// StartWatchLoop periodically checks local certificate files for SHA256 fingerprint changes.
func (cm *CertManager) StartWatchLoop(ctx context.Context) {
	interval := cm.pollEvery
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cm.CheckWatchedFiles()
			}
		}
	}()
}

func (cm *CertManager) notifyHooks(meta CertMeta, certPEM, keyPEM []byte) {
	cm.mu.RLock()
	hooks := append([]CertReloadHook(nil), cm.onReload...)
	cm.mu.RUnlock()
	for _, fn := range hooks {
		fn(meta, certPEM, keyPEM)
	}
}

// ParseLeafCertPEM parses the first CERTIFICATE block in a PEM bundle and computes its SHA256 fingerprint.
func ParseLeafCertPEM(certPEM []byte) (CertMeta, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return CertMeta{}, fmt.Errorf("no PEM CERTIFICATE block found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return CertMeta{}, err
	}
	sum := sha256.Sum256(cert.Raw)
	return CertMeta{
		SHA256:    hex.EncodeToString(sum[:]),
		Issuer:    cert.Issuer.CommonName,
		ExpiresAt: cert.NotAfter.UTC().Unix(),
		DNSNames:  append([]string(nil), cert.DNSNames...),
	}, nil
}
