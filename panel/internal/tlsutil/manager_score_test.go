package tlsutil

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func makeTestCertPEM(t *testing.T, dnsName string, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func TestLoadFromDBExactMatchBeatsWildcardRegardlessOfRowOrder(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "tls.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x42}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}

	exp := time.Now().UTC().Add(60 * 24 * time.Hour)
	exactCertPEM, exactKeyPEM := makeTestCertPEM(t, "panel.example.com", exp)
	wildCertPEM, wildKeyPEM := makeTestCertPEM(t, "*.example.com", exp)

	exactKeyEnc, err := kr.Encrypt(crypto.PurposeCertPrivKey, []byte(exactKeyPEM), []byte("certs:key_pem:cert-exact"))
	if err != nil {
		t.Fatalf("encrypt exact key: %v", err)
	}
	wildKeyEnc, err := kr.Encrypt(crypto.PurposeCertPrivKey, []byte(wildKeyPEM), []byte("certs:key_pem:cert-wild"))
	if err != nil {
		t.Fatalf("encrypt wild key: %v", err)
	}

	// Insert exact cert with NEWER updated_at and wildcard cert with OLDER updated_at;
	// previously without `c.score = score`, best.score stayed 0 so the later wildcard row overwrote exact!
	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO certs(id, mode, domain, share_domain, cert_path, key_path, cert_pem, key_pem_enc, fingerprint_sha256, status, expires_at, created_at, updated_at)
		VALUES
		('cert-exact', 'root', 'panel.example.com', 'panel.example.com', '', '', ?, ?, 'fp-exact', 'issued', ?, '2026-06-01T00:00:00Z', '2026-06-02T00:00:00Z'),
		('cert-wild',  'root', '*.example.com',     '*.example.com',     '', '', ?, ?, 'fp-wild',  'issued', ?, '2026-06-01T00:00:00Z', '2026-06-01T00:00:00Z')
	`, exactCertPEM, exactKeyEnc, db.FormatUTC(exp), wildCertPEM, wildKeyEnc, db.FormatUTC(exp))
	if err != nil {
		t.Fatalf("insert certs: %v", err)
	}

	mgr := &Manager{
		cfg:  config.Config{TLSEnabled: true, TLSDomain: "panel.example.com", DataDir: t.TempDir()},
		db:   store.DB,
		keys: kr,
	}
	cert, ver, err := mgr.loadFromDB(ctx, time.Now().UTC(), false, "")
	if err != nil {
		t.Fatalf("loadFromDB: %v", err)
	}
	if cert == nil || cert.Leaf == nil || cert.Leaf.Subject.CommonName != "panel.example.com" {
		t.Fatalf("expected exact cert panel.example.com to win over wildcard, got ver=%q cert=%v", ver, cert)
	}
}
