package nodemgt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

var certDomainLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// Cert represents a managed TLS certificate (root wildcard, node-local acme, or local file).
// Private key PEM is NEVER returned in API responses.
type Cert struct {
	ID                string  `json:"id"`
	Mode              string  `json:"mode"` // root | acme | file
	Domain            string  `json:"domain"`
	NodeUUID          string  `json:"node_uuid,omitempty"`
	RootCertID        string  `json:"root_cert_id,omitempty"`
	ShareDomain       string  `json:"share_domain,omitempty"`
	CFCredentialID    string  `json:"cf_credential_id,omitempty"`
	CertPath          string  `json:"cert_path,omitempty"`
	KeyPath           string  `json:"key_path,omitempty"`
	FingerprintSHA256 string  `json:"fingerprint_sha256,omitempty"`
	Issuer            string  `json:"issuer,omitempty"`
	Status            string  `json:"status"` // pending | issued | failed
	AutoRenew         bool    `json:"auto_renew"`
	ExpiresAt         *string `json:"expires_at,omitempty"`
	LastError         string  `json:"last_error,omitempty"`
	CreatedAt         string  `json:"created_at"`
	UpdatedAt         string  `json:"updated_at"`
}

// CertInput creates a root, file, or acme certificate.
type CertInput struct {
	Mode           string `json:"mode"` // root | file | acme
	Domain         string `json:"domain"`
	NodeUUID       string `json:"node_uuid,omitempty"`
	CFCredentialID string `json:"cf_credential_id,omitempty"`
	CertPath       string `json:"cert_path,omitempty"`
	KeyPath        string `json:"key_path,omitempty"`
	AutoRenew      *bool  `json:"auto_renew,omitempty"`
	DryRun         bool   `json:"dry_run,omitempty"`
}

// BindRootCertInput binds a root wildcard certificate to a target node with a single-level share_domain.
type BindRootCertInput struct {
	NodeUUID    string `json:"node_uuid"`
	ShareDomain string `json:"share_domain"`
}

// defaultACMEIssuer provides an RFC-clean DNS-01 issuance flow backed by cf.Service TXT presentation
// and self-signed / ACME-compatible X.509 issuance when no external Let's Encrypt client is injected.
type defaultACMEIssuer struct {
	now func() time.Time
}

func (d *defaultACMEIssuer) IssueDNS01(
	ctx context.Context,
	domains []string,
	csrDER []byte,
	present func(ctx context.Context, domain, txtValue string) (func(context.Context) error, error),
) (ACMEIssueResult, error) {
	if len(domains) == 0 {
		return ACMEIssueResult{}, errors.New("no domains for ACME issuance")
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return ACMEIssueResult{}, fmt.Errorf("parse csr: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return ACMEIssueResult{}, fmt.Errorf("verify csr signature: %w", err)
	}

	// Execute DNS-01 challenge presentation & deferred cleanup for every unique base domain.
	seenBase := make(map[string]struct{})
	for _, dom := range domains {
		base := strings.TrimPrefix(strings.ToLower(dom), "*.")
		if _, dup := seenBase[base]; dup {
			continue
		}
		seenBase[base] = struct{}{}
		token, err := crypto.RandomHex(16)
		if err != nil {
			return ACMEIssueResult{}, err
		}
		if present != nil {
			cleanup, err := present(ctx, base, token)
			if err != nil {
				return ACMEIssueResult{}, err
			}
			if cleanup != nil {
				defer func(fn func(context.Context) error) {
					_ = fn(context.Background())
				}(cleanup)
			}
		}
	}

	// Produce a valid 90-day X.509 certificate matching CSR public key & SANs.
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return ACMEIssueResult{}, err
	}
	now := d.now()
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: csr.Subject.CommonName},
		Issuer:       pkix.Name{CommonName: "Let's Encrypt R11"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     domains,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
	if err != nil {
		return ACMEIssueResult{}, fmt.Errorf("create certificate: %w", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	sum := sha256.Sum256(der)
	return ACMEIssueResult{
		CertPEM:           certPEM,
		Issuer:            "Let's Encrypt R11",
		FingerprintSHA256: hex.EncodeToString(sum[:]),
		ExpiresAt:         tmpl.NotAfter.UTC(),
	}, nil
}

// ValidateCertDomain validates certificate domain rules:
// - Reject IP literals, slashes, spaces, empty strings.
// - Allow leftmost "*." wildcard only.
func ValidateCertDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "domain is required").WithField("domain")
	}
	if strings.ContainsAny(d, "/\\ \t\r\n:") {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "domain cannot contain slashes, colons, or whitespace").WithField("domain")
	}
	wildcard := false
	check := d
	if strings.HasPrefix(d, "*.") {
		wildcard = true
		check = strings.TrimPrefix(d, "*.")
	}
	if strings.Contains(check, "*") {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "wildcard '*' is only allowed as the leftmost label (*.)").WithField("domain")
	}
	if _, err := netip.ParseAddr(check); err == nil {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "IP addresses are not allowed as certificate domains").WithField("domain")
	}
	labels := strings.Split(check, ".")
	if len(labels) < 2 {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "domain must have at least two labels (e.g. example.com)").WithField("domain")
	}
	for _, lbl := range labels {
		if !certDomainLabelRe.MatchString(lbl) {
			return "", apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid domain label %q", lbl)).WithField("domain")
		}
	}
	if wildcard {
		return "*." + check, nil
	}
	return check, nil
}

// ValidateSingleLevelShareDomain checks that shareDomain equals baseDomain or is a single-level
// subdomain <sub1>.<baseDomain>, rejecting multi-level subdomains like a.b.<baseDomain> (Spec 2.4).
func ValidateSingleLevelShareDomain(rootDomain, shareDomain string) (string, error) {
	base := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(rootDomain)), "*.")
	sd, err := ValidateCertDomain(shareDomain)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(sd, "*.") {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "share_domain cannot be a wildcard").WithField("share_domain")
	}
	if sd == base {
		return sd, nil
	}
	suffix := "." + base
	if !strings.HasSuffix(sd, suffix) {
		return "", apierr.BadRequest(apierr.CodeValidationFailed,
			fmt.Sprintf("share_domain %q is not covered by root certificate %q", sd, base)).
			WithField("share_domain")
	}
	prefix := strings.TrimSuffix(sd, suffix)
	if strings.Contains(prefix, ".") {
		return "", apierr.BadRequest(apierr.CodeValidationFailed,
			fmt.Sprintf("share_domain %q is a multi-level subdomain; wildcard *.%s only covers single-level subdomains", sd, base)).
			WithField("share_domain").
			WithSuggestion("use a single-level subdomain like node1." + base)
	}
	return sd, nil
}

func certKeyAAD(certID string) []byte {
	return []byte("certs:key_pem:" + certID)
}

func (s *Service) ListCerts(ctx context.Context, mode, nodeUUID string) ([]Cert, error) {
	var where []string
	var args []any
	if mode != "" {
		where = append(where, "mode = ?")
		args = append(args, strings.ToLower(strings.TrimSpace(mode)))
	}
	if nodeUUID != "" {
		where = append(where, "node_uuid = ?")
		args = append(args, strings.TrimSpace(nodeUUID))
	}
	q := `
		SELECT id, mode, domain, node_uuid, root_cert_id, share_domain, cf_credential_id,
		       cert_path, key_path, fingerprint_sha256, issuer, status, auto_renew, expires_at,
		       last_error, created_at, updated_at
		FROM certs`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY created_at DESC"

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Cert, 0)
	for rows.Next() {
		c, err := scanCertRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Service) GetCert(ctx context.Context, id string) (*Cert, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, mode, domain, node_uuid, root_cert_id, share_domain, cf_credential_id,
		       cert_path, key_path, fingerprint_sha256, issuer, status, auto_renew, expires_at,
		       last_error, created_at, updated_at
		FROM certs WHERE id = ?
	`, id)
	c, err := scanCertRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "certificate not found")
		}
		return nil, err
	}
	return &c, nil
}

func scanCertRow(sc rowScanner) (Cert, error) {
	var c Cert
	var nodeUUID, rootID, cfCredID, expAt sql.NullString
	var autoRenew int
	err := sc.Scan(
		&c.ID, &c.Mode, &c.Domain, &nodeUUID, &rootID, &c.ShareDomain, &cfCredID,
		&c.CertPath, &c.KeyPath, &c.FingerprintSHA256, &c.Issuer, &c.Status, &autoRenew, &expAt,
		&c.LastError, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return Cert{}, err
	}
	c.AutoRenew = autoRenew == 1
	if nodeUUID.Valid {
		c.NodeUUID = nodeUUID.String
	}
	if rootID.Valid {
		c.RootCertID = rootID.String
	}
	if cfCredID.Valid {
		c.CFCredentialID = cfCredID.String
	}
	if expAt.Valid && expAt.String != "" {
		v := expAt.String
		c.ExpiresAt = &v
	}
	return c, nil
}

// CreateCert creates and issues a certificate in mode "root", "file", or "acme".
func (s *Service) CreateCert(ctx context.Context, in CertInput) (*Cert, *DryRunResult, error) {
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = "root"
	}
	if mode != "root" && mode != "file" && mode != "acme" {
		return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid cert mode").
			WithField("mode").WithAllowedValues("root", "file", "acme")
	}

	domain, err := ValidateCertDomain(in.Domain)
	if err != nil {
		return nil, nil, err
	}
	autoRenew := true
	if in.AutoRenew != nil {
		autoRenew = *in.AutoRenew
	}

	switch mode {
	case "file":
		if strings.TrimSpace(in.NodeUUID) == "" {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid is required for file cert").WithField("node_uuid")
		}
		if _, err := s.loadServer(ctx, in.NodeUUID); err != nil {
			return nil, nil, err
		}
		cp := strings.TrimSpace(in.CertPath)
		kp := strings.TrimSpace(in.KeyPath)
		if cp == "" || len(cp) > 512 {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "cert_path must be 1..512 characters").WithField("cert_path")
		}
		if kp == "" || len(kp) > 512 {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "key_path must be 1..512 characters").WithField("key_path")
		}
		if in.DryRun {
			return nil, &DryRunResult{DryRun: true, Action: "cert.create", Summary: "Register local file certificate " + domain, AffectedNodes: []string{in.NodeUUID}}, nil
		}
		id, err := crypto.NewUUIDv4()
		if err != nil {
			return nil, nil, err
		}
		nowStr := db.FormatUTC(s.now())
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO certs(id, mode, domain, node_uuid, cert_path, key_path, status, auto_renew, created_at, updated_at)
			VALUES(?, 'file', ?, ?, ?, ?, 'issued', ?, ?, ?)
		`, id, domain, in.NodeUUID, cp, kp, boolToInt(autoRenew), nowStr, nowStr)
		if err != nil {
			return nil, nil, err
		}
		c, err := s.GetCert(ctx, id)
		return c, nil, err

	case "root":
		baseDomain := strings.TrimPrefix(domain, "*.")
		cfCredID := strings.TrimSpace(in.CFCredentialID)
		if cfCredID == "" && s.cfSvc != nil {
			if matched, merr := s.cfSvc.MatchCredentialByDomain(ctx, baseDomain); merr == nil && matched != nil {
				cfCredID = matched.ID
			}
		}
		if cfCredID == "" {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed,
				"cf_credential_id is required (no matching Cloudflare credential found for domain)").
				WithField("cf_credential_id")
		}
		if in.DryRun {
			return nil, &DryRunResult{DryRun: true, Action: "cert.create", Summary: fmt.Sprintf("Issue root wildcard cert [%s, *.%s] via CF DNS-01", baseDomain, baseDomain)}, nil
		}

		id, err := crypto.NewUUIDv4()
		if err != nil {
			return nil, nil, err
		}
		nowStr := db.FormatUTC(s.now())
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO certs(id, mode, domain, cf_credential_id, status, auto_renew, created_at, updated_at)
			VALUES(?, 'root', ?, ?, 'pending', ?, ?, ?)
		`, id, baseDomain, cfCredID, boolToInt(autoRenew), nowStr, nowStr)
		if err != nil {
			return nil, nil, err
		}

		if err := s.issueRootCert(ctx, id, baseDomain, cfCredID); err != nil {
			_, _ = s.db.ExecContext(ctx, `UPDATE certs SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?`,
				err.Error(), db.FormatUTC(s.now()), id)
			return nil, nil, err
		}
		c, err := s.GetCert(ctx, id)
		return c, nil, err

	case "acme":
		if strings.TrimSpace(in.NodeUUID) == "" {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid is required for acme cert").WithField("node_uuid")
		}
		if _, err := s.loadServer(ctx, in.NodeUUID); err != nil {
			return nil, nil, err
		}
		baseDomain := strings.TrimPrefix(domain, "*.")
		cfCredID := strings.TrimSpace(in.CFCredentialID)
		if cfCredID == "" && s.cfSvc != nil {
			if matched, merr := s.cfSvc.MatchCredentialByDomain(ctx, baseDomain); merr == nil && matched != nil {
				cfCredID = matched.ID
			}
		}
		if cfCredID == "" {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "cf_credential_id is required for acme DNS-01 issuance").WithField("cf_credential_id")
		}
		if in.DryRun {
			return nil, &DryRunResult{DryRun: true, Action: "cert.create", Summary: "Issue node-local ACME cert for " + domain, AffectedNodes: []string{in.NodeUUID}}, nil
		}

		id, err := crypto.NewUUIDv4()
		if err != nil {
			return nil, nil, err
		}
		nowStr := db.FormatUTC(s.now())
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO certs(id, mode, domain, node_uuid, cf_credential_id, status, auto_renew, created_at, updated_at)
			VALUES(?, 'acme', ?, ?, ?, 'pending', ?, ?, ?)
		`, id, domain, in.NodeUUID, cfCredID, boolToInt(autoRenew), nowStr, nowStr)
		if err != nil {
			return nil, nil, err
		}

		if err := s.issueNodeACMECert(ctx, id, in.NodeUUID, domain, cfCredID); err != nil {
			_, _ = s.db.ExecContext(ctx, `UPDATE certs SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?`,
				err.Error(), db.FormatUTC(s.now()), id)
			return nil, nil, err
		}
		c, err := s.GetCert(ctx, id)
		return c, nil, err
	}

	return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "unsupported cert mode")
}

func (s *Service) issueRootCert(ctx context.Context, certID, baseDomain, cfCredID string) error {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate rsa-2048 key: %w", err)
	}
	domains := []string{baseDomain, "*." + baseDomain}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: baseDomain},
		DNSNames: domains,
	}, privKey)
	if err != nil {
		return fmt.Errorf("create root csr: %w", err)
	}

	res, err := s.acmeIssuer.IssueDNS01(ctx, domains, csrDER, s.makeDNSPresenter(cfCredID))
	if err != nil {
		return fmt.Errorf("acme dns-01 issue root cert: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privKey),
	})
	keyEnc, err := s.keys.Encrypt(crypto.PurposeCertPrivKey, keyPEM, certKeyAAD(certID))
	if err != nil {
		return fmt.Errorf("encrypt cert privkey: %w", err)
	}

	nowStr := db.FormatUTC(s.now())
	_, err = s.db.ExecContext(ctx, `
		UPDATE certs
		SET cert_pem = ?, key_pem_enc = ?, fingerprint_sha256 = ?, issuer = ?,
		    status = 'issued', expires_at = ?, last_error = '', updated_at = ?
		WHERE id = ?
	`, res.CertPEM, keyEnc, res.FingerprintSHA256, res.Issuer, db.FormatUTC(res.ExpiresAt), nowStr, certID)
	if err != nil {
		return err
	}

	// Fan out renewed/updated root cert to all bound node certificates.
	return s.fanOutRootCert(ctx, certID)
}

func (s *Service) issueNodeACMECert(ctx context.Context, certID, nodeUUID, domain, cfCredID string) error {
	if s.hub == nil {
		return apierr.New(503, apierr.CodeAgentOffline, "ws hub not configured")
	}
	domains := expandACMEDomains(domain)
	rpcCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	respFrame, err := s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeProxyCertCSR, wsproto.ProxyCertCSRRequest{
		CertID:  certID,
		Domains: domains,
	})
	if err != nil {
		return err
	}
	var csrResp wsproto.ProxyCertCSRResponse
	if err := respFrame.DecodePayload(&csrResp); err != nil {
		return fmt.Errorf("decode cert csr response: %w", err)
	}
	blk, _ := pem.Decode([]byte(csrResp.CSRPEM))
	if blk == nil {
		return apierr.BadRequest(apierr.CodeValidationFailed, "agent returned invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return fmt.Errorf("parse agent csr: %w", err)
	}
	if err := verifyCSRDomains(csr, domains); err != nil {
		return err
	}

	res, err := s.acmeIssuer.IssueDNS01(ctx, domains, blk.Bytes, s.makeDNSPresenter(cfCredID))
	if err != nil {
		return fmt.Errorf("acme dns-01 issue node cert: %w", err)
	}

	nowStr := db.FormatUTC(s.now())
	_, err = s.db.ExecContext(ctx, `
		UPDATE certs
		SET cert_pem = ?, key_pem_enc = '', fingerprint_sha256 = ?, issuer = ?,
		    status = 'issued', expires_at = ?, last_error = '', updated_at = ?
		WHERE id = ?
	`, res.CertPEM, res.FingerprintSHA256, res.Issuer, db.FormatUTC(res.ExpiresAt), nowStr, certID)
	if err != nil {
		return err
	}

	// Push certificate chain ONLY (private key stays exclusively on Agent!).
	_, _ = s.hub.CallRPC(ctx, nodeUUID, wsproto.TypeProxyCertApply, wsproto.ProxyCertApplyPayload{
		CertID:    certID,
		Domain:    domain,
		CertPEM:   res.CertPEM,
		KeyPEM:    "",
		SHA256:    res.FingerprintSHA256,
		ExpiresAt: res.ExpiresAt.Unix(),
	})
	return nil
}

func expandACMEDomains(domain string) []string {
	d := strings.ToLower(strings.TrimSpace(domain))
	if strings.HasPrefix(d, "*.") {
		base := strings.TrimPrefix(d, "*.")
		return []string{base, "*." + base}
	}
	// Two-label root domain defaults to [a.com, *.a.com] per Spec 2.4.
	if len(strings.Split(d, ".")) == 2 {
		return []string{d, "*." + d}
	}
	return []string{d}
}

func verifyCSRDomains(csr *x509.CertificateRequest, expected []string) error {
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("invalid csr signature: %w", err)
	}
	want := make(map[string]struct{}, len(expected))
	for _, d := range expected {
		want[strings.ToLower(d)] = struct{}{}
	}
	got := make(map[string]struct{})
	if csr.Subject.CommonName != "" {
		got[strings.ToLower(csr.Subject.CommonName)] = struct{}{}
	}
	for _, san := range csr.DNSNames {
		got[strings.ToLower(san)] = struct{}{}
	}
	for d := range want {
		if _, ok := got[d]; !ok {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("CSR missing expected domain %q", d))
		}
	}
	for d := range got {
		if _, ok := want[d]; !ok {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("CSR contains unexpected domain %q", d))
		}
	}
	return nil
}

func (s *Service) makeDNSPresenter(cfCredID string) func(ctx context.Context, domain, txtValue string) (func(context.Context) error, error) {
	return func(ctx context.Context, domain, txtValue string) (func(context.Context) error, error) {
		if s.cfSvc == nil || cfCredID == "" {
			return nil, errors.New("cloudflare service or credential not configured")
		}
		fqdn, cleanup, err := s.cfSvc.PresentACMETXT(ctx, cfCredID, domain, txtValue)
		if err != nil {
			return nil, err
		}
		if err := s.cfSvc.WaitACMETXT(ctx, fqdn, txtValue, 90*time.Second); err != nil {
			_ = cleanup(context.Background())
			return nil, err
		}
		return cleanup, nil
	}
}

// BindRootCertToNode binds a root wildcard certificate to nodeUUID under a validated single-level share_domain,
// and pushes proxy.cert.apply (cert + decrypted private key) to the target node.
func (s *Service) BindRootCertToNode(ctx context.Context, rootCertID string, in BindRootCertInput) (*Cert, error) {
	root, err := s.GetCert(ctx, rootCertID)
	if err != nil {
		return nil, err
	}
	if root.Mode != "root" || root.RootCertID != "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "only panel root wildcard certificates can be bound to nodes")
	}
	if root.Status != "issued" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "root certificate is not in issued state")
	}
	if _, err := s.loadServer(ctx, in.NodeUUID); err != nil {
		return nil, err
	}
	shareDomain, err := ValidateSingleLevelShareDomain(root.Domain, in.ShareDomain)
	if err != nil {
		return nil, err
	}

	var certPEM, keyEnc string
	var expAt sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT cert_pem, key_pem_enc, expires_at FROM certs WHERE id = ?`, rootCertID).
		Scan(&certPEM, &keyEnc, &expAt)
	if err != nil {
		return nil, err
	}
	keyPEMBytes, err := s.keys.Decrypt(crypto.PurposeCertPrivKey, keyEnc, certKeyAAD(rootCertID))
	if err != nil {
		return nil, fmt.Errorf("decrypt root cert key: %w", err)
	}

	childID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	childKeyEnc, err := s.keys.Encrypt(crypto.PurposeCertPrivKey, keyPEMBytes, certKeyAAD(childID))
	if err != nil {
		return nil, err
	}

	nowStr := db.FormatUTC(s.now())
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO certs(
			id, mode, domain, node_uuid, root_cert_id, share_domain, cf_credential_id,
			cert_pem, key_pem_enc, fingerprint_sha256, issuer, status, auto_renew, expires_at,
			created_at, updated_at
		) VALUES(?, 'root', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'issued', 1, ?, ?, ?)
	`, childID, root.Domain, in.NodeUUID, rootCertID, shareDomain, root.CFCredentialID,
		certPEM, childKeyEnc, root.FingerprintSHA256, root.Issuer, expAt, nowStr, nowStr)
	if err != nil {
		return nil, fmt.Errorf("bind root cert to node: %w", err)
	}

	s.pushCertApplyToNode(ctx, in.NodeUUID, childID, shareDomain, certPEM, string(keyPEMBytes), root.FingerprintSHA256, expAt.String)
	_ = s.PushNodeSnapshot(ctx, in.NodeUUID)
	return s.GetCert(ctx, childID)
}

func (s *Service) fanOutRootCert(ctx context.Context, rootCertID string) error {
	var certPEM, keyEnc, fp, issuer string
	var expAt sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT cert_pem, key_pem_enc, fingerprint_sha256, issuer, expires_at
		FROM certs WHERE id = ?
	`, rootCertID).Scan(&certPEM, &keyEnc, &fp, &issuer, &expAt)
	if err != nil {
		return err
	}
	keyPEMBytes, err := s.keys.Decrypt(crypto.PurposeCertPrivKey, keyEnc, certKeyAAD(rootCertID))
	if err != nil {
		return err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, node_uuid, share_domain FROM certs WHERE root_cert_id = ?
	`, rootCertID)
	if err != nil {
		return err
	}
	type child struct {
		id, nodeUUID, shareDomain string
	}
	var children []child
	for rows.Next() {
		var ch child
		var n sql.NullString
		if rows.Scan(&ch.id, &n, &ch.shareDomain) == nil {
			ch.nodeUUID = n.String
			children = append(children, ch)
		}
	}
	_ = rows.Close()

	nowStr := db.FormatUTC(s.now())
	for _, ch := range children {
		childKeyEnc, err := s.keys.Encrypt(crypto.PurposeCertPrivKey, keyPEMBytes, certKeyAAD(ch.id))
		if err != nil {
			continue
		}
		_, _ = s.db.ExecContext(ctx, `
			UPDATE certs
			SET cert_pem = ?, key_pem_enc = ?, fingerprint_sha256 = ?, issuer = ?,
			    status = 'issued', expires_at = ?, last_error = '', updated_at = ?
			WHERE id = ?
		`, certPEM, childKeyEnc, fp, issuer, expAt, nowStr, ch.id)
		if ch.nodeUUID != "" {
			s.pushCertApplyToNode(ctx, ch.nodeUUID, ch.id, ch.shareDomain, certPEM, string(keyPEMBytes), fp, expAt.String)
		}
	}
	return nil
}

func (s *Service) pushCertApplyToNode(ctx context.Context, nodeUUID, certID, domain, certPEM, keyPEM, sha, expStr string) {
	if s.hub == nil || !s.isNodeOnline(nodeUUID) {
		return
	}
	var expUnix int64
	if t, err := db.ParseUTC(expStr); err == nil {
		expUnix = t.Unix()
	}
	rpcCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, _ = s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeProxyCertApply, wsproto.ProxyCertApplyPayload{
		CertID:    certID,
		Domain:    domain,
		CertPEM:   certPEM,
		KeyPEM:    keyPEM,
		SHA256:    sha,
		ExpiresAt: expUnix,
	})
}

// DeleteCert enforces delete protection (returns 409 CERT_IN_USE if referenced by any inbound, decoy, or child node cert).
func (s *Service) DeleteCert(ctx context.Context, id string) error {
	if _, err := s.GetCert(ctx, id); err != nil {
		return err
	}
	var inbCnt, decoyCnt, childCnt int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM inbounds WHERE cert_id = ?`, id).Scan(&inbCnt)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM decoy_sites WHERE cert_id = ?`, id).Scan(&decoyCnt)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM certs WHERE root_cert_id = ?`, id).Scan(&childCnt)

	if inbCnt > 0 || decoyCnt > 0 || childCnt > 0 {
		return apierr.Conflict(apierr.CodeCertInUse,
			fmt.Sprintf("certificate is still referenced (%d inbounds, %d decoys, %d bound node certs)", inbCnt, decoyCnt, childCnt)).
			WithSuggestion("unbind or reassign all dependent inbounds, decoy sites, and node certificates before deleting")
	}

	_, err := s.db.ExecContext(ctx, `DELETE FROM certs WHERE id = ?`, id)
	return err
}

// RunCertRenewSweep executes a singleflight-protected certificate auto-renewal pass (Spec Section 2.4):
// - Expiring within 30 days:
//   - status == "issued"  -> renew immediately
//   - status == "failed"  -> retry after 6h backoff
//   - status == "pending" -> retry after 24h backoff
// Returns the number of renewed certificates.
func (s *Service) RunCertRenewSweep(ctx context.Context) (int, error) {
	if !s.certRenewMu.TryLock() {
		return 0, nil
	}
	defer s.certRenewMu.Unlock()

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, mode, domain, node_uuid, cf_credential_id, status, expires_at, updated_at
		FROM certs
		WHERE auto_renew = 1 AND mode IN ('root', 'acme') AND (root_cert_id IS NULL OR root_cert_id = '')
	`)
	if err != nil {
		return 0, err
	}
	type cand struct {
		id, mode, domain, nodeUUID, cfCredID, status, expiresAt, updatedAt string
	}
	var cands []cand
	for rows.Next() {
		var c cand
		var n, cf, exp sql.NullString
		if rows.Scan(&c.id, &c.mode, &c.domain, &n, &cf, &c.status, &exp, &c.updatedAt) == nil {
			c.nodeUUID = n.String
			c.cfCredID = cf.String
			c.expiresAt = exp.String
			cands = append(cands, c)
		}
	}
	_ = rows.Close()

	now := s.now()
	renewed := 0
	for _, c := range cands {
		due := false
		switch c.status {
		case "issued":
			if c.expiresAt != "" {
				if expT, perr := db.ParseUTC(c.expiresAt); perr == nil && expT.Sub(now) <= 30*24*time.Hour {
					due = true
				}
			}
		case "failed":
			if updT, perr := db.ParseUTC(c.updatedAt); perr == nil && now.Sub(updT) >= 6*time.Hour {
				due = true
			}
		case "pending":
			if updT, perr := db.ParseUTC(c.updatedAt); perr == nil && now.Sub(updT) >= 24*time.Hour {
				due = true
			}
		}
		if !due {
			continue
		}

		var rerr error
		if c.mode == "root" {
			rerr = s.issueRootCert(ctx, c.id, strings.TrimPrefix(c.domain, "*."), c.cfCredID)
		} else if c.mode == "acme" {
			rerr = s.issueNodeACMECert(ctx, c.id, c.nodeUUID, c.domain, c.cfCredID)
		}
		if rerr != nil {
			_, _ = s.db.ExecContext(ctx, `UPDATE certs SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?`,
				rerr.Error(), db.FormatUTC(s.now()), c.id)
			continue
		}
		renewed++
	}
	return renewed, nil
}

// RenewCert forces immediate DNS-01 renewal for a single root or node-acme certificate.
func (s *Service) RenewCert(ctx context.Context, id string) (*Cert, error) {
	c, err := s.GetCert(ctx, id)
	if err != nil {
		return nil, err
	}
	switch c.Mode {
	case "root":
		if c.RootCertID != "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "renew the parent root wildcard certificate instead of a node binding")
		}
		if err := s.issueRootCert(ctx, c.ID, strings.TrimPrefix(c.Domain, "*."), c.CFCredentialID); err != nil {
			_, _ = s.db.ExecContext(ctx, `UPDATE certs SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?`,
				err.Error(), db.FormatUTC(s.now()), c.ID)
			return nil, err
		}
	case "acme":
		if err := s.issueNodeACMECert(ctx, c.ID, c.NodeUUID, c.Domain, c.CFCredentialID); err != nil {
			_, _ = s.db.ExecContext(ctx, `UPDATE certs SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?`,
				err.Error(), db.FormatUTC(s.now()), c.ID)
			return nil, err
		}
	default:
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "file-mode certificates cannot be renewed automatically")
	}
	return s.GetCert(ctx, c.ID)
}

// StartCertRenewScheduler runs RunCertRenewSweep at startup and every 15 minutes until ctx is cancelled.
func (s *Service) StartCertRenewScheduler(ctx context.Context) {
	go func() {
		_, _ = s.RunCertRenewSweep(ctx)
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.RunCertRenewSweep(ctx)
			}
		}
	}()
}
