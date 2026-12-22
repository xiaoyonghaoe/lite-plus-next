package nodemgt

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

var allowedDecoyTemplates = []string{"corporate", "blog", "saas", "status", "saas_docs", "api_status", "custom"}

func normalizeDecoyTemplate(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "corporate":
		return "corporate"
	case "blog":
		return "blog"
	case "saas", "saas_docs", "docs":
		return "saas"
	case "status", "api_status":
		return "status"
	case "custom":
		return "custom"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// DecoyAntiSlowlorisBaseline documents the locked Agent decoy server hardening baseline (Spec 7.5 & Appendix A.1).
type DecoyAntiSlowlorisBaseline struct {
	HTTPSListen            string   `json:"https_listen"`
	HTTPListen             string   `json:"http_listen"`
	DisableKeepAlives      bool     `json:"disable_keep_alives"`
	TLSHandshakeTimeoutSec int      `json:"tls_handshake_timeout_sec"`
	ReadHeaderTimeoutSec   int      `json:"read_header_timeout_sec"`
	ReadTimeoutSec         int      `json:"read_timeout_sec"`
	WriteTimeoutSec        int      `json:"write_timeout_sec"`
	IdleTimeoutSec         int      `json:"idle_timeout_sec"`
	MaxHeaderBytes         int      `json:"max_header_bytes"`
	AllowedMethods         []string `json:"allowed_methods"`
	ShutdownGraceMs        int      `json:"shutdown_grace_ms"`
}

func defaultDecoyBaseline() DecoyAntiSlowlorisBaseline {
	return DecoyAntiSlowlorisBaseline{
		HTTPSListen:            "127.0.0.1:8443",
		HTTPListen:             "127.0.0.1:8080",
		DisableKeepAlives:      true,
		TLSHandshakeTimeoutSec: 3,
		ReadHeaderTimeoutSec:   3,
		ReadTimeoutSec:         5,
		WriteTimeoutSec:        5,
		IdleTimeoutSec:         5,
		MaxHeaderBytes:         8192,
		AllowedMethods:         []string{"GET", "HEAD"},
		ShutdownGraceMs:        500,
	}
}

// DecoySite represents a node-level built-in decoy web site (zero Caddy, zero root, zero CF token on Agent).
type DecoySite struct {
	ID               string                     `json:"id"`
	NodeUUID         string                     `json:"node_uuid"`
	Domain           string                     `json:"domain"`
	CertID           string                     `json:"cert_id,omitempty"`
	CFCredentialID   string                     `json:"cf_credential_id,omitempty"`
	Template         string                     `json:"template"`
	CustomBundlePath string                     `json:"custom_bundle_path,omitempty"`
	EnableHTTP80     bool                       `json:"enable_http80"`
	MaxConns         int                        `json:"max_conns"`
	Enabled          bool                       `json:"enabled"`
	Baseline         DecoyAntiSlowlorisBaseline `json:"baseline"`
	CreatedAt        string                     `json:"created_at"`
	UpdatedAt        string                     `json:"updated_at"`
}

// DecoySiteInput creates or updates a decoy site.
type DecoySiteInput struct {
	NodeUUID         string `json:"node_uuid"`
	Domain           string `json:"domain"`
	CertID           string `json:"cert_id,omitempty"`
	ClearCert        bool   `json:"clear_cert,omitempty"`
	AutoCert         *bool  `json:"auto_cert,omitempty"`
	CFCredentialID   string `json:"cf_credential_id,omitempty"`
	DisableCFAuto    bool   `json:"disable_cf_auto,omitempty"`
	SyncDNS          bool   `json:"sync_dns,omitempty"`
	Template         string `json:"template,omitempty"`
	CustomBundlePath string `json:"custom_bundle_path,omitempty"`
	EnableHTTP80     *bool  `json:"enable_http80,omitempty"`
	MaxConns         *int   `json:"max_conns,omitempty"`
	Enabled          *bool  `json:"enabled,omitempty"`
	Async            bool   `json:"async,omitempty"`
	DryRun           bool   `json:"dry_run,omitempty"`
}

func (s *Service) ListDecoySites(ctx context.Context, nodeUUID string) ([]DecoySite, error) {
	q := `
		SELECT id, node_uuid, domain, cert_id, cf_credential_id, template, custom_bundle_path,
		       enable_http80, max_conns, enabled, created_at, updated_at
		FROM decoy_sites`
	var args []any
	if strings.TrimSpace(nodeUUID) != "" {
		q += " WHERE node_uuid = ?"
		args = append(args, strings.TrimSpace(nodeUUID))
	}
	q += " ORDER BY created_at DESC"

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DecoySite, 0)
	for rows.Next() {
		d, err := scanDecoyRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Service) GetDecoySite(ctx context.Context, id string) (*DecoySite, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, node_uuid, domain, cert_id, cf_credential_id, template, custom_bundle_path,
		       enable_http80, max_conns, enabled, created_at, updated_at
		FROM decoy_sites WHERE id = ?
	`, id)
	d, err := scanDecoyRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "decoy site not found")
		}
		return nil, err
	}
	return &d, nil
}

func scanDecoyRow(sc rowScanner) (DecoySite, error) {
	var d DecoySite
	var certID, cfCredID sql.NullString
	var http80, enabled int
	err := sc.Scan(
		&d.ID, &d.NodeUUID, &d.Domain, &certID, &cfCredID, &d.Template, &d.CustomBundlePath,
		&http80, &d.MaxConns, &enabled, &d.CreatedAt, &d.UpdatedAt,
	)
	if err != nil {
		return DecoySite{}, err
	}
	if certID.Valid {
		d.CertID = certID.String
	}
	if cfCredID.Valid {
		d.CFCredentialID = cfCredID.String
	}
	d.EnableHTTP80 = http80 == 1
	d.Enabled = enabled == 1
	d.Baseline = defaultDecoyBaseline()
	return d, nil
}

// CreateDecoySite creates a node-level decoy site, auto-matches CF credential by domain suffix,
// optionally syncs CF DNS A/AAAA on the Panel side (NEVER sending CF Token to Agent), and pushes config.
func (s *Service) CreateDecoySite(ctx context.Context, in DecoySiteInput) (*DecoySite, *DryRunResult, error) {
	srv, err := s.loadServer(ctx, in.NodeUUID)
	if err != nil {
		return nil, nil, err
	}
	domain, err := ValidateCertDomain(in.Domain)
	if err != nil {
		return nil, nil, err
	}
	if strings.HasPrefix(domain, "*.") {
		return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "decoy site domain cannot be a wildcard").WithField("domain")
	}

	tmpl := strings.ToLower(strings.TrimSpace(in.Template))
	if tmpl == "" {
		tmpl = "corporate"
	}
	if !containsString(allowedDecoyTemplates, tmpl) {
		return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid decoy template").
			WithField("template").WithAllowedValues("corporate", "blog", "saas", "status", "custom")
	}
	tmpl = normalizeDecoyTemplate(tmpl)

	maxConns := 128
	if in.MaxConns != nil {
		if *in.MaxConns <= 0 {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "max_conns must be positive").WithField("max_conns")
		}
		maxConns = *in.MaxConns
	}
	enableHTTP80 := false
	if in.EnableHTTP80 != nil {
		enableHTTP80 = *in.EnableHTTP80
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	// Auto-match CF credential by domain suffix unless explicitly disabled.
	cfCredID := strings.TrimSpace(in.CFCredentialID)
	if !in.DisableCFAuto && cfCredID == "" && s.cfSvc != nil {
		if matched, merr := s.cfSvc.MatchCredentialByDomain(ctx, domain); merr == nil && matched != nil {
			cfCredID = matched.ID
		}
	}

	// Validate optional cert_id, or auto-match an existing issued cert covering domain.
	// In async mode, only do the non-blocking DB lookup here and defer root-cert binding / ACME issuance to background.
	certID := strings.TrimSpace(in.CertID)
	wantAutoCert := in.AutoCert == nil || *in.AutoCert
	if certID != "" {
		if _, err := s.GetCert(ctx, certID); err != nil {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "referenced cert_id not found").WithField("cert_id")
		}
	} else if !in.ClearCert && !in.DisableCFAuto && wantAutoCert {
		if in.Async {
			if existingCertID := s.findDirectNodeCertForDecoy(ctx, in.NodeUUID, domain); existingCertID != "" {
				certID = existingCertID
			}
		} else {
			if existingCertID := s.findOrBindExistingCertForDecoy(ctx, in.NodeUUID, domain); existingCertID != "" {
				certID = existingCertID
			}
		}
	}

	if in.DryRun {
		return nil, &DryRunResult{
			DryRun:        true,
			Action:        "decoy.create",
			Summary:       fmt.Sprintf("Create decoy site %s on node %s (127.0.0.1:8443 & 127.0.0.1:8080)", domain, srv.Name),
			AffectedNodes: []string{in.NodeUUID},
			Changes: map[string]any{
				"domain":           domain,
				"template":         tmpl,
				"cf_credential_id": cfCredID,
				"enable_http80":    enableHTTP80,
				"max_conns":        maxConns,
			},
		}, nil
	}

	// Sync mode (unit tests / ?sync=1): perform DNS sync before insert.
	if !in.Async && in.SyncDNS && cfCredID != "" && s.cfSvc != nil {
		if err := s.cfSvc.SyncNodeDNS(ctx, cfCredID, domain, srv.IPv4, srv.IPv6); err != nil {
			return nil, nil, fmt.Errorf("sync decoy dns: %w", err)
		}
	}

	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, nil, err
	}
	var certSQL, cfSQL sql.NullString
	if certID != "" {
		certSQL = sql.NullString{String: certID, Valid: true}
	}
	if cfCredID != "" {
		cfSQL = sql.NullString{String: cfCredID, Valid: true}
	}
	nowStr := db.FormatUTC(s.now())

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO decoy_sites(
			id, node_uuid, domain, cert_id, cf_credential_id, template, custom_bundle_path,
			enable_http80, max_conns, enabled, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, in.NodeUUID, domain, certSQL, cfSQL, tmpl, strings.TrimSpace(in.CustomBundlePath),
		boolToInt(enableHTTP80), maxConns, boolToInt(enabled), nowStr, nowStr)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, nil, apierr.Conflict(apierr.CodeConflict, fmt.Sprintf("decoy site %q already exists on this node", domain))
		}
		return nil, nil, fmt.Errorf("insert decoy site: %w", err)
	}

	needAutoCert := certID == "" && !in.ClearCert && !in.DisableCFAuto && wantAutoCert
	if in.Async {
		go s.provisionDecoyAsync(id, in.NodeUUID, domain, srv.IPv4, srv.IPv6, cfCredID, in.SyncDNS, needAutoCert)
	} else {
		_ = s.PushNodeSnapshot(ctx, in.NodeUUID)
	}
	d, err := s.GetDecoySite(ctx, id)
	return d, nil, err
}

func (s *Service) UpdateDecoySite(ctx context.Context, id string, in DecoySiteInput) (*DecoySite, *DryRunResult, error) {
	existing, err := s.GetDecoySite(ctx, id)
	if err != nil {
		return nil, nil, err
	}

	domain := existing.Domain
	if strings.TrimSpace(in.Domain) != "" {
		d, derr := ValidateCertDomain(in.Domain)
		if derr != nil {
			return nil, nil, derr
		}
		if strings.HasPrefix(d, "*.") {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "decoy site domain cannot be a wildcard").WithField("domain")
		}
		domain = d
	}
	tmpl := existing.Template
	if strings.TrimSpace(in.Template) != "" {
		tmpl = strings.ToLower(strings.TrimSpace(in.Template))
		if !containsString(allowedDecoyTemplates, tmpl) {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid decoy template").
				WithField("template").WithAllowedValues("corporate", "blog", "saas", "status", "custom")
		}
		tmpl = normalizeDecoyTemplate(tmpl)
	}
	maxConns := existing.MaxConns
	if in.MaxConns != nil {
		if *in.MaxConns <= 0 {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "max_conns must be positive").WithField("max_conns")
		}
		maxConns = *in.MaxConns
	}
	enableHTTP80 := existing.EnableHTTP80
	if in.EnableHTTP80 != nil {
		enableHTTP80 = *in.EnableHTTP80
	}
	enabled := existing.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	certID := existing.CertID
	if in.ClearCert {
		certID = ""
	} else if in.CertID != "" {
		certID = strings.TrimSpace(in.CertID)
		if _, err := s.GetCert(ctx, certID); err != nil {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "referenced cert_id not found").WithField("cert_id")
		}
	} else if domain != existing.Domain {
		// Domain changed without specifying an explicit cert_id: clear stale binding so auto-cert re-matches.
		certID = ""
	}
	cfCredID := existing.CFCredentialID
	if in.DisableCFAuto {
		cfCredID = ""
	} else if in.CFCredentialID != "" {
		cfCredID = strings.TrimSpace(in.CFCredentialID)
	} else if cfCredID == "" && s.cfSvc != nil {
		if matched, merr := s.cfSvc.MatchCredentialByDomain(ctx, domain); merr == nil && matched != nil {
			cfCredID = matched.ID
		}
	}
	wantAutoCert := in.AutoCert == nil || *in.AutoCert
	if certID == "" && !in.ClearCert && !in.DisableCFAuto && wantAutoCert {
		if in.Async {
			if existingCertID := s.findDirectNodeCertForDecoy(ctx, existing.NodeUUID, domain); existingCertID != "" {
				certID = existingCertID
			}
		} else {
			if existingCertID := s.findOrBindExistingCertForDecoy(ctx, existing.NodeUUID, domain); existingCertID != "" {
				certID = existingCertID
			}
		}
	}
	customPath := existing.CustomBundlePath
	if in.CustomBundlePath != "" {
		customPath = strings.TrimSpace(in.CustomBundlePath)
	}

	if in.DryRun {
		return nil, &DryRunResult{
			DryRun:        true,
			Action:        "decoy.update",
			Summary:       fmt.Sprintf("Update decoy site %s", domain),
			AffectedNodes: []string{existing.NodeUUID},
		}, nil
	}

	var srvIPv4, srvIPv6 string
	if srv, serr := s.loadServer(ctx, existing.NodeUUID); serr == nil {
		srvIPv4, srvIPv6 = srv.IPv4, srv.IPv6
	}
	if !in.Async && in.SyncDNS && cfCredID != "" && s.cfSvc != nil {
		if err := s.cfSvc.SyncNodeDNS(ctx, cfCredID, domain, srvIPv4, srvIPv6); err != nil {
			return nil, nil, fmt.Errorf("sync decoy dns: %w", err)
		}
	}

	var certSQL, cfSQL sql.NullString
	if certID != "" {
		certSQL = sql.NullString{String: certID, Valid: true}
	}
	if cfCredID != "" {
		cfSQL = sql.NullString{String: cfCredID, Valid: true}
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE decoy_sites
		SET domain = ?, cert_id = ?, cf_credential_id = ?, template = ?, custom_bundle_path = ?,
		    enable_http80 = ?, max_conns = ?, enabled = ?, updated_at = ?
		WHERE id = ?
	`, domain, certSQL, cfSQL, tmpl, customPath, boolToInt(enableHTTP80), maxConns, boolToInt(enabled), db.FormatUTC(s.now()), id)
	if err != nil {
		return nil, nil, fmt.Errorf("update decoy site: %w", err)
	}

	needAutoCert := certID == "" && !in.ClearCert && !in.DisableCFAuto && wantAutoCert
	if in.Async {
		go s.provisionDecoyAsync(id, existing.NodeUUID, domain, srvIPv4, srvIPv6, cfCredID, in.SyncDNS, needAutoCert)
	} else {
		_ = s.PushNodeSnapshot(ctx, existing.NodeUUID)
	}
	d, err := s.GetDecoySite(ctx, id)
	return d, nil, err
}

// findDirectNodeCertForDecoy performs a fast, pure-DB check for an already-issued node cert covering domain.
func (s *Service) findDirectNodeCertForDecoy(ctx context.Context, nodeUUID, domain string) string {
	var directID string
	if err := s.db.QueryRowContext(ctx, `
		SELECT id FROM certs
		WHERE node_uuid = ? AND status = 'issued'
		  AND (LOWER(COALESCE(share_domain, '')) = LOWER(?) OR LOWER(domain) = LOWER(?))
		ORDER BY updated_at DESC LIMIT 1
	`, nodeUUID, domain, domain).Scan(&directID); err == nil && directID != "" {
		return directID
	}
	return ""
}

// findOrBindExistingCertForDecoy reuses an already-issued node cert for (nodeUUID, domain),
// or binds an already-issued root wildcard cert covering domain.
func (s *Service) findOrBindExistingCertForDecoy(ctx context.Context, nodeUUID, domain string) string {
	if directID := s.findDirectNodeCertForDecoy(ctx, nodeUUID, domain); directID != "" {
		return directID
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, domain FROM certs
		WHERE mode = 'root' AND (root_cert_id IS NULL OR root_cert_id = '') AND status = 'issued'
		ORDER BY LENGTH(domain) DESC, updated_at DESC
	`)
	if err != nil {
		return ""
	}
	type rootCandidate struct {
		id, domain string
	}
	var candidates []rootCandidate
	for rows.Next() {
		var c rootCandidate
		if rows.Scan(&c.id, &c.domain) == nil {
			candidates = append(candidates, c)
		}
	}
	_ = rows.Close()

	for _, c := range candidates {
		if _, verr := ValidateSingleLevelShareDomain(c.domain, domain); verr == nil {
			if bound, berr := s.BindRootCertToNode(ctx, c.id, BindRootCertInput{
				NodeUUID:    nodeUUID,
				ShareDomain: domain,
			}); berr == nil && bound != nil {
				return bound.ID
			}
		}
	}
	return ""
}

// provisionDecoyAsync performs non-blocking DNS sync, automatic wildcard/ACME certificate
// issuance + binding, and Agent snapshot push in the background so saving returns immediately.
func (s *Service) provisionDecoyAsync(decoyID, nodeUUID, domain, ipv4, ipv6, cfCredID string, syncDNS, autoIssueCert bool) {
	bgCtx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	if syncDNS && cfCredID != "" && s.cfSvc != nil {
		_ = s.cfSvc.SyncNodeDNS(bgCtx, cfCredID, domain, ipv4, ipv6)
	}
	// Push initial decoy site state immediately so HTTP :8080 / config apply does not wait on ACME.
	_ = s.PushNodeSnapshot(bgCtx, nodeUUID)

	if autoIssueCert {
		if certID := s.autoIssueAndBindDecoyCert(bgCtx, nodeUUID, domain, cfCredID); certID != "" {
			_, _ = s.db.ExecContext(bgCtx, `
				UPDATE decoy_sites SET cert_id = ?, updated_at = ?
				WHERE id = ? AND (cert_id IS NULL OR cert_id = '')
			`, certID, db.FormatUTC(s.now()), decoyID)
			_ = s.PushNodeSnapshot(bgCtx, nodeUUID)
		}
	}
}

func (s *Service) autoIssueAndBindDecoyCert(ctx context.Context, nodeUUID, domain, cfCredID string) string {
	// Fast path: check again in case an issued node or root wildcard cert already exists.
	if existingID := s.findOrBindExistingCertForDecoy(ctx, nodeUUID, domain); existingID != "" {
		return existingID
	}
	if cfCredID == "" || s.cfSvc == nil {
		return ""
	}

	cred, err := s.cfSvc.GetCredential(ctx, cfCredID)
	if err != nil || cred == nil || strings.TrimSpace(cred.RootDomain) == "" {
		return ""
	}
	rootDomain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cred.RootDomain)), "*.")

	// Primary path: single-level subdomain covered by root wildcard (*.rootDomain).
	if _, verr := ValidateSingleLevelShareDomain(rootDomain, domain); verr == nil {
		var rootCertID, status string
		err := s.db.QueryRowContext(ctx, `
			SELECT id, status FROM certs
			WHERE mode = 'root' AND (root_cert_id IS NULL OR root_cert_id = '') AND LOWER(domain) = LOWER(?)
			ORDER BY updated_at DESC LIMIT 1
		`, rootDomain).Scan(&rootCertID, &status)

		switch {
		case err == nil && status == "issued":
			// Ready to bind immediately below.
		case err == nil && status == "pending":
			// Another goroutine is already issuing this wildcard cert; wait up to 150s for it.
			deadline := time.Now().Add(150 * time.Second)
			for time.Now().Before(deadline) {
				select {
				case <-ctx.Done():
					return ""
				case <-time.After(2 * time.Second):
				}
				var st string
				if qerr := s.db.QueryRowContext(ctx, `SELECT status FROM certs WHERE id = ?`, rootCertID).Scan(&st); qerr != nil {
					return ""
				}
				if st == "issued" {
					status = "issued"
					break
				}
				if st == "failed" {
					return ""
				}
			}
		default:
			// Create new root cert (or reuse failed row) and run ACME DNS-01 issuance.
			if rootCertID == "" {
				newID, gerr := crypto.NewUUIDv4()
				if gerr != nil {
					return ""
				}
				nowStr := db.FormatUTC(s.now())
				if _, ierr := s.db.ExecContext(ctx, `
					INSERT INTO certs(id, mode, domain, cf_credential_id, status, auto_renew, created_at, updated_at)
					VALUES(?, 'root', ?, ?, 'pending', 1, ?, ?)
				`, newID, rootDomain, cfCredID, nowStr, nowStr); ierr != nil {
					return ""
				}
				rootCertID = newID
			} else {
				_, _ = s.db.ExecContext(ctx, `
					UPDATE certs SET cf_credential_id = ?, status = 'pending', last_error = '', updated_at = ? WHERE id = ?
				`, cfCredID, db.FormatUTC(s.now()), rootCertID)
			}
			if ierr := s.issueRootCert(ctx, rootCertID, rootDomain, cfCredID); ierr != nil {
				_, _ = s.db.ExecContext(ctx, `UPDATE certs SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?`,
					ierr.Error(), db.FormatUTC(s.now()), rootCertID)
				return ""
			}
			status = "issued"
		}

		if status == "issued" && rootCertID != "" {
			if bound, berr := s.BindRootCertToNode(ctx, rootCertID, BindRootCertInput{
				NodeUUID:    nodeUUID,
				ShareDomain: domain,
			}); berr == nil && bound != nil {
				return bound.ID
			}
		}
		return ""
	}

	// Fallback path for multi-level subdomains (not covered by *.rootDomain): issue node-local ACME cert.
	autoRenew := true
	issued, _, cerr := s.CreateCert(ctx, CertInput{
		Mode:           "acme",
		Domain:         domain,
		NodeUUID:       nodeUUID,
		CFCredentialID: cfCredID,
		AutoRenew:      &autoRenew,
		Async:          false,
	})
	if cerr == nil && issued != nil && issued.Status == "issued" {
		return issued.ID
	}
	return ""
}

func (s *Service) DeleteDecoySite(ctx context.Context, id string, deleteDNS bool) error {
	return s.deleteDecoySite(ctx, id, deleteDNS, false)
}

func (s *Service) DeleteDecoySiteAsync(ctx context.Context, id string, deleteDNS bool) error {
	return s.deleteDecoySite(ctx, id, deleteDNS, true)
}

func (s *Service) deleteDecoySite(ctx context.Context, id string, deleteDNS, async bool) error {
	existing, err := s.GetDecoySite(ctx, id)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM decoy_sites WHERE id = ?`, id); err != nil {
		return err
	}
	shouldDeleteDNS := false
	if deleteDNS && existing.CFCredentialID != "" && s.cfSvc != nil {
		var otherCount int
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM decoy_sites WHERE LOWER(domain) = LOWER(?)`, existing.Domain).Scan(&otherCount)
		shouldDeleteDNS = otherCount == 0
	}
	cleanup := func(cctx context.Context) {
		if shouldDeleteDNS {
			_ = s.cfSvc.DeleteNodeDNS(cctx, existing.CFCredentialID, existing.Domain)
		}
		_ = s.PushNodeSnapshot(cctx, existing.NodeUUID)
	}
	if async {
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cleanup(bgCtx)
		}()
		return nil
	}
	cleanup(ctx)
	return nil
}
