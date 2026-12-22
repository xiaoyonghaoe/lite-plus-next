package nodemgt

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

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
	CFCredentialID   string `json:"cf_credential_id,omitempty"`
	DisableCFAuto    bool   `json:"disable_cf_auto,omitempty"`
	SyncDNS          bool   `json:"sync_dns,omitempty"`
	Template         string `json:"template,omitempty"`
	CustomBundlePath string `json:"custom_bundle_path,omitempty"`
	EnableHTTP80     *bool  `json:"enable_http80,omitempty"`
	MaxConns         *int   `json:"max_conns,omitempty"`
	Enabled          *bool  `json:"enabled,omitempty"`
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

	// Validate optional cert_id.
	certID := strings.TrimSpace(in.CertID)
	if certID != "" {
		if _, err := s.GetCert(ctx, certID); err != nil {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "referenced cert_id not found").WithField("cert_id")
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

	// Panel-side CF DNS A/AAAA sync (Agent NEVER receives CF Token).
	if in.SyncDNS && cfCredID != "" && s.cfSvc != nil {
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

	// Push proxy+decoy snapshot to Agent.
	_ = s.PushNodeSnapshot(ctx, in.NodeUUID)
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
	}
	cfCredID := existing.CFCredentialID
	if in.DisableCFAuto {
		cfCredID = ""
	} else if in.CFCredentialID != "" {
		cfCredID = strings.TrimSpace(in.CFCredentialID)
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

	if in.SyncDNS && cfCredID != "" && s.cfSvc != nil {
		if srv, serr := s.loadServer(ctx, existing.NodeUUID); serr == nil {
			if err := s.cfSvc.SyncNodeDNS(ctx, cfCredID, domain, srv.IPv4, srv.IPv6); err != nil {
				return nil, nil, fmt.Errorf("sync decoy dns: %w", err)
			}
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

	_ = s.PushNodeSnapshot(ctx, existing.NodeUUID)
	d, err := s.GetDecoySite(ctx, id)
	return d, nil, err
}

func (s *Service) DeleteDecoySite(ctx context.Context, id string, deleteDNS bool) error {
	existing, err := s.GetDecoySite(ctx, id)
	if err != nil {
		return err
	}
	if deleteDNS && existing.CFCredentialID != "" && s.cfSvc != nil {
		_ = s.cfSvc.DeleteNodeDNS(ctx, existing.CFCredentialID, existing.Domain)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM decoy_sites WHERE id = ?`, id); err != nil {
		return err
	}
	_ = s.PushNodeSnapshot(ctx, existing.NodeUUID)
	return nil
}
