package cf

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const (
	KVKeyProbeAdminUUID = "probe:admin_uuid"
	KVKeySSHTOTPSecret  = "ssh:totp_secret"
	KVKeySSHCmdQueue    = "ssh:cmd_queue"
)

var (
	subPathPattern    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	rootDomainPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// Credential is the redacted external view of a cf_credentials row.
// Plaintext CF API Tokens are NEVER returned in API responses or sent to Agents.
type Credential struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	RootDomain     string  `json:"root_domain"`
	ZoneID         string  `json:"zone_id"`
	AccountID      string  `json:"account_id,omitempty"`
	TokenMasked    string  `json:"token_masked"`
	Status         string  `json:"status"`
	LastVerifiedAt *string `json:"last_verified_at,omitempty"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
}

// CredentialInput is used to create or update a CF DNS credential.
type CredentialInput struct {
	Name       string `json:"name"`
	RootDomain string `json:"root_domain"`
	ZoneID     string `json:"zone_id"`
	AccountID  string `json:"account_id"`
	Token      string `json:"token"`
}

// EdgeConfig is the redacted view of cf_edge_config.
type EdgeConfig struct {
	ProbeEnabled         bool   `json:"probe_enabled"`
	SubEnabled           bool   `json:"sub_enabled"`
	SubMode              string `json:"sub_mode"` // panel | cf_kv
	SubBaseURL           string `json:"sub_base_url"`
	SubPath              string `json:"sub_path"`
	PublicKVAccountID    string `json:"public_kv_account_id"`
	PublicKVNamespaceID  string `json:"public_kv_namespace_id"`
	PublicKVTokenSet     bool   `json:"public_kv_token_set"`
	PublicKVTokenMasked  string `json:"public_kv_token_masked,omitempty"`
	ProbePushIntervalMin int    `json:"probe_push_interval_min"`
	ProbeAdminUUID       string `json:"probe_admin_uuid"`
	SSHKVAccountID       string `json:"ssh_kv_account_id"`
	SSHKVNamespaceID     string `json:"ssh_kv_namespace_id"`
	SSHKVTokenSet        bool   `json:"ssh_kv_token_set"`
	SSHKVTokenMasked     string `json:"ssh_kv_token_masked,omitempty"`
	AdminTOTPEnabled     bool   `json:"admin_totp_enabled"`
	SSHTOTPConfigured    bool   `json:"ssh_totp_configured"`
	SSHTOTPSyncedAt      string `json:"ssh_totp_synced_at,omitempty"`
	SSHPollIntervalSec   int    `json:"ssh_poll_interval_sec"`
	SSHPollMaxDaily      int    `json:"ssh_poll_max_daily"`
	SSHPollTodayCount    int    `json:"ssh_poll_today_count"`
	SSHPollLastAt        string `json:"ssh_poll_last_at,omitempty"`
	UpdatedAt            string `json:"updated_at"`
	PreviewPublicProbe   string `json:"preview_public_probe_url,omitempty"`
	PreviewAdminProbe    string `json:"preview_admin_probe_url,omitempty"`
	PreviewSubPattern    string `json:"preview_sub_url_pattern,omitempty"`
}

// EdgeConfigInput updates cf_edge_config fields. Empty token fields preserve existing encrypted secrets.
type EdgeConfigInput struct {
	ProbeEnabled         *bool   `json:"probe_enabled,omitempty"`
	SubEnabled           *bool   `json:"sub_enabled,omitempty"`
	SubMode              *string `json:"sub_mode,omitempty"`
	SubBaseURL           *string `json:"sub_base_url,omitempty"`
	SubPath              *string `json:"sub_path,omitempty"`
	PublicKVAccountID    *string `json:"public_kv_account_id,omitempty"`
	PublicKVNamespaceID  *string `json:"public_kv_namespace_id,omitempty"`
	PublicKVToken        *string `json:"public_kv_token,omitempty"`
	ProbePushIntervalMin *int    `json:"probe_push_interval_min,omitempty"`
	ProbeAdminUUID       *string `json:"probe_admin_uuid,omitempty"`
	SSHKVAccountID       *string `json:"ssh_kv_account_id,omitempty"`
	SSHKVNamespaceID     *string `json:"ssh_kv_namespace_id,omitempty"`
	SSHKVToken           *string `json:"ssh_kv_token,omitempty"`
	SSHPollIntervalSec   *int    `json:"ssh_poll_interval_sec,omitempty"`
	SSHPollMaxDaily      *int    `json:"ssh_poll_max_daily,omitempty"`
}

// SSHTOTPResult returns a newly generated SSH 2FA TOTP secret and otpauth URI.
type SSHTOTPResult struct {
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
	Issuer     string `json:"issuer"`
	Account    string `json:"account"`
}

// Service manages the Cloudflare credentials pool, edge KV configuration, DNS/DDNS automation,
// and isolated Public vs SSH KV namespaces.
type Service struct {
	db                  *sql.DB
	keys                *crypto.KeyRing
	api                 API
	txtResolver         TXTResolver
	now                 func() time.Time
	txtPollInterval     time.Duration
	txtSettleDelay      time.Duration
	OnEdgeConfigUpdated func(ctx context.Context)
	OnGetSSHPollStats   func() (todayCount int, lastAt string)
	GetAdminTOTPSecret  func(ctx context.Context) (secret string, enabled bool, err error)
}

// NewService constructs a cf.Service with default HTTP Cloudflare API client and 1.1.1.1 TXT resolver.
func NewService(sqlDB *sql.DB, keys *crypto.KeyRing, apiClient API) *Service {
	if apiClient == nil {
		apiClient = NewHTTPClient("", nil)
	}
	return &Service{
		db:              sqlDB,
		keys:            keys,
		api:             apiClient,
		txtResolver:     NewDNS1111Resolver(),
		now:             db.NowUTC,
		txtPollInterval: 3 * time.Second,
		txtSettleDelay:  8 * time.Second,
	}
}

// SetTXTResolver overrides the DNS TXT resolver (useful for unit tests).
func (s *Service) SetTXTResolver(r TXTResolver, pollInterval, settleDelay time.Duration) {
	if r != nil {
		s.txtResolver = r
	}
	if pollInterval > 0 {
		s.txtPollInterval = pollInterval
	}
	if settleDelay >= 0 {
		s.txtSettleDelay = settleDelay
	}
}

func maskToken(raw string) string {
	t := strings.TrimSpace(raw)
	if len(t) <= 8 {
		return "********"
	}
	return t[:4] + "****" + t[len(t)-4:]
}

func normalizeRootDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimSuffix(d, ".")
	return d
}

func credTokenAAD(id string) []byte {
	return []byte("cf_credentials:token:" + id)
}

func edgePublicKVAAD() []byte {
	return []byte("cf_edge_config:public_kv_token")
}

func edgeSSHKVAAD() []byte {
	return []byte("cf_edge_config:ssh_kv_token")
}

func edgeSSHTOTPAAD() []byte {
	return []byte("cf_edge_config:ssh_totp_secret")
}

// ListCredentials returns all configured CF DNS credentials with masked tokens.
func (s *Service) ListCredentials(ctx context.Context) ([]Credential, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, root_domain, zone_id, account_id, token_masked, status, last_verified_at, created_at, updated_at
		FROM cf_credentials
		ORDER BY root_domain ASC, created_at ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list cf credentials: %w", err)
	}
	defer rows.Close()

	out := make([]Credential, 0)
	for rows.Next() {
		var c Credential
		var lastVerified sql.NullString
		if err := rows.Scan(&c.ID, &c.Name, &c.RootDomain, &c.ZoneID, &c.AccountID,
			&c.TokenMasked, &c.Status, &lastVerified, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		if lastVerified.Valid && lastVerified.String != "" {
			v := lastVerified.String
			c.LastVerifiedAt = &v
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCredential fetches a single redacted CF credential by ID.
func (s *Service) GetCredential(ctx context.Context, id string) (*Credential, error) {
	var c Credential
	var lastVerified sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, root_domain, zone_id, account_id, token_masked, status, last_verified_at, created_at, updated_at
		FROM cf_credentials
		WHERE id = ?
	`, id).Scan(&c.ID, &c.Name, &c.RootDomain, &c.ZoneID, &c.AccountID,
		&c.TokenMasked, &c.Status, &lastVerified, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "cf credential not found")
		}
		return nil, fmt.Errorf("get cf credential: %w", err)
	}
	if lastVerified.Valid && lastVerified.String != "" {
		v := lastVerified.String
		c.LastVerifiedAt = &v
	}
	return &c, nil
}

// CreateCredential encrypts and stores a scoped Zone:DNS:Edit CF API token.
func (s *Service) CreateCredential(ctx context.Context, in CredentialInput) (*Credential, error) {
	name := strings.TrimSpace(in.Name)
	rootDomain := normalizeRootDomain(in.RootDomain)
	zoneID := strings.TrimSpace(in.ZoneID)
	accountID := strings.TrimSpace(in.AccountID)
	token := strings.TrimSpace(in.Token)

	if name == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "credential name is required").WithField("name")
	}
	if !rootDomainPattern.MatchString(rootDomain) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid root domain").
			WithField("root_domain").
			WithSuggestion("provide a valid root domain like example.com")
	}
	if token == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "token is required").
			WithField("token").
			WithSuggestion("create a minimal Cloudflare API Token with Zone:Read + Zone:DNS:Edit permission")
	}
	if zoneID == "" {
		if zr, ok := s.api.(ZoneResolver); ok {
			resolvedZone, resolvedAcc, rerr := zr.ResolveZoneByDomain(ctx, token, rootDomain)
			if rerr != nil {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "无法根据根域名自动获取 Zone ID: "+rerr.Error()).
					WithField("root_domain").
					WithSuggestion("请确认 API Token 包含 Zone:Read 与 Zone:DNS:Edit 权限且根域名已接入 Cloudflare，或展开高级选项手动填写 Zone ID")
			}
			zoneID = resolvedZone
			if accountID == "" && resolvedAcc != "" {
				accountID = resolvedAcc
			}
		} else {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "zone_id is required").WithField("zone_id")
		}
	}
	if accountID == "" {
		if ar, ok := s.api.(AccountResolver); ok {
			if resolvedAcc, rerr := ar.ResolveAccountID(ctx, token); rerr == nil && resolvedAcc != "" {
				accountID = resolvedAcc
			}
		}
	}

	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	enc, err := s.keys.Encrypt(crypto.PurposeCFToken, []byte(token), credTokenAAD(id))
	if err != nil {
		return nil, fmt.Errorf("encrypt cf token: %w", err)
	}
	masked := maskToken(token)
	nowStr := db.FormatUTC(s.now())

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO cf_credentials(id, name, root_domain, zone_id, account_id, token_enc, token_masked, status, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, 'unknown', ?, ?)
	`, id, name, rootDomain, zoneID, accountID, enc, masked, nowStr, nowStr); err != nil {
		return nil, fmt.Errorf("insert cf credential: %w", err)
	}

	return &Credential{
		ID:          id,
		Name:        name,
		RootDomain:  rootDomain,
		ZoneID:      zoneID,
		AccountID:   accountID,
		TokenMasked: masked,
		Status:      "unknown",
		CreatedAt:   nowStr,
		UpdatedAt:   nowStr,
	}, nil
}

// UpdateCredential updates metadata and optionally rotates the encrypted token.
func (s *Service) UpdateCredential(ctx context.Context, id string, in CredentialInput) (*Credential, error) {
	existing, err := s.GetCredential(ctx, id)
	if err != nil {
		return nil, err
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = existing.Name
	}
	rootDomain := existing.RootDomain
	if strings.TrimSpace(in.RootDomain) != "" {
		rootDomain = normalizeRootDomain(in.RootDomain)
		if !rootDomainPattern.MatchString(rootDomain) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid root domain").WithField("root_domain")
		}
	}
	zoneID := strings.TrimSpace(in.ZoneID)
	accountID := existing.AccountID
	if strings.TrimSpace(in.AccountID) != "" {
		accountID = strings.TrimSpace(in.AccountID)
	}
	effectiveToken := strings.TrimSpace(in.Token)
	if effectiveToken == "" {
		if decTok, _, _, derr := s.DecryptCredential(ctx, id); derr == nil {
			effectiveToken = decTok
		}
	}
	if zoneID == "" {
		if zr, ok := s.api.(ZoneResolver); ok && effectiveToken != "" {
			if resolvedZone, resolvedAcc, rerr := zr.ResolveZoneByDomain(ctx, effectiveToken, rootDomain); rerr == nil && resolvedZone != "" {
				zoneID = resolvedZone
				if accountID == "" && resolvedAcc != "" {
					accountID = resolvedAcc
				}
			}
		}
		if zoneID == "" {
			zoneID = existing.ZoneID
		}
	}
	if accountID == "" && effectiveToken != "" {
		if ar, ok := s.api.(AccountResolver); ok {
			if resolvedAcc, rerr := ar.ResolveAccountID(ctx, effectiveToken); rerr == nil && resolvedAcc != "" {
				accountID = resolvedAcc
			}
		}
	}

	nowStr := db.FormatUTC(s.now())
	if token := strings.TrimSpace(in.Token); token != "" {
		enc, err := s.keys.Encrypt(crypto.PurposeCFToken, []byte(token), credTokenAAD(id))
		if err != nil {
			return nil, fmt.Errorf("encrypt cf token: %w", err)
		}
		masked := maskToken(token)
		_, err = s.db.ExecContext(ctx, `
			UPDATE cf_credentials
			SET name = ?, root_domain = ?, zone_id = ?, account_id = ?, token_enc = ?, token_masked = ?, status = 'unknown', updated_at = ?
			WHERE id = ?
		`, name, rootDomain, zoneID, accountID, enc, masked, nowStr, id)
		if err != nil {
			return nil, fmt.Errorf("update cf credential: %w", err)
		}
	} else {
		_, err = s.db.ExecContext(ctx, `
			UPDATE cf_credentials
			SET name = ?, root_domain = ?, zone_id = ?, account_id = ?, updated_at = ?
			WHERE id = ?
		`, name, rootDomain, zoneID, accountID, nowStr, id)
		if err != nil {
			return nil, fmt.Errorf("update cf credential: %w", err)
		}
	}
	return s.GetCredential(ctx, id)
}

// DeleteCredential deletes a CF credential by ID.
func (s *Service) DeleteCredential(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM cf_credentials WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete cf credential: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "cf credential not found")
	}
	return nil
}

// DecryptCredential retrieves decrypted (token, zoneID, rootDomain) for internal Panel-only DNS/ACME calls.
func (s *Service) DecryptCredential(ctx context.Context, id string) (token, zoneID, rootDomain string, err error) {
	var enc string
	err = s.db.QueryRowContext(ctx, `
		SELECT token_enc, zone_id, root_domain FROM cf_credentials WHERE id = ?
	`, id).Scan(&enc, &zoneID, &rootDomain)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", "", apierr.NotFound(apierr.CodeNotFound, "cf credential not found")
		}
		return "", "", "", fmt.Errorf("load cf credential secret: %w", err)
	}
	raw, err := s.keys.Decrypt(crypto.PurposeCFToken, enc, credTokenAAD(id))
	if err != nil {
		return "", "", "", fmt.Errorf("decrypt cf token: %w", err)
	}
	return string(raw), zoneID, rootDomain, nil
}

// VerifyCredential checks token validity and zone DNS access against Cloudflare API and persists status.
func (s *Service) VerifyCredential(ctx context.Context, id string) (VerifyResult, error) {
	token, zoneID, rootDomain, err := s.DecryptCredential(ctx, id)
	if err != nil {
		return VerifyResult{}, err
	}
	var accountID string
	_ = s.db.QueryRowContext(ctx, `SELECT COALESCE(account_id, '') FROM cf_credentials WHERE id = ?`, id).Scan(&accountID)

	runVerify := func(accID, zID string) (VerifyResult, error) {
		if av, ok := s.api.(AccountTokenVerifier); ok {
			return av.VerifyTokenWithAccount(ctx, token, accID, zID)
		}
		return s.api.VerifyToken(ctx, token, zID)
	}

	res, err := runVerify(accountID, zoneID)
	if err != nil {
		return VerifyResult{}, err
	}

	// Auto-heal mismatched/empty zone_id or account_id by resolving directly from root_domain.
	if !res.Valid && rootDomain != "" {
		if zr, ok := s.api.(ZoneResolver); ok {
			if resolvedZone, resolvedAcc, rerr := zr.ResolveZoneByDomain(ctx, token, rootDomain); rerr == nil && resolvedZone != "" {
				if resolvedZone != zoneID || (resolvedAcc != "" && resolvedAcc != accountID) {
					zoneID = resolvedZone
					if resolvedAcc != "" {
						accountID = resolvedAcc
					}
					_, _ = s.db.ExecContext(ctx, `
						UPDATE cf_credentials SET zone_id = ?, account_id = ?, updated_at = ? WHERE id = ?
					`, zoneID, accountID, db.FormatUTC(s.now()), id)
					if retryRes, retryErr := runVerify(accountID, zoneID); retryErr == nil {
						res = retryRes
					}
				}
			}
		}
	}

	status := "invalid"
	if res.Valid {
		status = "valid"
	}
	nowStr := db.FormatUTC(s.now())
	_, _ = s.db.ExecContext(ctx, `
		UPDATE cf_credentials SET status = ?, last_verified_at = ?, updated_at = ? WHERE id = ?
	`, status, nowStr, nowStr, id)
	return res, nil
}

// MatchCredentialByDomain selects the most specific (longest root_domain suffix) CF credential covering domain.
func (s *Service) MatchCredentialByDomain(ctx context.Context, domain string) (*Credential, error) {
	d := normalizeRootDomain(domain)
	if d == "" {
		return nil, nil
	}
	creds, err := s.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}
	var matches []Credential
	for _, c := range creds {
		root := normalizeRootDomain(c.RootDomain)
		if d == root || strings.HasSuffix(d, "."+root) {
			matches = append(matches, c)
		}
	}
	if len(matches) == 0 {
		return nil, nil
	}
	sort.Slice(matches, func(i, j int) bool {
		return len(matches[i].RootDomain) > len(matches[j].RootDomain)
	})
	best := matches[0]
	return &best, nil
}

// SyncNodeDNS creates/updates A and/or AAAA records (proxied=false) for domain using credID.
// If ipv4 or ipv6 is empty, any stale record of that type is deleted.
func (s *Service) SyncNodeDNS(ctx context.Context, credID, domain, ipv4, ipv6 string) error {
	token, zoneID, _, err := s.DecryptCredential(ctx, credID)
	if err != nil {
		return err
	}
	name := normalizeRootDomain(domain)
	if name == "" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "domain is required for DNS sync")
	}

	syncType := func(recType, ip string) error {
		records, err := s.api.ListDNSRecords(ctx, token, zoneID, recType, name)
		if err != nil {
			return err
		}
		ip = strings.TrimSpace(ip)
		if ip == "" {
			for _, rec := range records {
				if err := s.api.DeleteDNSRecord(ctx, token, zoneID, rec.ID); err != nil {
					return err
				}
			}
			return nil
		}
		desired := DNSRecord{
			Type:    recType,
			Name:    name,
			Content: ip,
			TTL:     120,
			Proxied: false,
		}
		if len(records) == 0 {
			_, err = s.api.CreateDNSRecord(ctx, token, zoneID, desired)
			return err
		}
		// Update first record if changed; delete any extra duplicates.
		first := records[0]
		if first.Content != ip || first.Proxied {
			if _, err := s.api.UpdateDNSRecord(ctx, token, zoneID, first.ID, desired); err != nil {
				return err
			}
		}
		for _, dup := range records[1:] {
			if err := s.api.DeleteDNSRecord(ctx, token, zoneID, dup.ID); err != nil {
				return err
			}
		}
		return nil
	}

	if err := syncType("A", ipv4); err != nil {
		return err
	}
	if err := syncType("AAAA", ipv6); err != nil {
		return err
	}
	return nil
}

// DeleteNodeDNS removes A and AAAA DNS records for domain using credID.
func (s *Service) DeleteNodeDNS(ctx context.Context, credID, domain string) error {
	return s.SyncNodeDNS(ctx, credID, domain, "", "")
}

// PresentACMETXT creates an _acme-challenge TXT record (TTL 60) and returns a cleanup function
// that deletes the record on defer.
func (s *Service) PresentACMETXT(ctx context.Context, credID, domain, txtValue string) (fqdn string, cleanup func(context.Context) error, err error) {
	token, zoneID, _, err := s.DecryptCredential(ctx, credID)
	if err != nil {
		return "", nil, err
	}
	clean := normalizeRootDomain(domain)
	fqdn = "_acme-challenge." + clean
	rec, err := s.api.CreateDNSRecord(ctx, token, zoneID, DNSRecord{
		Type:    "TXT",
		Name:    fqdn,
		Content: txtValue,
		TTL:     60,
		Proxied: false,
	})
	if err != nil {
		return "", nil, fmt.Errorf("create acme txt record %s: %w", fqdn, err)
	}
	cleanup = func(cctx context.Context) error {
		if rec.ID == "" {
			return nil
		}
		return s.api.DeleteDNSRecord(cctx, token, zoneID, rec.ID)
	}
	return fqdn, cleanup, nil
}

// WaitACMETXT polls 1.1.1.1:53 every txtPollInterval (default 3s) until expectedValue appears
// (up to timeout, default 90s) and waits txtSettleDelay (default 8s) for global propagation stability.
func (s *Service) WaitACMETXT(ctx context.Context, fqdn, expectedValue string, timeout time.Duration) error {
	return s.WaitACMETXTAll(ctx, map[string][]string{fqdn: {expectedValue}}, timeout)
}

// WaitACMETXTAll polls 1.1.1.1:53 every txtPollInterval until every expected TXT value for every
// FQDN is simultaneously visible (essential for wildcard orders where apex and *.domain share
// the same _acme-challenge.<domain> FQDN), then waits txtSettleDelay once for global propagation.
func (s *Service) WaitACMETXTAll(ctx context.Context, expected map[string][]string, timeout time.Duration) error {
	if len(expected) == 0 {
		return nil
	}
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		allFound := true
		var missingFQDN string
		for fqdn, wants := range expected {
			if len(wants) == 0 {
				continue
			}
			txts, err := s.txtResolver.LookupTXT(ctx, fqdn)
			if err != nil {
				allFound = false
				missingFQDN = fqdn
				break
			}
			seen := make(map[string]struct{}, len(txts))
			for _, v := range txts {
				seen[strings.Trim(v, `"`)] = struct{}{}
			}
			for _, want := range wants {
				if _, ok := seen[want]; !ok {
					allFound = false
					missingFQDN = fqdn
					break
				}
			}
			if !allFound {
				break
			}
		}
		if allFound {
			if s.txtSettleDelay > 0 {
				select {
				case <-time.After(s.txtSettleDelay):
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for TXT %s propagation on 1.1.1.1", missingFQDN)
		}
		select {
		case <-time.After(s.txtPollInterval):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// ensureEdgeConfigRow creates the singleton id=1 row in cf_edge_config if not yet present.
func (s *Service) ensureEdgeConfigRow(ctx context.Context) error {
	nowStr := db.FormatUTC(s.now())
	_, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO cf_edge_config(id, sub_mode, sub_base_url, sub_path, probe_push_interval_min, updated_at)
		VALUES(1, 'panel', '', 's', 3, ?)
	`, nowStr)
	return err
}

// GetEdgeConfig returns the redacted singleton edge configuration and preview URLs.
func (s *Service) GetEdgeConfig(ctx context.Context) (*EdgeConfig, error) {
	if err := s.ensureEdgeConfigRow(ctx); err != nil {
		return nil, err
	}
	var cfg EdgeConfig
	var probeEnabledInt, subEnabledInt int
	var pubTokEnc, sshTokEnc, totpEnc string
	err := s.db.QueryRowContext(ctx, `
		SELECT probe_enabled, sub_enabled,
		       sub_mode, sub_base_url, sub_path,
		       public_kv_account_id, public_kv_namespace_id, public_kv_token_enc,
		       probe_push_interval_min, probe_admin_uuid,
		       ssh_kv_account_id, ssh_kv_namespace_id, ssh_kv_token_enc, ssh_totp_secret_enc,
		       ssh_totp_synced_at,
		       ssh_poll_interval_sec, ssh_poll_max_daily,
		       updated_at
		FROM cf_edge_config WHERE id = 1
	`).Scan(
		&probeEnabledInt, &subEnabledInt,
		&cfg.SubMode, &cfg.SubBaseURL, &cfg.SubPath,
		&cfg.PublicKVAccountID, &cfg.PublicKVNamespaceID, &pubTokEnc,
		&cfg.ProbePushIntervalMin, &cfg.ProbeAdminUUID,
		&cfg.SSHKVAccountID, &cfg.SSHKVNamespaceID, &sshTokEnc, &totpEnc,
		&cfg.SSHTOTPSyncedAt,
		&cfg.SSHPollIntervalSec, &cfg.SSHPollMaxDaily,
		&cfg.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("load cf_edge_config: %w", err)
	}
	cfg.ProbeEnabled = probeEnabledInt != 0
	cfg.SubEnabled = subEnabledInt != 0
	if s.OnGetSSHPollStats != nil {
		cfg.SSHPollTodayCount, cfg.SSHPollLastAt = s.OnGetSSHPollStats()
	}
	cfg.PublicKVTokenSet = pubTokEnc != ""
	if pubTokEnc != "" {
		if raw, derr := s.keys.Decrypt(crypto.PurposeCFToken, pubTokEnc, edgePublicKVAAD()); derr == nil {
			cfg.PublicKVTokenMasked = maskToken(string(raw))
		}
	}
	cfg.SSHKVTokenSet = sshTokEnc != ""
	if sshTokEnc != "" {
		if raw, derr := s.keys.Decrypt(crypto.PurposeCFToken, sshTokEnc, edgeSSHKVAAD()); derr == nil {
			cfg.SSHKVTokenMasked = maskToken(string(raw))
		}
	}
	if s.GetAdminTOTPSecret != nil {
		if _, enabled, gerr := s.GetAdminTOTPSecret(ctx); gerr == nil && enabled {
			cfg.AdminTOTPEnabled = true
		}
	}
	cfg.SSHTOTPConfigured = cfg.AdminTOTPEnabled || totpEnc != ""

	base := strings.TrimRight(cfg.SubBaseURL, "/")
	if base != "" {
		cfg.PreviewPublicProbe = base + "/"
		if cfg.ProbeAdminUUID != "" {
			cfg.PreviewAdminProbe = base + "/" + cfg.ProbeAdminUUID
		}
		pathSeg := strings.Trim(cfg.SubPath, "/")
		if pathSeg == "" {
			pathSeg = "s"
		}
		cfg.PreviewSubPattern = base + "/" + pathSeg + "/<token>"
	}
	return &cfg, nil
}

// IsProbeEnabled reports whether public probe snapshot pushing is enabled (default true).
func (s *Service) IsProbeEnabled(ctx context.Context) bool {
	var v int
	if err := s.db.QueryRowContext(ctx, `SELECT probe_enabled FROM cf_edge_config WHERE id = 1`).Scan(&v); err != nil {
		return true
	}
	return v != 0
}

// IsSubEnabled reports whether subscription distribution & KV syncing is enabled (default true).
func (s *Service) IsSubEnabled(ctx context.Context) bool {
	var v int
	if err := s.db.QueryRowContext(ctx, `SELECT sub_enabled FROM cf_edge_config WHERE id = 1`).Scan(&v); err != nil {
		return true
	}
	return v != 0
}

// UpdateEdgeConfig validates and persists partial updates to cf_edge_config.
func (s *Service) UpdateEdgeConfig(ctx context.Context, in EdgeConfigInput) (*EdgeConfig, error) {
	if err := s.ensureEdgeConfigRow(ctx); err != nil {
		return nil, err
	}

	var curProbeEnabled, curSubEnabled int
	var curSubMode, curSubBaseURL, curSubPath string
	var curPubAcc, curPubNS, curPubTokEnc string
	var curInterval int
	var curAdminUUID string
	var curSSHAcc, curSSHNS, curSSHTokEnc string
	var curSSHPollInterval, curSSHPollMaxDaily int

	err := s.db.QueryRowContext(ctx, `
		SELECT probe_enabled, sub_enabled,
		       sub_mode, sub_base_url, sub_path,
		       public_kv_account_id, public_kv_namespace_id, public_kv_token_enc,
		       probe_push_interval_min, probe_admin_uuid,
		       ssh_kv_account_id, ssh_kv_namespace_id, ssh_kv_token_enc,
		       ssh_poll_interval_sec, ssh_poll_max_daily
		FROM cf_edge_config WHERE id = 1
	`).Scan(
		&curProbeEnabled, &curSubEnabled,
		&curSubMode, &curSubBaseURL, &curSubPath,
		&curPubAcc, &curPubNS, &curPubTokEnc,
		&curInterval, &curAdminUUID,
		&curSSHAcc, &curSSHNS, &curSSHTokEnc,
		&curSSHPollInterval, &curSSHPollMaxDaily,
	)
	if err != nil {
		return nil, err
	}

	if in.ProbeEnabled != nil {
		if *in.ProbeEnabled {
			curProbeEnabled = 1
		} else {
			curProbeEnabled = 0
		}
	}
	if in.SubEnabled != nil {
		if *in.SubEnabled {
			curSubEnabled = 1
		} else {
			curSubEnabled = 0
		}
	}

	if in.SubMode != nil {
		m := strings.TrimSpace(*in.SubMode)
		if m != "panel" && m != "cf_kv" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "sub_mode must be 'panel' or 'cf_kv'").
				WithField("sub_mode").WithAllowedValues("panel", "cf_kv")
		}
		curSubMode = m
	}
	if in.SubBaseURL != nil {
		raw := strings.TrimRight(strings.TrimSpace(*in.SubBaseURL), "/")
		if raw != "" {
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "sub_base_url must be a valid http(s) URL").
					WithField("sub_base_url")
			}
		}
		curSubBaseURL = raw
	}
	if in.SubPath != nil {
		p := strings.Trim(strings.TrimSpace(*in.SubPath), "/")
		if p == "" {
			p = "s"
		}
		if !subPathPattern.MatchString(p) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "sub_path must match [a-zA-Z0-9_-]{1,32}").
				WithField("sub_path")
		}
		curSubPath = p
	}
	if in.PublicKVAccountID != nil {
		curPubAcc = strings.TrimSpace(*in.PublicKVAccountID)
	}
	if in.PublicKVNamespaceID != nil {
		curPubNS = strings.TrimSpace(*in.PublicKVNamespaceID)
	}
	if in.PublicKVToken != nil {
		tok := strings.TrimSpace(*in.PublicKVToken)
		if tok != "" {
			enc, err := s.keys.Encrypt(crypto.PurposeCFToken, []byte(tok), edgePublicKVAAD())
			if err != nil {
				return nil, err
			}
			curPubTokEnc = enc
		}
	}
	// Auto-resolve Public KV Account ID from token when left blank and resolver is available.
	if curPubAcc == "" && curPubTokEnc != "" {
		if resolver, ok := s.api.(AccountResolver); ok {
			if rawTok, derr := s.keys.Decrypt(crypto.PurposeCFToken, curPubTokEnc, edgePublicKVAAD()); derr == nil {
				if resolved, rerr := resolver.ResolveAccountID(ctx, string(rawTok)); rerr == nil && resolved != "" {
					curPubAcc = resolved
				}
			}
		}
	}
	if in.ProbePushIntervalMin != nil {
		if *in.ProbePushIntervalMin < 1 || *in.ProbePushIntervalMin > 60 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "probe_push_interval_min must be between 1 and 60").
				WithField("probe_push_interval_min")
		}
		curInterval = *in.ProbePushIntervalMin
	}
	if in.ProbeAdminUUID != nil {
		curAdminUUID = strings.TrimSpace(*in.ProbeAdminUUID)
	}
	if in.SSHKVAccountID != nil {
		curSSHAcc = strings.TrimSpace(*in.SSHKVAccountID)
	}
	if in.SSHKVNamespaceID != nil {
		curSSHNS = strings.TrimSpace(*in.SSHKVNamespaceID)
	}
	if in.SSHKVToken != nil {
		tok := strings.TrimSpace(*in.SSHKVToken)
		if tok != "" {
			enc, err := s.keys.Encrypt(crypto.PurposeCFToken, []byte(tok), edgeSSHKVAAD())
			if err != nil {
				return nil, err
			}
			curSSHTokEnc = enc
		}
	}
	// Auto-resolve SSH KV Account ID from token, then fall back to Public KV or saved CF DNS credentials.
	if curSSHAcc == "" && curSSHTokEnc != "" {
		if resolver, ok := s.api.(AccountResolver); ok {
			if rawTok, derr := s.keys.Decrypt(crypto.PurposeCFToken, curSSHTokEnc, edgeSSHKVAAD()); derr == nil {
				if resolved, rerr := resolver.ResolveAccountID(ctx, string(rawTok)); rerr == nil && resolved != "" {
					curSSHAcc = resolved
				}
			}
		}
	}
	fallbackCredAcc := s.fallbackAccountIDFromCredentials(ctx)
	if curPubAcc == "" && curPubTokEnc != "" {
		if curSSHAcc != "" {
			curPubAcc = curSSHAcc
		} else if fallbackCredAcc != "" {
			curPubAcc = fallbackCredAcc
		}
	}
	if curSSHAcc == "" && curSSHTokEnc != "" {
		if curPubAcc != "" {
			curSSHAcc = curPubAcc
		} else if fallbackCredAcc != "" {
			curSSHAcc = fallbackCredAcc
		}
	}

	if in.SSHPollIntervalSec != nil {
		v := *in.SSHPollIntervalSec
		if v != 0 && (v < 10 || v > 300) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "ssh_poll_interval_sec must be 0 (disabled) or between 10 and 300 seconds").
				WithField("ssh_poll_interval_sec")
		}
		curSSHPollInterval = v
	}
	if in.SSHPollMaxDaily != nil {
		if *in.SSHPollMaxDaily < 0 || *in.SSHPollMaxDaily > 100000 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "ssh_poll_max_daily must be between 0 (unlimited) and 100000").
				WithField("ssh_poll_max_daily")
		}
		curSSHPollMaxDaily = *in.SSHPollMaxDaily
	}

	nowStr := db.FormatUTC(s.now())
	_, err = s.db.ExecContext(ctx, `
		UPDATE cf_edge_config
		SET probe_enabled = ?, sub_enabled = ?,
		    sub_mode = ?, sub_base_url = ?, sub_path = ?,
		    public_kv_account_id = ?, public_kv_namespace_id = ?, public_kv_token_enc = ?,
		    probe_push_interval_min = ?, probe_admin_uuid = ?,
		    ssh_kv_account_id = ?, ssh_kv_namespace_id = ?, ssh_kv_token_enc = ?,
		    ssh_poll_interval_sec = ?, ssh_poll_max_daily = ?,
		    updated_at = ?
		WHERE id = 1
	`, curProbeEnabled, curSubEnabled,
		curSubMode, curSubBaseURL, curSubPath,
		curPubAcc, curPubNS, curPubTokEnc,
		curInterval, curAdminUUID,
		curSSHAcc, curSSHNS, curSSHTokEnc,
		curSSHPollInterval, curSSHPollMaxDaily,
		nowStr)
	if err != nil {
		return nil, fmt.Errorf("update cf_edge_config: %w", err)
	}

	// Best-effort mirror probe:admin_uuid (and shared admin TOTP secret) into isolated SSH KV when configured.
	if curSSHAcc != "" && curSSHNS != "" && curSSHTokEnc != "" {
		if curAdminUUID != "" {
			_ = s.PutSSHKV(ctx, KVKeyProbeAdminUUID, []byte(curAdminUUID))
		} else {
			_ = s.DeleteSSHKV(ctx, KVKeyProbeAdminUUID)
		}
		if s.GetAdminTOTPSecret != nil {
			if _, enabled, gerr := s.GetAdminTOTPSecret(ctx); gerr == nil && enabled {
				_ = s.PushSSHTOTPToKV(ctx)
			}
		}
	}
	if s.OnEdgeConfigUpdated != nil {
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			s.OnEdgeConfigUpdated(bgCtx)
		}()
	}
	return s.GetEdgeConfig(ctx)
}

// GenerateProbeAdminUUID generates a random UUIDv4 for the hidden /<probe_admin_uuid> edge path.
func (s *Service) GenerateProbeAdminUUID(ctx context.Context) (*EdgeConfig, error) {
	u, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	return s.UpdateEdgeConfig(ctx, EdgeConfigInput{ProbeAdminUUID: &u})
}

// GenerateSSHTOTP creates a new RFC 6238 SHA1/6-digit/30s TOTP secret for SSH 2FA knocking,
// encrypts it into cf_edge_config.ssh_totp_secret_enc, and returns the secret + otpauth:// URI.
func (s *Service) GenerateSSHTOTP(ctx context.Context, issuer, account string) (*SSHTOTPResult, error) {
	if err := s.ensureEdgeConfigRow(ctx); err != nil {
		return nil, err
	}
	if strings.TrimSpace(issuer) == "" {
		issuer = "Lite-Plus SSH Knock"
	}
	if strings.TrimSpace(account) == "" {
		account = "ssh-2fa"
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: account,
		Period:      30,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return nil, fmt.Errorf("generate ssh totp: %w", err)
	}
	enc, err := s.keys.Encrypt(crypto.PurposeTOTPSecret, []byte(key.Secret()), edgeSSHTOTPAAD())
	if err != nil {
		return nil, fmt.Errorf("encrypt ssh totp secret: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE cf_edge_config SET ssh_totp_secret_enc = ?, updated_at = ? WHERE id = 1
	`, enc, db.FormatUTC(s.now()))
	if err != nil {
		return nil, fmt.Errorf("save ssh totp secret: %w", err)
	}
	return &SSHTOTPResult{
		Secret:     key.Secret(),
		OTPAuthURL: key.URL(),
		Issuer:     issuer,
		Account:    account,
	}, nil
}

// PushSSHTOTPToKV pushes the decrypted ssh:totp_secret (and probe:admin_uuid if set)
// exclusively to the isolated ssh_kv_* namespace.
// When GetAdminTOTPSecret is wired, SSH 2FA shares the exact same TOTP 2FA secret as the administrator account.
func (s *Service) PushSSHTOTPToKV(ctx context.Context) error {
	if err := s.ensureEdgeConfigRow(ctx); err != nil {
		return err
	}
	var totpEnc, adminUUID string
	err := s.db.QueryRowContext(ctx, `
		SELECT ssh_totp_secret_enc, probe_admin_uuid FROM cf_edge_config WHERE id = 1
	`).Scan(&totpEnc, &adminUUID)
	if err != nil {
		return err
	}

	var secret []byte
	if s.GetAdminTOTPSecret != nil {
		adminSec, enabled, gerr := s.GetAdminTOTPSecret(ctx)
		if gerr != nil {
			return gerr
		}
		if enabled && strings.TrimSpace(adminSec) != "" {
			secret = []byte(strings.TrimSpace(adminSec))
		} else {
			return apierr.BadRequest(apierr.CodeValidationFailed, "请先在「访问与账号安全」中绑定并启用管理员 TOTP 2FA（SSH 2FA 与管理员 2FA 共用同一密钥）").
				WithSuggestion("enable admin TOTP 2FA in Security settings first")
		}
	} else {
		if totpEnc == "" {
			return apierr.BadRequest(apierr.CodeValidationFailed, "SSH 2FA TOTP secret has not been generated yet").
				WithSuggestion("generate a TOTP secret first via POST /api/v1/cf/edge-config/ssh-totp/generate")
		}
		dec, derr := s.keys.Decrypt(crypto.PurposeTOTPSecret, totpEnc, edgeSSHTOTPAAD())
		if derr != nil {
			return fmt.Errorf("decrypt ssh totp secret: %w", derr)
		}
		secret = dec
	}

	if err := s.PutSSHKV(ctx, KVKeySSHTOTPSecret, secret); err != nil {
		return err
	}
	if adminUUID != "" {
		if err := s.PutSSHKV(ctx, KVKeyProbeAdminUUID, []byte(adminUUID)); err != nil {
			return err
		}
	}
	nowStr := db.FormatUTC(s.now())
	_, _ = s.db.ExecContext(ctx, `UPDATE cf_edge_config SET ssh_totp_synced_at = ?, updated_at = ? WHERE id = 1`, nowStr, nowStr)
	return nil
}

// HandleAdminTOTPChanged keeps the isolated SSH_SECRET_KV in sync whenever the administrator
// enables or disables TOTP 2FA in Security settings.
func (s *Service) HandleAdminTOTPChanged(ctx context.Context, enabled bool) {
	if _, _, _, err := s.loadSSHKVCreds(ctx); err != nil {
		return
	}
	if enabled {
		_ = s.PushSSHTOTPToKV(ctx)
		return
	}
	_ = s.DeleteSSHKV(ctx, KVKeySSHTOTPSecret)
	nowStr := db.FormatUTC(s.now())
	_, _ = s.db.ExecContext(ctx, `UPDATE cf_edge_config SET ssh_totp_synced_at = '', updated_at = ? WHERE id = 1`, nowStr)
}

func (s *Service) fallbackAccountIDFromCredentials(ctx context.Context) string {
	var acc string
	_ = s.db.QueryRowContext(ctx, `
		SELECT account_id FROM cf_credentials
		WHERE TRIM(account_id) != ''
		ORDER BY updated_at DESC LIMIT 1
	`).Scan(&acc)
	return strings.TrimSpace(acc)
}

func (s *Service) loadPublicKVCreds(ctx context.Context) (accountID, namespaceID, token string, err error) {
	if err := s.ensureEdgeConfigRow(ctx); err != nil {
		return "", "", "", err
	}
	var tokEnc, sshAcc string
	err = s.db.QueryRowContext(ctx, `
		SELECT public_kv_account_id, public_kv_namespace_id, public_kv_token_enc, ssh_kv_account_id
		FROM cf_edge_config WHERE id = 1
	`).Scan(&accountID, &namespaceID, &tokEnc, &sshAcc)
	if err != nil {
		return "", "", "", err
	}
	accountID = strings.TrimSpace(accountID)
	namespaceID = strings.TrimSpace(namespaceID)
	if accountID == "" {
		if strings.TrimSpace(sshAcc) != "" {
			accountID = strings.TrimSpace(sshAcc)
		} else {
			accountID = s.fallbackAccountIDFromCredentials(ctx)
		}
	}
	if accountID == "" || namespaceID == "" || tokEnc == "" {
		var missing []string
		if accountID == "" {
			missing = append(missing, "Account ID")
		}
		if namespaceID == "" {
			missing = append(missing, "Namespace ID")
		}
		if tokEnc == "" {
			missing = append(missing, "API Token")
		}
		return "", "", "", apierr.BadRequest(apierr.CodeValidationFailed,
			fmt.Sprintf("public CF KV credentials are not configured (缺少: %s)", strings.Join(missing, " / ")))
	}
	raw, err := s.keys.Decrypt(crypto.PurposeCFToken, tokEnc, edgePublicKVAAD())
	if err != nil {
		return "", "", "", fmt.Errorf("decrypt public kv token: %w", err)
	}
	return accountID, namespaceID, string(raw), nil
}

func (s *Service) loadSSHKVCreds(ctx context.Context) (accountID, namespaceID, token string, err error) {
	if err := s.ensureEdgeConfigRow(ctx); err != nil {
		return "", "", "", err
	}
	var tokEnc, pubAcc string
	err = s.db.QueryRowContext(ctx, `
		SELECT ssh_kv_account_id, ssh_kv_namespace_id, ssh_kv_token_enc, public_kv_account_id
		FROM cf_edge_config WHERE id = 1
	`).Scan(&accountID, &namespaceID, &tokEnc, &pubAcc)
	if err != nil {
		return "", "", "", err
	}
	accountID = strings.TrimSpace(accountID)
	namespaceID = strings.TrimSpace(namespaceID)
	if accountID == "" {
		if strings.TrimSpace(pubAcc) != "" {
			accountID = strings.TrimSpace(pubAcc)
		} else {
			accountID = s.fallbackAccountIDFromCredentials(ctx)
		}
	}
	if accountID == "" || namespaceID == "" || tokEnc == "" {
		var missing []string
		if accountID == "" {
			missing = append(missing, "Account ID")
		}
		if namespaceID == "" {
			missing = append(missing, "Namespace ID")
		}
		if tokEnc == "" {
			missing = append(missing, "API Token")
		}
		return "", "", "", apierr.BadRequest(apierr.CodeValidationFailed,
			fmt.Sprintf("isolated SSH CF KV credentials are not configured (缺少: %s)", strings.Join(missing, " / ")))
	}
	raw, err := s.keys.Decrypt(crypto.PurposeCFToken, tokEnc, edgeSSHKVAAD())
	if err != nil {
		return "", "", "", fmt.Errorf("decrypt ssh kv token: %w", err)
	}
	return accountID, namespaceID, string(raw), nil
}

// PublicKVConfigured reports whether PUBLIC_KV credentials are configured.
func (s *Service) PublicKVConfigured(ctx context.Context) bool {
	_, _, _, err := s.loadPublicKVCreds(ctx)
	return err == nil
}

// PutPublicKV writes a key to the PUBLIC_KV namespace (sub:*, probe:*).
func (s *Service) PutPublicKV(ctx context.Context, key string, value []byte) error {
	acc, ns, tok, err := s.loadPublicKVCreds(ctx)
	if err != nil {
		return err
	}
	return s.api.PutKV(ctx, acc, ns, tok, key, value)
}

// GetPublicKV reads a key from the PUBLIC_KV namespace.
func (s *Service) GetPublicKV(ctx context.Context, key string) ([]byte, bool, error) {
	acc, ns, tok, err := s.loadPublicKVCreds(ctx)
	if err != nil {
		return nil, false, err
	}
	return s.api.GetKV(ctx, acc, ns, tok, key)
}

// DeletePublicKV deletes a key from the PUBLIC_KV namespace.
func (s *Service) DeletePublicKV(ctx context.Context, key string) error {
	acc, ns, tok, err := s.loadPublicKVCreds(ctx)
	if err != nil {
		return err
	}
	return s.api.DeleteKV(ctx, acc, ns, tok, key)
}

// PutSSHKV writes a key to the isolated SSH_SECRET_KV namespace.
func (s *Service) PutSSHKV(ctx context.Context, key string, value []byte) error {
	acc, ns, tok, err := s.loadSSHKVCreds(ctx)
	if err != nil {
		return err
	}
	return s.api.PutKV(ctx, acc, ns, tok, key, value)
}

// GetSSHKV reads a key from the isolated SSH_SECRET_KV namespace.
func (s *Service) GetSSHKV(ctx context.Context, key string) ([]byte, bool, error) {
	acc, ns, tok, err := s.loadSSHKVCreds(ctx)
	if err != nil {
		return nil, false, err
	}
	return s.api.GetKV(ctx, acc, ns, tok, key)
}

// DeleteSSHKV deletes a key from the isolated SSH_SECRET_KV namespace.
func (s *Service) DeleteSSHKV(ctx context.Context, key string) error {
	acc, ns, tok, err := s.loadSSHKVCreds(ctx)
	if err != nil {
		return err
	}
	return s.api.DeleteKV(ctx, acc, ns, tok, key)
}
