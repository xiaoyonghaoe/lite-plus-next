package auth

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

// Scope defines fine-grained authorization scopes for AI and Site API tokens.
type Scope string

const (
	ScopeSession   Scope = "session" // Interactive admin session (full privileges)
	ScopeAIRead    Scope = "ai:read"
	ScopeAIOperate Scope = "ai:operate"
	ScopeAIAdmin   Scope = "ai:admin"
	ScopeSiteAPI   Scope = "site:api"
)

var validTokenScopes = map[Scope]struct{}{
	ScopeAIRead:    {},
	ScopeAIOperate: {},
	ScopeAIAdmin:   {},
	ScopeSiteAPI:   {},
}

// ValidTokenScopes returns the allowed list of creatable token scopes.
func ValidTokenScopes() []string {
	return []string{string(ScopeAIRead), string(ScopeAIOperate), string(ScopeAIAdmin), string(ScopeSiteAPI)}
}

// ScopeAllows checks whether a caller holding granted satisfies required.
func ScopeAllows(granted, required Scope) bool {
	if granted == ScopeSession {
		return true
	}
	switch required {
	case ScopeAIRead:
		return granted == ScopeAIRead || granted == ScopeAIOperate || granted == ScopeAIAdmin || granted == ScopeSiteAPI
	case ScopeAIOperate:
		return granted == ScopeAIOperate || granted == ScopeAIAdmin
	case ScopeAIAdmin:
		return granted == ScopeAIAdmin
	case ScopeSiteAPI:
		return granted == ScopeSiteAPI || granted == ScopeAIAdmin
	case ScopeSession:
		return false
	default:
		return false
	}
}

// APITokenSummary is the redacted DB representation of a scoped API token.
type APITokenSummary struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Prefix     string  `json:"prefix"`
	Scope      Scope   `json:"scope"`
	ExpiresAt  *string `json:"expires_at,omitempty"`
	LastUsedAt *string `json:"last_used_at,omitempty"`
	RevokedAt  *string `json:"revoked_at,omitempty"`
	CreatedAt  string  `json:"created_at"`
}

// CreateTokenResult contains the one-time plaintext token alongside its stored summary.
type CreateTokenResult struct {
	Token   string          `json:"token"`
	Summary APITokenSummary `json:"summary"`
}

// CreateAPIToken generates a new scoped API token, persists only its HMAC-SHA256 hash + prefix,
// and returns the raw plaintext token exactly once.
func (s *Service) CreateAPIToken(ctx context.Context, adminID, name string, scope Scope, expiresAt *time.Time) (*CreateTokenResult, error) {
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" || len(trimmedName) > 80 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "token name must be 1..80 characters").WithField("name")
	}
	if _, ok := validTokenScopes[scope]; !ok {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "unsupported token scope").
			WithField("scope").
			WithAllowedValues(ValidTokenScopes()...)
	}

	secretPart, err := crypto.RandomBase62(36)
	if err != nil {
		return nil, err
	}
	rawToken := "lp_" + secretPart
	prefix := rawToken[:11]

	tokenHash, err := s.keys.HMACToken(crypto.PurposeAPITokenHMAC, rawToken)
	if err != nil {
		return nil, err
	}
	tokenID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}

	nowStr := db.FormatUTC(s.now())
	var expSQL sql.NullString
	var expPtr *string
	if expiresAt != nil {
		formatted := db.FormatUTC(*expiresAt)
		expSQL = sql.NullString{String: formatted, Valid: true}
		expPtr = &formatted
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO api_tokens(id, admin_id, name, prefix, token_hash, scope, expires_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
	`, tokenID, adminID, trimmedName, prefix, tokenHash, string(scope), expSQL, nowStr); err != nil {
		return nil, fmt.Errorf("insert api token: %w", err)
	}

	return &CreateTokenResult{
		Token: rawToken,
		Summary: APITokenSummary{
			ID:        tokenID,
			Name:      trimmedName,
			Prefix:    prefix,
			Scope:     scope,
			ExpiresAt: expPtr,
			CreatedAt: nowStr,
		},
	}, nil
}

// ValidateAPIToken authenticates a Bearer token and updates last_used_at.
func (s *Service) ValidateAPIToken(ctx context.Context, rawToken string) (*APITokenSummary, string, error) {
	if len(rawToken) < 12 {
		return nil, "", apierr.Unauthorized(apierr.CodeAuthRequired, "invalid api token")
	}
	tokenHash, err := s.keys.HMACToken(crypto.PurposeAPITokenHMAC, rawToken)
	if err != nil {
		return nil, "", err
	}

	var sum APITokenSummary
	var adminID, scopeStr string
	var expSQL, lastUsedSQL, revokedSQL sql.NullString
	err = s.db.QueryRowContext(ctx, `
		SELECT id, admin_id, name, prefix, scope, expires_at, last_used_at, revoked_at, created_at
		FROM api_tokens
		WHERE token_hash = ?
	`, tokenHash).Scan(&sum.ID, &adminID, &sum.Name, &sum.Prefix, &scopeStr, &expSQL, &lastUsedSQL, &revokedSQL, &sum.CreatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, "", apierr.Unauthorized(apierr.CodeAuthRequired, "api token not recognized")
		}
		return nil, "", fmt.Errorf("lookup api token: %w", err)
	}

	if revokedSQL.Valid && revokedSQL.String != "" {
		return nil, "", apierr.Unauthorized(apierr.CodeAuthRequired, "api token has been revoked")
	}
	if expSQL.Valid && expSQL.String != "" {
		expTime, err := db.ParseUTC(expSQL.String)
		if err == nil && !expTime.After(s.now()) {
			return nil, "", apierr.Unauthorized(apierr.CodeAuthRequired, "api token has expired")
		}
		v := expSQL.String
		sum.ExpiresAt = &v
	}

	sum.Scope = Scope(scopeStr)
	nowStr := db.FormatUTC(s.now())
	_, _ = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, nowStr, sum.ID)
	sum.LastUsedAt = &nowStr
	return &sum, adminID, nil
}

// ListAPITokens returns all API tokens for adminID.
func (s *Service) ListAPITokens(ctx context.Context, adminID string) ([]APITokenSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, prefix, scope, expires_at, last_used_at, revoked_at, created_at
		FROM api_tokens
		WHERE admin_id = ?
		ORDER BY created_at DESC
	`, adminID)
	if err != nil {
		return nil, fmt.Errorf("list api tokens: %w", err)
	}
	defer rows.Close()

	out := make([]APITokenSummary, 0)
	for rows.Next() {
		var sum APITokenSummary
		var scopeStr string
		var expSQL, lastUsedSQL, revokedSQL sql.NullString
		if err := rows.Scan(&sum.ID, &sum.Name, &sum.Prefix, &scopeStr, &expSQL, &lastUsedSQL, &revokedSQL, &sum.CreatedAt); err != nil {
			return nil, err
		}
		sum.Scope = Scope(scopeStr)
		if expSQL.Valid {
			v := expSQL.String
			sum.ExpiresAt = &v
		}
		if lastUsedSQL.Valid {
			v := lastUsedSQL.String
			sum.LastUsedAt = &v
		}
		if revokedSQL.Valid {
			v := revokedSQL.String
			sum.RevokedAt = &v
		}
		out = append(out, sum)
	}
	return out, rows.Err()
}

// RevokeAPIToken marks an API token as revoked immediately.
func (s *Service) RevokeAPIToken(ctx context.Context, adminID, tokenID string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND admin_id = ? AND revoked_at IS NULL
	`, db.FormatUTC(s.now()), tokenID, adminID)
	if err != nil {
		return fmt.Errorf("revoke api token: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "api token not found or already revoked")
	}
	return nil
}
