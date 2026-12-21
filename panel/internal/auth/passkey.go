package auth

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const webauthnChallengeTTL = 5 * time.Minute

// PasskeySummary is the public representation of a registered admin Passkey device.
type PasskeySummary struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	CredentialID string  `json:"credential_id"`
	LastUsedAt   *string `json:"last_used_at,omitempty"`
	CreatedAt    string  `json:"created_at"`
}

type pendingWebAuthn struct {
	AdminID   string
	Name      string
	Session   webauthn.SessionData
	ExpiresAt time.Time
}

type webauthnAdminUser struct {
	ID          string
	Username    string
	Credentials []webauthn.Credential
}

func (u *webauthnAdminUser) WebAuthnID() []byte                         { return []byte(u.ID) }
func (u *webauthnAdminUser) WebAuthnName() string                       { return u.Username }
func (u *webauthnAdminUser) WebAuthnDisplayName() string                { return u.Username }
func (u *webauthnAdminUser) WebAuthnIcon() string                       { return "" }
func (u *webauthnAdminUser) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

func (s *Service) newWebAuthn() (*webauthn.WebAuthn, error) {
	origins := s.cfg.RPOrigins
	if len(origins) == 0 {
		origins = []string{"http://localhost:5173", "http://localhost:8080"}
	}
	return webauthn.New(&webauthn.Config{
		RPDisplayName: s.cfg.RPDisplayName,
		RPID:          s.cfg.RPID,
		RPOrigins:     origins,
	})
}

func (s *Service) loadWebAuthnUser(ctx context.Context, adminID string) (*webauthnAdminUser, error) {
	var username string
	if err := s.db.QueryRowContext(ctx, `SELECT username FROM admins WHERE id = ?`, adminID).Scan(&username); err != nil {
		if err == sql.ErrNoRows {
			return nil, apierr.NotFound(apierr.CodeNotFound, "admin not found")
		}
		return nil, fmt.Errorf("query admin: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT credential_json FROM admin_passkeys WHERE admin_id = ?`, adminID)
	if err != nil {
		return nil, fmt.Errorf("query admin passkeys: %w", err)
	}
	defer rows.Close()

	var creds []webauthn.Credential
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(raw), &c); err == nil {
			creds = append(creds, c)
		}
	}
	return &webauthnAdminUser{
		ID:          adminID,
		Username:    username,
		Credentials: creds,
	}, nil
}

// BeginPasskeyRegistration starts multi-device WebAuthn Passkey enrollment for adminID.
func (s *Service) BeginPasskeyRegistration(ctx context.Context, adminID, deviceName string) (challengeID string, creation *protocol.CredentialCreation, err error) {
	wa, err := s.newWebAuthn()
	if err != nil {
		return "", nil, fmt.Errorf("init webauthn: %w", err)
	}
	user, err := s.loadWebAuthnUser(ctx, adminID)
	if err != nil {
		return "", nil, err
	}
	name := strings.TrimSpace(deviceName)
	if name == "" {
		name = "Passkey Device"
	}

	creation, session, err := wa.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
	)
	if err != nil {
		return "", nil, fmt.Errorf("begin webauthn registration: %w", err)
	}

	challengeID, err = crypto.RandomHex(16)
	if err != nil {
		return "", nil, err
	}
	s.storeWebAuthnChallenge(challengeID, pendingWebAuthn{
		AdminID:   adminID,
		Name:      name,
		Session:   *session,
		ExpiresAt: s.now().Add(webauthnChallengeTTL),
	})
	return challengeID, creation, nil
}

// FinishPasskeyRegistration verifies the client attestation response and persists the Passkey.
func (s *Service) FinishPasskeyRegistration(ctx context.Context, adminID, challengeID string, r *http.Request) (*PasskeySummary, error) {
	pending, ok := s.consumeWebAuthnChallenge(challengeID)
	if !ok || pending.AdminID != adminID {
		return nil, apierr.BadRequest(apierr.CodeAuthPasskeyFailed, "passkey registration challenge expired or invalid")
	}

	wa, err := s.newWebAuthn()
	if err != nil {
		return nil, fmt.Errorf("init webauthn: %w", err)
	}
	user, err := s.loadWebAuthnUser(ctx, adminID)
	if err != nil {
		return nil, err
	}

	cred, err := wa.FinishRegistration(user, pending.Session, r)
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeAuthPasskeyFailed, "passkey registration verification failed: "+err.Error())
	}

	credJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, fmt.Errorf("marshal credential: %w", err)
	}
	passkeyID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	credIDB64 := base64.RawURLEncoding.EncodeToString(cred.ID)
	nowStr := db.FormatUTC(s.now())

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO admin_passkeys(id, admin_id, name, credential_id, credential_json, created_at)
		VALUES(?, ?, ?, ?, ?, ?)
	`, passkeyID, adminID, pending.Name, credIDB64, string(credJSON), nowStr); err != nil {
		return nil, fmt.Errorf("insert passkey: %w", err)
	}

	return &PasskeySummary{
		ID:           passkeyID,
		Name:         pending.Name,
		CredentialID: credIDB64,
		CreatedAt:    nowStr,
	}, nil
}

// BeginDiscoverablePasskeyLogin initiates passwordless discoverable WebAuthn login.
func (s *Service) BeginDiscoverablePasskeyLogin(ctx context.Context, ip string) (challengeID string, assertion *protocol.CredentialAssertion, err error) {
	if allowed, retryAfter := s.limiter.AllowPasskeyOptions(ip); !allowed {
		return "", nil, apierr.TooManyRequests(apierr.CodeAuthRateLimited,
			fmt.Sprintf("too many passkey login requests, retry in %ds", int(retryAfter.Seconds())))
	}
	wa, err := s.newWebAuthn()
	if err != nil {
		return "", nil, fmt.Errorf("init webauthn: %w", err)
	}
	assertion, session, err := wa.BeginDiscoverableLogin()
	if err != nil {
		return "", nil, fmt.Errorf("begin discoverable login: %w", err)
	}
	challengeID, err = crypto.RandomHex(16)
	if err != nil {
		return "", nil, err
	}
	s.storeWebAuthnChallenge(challengeID, pendingWebAuthn{
		Session:   *session,
		ExpiresAt: s.now().Add(webauthnChallengeTTL),
	})
	return challengeID, assertion, nil
}

// FinishDiscoverablePasskeyLogin verifies a discoverable WebAuthn assertion and returns the matched admin.
func (s *Service) FinishDiscoverablePasskeyLogin(ctx context.Context, ip, challengeID string, r *http.Request) (*AdminInfo, error) {
	if allowed, retryAfter := s.limiter.AllowPasskeyFinish(ip); !allowed {
		return nil, apierr.TooManyRequests(apierr.CodeAuthRateLimited,
			fmt.Sprintf("too many passkey verification attempts, retry in %ds", int(retryAfter.Seconds())))
	}
	pending, ok := s.consumeWebAuthnChallenge(challengeID)
	if !ok {
		return nil, apierr.Unauthorized(apierr.CodeAuthPasskeyFailed, "passkey login challenge expired or invalid")
	}

	wa, err := s.newWebAuthn()
	if err != nil {
		return nil, fmt.Errorf("init webauthn: %w", err)
	}

	var matchedAdminID string
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		adminID := string(userHandle)
		if adminID == "" {
			credIDB64 := base64.RawURLEncoding.EncodeToString(rawID)
			if err := s.db.QueryRowContext(ctx, `SELECT admin_id FROM admin_passkeys WHERE credential_id = ?`, credIDB64).Scan(&adminID); err != nil {
				return nil, err
			}
		}
		matchedAdminID = adminID
		return s.loadWebAuthnUser(ctx, adminID)
	}

	cred, err := wa.FinishDiscoverableLogin(handler, pending.Session, r)
	if err != nil {
		return nil, apierr.Unauthorized(apierr.CodeAuthPasskeyFailed, "passkey login verification failed")
	}

	// Update credential counter & last_used_at.
	credIDB64 := base64.RawURLEncoding.EncodeToString(cred.ID)
	credJSON, _ := json.Marshal(cred)
	nowStr := db.FormatUTC(s.now())
	_, _ = s.db.ExecContext(ctx, `
		UPDATE admin_passkeys
		SET credential_json = ?, last_used_at = ?
		WHERE credential_id = ?
	`, string(credJSON), nowStr, credIDB64)

	return s.GetAdminByID(ctx, matchedAdminID)
}

// ListPasskeys lists all registered passkey devices for adminID.
func (s *Service) ListPasskeys(ctx context.Context, adminID string) ([]PasskeySummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, credential_id, last_used_at, created_at
		FROM admin_passkeys
		WHERE admin_id = ?
		ORDER BY created_at DESC
	`, adminID)
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}
	defer rows.Close()

	out := make([]PasskeySummary, 0)
	for rows.Next() {
		var p PasskeySummary
		var lastUsed sql.NullString
		if err := rows.Scan(&p.ID, &p.Name, &p.CredentialID, &lastUsed, &p.CreatedAt); err != nil {
			return nil, err
		}
		if lastUsed.Valid {
			v := lastUsed.String
			p.LastUsedAt = &v
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RenamePasskey renames a passkey device belonging to adminID.
func (s *Service) RenamePasskey(ctx context.Context, adminID, passkeyID, name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > 80 {
		return apierr.BadRequest(apierr.CodeValidationFailed, "passkey name must be 1..80 characters").WithField("name")
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE admin_passkeys SET name = ? WHERE id = ? AND admin_id = ?
	`, trimmed, passkeyID, adminID)
	if err != nil {
		return fmt.Errorf("rename passkey: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "passkey not found")
	}
	return nil
}

// DeletePasskey removes a passkey device while enforcing last-login-method anti-lockout:
// remaining usable login methods (password_enabled + passkey count) must stay >= 1.
func (s *Service) DeletePasskey(ctx context.Context, adminID, passkeyID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete passkey tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_passkeys WHERE id = ? AND admin_id = ?`, passkeyID, adminID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "passkey not found")
	}

	var passwordEnabled int
	if err := tx.QueryRowContext(ctx, `SELECT password_enabled FROM admins WHERE id = ?`, adminID).Scan(&passwordEnabled); err != nil {
		return err
	}
	var passkeyCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_passkeys WHERE admin_id = ?`, adminID).Scan(&passkeyCount); err != nil {
		return err
	}

	remainingMethods := passwordEnabled + (passkeyCount - 1)
	if remainingMethods < 1 {
		return apierr.Conflict(apierr.CodeAuthLastMethodLockout, "cannot delete the last remaining login method").
			WithSuggestion("enable password login or register another Passkey before removing this device")
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_passkeys WHERE id = ? AND admin_id = ?`, passkeyID, adminID); err != nil {
		return fmt.Errorf("delete passkey: %w", err)
	}
	return tx.Commit()
}

// SetPasswordEnabled toggles password login while enforcing last-login-method anti-lockout.
func (s *Service) SetPasswordEnabled(ctx context.Context, adminID string, enabled bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if !enabled {
		var passkeyCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_passkeys WHERE admin_id = ?`, adminID).Scan(&passkeyCount); err != nil {
			return err
		}
		if passkeyCount < 1 {
			return apierr.Conflict(apierr.CodeAuthLastMethodLockout, "cannot disable password login without at least one registered Passkey").
				WithSuggestion("register a Passkey first before disabling password login")
		}
	}

	flag := 0
	if enabled {
		flag = 1
	}
	if _, err := tx.ExecContext(ctx, `UPDATE admins SET password_enabled = ?, updated_at = ? WHERE id = ?`, flag, db.FormatUTC(s.now()), adminID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) storeWebAuthnChallenge(id string, data pendingWebAuthn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, v := range s.webauthnChallenges {
		if !v.ExpiresAt.After(now) {
			delete(s.webauthnChallenges, k)
		}
	}
	s.webauthnChallenges[id] = data
}

func (s *Service) consumeWebAuthnChallenge(id string) (pendingWebAuthn, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.webauthnChallenges[id]
	if !ok {
		return pendingWebAuthn{}, false
	}
	delete(s.webauthnChallenges, id)
	if !data.ExpiresAt.After(s.now()) {
		return pendingWebAuthn{}, false
	}
	return data, true
}
