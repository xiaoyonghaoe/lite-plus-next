package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const totpPeriodSec int64 = 30

// TOTPSetupResult holds the secret and otpauth URI returned before confirmation.
type TOTPSetupResult struct {
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
	Issuer     string `json:"issuer"`
	Account    string `json:"account"`
}

func totpAAD(adminID string) []byte {
	return []byte("admins:totp_secret:" + adminID)
}

// BeginTOTPSetup generates a new SHA1 / 6-digit / 30s TOTP secret and persists it encrypted
// (with totp_enabled still 0 until ConfirmTOTPSetup succeeds).
func (s *Service) BeginTOTPSetup(ctx context.Context, adminID, username string) (*TOTPSetupResult, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.cfg.RPDisplayName,
		AccountName: username,
		Period:      uint(totpPeriodSec),
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return nil, fmt.Errorf("generate totp key: %w", err)
	}
	enc, err := s.keys.Encrypt(crypto.PurposeTOTPSecret, []byte(key.Secret()), totpAAD(adminID))
	if err != nil {
		return nil, fmt.Errorf("encrypt totp secret: %w", err)
	}

	if _, err := s.db.ExecContext(ctx, `
		UPDATE admins
		SET totp_secret_enc = ?, totp_enabled = 0, totp_last_counter = 0, updated_at = ?
		WHERE id = ?
	`, enc, db.FormatUTC(s.now()), adminID); err != nil {
		return nil, fmt.Errorf("store pending totp secret: %w", err)
	}

	return &TOTPSetupResult{
		Secret:     key.Secret(),
		OTPAuthURL: key.URL(),
		Issuer:     s.cfg.RPDisplayName,
		Account:    username,
	}, nil
}

// ConfirmTOTPSetup validates a 6-digit code against the pending TOTP secret, enables 2FA,
// and records the used 30-second time counter atomically.
func (s *Service) ConfirmTOTPSetup(ctx context.Context, adminID, code string) error {
	return s.verifyAndConsumeTOTP(ctx, adminID, code, true)
}

// VerifyTOTP validates a 6-digit TOTP code for an admin with 2FA enabled, enforcing
// monotonic totp_last_counter anti-replay inside a SQLite transaction.
func (s *Service) VerifyTOTP(ctx context.Context, adminID, code string) error {
	return s.verifyAndConsumeTOTP(ctx, adminID, code, false)
}

// DisableTOTP disables 2FA for adminID and clears the encrypted secret.
func (s *Service) DisableTOTP(ctx context.Context, adminID string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE admins
		SET totp_enabled = 0, totp_secret_enc = '', totp_last_counter = 0, updated_at = ?
		WHERE id = ?
	`, db.FormatUTC(s.now()), adminID)
	if err != nil {
		return fmt.Errorf("disable totp: %w", err)
	}
	return nil
}

// GetEnabledAdminTOTPSecret returns the decrypted Base32 TOTP secret of the active admin
// when administrator TOTP 2FA is enabled, allowing SSH 2FA knocking to reuse the exact same secret.
func (s *Service) GetEnabledAdminTOTPSecret(ctx context.Context) (string, bool, error) {
	var adminID, secretEnc string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, totp_secret_enc
		FROM admins
		WHERE totp_enabled = 1 AND totp_secret_enc != ''
		ORDER BY created_at ASC
		LIMIT 1
	`).Scan(&adminID, &secretEnc)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("query enabled admin totp: %w", err)
	}
	plain, err := s.keys.Decrypt(crypto.PurposeTOTPSecret, secretEnc, totpAAD(adminID))
	if err != nil {
		return "", false, fmt.Errorf("decrypt admin totp secret: %w", err)
	}
	return string(plain), true, nil
}

func (s *Service) verifyAndConsumeTOTP(ctx context.Context, adminID, rawCode string, activating bool) error {
	code := strings.TrimSpace(rawCode)
	if len(code) != 6 {
		return apierr.BadRequest(apierr.CodeAuthTOTPInvalid, "TOTP code must be 6 digits").
			WithField("code").
			WithSuggestion("enter the 6-digit code from your authenticator app")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin totp tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var enabled int
	var secretEnc string
	var lastCounter int64
	err = tx.QueryRowContext(ctx, `
		SELECT totp_enabled, totp_secret_enc, totp_last_counter
		FROM admins WHERE id = ?
	`, adminID).Scan(&enabled, &secretEnc, &lastCounter)
	if err != nil {
		if err == sql.ErrNoRows {
			return apierr.NotFound(apierr.CodeNotFound, "admin account not found")
		}
		return fmt.Errorf("load admin totp: %w", err)
	}
	if secretEnc == "" {
		return apierr.BadRequest(apierr.CodeAuthTOTPInvalid, "TOTP is not initialized for this account")
	}
	if !activating && enabled == 0 {
		return apierr.BadRequest(apierr.CodeAuthTOTPInvalid, "TOTP 2FA is not enabled")
	}

	secretBytes, err := s.keys.Decrypt(crypto.PurposeTOTPSecret, secretEnc, totpAAD(adminID))
	if err != nil {
		return fmt.Errorf("decrypt totp secret: %w", err)
	}
	secret := string(secretBytes)

	matchedCounter, ok := matchTOTPWindow(secret, code, s.now())
	if !ok {
		return apierr.Unauthorized(apierr.CodeAuthTOTPInvalid, "invalid TOTP verification code").
			WithField("code").
			WithSuggestion("check your device clock and enter the latest 6-digit code")
	}

	if matchedCounter <= lastCounter {
		return apierr.Unauthorized(apierr.CodeAuthTOTPReplayed, "TOTP code has already been used in this 30-second window").
			WithField("code").
			WithSuggestion("wait for the next 30-second code before retrying")
	}

	newEnabled := enabled
	if activating {
		newEnabled = 1
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE admins
		SET totp_enabled = ?, totp_last_counter = ?, updated_at = ?
		WHERE id = ? AND totp_last_counter = ?
	`, newEnabled, matchedCounter, db.FormatUTC(s.now()), adminID, lastCounter); err != nil {
		return fmt.Errorf("update totp counter: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit totp tx: %w", err)
	}
	return nil
}

// matchTOTPWindow checks counters [current-1, current, current+1] using RFC 6238 SHA1/6-digit/30s.
func matchTOTPWindow(secret, code string, now time.Time) (int64, bool) {
	baseCounter := now.UTC().Unix() / totpPeriodSec
	for _, delta := range []int64{-1, 0, 1} {
		c := baseCounter + delta
		if c < 0 {
			continue
		}
		candidate, err := totp.GenerateCodeCustom(secret, time.Unix(c*totpPeriodSec, 0).UTC(), totp.ValidateOpts{
			Period:    uint(totpPeriodSec),
			Skew:      0,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			return c, true
		}
	}
	return 0, false
}
