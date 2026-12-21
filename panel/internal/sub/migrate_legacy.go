package sub

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	_ "modernc.org/sqlite"

	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

var hex32Pattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// LegacyMigrateOptions configures one-shot read-only migration from legacy lite.db + lite-instance.key (Spec 7.7.B).
// Strictly migrates ONLY:
//   1. User basics (username, status, quota_bytes, used_bytes, expires_at, remark)
//   2. Original 32-hex subscription token (decrypted with legacy key if encrypted, re-encrypted with new MasterKey)
//   3. Original sub_path (imported into cf_edge_config)
//   4. Optional CF KV `sub:<token>` sync
// ZERO legacy inbound IDs, ZERO HMAC/UUIDv5/SS-2022 derivation formulas are migrated!
type LegacyMigrateOptions struct {
	LegacyDBPath  string `json:"legacy_db_path"`
	LegacyKeyPath string `json:"legacy_key_path,omitempty"`
	SyncCFKV      bool   `json:"sync_cf_kv,omitempty"`
	DryRun        bool   `json:"dry_run,omitempty"`
}

// LegacyMigrateResult summarizes the outcome of migrate-legacy-subs.
type LegacyMigrateResult struct {
	DryRun             bool     `json:"dry_run"`
	UsersImported      int      `json:"users_imported"`
	UsersSkipped       int      `json:"users_skipped"`
	TokensImported     int      `json:"tokens_imported"`
	MigratedSubPath    string   `json:"migrated_sub_path,omitempty"`
	KVKeysSynced       int      `json:"kv_keys_synced"`
	Warnings           []string `json:"warnings,omitempty"`
}

// MigrateLegacySubs opens legacy lite.db in strict READ-ONLY mode, imports user basics,
// original 32-hex subscription tokens (re-encrypted with the new MasterKey), and legacy sub_path.
func (s *Service) MigrateLegacySubs(ctx context.Context, opts LegacyMigrateOptions) (*LegacyMigrateResult, error) {
	dbPath := strings.TrimSpace(opts.LegacyDBPath)
	if dbPath == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "legacy_db_path is required").WithField("legacy_db_path")
	}
	if _, err := os.Stat(dbPath); err != nil {
		return nil, apierr.BadRequest(apierr.CodeNotFound, fmt.Sprintf("legacy database not accessible: %v", err)).WithField("legacy_db_path")
	}

	var legacyKey []byte
	if keyPath := strings.TrimSpace(opts.LegacyKeyPath); keyPath != "" {
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeNotFound, fmt.Sprintf("legacy instance key not readable: %v", err)).WithField("legacy_key_path")
		}
		legacyKey = deriveLegacyAESKey(raw)
	}

	// Open legacy SQLite database strictly READ-ONLY so legacy data is never modified!
	roDSN := fmt.Sprintf("file:%s?mode=ro", dbPath)
	legacyDB, err := sql.Open("sqlite", roDSN)
	if err != nil {
		return nil, fmt.Errorf("open legacy db read-only: %w", err)
	}
	defer legacyDB.Close()
	if err := legacyDB.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("ping legacy db: %w", err)
	}

	res := &LegacyMigrateResult{DryRun: opts.DryRun}

	// 1. Read legacy sub_path from legacy settings table if present.
	legacySubPath := readLegacySubPath(ctx, legacyDB)
	if legacySubPath != "" {
		res.MigratedSubPath = legacySubPath
		if !opts.DryRun && s.cfSvc != nil {
			_, _ = s.cfSvc.UpdateEdgeConfig(ctx, cf.EdgeConfigInput{SubPath: &legacySubPath})
		}
	}

	// 2. Read legacy users + nodemgt_subscriptions (never touches legacy inbounds or derivation tables).
	type legacySubRow struct {
		username   string
		status     string
		quotaBytes int64
		usedBytes  int64
		expiresAt  string
		remark     string
		rawToken   string
	}
	records, err := readLegacyUsersAndTokens(ctx, legacyDB, legacyKey)
	if err != nil {
		return nil, err
	}

	nowStr := db.FormatUTC(s.now())
	var syncedUserIDs []string

	for _, rec := range records {
		tok := strings.ToLower(strings.TrimSpace(rec.rawToken))
		if !hex32Pattern.MatchString(tok) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped non-32-hex legacy token for user %q", rec.username))
			res.UsersSkipped++
			continue
		}
		if opts.DryRun {
			res.UsersImported++
			res.TokensImported++
			continue
		}

		// Skip if username or token already exists in new DB.
		sum := sha256.Sum256([]byte(tok))
		tokHash := hex.EncodeToString(sum[:])

		var exists int
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM user_subscriptions WHERE token_sha256 = ?`, tokHash).Scan(&exists)
		if exists > 0 {
			res.UsersSkipped++
			continue
		}

		userID, err := crypto.NewUUIDv4()
		if err != nil {
			return nil, err
		}
		subID, err := crypto.NewUUIDv4()
		if err != nil {
			return nil, err
		}
		status := rec.status
		if status != "active" && status != "disabled" && status != "expired" {
			status = "active"
		}
		var expSQL sql.NullString
		if strings.TrimSpace(rec.expiresAt) != "" {
			if t, perr := db.ParseUTC(strings.TrimSpace(rec.expiresAt)); perr == nil {
				expSQL = sql.NullString{String: db.FormatUTC(t), Valid: true}
			}
		}

		tokenEnc, err := s.keys.Encrypt(crypto.PurposeUserCreds, []byte(tok), []byte("user_subscriptions:token:"+subID))
		if err != nil {
			return nil, fmt.Errorf("re-encrypt legacy token: %w", err)
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}

		// Reuse existing user row if username already migrated, otherwise create new proxy_users row.
		var existingUID string
		uerr := tx.QueryRowContext(ctx, `SELECT id FROM proxy_users WHERE username = ?`, rec.username).Scan(&existingUID)
		if errors.Is(uerr, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO proxy_users(id, username, status, quota_bytes, used_bytes, expires_at, remark, created_at, updated_at)
				VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, userID, rec.username, status, maxInt64(rec.quotaBytes, 0), maxInt64(rec.usedBytes, 0),
				expSQL, rec.remark, nowStr, nowStr); err != nil {
				_ = tx.Rollback()
				res.Warnings = append(res.Warnings, fmt.Sprintf("insert user %q failed: %v", rec.username, err))
				res.UsersSkipped++
				continue
			}
			res.UsersImported++
		} else if uerr == nil {
			userID = existingUID
		} else {
			_ = tx.Rollback()
			return nil, uerr
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_subscriptions(id, user_id, token_sha256, token_enc, enabled, created_at, rotated_at)
			VALUES(?, ?, ?, ?, 1, ?, ?)
		`, subID, userID, tokHash, tokenEnc, nowStr, nowStr); err != nil {
			_ = tx.Rollback()
			return nil, err
		}

		if err := tx.Commit(); err != nil {
			return nil, err
		}
		res.TokensImported++
		syncedUserIDs = append(syncedUserIDs, userID)
	}

	if opts.SyncCFKV && !opts.DryRun {
		for _, uid := range syncedUserIDs {
			if pushed, serr := s.SyncUserToKV(ctx, uid, true); serr == nil && pushed {
				res.KVKeysSynced++
			}
		}
	}

	return res, nil
}

type legacyUserRecord struct {
	username   string
	status     string
	quotaBytes int64
	usedBytes  int64
	expiresAt  string
	remark     string
	rawToken   string
}

func readLegacySubPath(ctx context.Context, legacyDB *sql.DB) string {
	// Support common legacy setting table layouts (nodemgt_settings / settings / config).
	queries := []string{
		`SELECT sub_path FROM nodemgt_settings LIMIT 1`,
		`SELECT value FROM settings WHERE key = 'sub_path' LIMIT 1`,
		`SELECT value FROM system_settings WHERE key = 'sub_path' LIMIT 1`,
	}
	for _, q := range queries {
		var val sql.NullString
		if err := legacyDB.QueryRowContext(ctx, q).Scan(&val); err == nil && val.Valid && strings.TrimSpace(val.String) != "" {
			return strings.Trim(strings.TrimSpace(val.String), "/")
		}
	}
	return ""
}

func readLegacyUsersAndTokens(ctx context.Context, legacyDB *sql.DB, legacyKey []byte) ([]legacyUserRecord, error) {
	rows, err := legacyDB.QueryContext(ctx, `
		SELECT u.username, COALESCE(u.status, 'active'), COALESCE(u.quota_bytes, 0),
		       COALESCE(u.used_bytes, 0), COALESCE(u.expires_at, ''), COALESCE(u.remark, ''),
		       s.token
		FROM nodemgt_users u
		JOIN nodemgt_subscriptions s ON s.user_id = u.id
		WHERE COALESCE(s.enabled, 1) = 1
		ORDER BY u.id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("query legacy nodemgt_users/nodemgt_subscriptions: %w", err)
	}
	defer rows.Close()

	var out []legacyUserRecord
	for rows.Next() {
		var r legacyUserRecord
		var storedToken string
		if err := rows.Scan(&r.username, &r.status, &r.quotaBytes, &r.usedBytes, &r.expiresAt, &r.remark, &storedToken); err != nil {
			return nil, err
		}
		tok, err := decryptLegacyTokenIfNeeded(storedToken, legacyKey)
		if err != nil {
			return nil, fmt.Errorf("decrypt legacy token for user %q: %w", r.username, err)
		}
		r.rawToken = tok
		out = append(out, r)
	}
	return out, rows.Err()
}

func deriveLegacyAESKey(raw []byte) []byte {
	trimmed := strings.TrimSpace(string(raw))
	if dec, err := hex.DecodeString(trimmed); err == nil && len(dec) == 32 {
		return dec
	}
	if len(raw) == 32 {
		return raw
	}
	sum := sha256.Sum256([]byte(trimmed))
	return sum[:]
}

// decryptLegacyTokenIfNeeded handles either plaintext 32-hex tokens or AES-256-GCM encrypted tokens
// ("enc:<base64(nonce||ct)>" or "v1:<base64(nonce||ct)>") encrypted with lite-instance.key.
func decryptLegacyTokenIfNeeded(stored string, legacyKey []byte) (string, error) {
	s := strings.TrimSpace(stored)
	if hex32Pattern.MatchString(strings.ToLower(s)) {
		return strings.ToLower(s), nil
	}
	for _, prefix := range []string{"enc:", "v1:"} {
		if strings.HasPrefix(s, prefix) {
			if len(legacyKey) != 32 {
				return "", errors.New("legacy_key_path is required to decrypt encrypted legacy tokens")
			}
			payload, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, prefix))
			if err != nil {
				return "", err
			}
			block, err := aes.NewCipher(legacyKey)
			if err != nil {
				return "", err
			}
			gcm, err := cipher.NewGCM(block)
			if err != nil {
				return "", err
			}
			if len(payload) < gcm.NonceSize()+16 {
				return "", errors.New("truncated legacy ciphertext")
			}
			plain, err := gcm.Open(nil, payload[:gcm.NonceSize()], payload[gcm.NonceSize():], nil)
			if err != nil {
				return "", err
			}
			return strings.TrimSpace(string(plain)), nil
		}
	}
	return s, nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
