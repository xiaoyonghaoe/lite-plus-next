package auth

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const (
	SessionCookieName    = "lite_session"
	totpChallengeTTL     = 3 * time.Minute
)

// AdminInfo summarizes the authenticated administrator account.
type AdminInfo struct {
	ID              string `json:"id"`
	Username        string `json:"username"`
	PasswordEnabled bool   `json:"password_enabled"`
	TOTPEnabled     bool   `json:"totp_enabled"`
	PasskeyCount    int    `json:"passkey_count"`
}

// SessionInfo represents an active authenticated admin session.
type SessionInfo struct {
	ID               string     `json:"id"`
	AdminID          string     `json:"admin_id"`
	Username         string     `json:"username"`
	CreatedAt        time.Time  `json:"created_at"`
	LastSeenAt       time.Time  `json:"last_seen_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	IdleExpiresAt    time.Time  `json:"idle_expires_at"`
	StepUpVerifiedAt *time.Time `json:"step_up_verified_at,omitempty"`
}

// LoginResult is returned by LoginWithPassword.
type LoginResult struct {
	RequiresTOTP   bool         `json:"requires_totp"`
	ChallengeToken string       `json:"challenge_token,omitempty"`
	SessionToken   string       `json:"-"`
	Session        *SessionInfo `json:"session,omitempty"`
	Admin          *AdminInfo   `json:"admin,omitempty"`
}

type pendingTOTPChallenge struct {
	AdminID   string
	Username  string
	IP        string
	UserAgent string
	ExpiresAt time.Time
}

// LoginEvent describes a completed admin login or 3m-5-fail brute-force lockout for security notifications.
type LoginEvent struct {
	Success  bool
	Locked   bool
	Username string
	Method   string // "password" | "password+totp" | "passkey"
	IP       string
	Reason   string
}

// LoginEventHook is invoked asynchronously/synchronously when an admin logs in or triggers lockout.
type LoginEventHook func(ctx context.Context, ev LoginEvent)

// Service implements full authentication, sessions, TOTP, Passkeys, and scoped API tokens.
type Service struct {
	db      *sql.DB
	keys    *crypto.KeyRing
	cfg     config.Config
	limiter *RateLimiter
	nowFn   func() time.Time

	mu                 sync.Mutex
	onLoginEvent       LoginEventHook
	onActivity         func()
	totpChallenges     map[string]pendingTOTPChallenge
	webauthnChallenges map[string]pendingWebAuthn
}

// SetOnActivity registers a lightweight callback invoked on authenticated admin/API HTTP requests.
func (s *Service) SetOnActivity(fn func()) {
	s.mu.Lock()
	s.onActivity = fn
	s.mu.Unlock()
}

func (s *Service) notifyActivity() {
	s.mu.Lock()
	fn := s.onActivity
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// SetLoginEventHook registers a callback invoked on admin login success or 3m-5-fail lockout.
func (s *Service) SetLoginEventHook(fn LoginEventHook) {
	s.mu.Lock()
	s.onLoginEvent = fn
	s.mu.Unlock()
}

// EmitLoginEvent notifies the registered login hook (if any).
func (s *Service) EmitLoginEvent(ctx context.Context, ev LoginEvent) {
	s.mu.Lock()
	fn := s.onLoginEvent
	s.mu.Unlock()
	if fn != nil {
		fn(ctx, ev)
	}
}

// NewService creates an auth.Service backed by SQLite and KeyRing.
func NewService(sqlDB *sql.DB, keys *crypto.KeyRing, cfg config.Config) *Service {
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 24 * time.Hour
	}
	if cfg.SessionIdleTTL <= 0 {
		cfg.SessionIdleTTL = 4 * time.Hour
	}
	if cfg.StepUpTTL <= 0 {
		cfg.StepUpTTL = 10 * time.Minute
	}
	return &Service{
		db:                 sqlDB,
		keys:               keys,
		cfg:                cfg,
		limiter:            NewRateLimiter(),
		nowFn:              func() time.Time { return time.Now().UTC() },
		totpChallenges:     make(map[string]pendingTOTPChallenge),
		webauthnChallenges: make(map[string]pendingWebAuthn),
	}
}

func (s *Service) now() time.Time {
	return s.nowFn().UTC()
}

// IsInstalled reports whether at least one admin account exists.
func (s *Service) IsInstalled(ctx context.Context) (bool, error) {
	var cnt int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM admins`).Scan(&cnt); err != nil {
		return false, fmt.Errorf("count admins: %w", err)
	}
	return cnt > 0, nil
}

// InitializeAdmin atomically creates the sole initial administrator during /install setup.
// Uses a database transaction with WHERE NOT EXISTS plus a DB single-row trigger so concurrent
// initialization requests can never register more than one administrator account.
func (s *Service) InitializeAdmin(ctx context.Context, username, password string) (*AdminInfo, error) {
	installed, err := s.IsInstalled(ctx)
	if err != nil {
		return nil, err
	}
	if installed {
		return nil, apierr.Conflict(apierr.CodeInstallAlreadyDone, "panel is already initialized")
	}
	if len(username) < 3 || len(username) > 64 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "username must be 3..64 characters").WithField("username")
	}
	if err := ValidatePasswordPolicy(password); err != nil {
		return nil, err
	}

	hash, err := HashPassword(ctx, password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}
	adminID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin init admin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO admins(id, username, password_hash, password_enabled, totp_enabled, created_at, updated_at)
		SELECT ?, ?, ?, 1, 0, ?, ?
		WHERE NOT EXISTS (SELECT 1 FROM admins)
	`, adminID, username, hash, nowStr, nowStr)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "only one admin account") {
			return nil, apierr.Conflict(apierr.CodeInstallAlreadyDone, "panel is already initialized")
		}
		return nil, fmt.Errorf("insert initial admin: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("check initial admin insert rows: %w", err)
	}
	if affected == 0 {
		return nil, apierr.Conflict(apierr.CodeInstallAlreadyDone, "panel is already initialized")
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit initial admin tx: %w", err)
	}
	return s.GetAdminByID(ctx, adminID)
}

// GetAdminByID loads public admin metadata including Passkey count.
func (s *Service) GetAdminByID(ctx context.Context, adminID string) (*AdminInfo, error) {
	var info AdminInfo
	var passEn, totpEn int
	err := s.db.QueryRowContext(ctx, `
		SELECT a.id, a.username, a.password_enabled, a.totp_enabled,
		       (SELECT COUNT(1) FROM admin_passkeys p WHERE p.admin_id = a.id)
		FROM admins a
		WHERE a.id = ?
	`, adminID).Scan(&info.ID, &info.Username, &passEn, &totpEn, &info.PasskeyCount)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, apierr.NotFound(apierr.CodeNotFound, "admin not found")
		}
		return nil, fmt.Errorf("get admin: %w", err)
	}
	info.PasswordEnabled = passEn == 1
	info.TOTPEnabled = totpEn == 1
	return &info, nil
}

// LoginWithPassword verifies credentials with rate limiting and Argon2id.
// If TOTP 2FA is enabled, it returns RequiresTOTP=true with a temporary ChallengeToken;
// otherwise it creates and returns an active session immediately.
func (s *Service) LoginWithPassword(ctx context.Context, username, password, ip, userAgent string) (*LoginResult, error) {
	if allowed, retryAfter := s.limiter.CheckLoginAllowed(ip, username); !allowed {
		return nil, apierr.TooManyRequests(apierr.CodeAuthRateLimited,
			fmt.Sprintf("too many failed login attempts, locked for %ds", int(retryAfter.Seconds()))).
			WithSuggestion("wait 3 minutes before retrying")
	}

	var adminID, hash string
	var passEn, totpEn int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, password_hash, password_enabled, totp_enabled
		FROM admins WHERE username = ?
	`, username).Scan(&adminID, &hash, &passEn, &totpEn)
	if err != nil {
		if s.limiter.RecordLoginFailure(ip, username) {
			s.EmitLoginEvent(ctx, LoginEvent{
				Success:  false,
				Locked:   true,
				Username: username,
				Method:   "password",
				IP:       ip,
				Reason:   "3 分钟内连续 5 次登录失败，已触发防爆破锁定",
			})
		}
		if err == sql.ErrNoRows {
			return nil, apierr.Unauthorized(apierr.CodeAuthInvalidCredentials, "invalid username or password")
		}
		return nil, fmt.Errorf("query admin by username: %w", err)
	}
	if passEn == 0 {
		if s.limiter.RecordLoginFailure(ip, username) {
			s.EmitLoginEvent(ctx, LoginEvent{
				Success:  false,
				Locked:   true,
				Username: username,
				Method:   "password",
				IP:       ip,
				Reason:   "3 分钟内连续 5 次登录失败，已触发防爆破锁定",
			})
		}
		return nil, apierr.Unauthorized(apierr.CodeAuthInvalidCredentials, "password login is disabled for this account").
			WithSuggestion("sign in with your registered Passkey")
	}

	ok, err := VerifyPassword(ctx, password, hash)
	if err != nil {
		return nil, fmt.Errorf("verify password: %w", err)
	}
	if !ok {
		if s.limiter.RecordLoginFailure(ip, username) {
			s.EmitLoginEvent(ctx, LoginEvent{
				Success:  false,
				Locked:   true,
				Username: username,
				Method:   "password",
				IP:       ip,
				Reason:   "3 分钟内连续 5 次密码错误，已触发防爆破锁定",
			})
		}
		return nil, apierr.Unauthorized(apierr.CodeAuthInvalidCredentials, "invalid username or password")
	}

	if totpEn == 1 {
		chTok, err := crypto.RandomHex(24)
		if err != nil {
			return nil, err
		}
		s.storeTOTPChallenge(chTok, pendingTOTPChallenge{
			AdminID:   adminID,
			Username:  username,
			IP:        ip,
			UserAgent: userAgent,
			ExpiresAt: s.now().Add(totpChallengeTTL),
		})
		return &LoginResult{
			RequiresTOTP:   true,
			ChallengeToken: chTok,
		}, nil
	}

	s.limiter.ResetLoginFailures(ip, username)
	rawTok, sess, err := s.CreateSession(ctx, adminID, ip, userAgent, false)
	if err != nil {
		return nil, err
	}
	admin, err := s.GetAdminByID(ctx, adminID)
	if err != nil {
		return nil, err
	}
	s.EmitLoginEvent(ctx, LoginEvent{
		Success:  true,
		Username: admin.Username,
		Method:   "password",
		IP:       ip,
	})
	return &LoginResult{
		RequiresTOTP: false,
		SessionToken: rawTok,
		Session:      sess,
		Admin:        admin,
	}, nil
}

// CompleteTOTPLogin verifies the 6-digit TOTP code for a pending login challenge and issues a session
// (with step-up marked freshly verified because TOTP was just proven).
func (s *Service) CompleteTOTPLogin(ctx context.Context, challengeToken, code, ip string) (*LoginResult, error) {
	ch, ok := s.peekTOTPChallenge(challengeToken)
	if !ok {
		return nil, apierr.Unauthorized(apierr.CodeAuthTOTPInvalid, "login TOTP challenge expired or invalid").
			WithSuggestion("restart login with username and password")
	}

	if allowed, retryAfter := s.limiter.CheckLoginAllowed(ip, ch.Username); !allowed {
		return nil, apierr.TooManyRequests(apierr.CodeAuthRateLimited,
			fmt.Sprintf("too many failed login attempts, locked for %ds", int(retryAfter.Seconds())))
	}

	if err := s.VerifyTOTP(ctx, ch.AdminID, code); err != nil {
		if s.limiter.RecordLoginFailure(ip, ch.Username) {
			s.EmitLoginEvent(ctx, LoginEvent{
				Success:  false,
				Locked:   true,
				Username: ch.Username,
				Method:   "password+totp",
				IP:       ip,
				Reason:   "3 分钟内连续 5 次 2FA 验证失败，已触发防爆破锁定",
			})
		}
		return nil, err
	}

	s.deleteTOTPChallenge(challengeToken)
	s.limiter.ResetLoginFailures(ip, ch.Username)

	rawTok, sess, err := s.CreateSession(ctx, ch.AdminID, ch.IP, ch.UserAgent, true)
	if err != nil {
		return nil, err
	}
	admin, err := s.GetAdminByID(ctx, ch.AdminID)
	if err != nil {
		return nil, err
	}
	s.EmitLoginEvent(ctx, LoginEvent{
		Success:  true,
		Username: admin.Username,
		Method:   "password+totp",
		IP:       ip,
	})
	return &LoginResult{
		RequiresTOTP: false,
		SessionToken: rawTok,
		Session:      sess,
		Admin:        admin,
	}, nil
}

// CreateSession inserts a new HMAC-hashed admin session into SQLite and returns the raw cookie token.
func (s *Service) CreateSession(ctx context.Context, adminID, ip, userAgent string, stepUpVerified bool) (string, *SessionInfo, error) {
	rawToken, err := crypto.RandomHex(32)
	if err != nil {
		return "", nil, err
	}
	tokenHash, err := s.keys.HMACToken(crypto.PurposeSessionHMAC, rawToken)
	if err != nil {
		return "", nil, err
	}
	sessionID, err := crypto.NewUUIDv4()
	if err != nil {
		return "", nil, err
	}

	now := s.now()
	absExp := now.Add(s.cfg.SessionTTL)
	idleExp := now.Add(s.cfg.SessionIdleTTL)
	if idleExp.After(absExp) {
		idleExp = absExp
	}

	var stepUpStr sql.NullString
	var stepUpPtr *time.Time
	if stepUpVerified {
		t := now
		stepUpPtr = &t
		stepUpStr = sql.NullString{String: db.FormatUTC(now), Valid: true}
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO admin_sessions(
			id, admin_id, token_hash, ip, user_agent,
			created_at, last_seen_at, expires_at, idle_expires_at, step_up_verified_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, sessionID, adminID, tokenHash, ip, userAgent,
		db.FormatUTC(now), db.FormatUTC(now), db.FormatUTC(absExp), db.FormatUTC(idleExp), stepUpStr); err != nil {
		return "", nil, fmt.Errorf("insert admin session: %w", err)
	}

	admin, err := s.GetAdminByID(ctx, adminID)
	if err != nil {
		return "", nil, err
	}
	return rawToken, &SessionInfo{
		ID:               sessionID,
		AdminID:          adminID,
		Username:         admin.Username,
		CreatedAt:        now,
		LastSeenAt:       now,
		ExpiresAt:        absExp,
		IdleExpiresAt:    idleExp,
		StepUpVerifiedAt: stepUpPtr,
	}, nil
}

// ValidateSession verifies rawToken via HMAC lookup and enforces both absolute and idle expiry.
func (s *Service) ValidateSession(ctx context.Context, rawToken string) (*SessionInfo, error) {
	if rawToken == "" {
		return nil, apierr.Unauthorized(apierr.CodeAuthRequired, "authentication required")
	}
	tokenHash, err := s.keys.HMACToken(crypto.PurposeSessionHMAC, rawToken)
	if err != nil {
		return nil, err
	}

	var sessID, adminID, username, createdStr, lastSeenStr, expStr, idleExpStr string
	var stepUpStr sql.NullString
	err = s.db.QueryRowContext(ctx, `
		SELECT s.id, s.admin_id, a.username, s.created_at, s.last_seen_at,
		       s.expires_at, s.idle_expires_at, s.step_up_verified_at
		FROM admin_sessions s
		JOIN admins a ON a.id = s.admin_id
		WHERE s.token_hash = ?
	`, tokenHash).Scan(&sessID, &adminID, &username, &createdStr, &lastSeenStr, &expStr, &idleExpStr, &stepUpStr)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, apierr.Unauthorized(apierr.CodeAuthRequired, "session not found or expired")
		}
		return nil, fmt.Errorf("query session: %w", err)
	}

	createdAt, _ := db.ParseUTC(createdStr)
	lastSeenAt, _ := db.ParseUTC(lastSeenStr)
	expiresAt, err := db.ParseUTC(expStr)
	if err != nil {
		return nil, err
	}
	idleExpiresAt, err := db.ParseUTC(idleExpStr)
	if err != nil {
		return nil, err
	}

	now := s.now()
	if !expiresAt.After(now) || !idleExpiresAt.After(now) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id = ?`, sessID)
		return nil, apierr.Unauthorized(apierr.CodeAuthRequired, "session expired")
	}

	var stepUpPtr *time.Time
	if stepUpStr.Valid && stepUpStr.String != "" {
		if t, err := db.ParseUTC(stepUpStr.String); err == nil {
			stepUpPtr = &t
		}
	}

	return &SessionInfo{
		ID:               sessID,
		AdminID:          adminID,
		Username:         username,
		CreatedAt:        createdAt,
		LastSeenAt:       lastSeenAt,
		ExpiresAt:        expiresAt,
		IdleExpiresAt:    idleExpiresAt,
		StepUpVerifiedAt: stepUpPtr,
	}, nil
}

// TouchSession performs sliding idle-expiry renewal bounded by the session's absolute expires_at.
func (s *Service) TouchSession(ctx context.Context, sessionID string) (*SessionInfo, error) {
	var adminID, username, createdStr, expStr string
	var stepUpStr sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT s.admin_id, a.username, s.created_at, s.expires_at, s.step_up_verified_at
		FROM admin_sessions s
		JOIN admins a ON a.id = s.admin_id
		WHERE s.id = ?
	`, sessionID).Scan(&adminID, &username, &createdStr, &expStr, &stepUpStr)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, apierr.Unauthorized(apierr.CodeAuthRequired, "session not found")
		}
		return nil, err
	}
	createdAt, _ := db.ParseUTC(createdStr)
	expiresAt, err := db.ParseUTC(expStr)
	if err != nil {
		return nil, err
	}

	now := s.now()
	if !expiresAt.After(now) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id = ?`, sessionID)
		return nil, apierr.Unauthorized(apierr.CodeAuthRequired, "session expired")
	}

	newIdle := now.Add(s.cfg.SessionIdleTTL)
	if newIdle.After(expiresAt) {
		newIdle = expiresAt
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE admin_sessions
		SET last_seen_at = ?, idle_expires_at = ?
		WHERE id = ?
	`, db.FormatUTC(now), db.FormatUTC(newIdle), sessionID); err != nil {
		return nil, fmt.Errorf("touch session: %w", err)
	}

	var stepUpPtr *time.Time
	if stepUpStr.Valid && stepUpStr.String != "" {
		if t, err := db.ParseUTC(stepUpStr.String); err == nil {
			stepUpPtr = &t
		}
	}

	return &SessionInfo{
		ID:               sessionID,
		AdminID:          adminID,
		Username:         username,
		CreatedAt:        createdAt,
		LastSeenAt:       now,
		ExpiresAt:        expiresAt,
		IdleExpiresAt:    newIdle,
		StepUpVerifiedAt: stepUpPtr,
	}, nil
}

// MarkStepUpVerified updates step_up_verified_at for sessionID after TOTP/Passkey step-up confirmation.
func (s *Service) MarkStepUpVerified(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE admin_sessions SET step_up_verified_at = ? WHERE id = ?
	`, db.FormatUTC(s.now()), sessionID)
	return err
}

// DestroySession deletes an admin session by ID.
func (s *Service) DestroySession(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id = ?`, sessionID)
	return err
}

// SetSessionCookie writes the HttpOnly SameSite=Lax session cookie.
func (s *Service) SetSessionCookie(w http.ResponseWriter, rawToken string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    rawToken,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearSessionCookie expires the session cookie on the client.
func (s *Service) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) storeTOTPChallenge(token string, ch pendingTOTPChallenge) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, v := range s.totpChallenges {
		if !v.ExpiresAt.After(now) {
			delete(s.totpChallenges, k)
		}
	}
	s.totpChallenges[token] = ch
}

func (s *Service) peekTOTPChallenge(token string) (pendingTOTPChallenge, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.totpChallenges[token]
	if !ok {
		return pendingTOTPChallenge{}, false
	}
	if !ch.ExpiresAt.After(s.now()) {
		delete(s.totpChallenges, token)
		return pendingTOTPChallenge{}, false
	}
	return ch, true
}

func (s *Service) deleteTOTPChallenge(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.totpChallenges, token)
}
