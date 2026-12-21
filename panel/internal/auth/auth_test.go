package auth

import (
	"bytes"
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func newTestAuthService(t *testing.T) (*Service, *db.Store, *time.Time) {
	t.Helper()
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x11}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	cfg := config.Config{
		RPID:           "localhost",
		RPDisplayName:  "Lite-Plus Next",
		RPOrigins:      []string{"http://localhost:5173"},
		SessionTTL:     24 * time.Hour,
		SessionIdleTTL: 2 * time.Hour,
		StepUpTTL:      10 * time.Minute,
	}
	svc := NewService(store.DB, kr, cfg)
	svc.nowFn = func() time.Time { return now }
	svc.limiter.nowFn = func() time.Time { return now }
	return svc, store, &now
}

func TestArgon2SingleConcurrencySemaphore(t *testing.T) {
	ctx := context.Background()
	if err := ValidatePasswordPolicy("weak"); err == nil {
		t.Fatalf("expected weak password rejection")
	}
	if err := ValidatePasswordPolicy("StrongPass2026"); err != nil {
		t.Fatalf("unexpected policy error: %v", err)
	}

	hash, err := HashPassword(ctx, "StrongPass2026")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	ok, err := VerifyPassword(ctx, "StrongPass2026", hash)
	if err != nil || !ok {
		t.Fatalf("verify password failed: ok=%v err=%v", ok, err)
	}

	// Hold the semaphore and verify concurrent HashPassword waits until released.
	globalArgonSem <- struct{}{}
	var completed int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = HashPassword(ctx, "StrongPass2026")
		atomic.StoreInt32(&completed, 1)
	}()
	time.Sleep(40 * time.Millisecond)
	if atomic.LoadInt32(&completed) != 0 {
		t.Fatalf("HashPassword bypassed single-concurrency semaphore")
	}
	<-globalArgonSem
	wg.Wait()
	if atomic.LoadInt32(&completed) != 1 {
		t.Fatalf("HashPassword did not complete after semaphore release")
	}
}

func TestLoginRateLimitTOTPReplayAndSessionDualExpiry(t *testing.T) {
	ctx := context.Background()
	svc, _, now := newTestAuthService(t)

	admin, err := svc.InitializeAdmin(ctx, "admin", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}

	// 5 failed login attempts for (IP, username) must lock the 6th attempt.
	for i := 0; i < 5; i++ {
		_, err := svc.LoginWithPassword(ctx, "admin", "WrongPass999", "203.0.113.10", "test-agent")
		if err == nil {
			t.Fatalf("expected error on bad password #%d", i+1)
		}
	}
	_, err = svc.LoginWithPassword(ctx, "admin", "StrongPass2026", "203.0.113.10", "test-agent")
	apiErr, ok := err.(*apierr.Error)
	if !ok || apiErr.Code != apierr.CodeAuthRateLimited {
		t.Fatalf("expected AUTH_RATE_LIMITED on 6th attempt, got %v", err)
	}

	// Advance past 3-minute window -> login succeeds.
	*now = now.Add(3*time.Minute + time.Second)
	res, err := svc.LoginWithPassword(ctx, "admin", "StrongPass2026", "203.0.113.10", "test-agent")
	if err != nil || res.SessionToken == "" || res.RequiresTOTP {
		t.Fatalf("expected direct session login, got res=%+v err=%v", res, err)
	}

	// Session touch extends idle expiry, but idle expiration without touch invalidates session.
	*now = now.Add(90 * time.Minute)
	touched, err := svc.TouchSession(ctx, res.Session.ID)
	if err != nil {
		t.Fatalf("touch session: %v", err)
	}
	if !touched.IdleExpiresAt.After(res.Session.IdleExpiresAt) {
		t.Fatalf("expected idle expiry to slide forward")
	}
	*now = now.Add(2*time.Hour + time.Second)
	if _, err := svc.ValidateSession(ctx, res.SessionToken); err == nil {
		t.Fatalf("expected idle-expired session to fail validation")
	}

	// Enable TOTP and verify 30s same-slot anti-replay protection.
	setup, err := svc.BeginTOTPSetup(ctx, admin.ID, admin.Username)
	if err != nil {
		t.Fatalf("begin totp: %v", err)
	}
	code1, err := totp.GenerateCodeCustom(setup.Secret, *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("gen totp code: %v", err)
	}
	if err := svc.ConfirmTOTPSetup(ctx, admin.ID, code1); err != nil {
		t.Fatalf("confirm totp: %v", err)
	}
	// Replaying the exact same code in the same 30s slot MUST fail with AUTH_TOTP_REPLAYED.
	err = svc.VerifyTOTP(ctx, admin.ID, code1)
	if apiErr, ok := err.(*apierr.Error); !ok || apiErr.Code != apierr.CodeAuthTOTPReplayed {
		t.Fatalf("expected AUTH_TOTP_REPLAYED on replay, got %v", err)
	}
	// Advance 30s to next slot -> succeeds.
	*now = now.Add(30 * time.Second)
	code2, _ := totp.GenerateCodeCustom(setup.Secret, *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err := svc.VerifyTOTP(ctx, admin.ID, code2); err != nil {
		t.Fatalf("expected next-slot TOTP to succeed, got %v", err)
	}
}

func TestScopedTokensAndLastLoginMethodLockout(t *testing.T) {
	ctx := context.Background()
	svc, store, _ := newTestAuthService(t)

	admin, err := svc.InitializeAdmin(ctx, "admin", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}

	// Cannot disable password when 0 passkeys exist.
	err = svc.SetPasswordEnabled(ctx, admin.ID, false)
	if apiErr, ok := err.(*apierr.Error); !ok || apiErr.Code != apierr.CodeAuthLastMethodLockout {
		t.Fatalf("expected AUTH_LAST_METHOD_LOCKOUT, got %v", err)
	}

	// Insert a dummy passkey, disable password, then try deleting the sole passkey -> must block.
	nowStr := db.FormatUTC(db.NowUTC())
	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO admin_passkeys(id, admin_id, name, credential_id, credential_json, created_at)
		VALUES('pk-1', ?, 'MacBook TouchID', 'cred-1', '{}', ?)
	`, admin.ID, nowStr)
	if err != nil {
		t.Fatalf("insert passkey: %v", err)
	}
	if err := svc.SetPasswordEnabled(ctx, admin.ID, false); err != nil {
		t.Fatalf("disable password with passkey present: %v", err)
	}
	err = svc.DeletePasskey(ctx, admin.ID, "pk-1")
	if apiErr, ok := err.(*apierr.Error); !ok || apiErr.Code != apierr.CodeAuthLastMethodLockout {
		t.Fatalf("expected AUTH_LAST_METHOD_LOCKOUT deleting sole passkey, got %v", err)
	}

	// Test Scoped AI tokens & ScopeAllows matrix.
	tokRead, err := svc.CreateAPIToken(ctx, admin.ID, "codex-reader", ScopeAIRead, nil)
	if err != nil {
		t.Fatalf("create ai:read token: %v", err)
	}
	validated, _, err := svc.ValidateAPIToken(ctx, tokRead.Token)
	if err != nil || validated.Scope != ScopeAIRead {
		t.Fatalf("validate ai:read token failed: %+v err=%v", validated, err)
	}
	if !ScopeAllows(ScopeAIRead, ScopeAIRead) || ScopeAllows(ScopeAIRead, ScopeAIOperate) || ScopeAllows(ScopeAIOperate, ScopeAIAdmin) {
		t.Fatalf("scope matrix broken")
	}
	if ScopeAllows(ScopeAIAdmin, ScopeSession) || ScopeAllows(ScopeSiteAPI, ScopeAIOperate) {
		t.Fatalf("privileged session/operate boundary leaked")
	}
	if err := svc.RevokeAPIToken(ctx, admin.ID, tokRead.Summary.ID); err != nil {
		t.Fatalf("revoke token: %v", err)
	}
	if _, _, err := svc.ValidateAPIToken(ctx, tokRead.Token); err == nil {
		t.Fatalf("revoked token must fail validation")
	}
}
