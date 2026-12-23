package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestClientIPRejectsSpoofedHeadersByDefaultAndParsesTrustedProxyRightmostHop(t *testing.T) {
	t.Cleanup(func() { _ = SetTrustedProxies(nil) })

	// Default (no trusted proxies): must ignore spoofed X-Forwarded-For and X-Real-IP.
	if err := SetTrustedProxies(nil); err != nil {
		t.Fatalf("reset trusted proxies: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	req.RemoteAddr = "198.51.100.42:54321"
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 2.2.2.2")
	req.Header.Set("X-Real-IP", "3.3.3.3")
	if got := ClientIP(req); got != "198.51.100.42" {
		t.Fatalf("expected RemoteAddr 198.51.100.42 when no trusted proxy is configured, got %q", got)
	}

	// Configure trusted proxies: 127.0.0.1 and 10.0.0.0/8.
	if err := SetTrustedProxies([]string{"127.0.0.1", "10.0.0.0/8"}); err != nil {
		t.Fatalf("set trusted proxies: %v", err)
	}

	// Direct untrusted client trying to spoof headers: still ignored!
	directReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	directReq.RemoteAddr = "198.51.100.99:44444"
	directReq.Header.Set("X-Forwarded-For", "8.8.8.8")
	if got := ClientIP(directReq); got != "198.51.100.99" {
		t.Fatalf("expected direct untrusted RemoteAddr 198.51.100.99, got %q", got)
	}

	// Request arriving from trusted proxy 127.0.0.1 with spoofed leftmost IP + real client + internal proxy hop:
	// must pick rightmost non-trusted IP (203.0.113.7), NOT spoofed 9.9.9.9!
	proxiedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	proxiedReq.RemoteAddr = "127.0.0.1:12345"
	proxiedReq.Header.Set("X-Forwarded-For", "9.9.9.9, 203.0.113.7, 10.20.30.40")
	if got := ClientIP(proxiedReq); got != "203.0.113.7" {
		t.Fatalf("expected rightmost untrusted hop 203.0.113.7, got %q", got)
	}

	// Request from trusted proxy with only X-Real-IP.
	xriReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	xriReq.RemoteAddr = "10.0.0.1:8080"
	xriReq.Header.Set("X-Real-IP", "203.0.113.88")
	if got := ClientIP(xriReq); got != "203.0.113.88" {
		t.Fatalf("expected X-Real-IP 203.0.113.88 from trusted proxy, got %q", got)
	}
}

func TestInitializeAdminConcurrentRaceAllowsOnlyOneAdmin(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	var mk [32]byte
	for i := range mk {
		mk[i] = byte(i + 7)
	}
	kr, err := crypto.NewKeyRing(mk[:])
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	svc := NewService(store.DB, kr, config.LoadFromEnv())

	const workers = 8
	var wg sync.WaitGroup
	var succeeded atomic.Int32
	var conflicts atomic.Int32
	start := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, initErr := svc.InitializeAdmin(ctx, "admin"+string(rune('a'+idx)), "StrongPass!2026#99")
			if initErr == nil {
				succeeded.Add(1)
				return
			}
			var ae *apierr.Error
			if errors.As(initErr, &ae) && ae.Code == apierr.CodeInstallAlreadyDone {
				conflicts.Add(1)
				return
			}
			t.Errorf("unexpected error from worker %d: %v", idx, initErr)
		}(i)
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || conflicts.Load() != workers-1 {
		t.Fatalf("expected exactly 1 success and %d conflicts, got succeeded=%d conflicts=%d", workers-1, succeeded.Load(), conflicts.Load())
	}

	var count int
	if err := store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM admins`).Scan(&count); err != nil {
		t.Fatalf("count admins: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 row in admins, got %d", count)
	}
}
