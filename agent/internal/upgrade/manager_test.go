package upgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func setupTestLayout(t *testing.T, initialContent []byte) *agentrt.Layout {
	t.Helper()
	layout := agentrt.NewLayout(t.TempDir())
	if err := layout.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if err := os.WriteFile(layout.AgentBinaryPath(), initialContent, 0o755); err != nil {
		t.Fatalf("write initial binary: %v", err)
	}
	return layout
}

func TestStageRejectsSHA256MismatchAndPreflightError(t *testing.T) {
	oldBytes := []byte("old-binary-v3.0.0")
	newBytes := []byte("new-binary-v3.2.0")
	layout := setupTestLayout(t, oldBytes)

	var seenAuth string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenAuth = r.Header.Get("Authorization")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(newBytes)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		AgentToken:       "secret-agent-token",
		PanelEndpointURL: "https://panel.example.com:27902",
		HTTPClient:       client,
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		VerifyBinaryFn: func(ctx context.Context, binPath, expectedVersion string) error {
			return nil
		},
	})
	if !mgr.CanSelfUpgrade() {
		t.Fatal("expected CanSelfUpgrade to be true when binary is inside BinDir")
	}

	// 1. Bad SHA256 must fail and leave live binary untouched.
	ack, err := mgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.2.0",
		DownloadURL:   "https://panel.example.com:27902/api/agent/releases/v3.2.0/lite-agent-linux-amd64",
		SHA256:        sha256Hex([]byte("wrong-payload")),
	})
	if err == nil || ack.OK {
		t.Fatalf("expected SHA256 mismatch error, got ack=%+v err=%v", ack, err)
	}
	if seenAuth != "Bearer secret-agent-token" {
		t.Fatalf("expected Panel download to attach Bearer token, got %q", seenAuth)
	}
	gotLive, _ := os.ReadFile(layout.AgentBinaryPath())
	if !bytes.Equal(gotLive, oldBytes) {
		t.Fatalf("live binary was modified on failed stage")
	}

	// 2. Failing --version pre-flight must fail and leave live binary untouched.
	mgrBadPre := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		HTTPClient:       client,
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		VerifyBinaryFn: func(ctx context.Context, binPath, expectedVersion string) error {
			return errors.New("exec format error")
		},
	})
	ack, err = mgrBadPre.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.2.0",
		DownloadURL:   "https://github.com/example/lite-agent-linux-amd64",
		SHA256:        sha256Hex(newBytes),
	})
	if err == nil || ack.OK {
		t.Fatalf("expected preflight failure, got ack=%+v err=%v", ack, err)
	}
	if _, statErr := os.Stat(layout.AgentNewBinaryPath()); !os.IsNotExist(statErr) {
		t.Fatalf("expected staged binary not to be committed after preflight failure")
	}
}

func TestStageAndApplyImmediateBacksUpAndReplacesAtomically(t *testing.T) {
	oldBytes := []byte("old-binary-v3.0.0")
	newBytes := []byte("new-binary-v3.2.0")
	layout := setupTestLayout(t, oldBytes)

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(newBytes)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	exitCh := make(chan int, 1)
	mgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		HTTPClient:       client,
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		VerifyBinaryFn: func(ctx context.Context, binPath, expectedVersion string) error {
			return nil
		},
		ExitFn: func(code int) {
			exitCh <- code
		},
	})

	ack, err := mgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.2.0",
		DownloadURL:   "https://example.invalid/lite-agent",
		SHA256:        sha256Hex(newBytes),
	})
	if err != nil || !ack.OK || ack.State != StateStaged {
		t.Fatalf("Stage failed: ack=%+v err=%v", ack, err)
	}

	applyAck, err := mgr.Apply(context.Background(), wsproto.AgentUpgradeApplyPayload{
		TargetVersion: "3.2.0",
		Mode:          "immediate",
	})
	if err != nil || !applyAck.OK {
		t.Fatalf("Apply failed: ack=%+v err=%v", applyAck, err)
	}

	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("expected clean exit code 0, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for immediate apply exit")
	}

	gotLive, err := os.ReadFile(layout.AgentBinaryPath())
	if err != nil || !bytes.Equal(gotLive, newBytes) {
		t.Fatalf("expected live binary to contain new bytes, err=%v got=%q", err, string(gotLive))
	}
	gotBak, err := os.ReadFile(layout.AgentBackupBinaryPath())
	if err != nil || !bytes.Equal(gotBak, oldBytes) {
		t.Fatalf("expected backup binary to contain old bytes, err=%v got=%q", err, string(gotBak))
	}
	sf, err := ReadStateFile(layout.UpgradeStatePath())
	if err != nil || sf == nil || sf.Status != StateVerifying || sf.ToVersion != "3.2.0" {
		t.Fatalf("expected verifying state file, got %+v err=%v", sf, err)
	}
}

func TestApplyIdleWaitsUntilZeroConnsAndIdleDuration(t *testing.T) {
	oldBytes := []byte("old-binary-v3.0.0")
	newBytes := []byte("new-binary-v3.2.0")
	layout := setupTestLayout(t, oldBytes)

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(newBytes)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	var activeConns atomic.Int32
	var idleSec atomic.Int32
	activeConns.Store(2)
	idleSec.Store(0)

	exitCh := make(chan int, 1)
	mgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		HTTPClient:       client,
		WatchInterval:    20 * time.Millisecond,
		ActiveConnsFn:    func() int { return int(activeConns.Load()) },
		IdleSecondsFn:    func() int { return int(idleSec.Load()) },
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		VerifyBinaryFn:   func(ctx context.Context, binPath, expectedVersion string) error { return nil },
		ExitFn:           func(code int) { exitCh <- code },
	})

	if _, err := mgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.2.0",
		DownloadURL:   "https://example.invalid/lite-agent",
		SHA256:        sha256Hex(newBytes),
	}); err != nil {
		t.Fatalf("Stage: %v", err)
	}

	ack, err := mgr.Apply(context.Background(), wsproto.AgentUpgradeApplyPayload{
		TargetVersion: "3.2.0",
		Mode:          "idle",
		IdleSeconds:   60,
	})
	if err != nil || !ack.OK || ack.State != StateWaitingIdle {
		t.Fatalf("Apply idle: ack=%+v err=%v", ack, err)
	}

	// While activeConns > 0, must NOT trigger switch.
	select {
	case code := <-exitCh:
		t.Fatalf("must not switch while activeConns=2, exited with %d", code)
	case <-time.After(80 * time.Millisecond):
	}

	// Even when activeConns == 0, if idleSec < 60, must still wait.
	activeConns.Store(0)
	idleSec.Store(20)
	select {
	case code := <-exitCh:
		t.Fatalf("must not switch while idleSec=20 < 60, exited with %d", code)
	case <-time.After(80 * time.Millisecond):
	}

	// Once idleSec >= 60 and activeConns == 0, switch triggers immediately.
	idleSec.Store(65)
	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for idle-triggered switch")
	}
}

func TestLayer2BootWatchdogRollsBackAndReportsOnNextConnect(t *testing.T) {
	oldBytes := []byte("known-good-v3.0.0")
	badNewBytes := []byte("broken-v3.2.0")
	layout := setupTestLayout(t, badNewBytes)
	if err := os.WriteFile(layout.AgentBackupBinaryPath(), oldBytes, 0o755); err != nil {
		t.Fatalf("write backup: %v", err)
	}
	if err := WriteStateFile(layout.UpgradeStatePath(), StateFile{
		Status:      StateVerifying,
		FromVersion: "3.0.0",
		ToVersion:   "3.2.0",
		Attempts:    1,
		MaxAttempts: 2,
	}); err != nil {
		t.Fatalf("WriteStateFile: %v", err)
	}

	exitCh := make(chan int, 1)
	mgrNew := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.2.0",
		VerifyTimeout:    60 * time.Millisecond,
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		ExitFn:           func(code int) { exitCh <- code },
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgrNew.StartBootVerifier(ctx)

	select {
	case code := <-exitCh:
		if code != 1 {
			t.Fatalf("expected rollback exit code 1, got %d", code)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for Layer-2 watchdog rollback")
	}

	// Verify live binary was restored to oldBytes!
	gotLive, _ := os.ReadFile(layout.AgentBinaryPath())
	if !bytes.Equal(gotLive, oldBytes) {
		t.Fatalf("expected live binary restored to old version, got %q", string(gotLive))
	}

	// Simulate next boot of the restored old version connecting back to Panel.
	var mu sync.Mutex
	var events []ResultEvent
	mgrOld := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		OnResult: func(ev ResultEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	mgrOld.NotifyPanelConnected()

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 || events[0].Outcome != "rolled_back" || events[0].ToVersion != "3.2.0" {
		t.Fatalf("expected 1 rolled_back ResultEvent, got %+v", events)
	}
	if _, err := os.Stat(layout.UpgradeStatePath()); !os.IsNotExist(err) {
		t.Fatalf("expected upgrade state file removed after reporting rollback")
	}
}

func TestNotifyPanelConnectedConfirmsUpgradeAndCancelsWatchdog(t *testing.T) {
	layout := setupTestLayout(t, []byte("good-v3.2.0"))
	if err := WriteStateFile(layout.UpgradeStatePath(), StateFile{
		Status:      StateVerifying,
		FromVersion: "3.0.0",
		ToVersion:   "3.2.0",
	}); err != nil {
		t.Fatalf("WriteStateFile: %v", err)
	}

	var exited atomic.Bool
	var gotEv ResultEvent
	mgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.2.0",
		VerifyTimeout:    120 * time.Millisecond,
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		ExitFn:           func(code int) { exited.Store(true) },
		OnResult:         func(ev ResultEvent) { gotEv = ev },
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr.StartBootVerifier(ctx)
	mgr.NotifyPanelConnected()

	time.Sleep(180 * time.Millisecond)
	if exited.Load() {
		t.Fatal("watchdog should have been cancelled after NotifyPanelConnected")
	}
	if gotEv.Outcome != "succeeded" || gotEv.FromVersion != "3.0.0" || gotEv.ToVersion != "3.2.0" {
		t.Fatalf("expected succeeded event, got %+v", gotEv)
	}
	if st := mgr.Status(); st.State != StateIdle {
		t.Fatalf("expected state idle after confirmation, got %q", st.State)
	}
}

func TestCanSelfUpgradeFalseOutsideBinDirAndCancelCleansUp(t *testing.T) {
	layout := setupTestLayout(t, []byte("v3.0.0"))
	legacyMgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		ExecutablePathFn: func() (string, error) { return filepath.Join("/usr/local/bin", "lite-agent"), nil },
	})
	if legacyMgr.CanSelfUpgrade() {
		t.Fatal("expected CanSelfUpgrade=false when running from /usr/local/bin")
	}

	// Verify Cancel clears staged binary and disarms watcher.
	if err := os.WriteFile(layout.AgentNewBinaryPath(), []byte("staged"), 0o755); err != nil {
		t.Fatalf("write staged: %v", err)
	}
	mgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
	})
	ack := mgr.Cancel("admin_cancelled")
	if !ack.OK || ack.State != StateIdle {
		t.Fatalf("unexpected Cancel ack: %+v", ack)
	}
	if _, err := os.Stat(layout.AgentNewBinaryPath()); !os.IsNotExist(err) {
		t.Fatalf("expected staged binary removed on Cancel")
	}
}

func TestIsWithinMaintenanceWindow(t *testing.T) {
	// Daytime window 03:00 -> 05:00 Asia/Shanghai
	loc := time.FixedZone("CST", 8*3600)
	tInside := time.Date(2026, 5, 1, 3, 30, 0, 0, loc)
	tOutside := time.Date(2026, 5, 1, 14, 0, 0, 0, loc)
	if !IsWithinMaintenanceWindow(tInside, "03:00", "05:00", "Asia/Shanghai") {
		t.Fatal("expected 03:30 inside 03:00..05:00")
	}
	if IsWithinMaintenanceWindow(tOutside, "03:00", "05:00", "Asia/Shanghai") {
		t.Fatal("expected 14:00 outside 03:00..05:00")
	}

	// Overnight window 23:00 -> 05:00 Asia/Shanghai
	tLate := time.Date(2026, 5, 1, 23, 45, 0, 0, loc)
	tEarly := time.Date(2026, 5, 2, 1, 15, 0, 0, loc)
	tNoon := time.Date(2026, 5, 2, 12, 0, 0, 0, loc)
	if !IsWithinMaintenanceWindow(tLate, "23:00", "05:00", "Asia/Shanghai") {
		t.Fatal("expected 23:45 inside 23:00..05:00")
	}
	if !IsWithinMaintenanceWindow(tEarly, "23:00", "05:00", "Asia/Shanghai") {
		t.Fatal("expected 01:15 inside 23:00..05:00")
	}
	if IsWithinMaintenanceWindow(tNoon, "23:00", "05:00", "Asia/Shanghai") {
		t.Fatal("expected 12:00 outside 23:00..05:00")
	}
}
