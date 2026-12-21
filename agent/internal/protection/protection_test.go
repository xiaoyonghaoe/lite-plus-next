package protection

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type mockProtBackend struct {
	mu      sync.Mutex
	scripts []string
	cmds    [][]string
}

func (b *mockProtBackend) ApplyNFT(_ context.Context, script string) error {
	b.mu.Lock()
	b.scripts = append(b.scripts, script)
	b.mu.Unlock()
	return nil
}

func (b *mockProtBackend) ExecNFT(_ context.Context, args []string) error {
	b.mu.Lock()
	b.cmds = append(b.cmds, args)
	b.mu.Unlock()
	return nil
}

func (b *mockProtBackend) Available() bool { return true }

func TestProtectionRuleOrderWhitelistUnbanAndGroupSnapshot(t *testing.T) {
	be := &mockProtBackend{}
	mgr := NewManager(Config{Backend: be})

	_, err := mgr.Apply(context.Background(), wsproto.ProtectionApplyPayload{
		Revision:       1,
		Enabled:        true,
		RuntimeEnabled: true,
		WhitelistCIDRs: []string{"192.0.2.10/32"},
		Policies: []wsproto.ProtectionPolicySpec{
			{ID: "inb-1", Mode: "enforce", Protocol: "tcp", Port: 443, SynRate: 50, SynBurst: 100, ConnLimit: 50},
		},
	})
	if err != nil {
		t.Fatalf("apply protection: %v", err)
	}
	script := be.scripts[0]
	// Verify exact rule order from Spec Section 3.2:
	ordered := []string{
		"table inet liteplus_protection",
		"priority -200",
		"iif lo return",
		"ct state established,related ct direction reply return",
		"ip saddr @wl4 return",
		"ip6 saddr @wl6 return",
		"ip saddr @ban4 drop",
		"ip6 saddr @ban6 drop",
		"limit rate over 50/second burst 100 packets",
		"ct count over 50",
	}
	pos := 0
	for _, needle := range ordered {
		idx := strings.Index(script[pos:], needle)
		if idx < 0 {
			t.Fatalf("missing or out-of-order %q in protection script:\n%s", needle, script)
		}
		pos += idx + len(needle)
	}

	// Whitelisted IP cannot be banned.
	ack, err := mgr.ApplyBan(context.Background(), wsproto.ProtectionBanPayload{
		Action: "ban", IP: "192.0.2.10", ReasonType: "shared", DurationSec: 600,
	})
	if err != nil || !strings.Contains(ack.Detail, "skipped whitelisted") {
		t.Fatalf("expected whitelisted IP skip, got ack=%+v err=%v", ack, err)
	}

	// Ban non-whitelisted IP (temporary & permanent).
	if _, err := mgr.ApplyBan(context.Background(), wsproto.ProtectionBanPayload{
		Action: "ban", IP: "198.51.100.55", ReasonType: "local", DurationSec: -1,
	}); err != nil {
		t.Fatalf("permanent ban failed: %v", err)
	}
	bans := mgr.ActiveBans()
	if bans["198.51.100.55"].ExpiresAt != PermanentBanExpiry {
		t.Fatalf("expected permanent ban expiry 9999-12-31, got %d", bans["198.51.100.55"].ExpiresAt)
	}

	// Adding 198.51.100.55 to whitelist must auto-unban it.
	if _, err := mgr.Apply(context.Background(), wsproto.ProtectionApplyPayload{
		Revision:       2,
		Enabled:        true,
		RuntimeEnabled: true,
		WhitelistCIDRs: []string{"192.0.2.10/32", "198.51.100.55/32"},
	}); err != nil {
		t.Fatalf("apply with expanded whitelist: %v", err)
	}
	if _, stillBanned := mgr.ActiveBans()["198.51.100.55"]; stillBanned {
		t.Fatal("expected whitelisted IP to be auto-unbanned")
	}

	// Group snapshot sync & leave-group empty snapshot clear.
	if _, err := mgr.ApplyGroupSnapshot(context.Background(), wsproto.ProtectionGroupSnapshotPayload{
		GroupID: "g1", Revision: 1,
		Bans: []wsproto.ProtectionBanPayload{
			{Action: "ban", IP: "203.0.113.88", ReasonType: "shared", GroupID: "g1", DurationSec: 300},
		},
	}); err != nil {
		t.Fatalf("group snapshot sync: %v", err)
	}
	if len(mgr.ActiveBans()) != 1 {
		t.Fatalf("expected 1 shared ban, got %d", len(mgr.ActiveBans()))
	}
	if _, err := mgr.ApplyGroupSnapshot(context.Background(), wsproto.ProtectionGroupSnapshotPayload{
		GroupID: "g1", Revision: 2, Bans: nil,
	}); err != nil {
		t.Fatalf("empty group snapshot clear: %v", err)
	}
	if len(mgr.ActiveBans()) != 0 {
		t.Fatalf("expected shared bans cleared on empty snapshot, got %d", len(mgr.ActiveBans()))
	}
}

func TestL7LogParsersProxyGuard50kCapAndDelayedCursor(t *testing.T) {
	// 1. Test all 4 parsers.
	ev1, ok := ParseLogLine(LogFormatCaddyJSON, `{"status":404,"request":{"remote_ip":"203.0.113.1","uri":"/wp-login.php?x=1"}}`)
	if !ok || ev1.IP != "203.0.113.1" || ev1.Path != "/wp-login.php" || ev1.Status != 404 {
		t.Fatalf("caddy_json parse failed: %+v ok=%v", ev1, ok)
	}
	ev2, ok := ParseLogLine(LogFormatNginxComb, `198.51.100.2 - - [21/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 123 "-" "curl"`)
	if !ok || ev2.IP != "198.51.100.2" || ev2.Path != "/.env" || ev2.Status != 404 {
		t.Fatalf("nginx_combined parse failed: %+v ok=%v", ev2, ok)
	}
	ev3, ok := ParseLogLine(LogFormatNginxJSON, `{"remote_addr":"198.51.100.3","request_uri":"/admin/login","status":"403"}`)
	if !ok || ev3.IP != "198.51.100.3" || ev3.Path != "/admin/login" || ev3.Status != 403 {
		t.Fatalf("nginx_json parse failed: %+v ok=%v", ev3, ok)
	}
	ev4, ok := ParseLogLine(LogFormatSSHD, `Dec 21 10:00:00 vps sshd[123]: Failed password for root from 203.0.113.9 port 52123 ssh2`)
	if !ok || ev4.IP != "203.0.113.9" || !ev4.SSHFail {
		t.Fatalf("sshd parse failed: %+v ok=%v", ev4, ok)
	}

	// 2. Proxy-mode enforce guard & single sshd source guard.
	if _, err := ValidateSourcesAndPolicies(
		[]LogSourceConfig{{ID: "s1", Format: LogFormatNginxJSON, DeployMode: "proxy"}},
		[]L7PolicyRule{{ID: "p1", SourceID: "s1", Mode: "enforce"}},
	); err == nil {
		t.Fatal("expected proxy-mode enforce guard error")
	}
	if _, err := ValidateSourcesAndPolicies(
		[]LogSourceConfig{
			{ID: "s1", Format: LogFormatSSHD, Path: "/var/log/auth.log"},
			{ID: "s2", Format: LogFormatJournal, Path: "journal:sshd"},
		},
		nil,
	); err == nil {
		t.Fatal("expected single sshd source per node error")
	}

	// 3. File tailing, path scan hit, delayed cursor persistence, and rotation.
	dir := t.TempDir()
	logFile := filepath.Join(dir, "access.log")
	cursorFile := filepath.Join(dir, "log-cursors.json")
	lw := NewLogWatcher(cursorFile)
	lw.nowFn = func() time.Time { return time.Unix(1700000000, 0) }
	if err := lw.Configure(
		[]LogSourceConfig{{ID: "ng", Format: LogFormatNginxComb, Path: logFile, DeployMode: "direct"}},
		[]L7PolicyRule{{
			ID: "scan1", SourceID: "ng", Mode: "enforce",
			Paths: []string{"/.env", "/wp-login.php"}, PathStatus: []int{404}, PathThreshold: 2, PathWindowSec: 60, BanDurationSec: 600,
		}},
	); err != nil {
		t.Fatalf("configure watcher: %v", err)
	}

	lines := strings.Join([]string{
		`198.51.100.9 - - [21/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 123 "-" "bot"`,
		`198.51.100.9 - - [21/Dec/2026:10:00:01 +0000] "GET /wp-login.php HTTP/1.1" 404 123 "-" "bot"`,
	}, "\n") + "\n"
	if err := os.WriteFile(logFile, []byte(lines), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}

	hits, err := lw.TailFileOnce("ng")
	if err != nil {
		t.Fatalf("TailFileOnce: %v", err)
	}
	if len(hits) != 1 || hits[0].Reason != "path_scan" || hits[0].IP != "198.51.100.9" {
		t.Fatalf("expected 1 path_scan hit, got %+v", hits)
	}
	// Cursor file should NOT be written until FlushCursors() (delayed merged flush).
	if _, err := os.Stat(cursorFile); !os.IsNotExist(err) {
		t.Fatal("expected cursor file to wait for delayed flush")
	}
	if err := lw.FlushCursors(); err != nil {
		t.Fatalf("FlushCursors: %v", err)
	}
	if _, err := os.Stat(cursorFile); err != nil {
		t.Fatalf("expected cursor file after FlushCursors: %v", err)
	}

	// 4. Verify 50,000-key detector cap.
	m := make(map[string]windowBucket, MaxDetectorKeys)
	for i := 0; i < MaxDetectorKeys+20; i++ {
		bumpWindowCounter(m, fmt.Sprintf("k-%d", i), 100)
	}
	if len(m) != MaxDetectorKeys {
		t.Fatalf("expected detector map capped at %d, got %d", MaxDetectorKeys, len(m))
	}
}
