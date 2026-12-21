package firewall

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type mockBackend struct {
	mu        sync.Mutex
	kind      BackendKind
	conflicts []string
	applied   []string
	sshCmds   [][]string
	intact    bool
}

func (b *mockBackend) Detect(_ context.Context) (BackendKind, []string) {
	return b.kind, b.conflicts
}

func (b *mockBackend) ScanHostRules(_ context.Context) ([]wsproto.FirewallRuleSpec, error) {
	return []wsproto.FirewallRuleSpec{{ID: "host-1", Action: "allow", Protocol: "tcp", Port: "80", Stack: "v4", Origin: "host"}}, nil
}

func (b *mockBackend) ApplyNFT(_ context.Context, script string) error {
	b.mu.Lock()
	b.applied = append(b.applied, script)
	b.intact = true
	b.mu.Unlock()
	return nil
}

func (b *mockBackend) ExecSSHTemp(_ context.Context, cmds [][]string) error {
	b.mu.Lock()
	b.sshCmds = append(b.sshCmds, cmds...)
	b.mu.Unlock()
	return nil
}

func (b *mockBackend) VerifyIntegrity(_ context.Context) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.intact, nil
}

func TestBackendDetectionOrder(t *testing.T) {
	k, c := SelectBackend(DetectionSignals{UFWActive: true, FirewalldActive: true, NFTablesAvailable: true})
	if k != BackendUFW || len(c) != 2 {
		t.Fatalf("expected ufw first with 2 conflicts, got %s %v", k, c)
	}
	k, _ = SelectBackend(DetectionSignals{FirewalldActive: true, NFTablesAvailable: true})
	if k != BackendFirewalld {
		t.Fatalf("expected firewalld second, got %s", k)
	}
	k, _ = SelectBackend(DetectionSignals{ThirdPartyIPTablesRule: true, IPTablesAvailable: true, NFTablesAvailable: true})
	if k != BackendIPTables {
		t.Fatalf("expected iptables when third-party INPUT rules exist, got %s", k)
	}
	k, _ = SelectBackend(DetectionSignals{NFTablesAvailable: true, IPTablesAvailable: true})
	if k != BackendNFTables {
		t.Fatalf("expected nftables when clean Linux host, got %s", k)
	}
	k, _ = SelectBackend(DetectionSignals{IPTablesAvailable: true})
	if k != BackendIPTables {
		t.Fatalf("expected iptables fallback, got %s", k)
	}
}

func TestSSHWhitelistDefaultOffAndPriority1Rules(t *testing.T) {
	// Default OFF: SSH stays open even with default_deny=true.
	pOff, err := ValidateAndNormalizePayload(wsproto.FirewallApplyPayload{
		Revision:            1,
		DefaultDenyV4:       true,
		BlockPingV4:         true,
		SSHPort:             2222,
		SSHWhitelistEnabled: false,
	})
	if err != nil {
		t.Fatalf("validate default-off failed: %v", err)
	}
	// Dual-stack interlock must enable v6 as well.
	if !pOff.DefaultDenyV6 || !pOff.BlockPingV6 {
		t.Fatalf("expected dual-stack interlock on default_deny and block_ping")
	}
	scriptOff := RenderNFTablesScript(pOff)
	if !strings.Contains(scriptOff, `tcp dport 2222 accept comment "ssh-open-default"`) {
		t.Fatalf("expected ssh-open-default when ssh_whitelist_enabled=false:\n%s", scriptOff)
	}

	// Enabled without any CIDR must reject with SSH_WHITELIST_LOCKOUT.
	if _, err := ValidateAndNormalizePayload(wsproto.FirewallApplyPayload{
		SSHPort:             22,
		SSHWhitelistEnabled: true,
	}); err == nil {
		t.Fatal("expected lockout error when ssh_whitelist_enabled=true and no CIDRs")
	}

	// Enabled with trusted CIDRs renders Priority-1 whitelist + @ssh_temp4/@ssh_temp6 + drop.
	pOn, err := ValidateAndNormalizePayload(wsproto.FirewallApplyPayload{
		SSHPort:             2222,
		SSHWhitelistEnabled: true,
		SSHWhitelistCIDRs:   []string{"203.0.113.5", "2001:db8::1/64"},
	})
	if err != nil {
		t.Fatalf("validate ssh_whitelist_enabled=true: %v", err)
	}
	scriptOn := RenderNFTablesScript(pOn)
	for _, want := range []string{
		"table inet liteplus",
		"priority -150",
		"set ssh_temp4",
		"flags interval, timeout",
		"ip saddr 203.0.113.5/32 tcp dport 2222 accept",
		"ip6 saddr 2001:db8::/64 tcp dport 2222 accept",
		"ip saddr @ssh_temp4 tcp dport 2222 accept",
		"ip6 saddr @ssh_temp6 tcp dport 2222 accept",
		`tcp dport 2222 drop comment "ssh-deny-others"`,
	} {
		if !strings.Contains(scriptOn, want) {
			t.Fatalf("missing %q in rendered nftables script:\n%s", want, scriptOn)
		}
	}
}

func TestWatchdogAutoRollbackBootFileSSHTempAndTamperSelfHeal(t *testing.T) {
	layout := agentrt.NewLayout(t.TempDir())
	_ = layout.EnsureDirs()
	be := &mockBackend{kind: BackendNFTables, intact: true}

	var probeErr error
	tamperEvents := 0
	mgr := NewManager(Config{
		Layout:          layout,
		Backend:         be,
		WatchdogTimeout: 100 * time.Millisecond,
		WatchdogProbe: func(ctx context.Context) error {
			return probeErr
		},
		OnTamper: func(detail string) { tamperEvents++ },
	})

	// 1. Good apply persists firewall-boot.nft.
	ack, err := mgr.Apply(context.Background(), wsproto.FirewallApplyPayload{
		Revision: 1,
		SSHPort:  22,
		Rules:    []wsproto.FirewallRuleSpec{{ID: "r1", Action: "allow", Protocol: "tcp", Port: "443", Stack: "v4", Priority: 100, Enabled: true}},
	})
	if err != nil || !ack.OK || ack.RolledBack {
		t.Fatalf("expected successful apply: ack=%+v err=%v", ack, err)
	}
	bootData, err := os.ReadFile(layout.FirewallBootPath())
	if err != nil || !strings.Contains(string(bootData), "tcp dport 443 accept") {
		t.Fatalf("expected firewall-boot.nft written: %q err=%v", bootData, err)
	}

	// 2. Failing watchdog probe automatically rolls back to previous ruleset.
	probeErr = errors.New("panel unreachable")
	ack2, err := mgr.Apply(context.Background(), wsproto.FirewallApplyPayload{
		Revision:      2,
		DefaultDenyV4: true,
		SSHPort:       22,
	})
	if err != nil {
		t.Fatalf("rollback should return ack without fatal error, got: %v", err)
	}
	if ack2.OK || !ack2.RolledBack {
		t.Fatalf("expected RolledBack=true on failed watchdog, got %+v", ack2)
	}
	if len(be.applied) != 3 || !strings.Contains(be.applied[2], "tcp dport 443 accept") {
		t.Fatalf("expected backend to restore previous script, applied count=%d", len(be.applied))
	}

	// 3. Conflict manager blocks enabling default_deny.
	probeErr = nil
	be.conflicts = []string{"ufw"}
	if _, err := mgr.Apply(context.Background(), wsproto.FirewallApplyPayload{DefaultDenyV4: true}); err == nil {
		t.Fatal("expected default_deny rejected when ufw conflict exists")
	}
	be.conflicts = nil

	// 4. SSH temp open (my_ip & all) and close.
	if _, err := mgr.ApplySSHTemp(context.Background(), wsproto.FirewallSSHTempPayload{
		Action: "open", Scope: "my_ip", IP: "198.51.100.7", TTLSec: 900,
	}); err != nil {
		t.Fatalf("ssh_temp open my_ip: %v", err)
	}
	if _, err := mgr.ApplySSHTemp(context.Background(), wsproto.FirewallSSHTempPayload{
		Action: "open", Scope: "all", TTLSec: 1800,
	}); err != nil {
		t.Fatalf("ssh_temp open all: %v", err)
	}
	if _, err := mgr.ApplySSHTemp(context.Background(), wsproto.FirewallSSHTempPayload{Action: "close"}); err != nil {
		t.Fatalf("ssh_temp close: %v", err)
	}
	if len(be.sshCmds) != 5 {
		t.Fatalf("expected 5 nft set commands, got %d: %v", len(be.sshCmds), be.sshCmds)
	}

	// 5. External tamper detection triggers self-heal and emits firewall_tampered event.
	be.intact = false
	if !mgr.CheckAndHeal(context.Background()) {
		t.Fatal("expected CheckAndHeal to trigger self-heal")
	}
	if tamperEvents != 1 {
		t.Fatalf("expected 1 tamper event, got %d", tamperEvents)
	}
}
