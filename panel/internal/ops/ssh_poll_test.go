package ops

import (
	"context"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestSSHPollDailyCapAndCSTReset(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	// Configure SSH isolated KV credentials + daily cap = 2.
	encTok, err := env.keys.Encrypt(crypto.PurposeCFToken, []byte("test-ssh-kv-token"), []byte(cfSSHKVTokenAAD))
	if err != nil {
		t.Fatalf("encrypt token: %v", err)
	}
	_, err = env.store.DB.Exec(`
		INSERT INTO cf_edge_config (
			id, sub_mode, sub_base_url, sub_path,
			ssh_kv_account_id, ssh_kv_namespace_id, ssh_kv_token_enc,
			ssh_poll_interval_sec, ssh_poll_max_daily, updated_at
		) VALUES (1, 'cf_kv', '', 's', 'acct-1', 'ns-1', ?, 30, 2, '2026-06-15T06:00:00Z')
		ON CONFLICT(id) DO UPDATE SET
			ssh_kv_account_id = excluded.ssh_kv_account_id,
			ssh_kv_namespace_id = excluded.ssh_kv_namespace_id,
			ssh_kv_token_enc = excluded.ssh_kv_token_enc,
			ssh_poll_interval_sec = excluded.ssh_poll_interval_sec,
			ssh_poll_max_daily = excluded.ssh_poll_max_daily
	`, encTok)
	if err != nil {
		t.Fatalf("seed cf_edge_config: %v", err)
	}

	// First two scheduled polls succeed.
	if _, skipped, err := env.svc.TryScheduledSSHPoll(ctx); err != nil || skipped {
		t.Fatalf("poll 1 expected skipped=false err=nil, got skipped=%v err=%v", skipped, err)
	}
	if _, skipped, err := env.svc.TryScheduledSSHPoll(ctx); err != nil || skipped {
		t.Fatalf("poll 2 expected skipped=false err=nil, got skipped=%v err=%v", skipped, err)
	}

	// Third scheduled poll on the same CST day is skipped due to daily cap=2.
	if _, skipped, err := env.svc.TryScheduledSSHPoll(ctx); err != nil || !skipped {
		t.Fatalf("poll 3 expected skipped=true, got skipped=%v err=%v", skipped, err)
	}
	count, lastAt := env.svc.GetSSHPollStats()
	if count != 2 || lastAt == "" {
		t.Fatalf("expected todayCount=2 and non-empty lastAt, got count=%d lastAt=%q", count, lastAt)
	}

	// Manual trigger still succeeds even when scheduled cap is reached.
	if _, err := env.svc.PollSSHCommandQueueOnce(ctx); err != nil {
		t.Fatalf("manual PollSSHCommandQueueOnce failed: %v", err)
	}

	// Advance clock across CST midnight -> counter resets and scheduled polling resumes!
	*env.now = env.now.Add(24 * time.Hour)
	if _, skipped, err := env.svc.TryScheduledSSHPoll(ctx); err != nil || skipped {
		t.Fatalf("next-day poll expected skipped=false, got skipped=%v err=%v", skipped, err)
	}
	count, _ = env.svc.GetSSHPollStats()
	if count != 1 {
		t.Fatalf("expected counter reset to 1 on next CST day, got %d", count)
	}
}

func TestSetNodeSSHPublicFromBotPermanentToggle(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name: "bot-ssh-node",
		IPv4: "198.51.100.55",
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}

	// Permanently close SSH from bot (even with 0 CIDRs in whitelist!).
	res, err := env.svc.SetNodeSSHPublicFromBot(ctx, srv.Server.UUID, false)
	if err != nil {
		t.Fatalf("SetNodeSSHPublicFromBot(false): %v", err)
	}
	if !res.SSHWhitelistEnabled {
		t.Fatalf("expected SSHWhitelistEnabled=true after close, got %+v", res)
	}

	// Permanently re-open SSH from bot.
	res, err = env.svc.SetNodeSSHPublicFromBot(ctx, srv.Server.UUID, true)
	if err != nil {
		t.Fatalf("SetNodeSSHPublicFromBot(true): %v", err)
	}
	if res.SSHWhitelistEnabled {
		t.Fatalf("expected SSHWhitelistEnabled=false after open, got %+v", res)
	}
}

func TestCFQueuePanelPublicOpenAndClose(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	encTok, err := env.keys.Encrypt(crypto.PurposeCFToken, []byte("test-ssh-kv-token"), []byte(cfSSHKVTokenAAD))
	if err != nil {
		t.Fatalf("encrypt token: %v", err)
	}
	_, err = env.store.DB.Exec(`
		INSERT INTO cf_edge_config (
			id, sub_mode, sub_base_url, sub_path,
			ssh_kv_account_id, ssh_kv_namespace_id, ssh_kv_token_enc,
			ssh_poll_interval_sec, ssh_poll_max_daily, updated_at
		) VALUES (1, 'cf_kv', '', 's', 'acct-1', 'ns-1', ?, 15, 0, '2026-06-15T06:00:00Z')
		ON CONFLICT(id) DO UPDATE SET
			ssh_kv_account_id = excluded.ssh_kv_account_id,
			ssh_kv_namespace_id = excluded.ssh_kv_namespace_id,
			ssh_kv_token_enc = excluded.ssh_kv_token_enc
	`, encTok)
	if err != nil {
		t.Fatalf("seed cf_edge_config: %v", err)
	}

	var calls []bool
	env.svc.SetPanelPublicToggleHandler(func(_ context.Context, open bool) error {
		calls = append(calls, open)
		return nil
	})

	exp := env.now.Add(90 * time.Second).UTC().Format(time.RFC3339)
	queueJSON := `[{"cmd_id":"panel_1","node_uuid":"__panel__","action":"panel_open","scope":"all","client_ip":"203.0.113.8","ttl_sec":0,"created_at":"2026-06-15T06:00:00Z","expires_at":"` + exp + `"},{"cmd_id":"panel_2","node_uuid":"__panel__","action":"panel_close","scope":"all","client_ip":"203.0.113.8","ttl_sec":0,"created_at":"2026-06-15T06:00:00Z","expires_at":"` + exp + `"}]`
	_ = env.kv.Put(ctx, "acct-1", "ns-1", "test-ssh-kv-token", KVKeySSHCmdQueue, []byte(queueJSON))

	n, err := env.svc.PollSSHCommandQueueOnce(ctx)
	if err != nil {
		t.Fatalf("PollSSHCommandQueueOnce: %v", err)
	}
	if n != 2 || len(calls) != 2 || !calls[0] || calls[1] {
		t.Fatalf("expected 2 panel toggles [true, false], got n=%d calls=%+v", n, calls)
	}
}
