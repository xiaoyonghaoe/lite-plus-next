package ops

import (
	"context"
	"testing"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestDomain2ServersExpiryCycleResetScheduleAndCalibrationReset(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)

	exp := "2027-06-15T00:00:00Z"
	cycleZero := 0
	res, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name:             "OneTime-Node",
		IPv4:             "203.0.113.21",
		TrafficResetTime: "08:30",
		TrafficResetTZ:   "UTC",
		BillingCycleDays: &cycleZero,
		BillingExpiredAt: &exp,
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if res.Server.BillingCycleDays != 0 {
		t.Fatalf("expected billing_cycle_days=0 preserved, got %d", res.Server.BillingCycleDays)
	}
	if res.Server.TrafficResetTime != "08:30" || res.Server.TrafficResetTZ != "UTC" {
		t.Fatalf("expected reset schedule 08:30/UTC, got %q/%q", res.Server.TrafficResetTime, res.Server.TrafficResetTZ)
	}

	// 1. Clearing billing_expired_at with "" sets it to NULL (permanent) & persists reset schedule update!
	emptyExp := ""
	newTime := "04:15"
	newTZ := "America/Los_Angeles"
	updated, err := env.svc.UpdateServer(ctx, res.Server.UUID, UpdateServerRequest{
		BillingExpiredAt: &emptyExp,
		TrafficResetTime: &newTime,
		TrafficResetTZ:   &newTZ,
	})
	if err != nil {
		t.Fatalf("UpdateServer clear expiry: %v", err)
	}
	if updated.BillingExpiredAt != nil {
		t.Fatalf("expected billing_expired_at cleared to nil, got %v", *updated.BillingExpiredAt)
	}
	reloaded, err := env.svc.GetServer(ctx, res.Server.UUID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if reloaded.BillingExpiredAt != nil {
		t.Fatalf("expected persisted nil billing_expired_at, got %v", *reloaded.BillingExpiredAt)
	}
	if reloaded.TrafficResetTime != "04:15" || reloaded.TrafficResetTZ != "America/Los_Angeles" {
		t.Fatalf("expected persisted reset schedule 04:15/America/Los_Angeles, got %q/%q", reloaded.TrafficResetTime, reloaded.TrafficResetTZ)
	}
	if reloaded.BillingCycleDays != 0 {
		t.Fatalf("expected persisted billing_cycle_days=0, got %d", reloaded.BillingCycleDays)
	}

	// 2. Record raw traffic -> calibrate -> ResetTrafficCalibration restores raw metered bytes cleanly!
	if err := env.svc.RecordTrafficDelta(ctx, res.Server.UUID, 1000, 2000, *env.now); err != nil {
		t.Fatalf("RecordTrafficDelta: %v", err)
	}
	cal, err := env.svc.CalibrateTraffic(ctx, res.Server.UUID, CalibrateTrafficRequest{
		TargetBytes: 10000,
		Note:        "vendor panel match",
	})
	if err != nil {
		t.Fatalf("CalibrateTraffic: %v", err)
	}
	if cal.EffectiveBytes != 10000 {
		t.Fatalf("expected calibrated effective=10000, got %d", cal.EffectiveBytes)
	}

	rst, err := env.svc.ResetTrafficCalibration(ctx, res.Server.UUID, false)
	if err != nil {
		t.Fatalf("ResetTrafficCalibration: %v", err)
	}
	if rst.EffectiveBytes != 3000 {
		t.Fatalf("expected restored raw effective=3000, got %d", rst.EffectiveBytes)
	}
}

func TestDomain2FirewallDualStackRuleSSHKnockTOTPAndGroupBroadcastBan(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)

	s1, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "FW-Node-1", IPv4: "203.0.113.31"})
	if err != nil {
		t.Fatalf("create s1: %v", err)
	}
	s2, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "FW-Node-2", IPv4: "203.0.113.32"})
	if err != nil {
		t.Fatalf("create s2: %v", err)
	}

	// 1. protocol="both" + stack="dual" expands into 4 rules (tcp/v4, tcp/v6, udp/v4, udp/v6)
	created, err := env.svc.CreateFirewallRule(ctx, s1.Server.UUID, UpsertFirewallRuleRequest{
		Action:   "allow",
		Protocol: "both",
		Port:     "8443",
		Stack:    "dual",
		Priority: 100,
		Comment:  "dual-both",
	})
	if err != nil {
		t.Fatalf("CreateFirewallRule both+dual: %v", err)
	}
	if len(created) != 4 {
		t.Fatalf("expected 4 expanded rules for both+dual, got %d", len(created))
	}
	// Reject dual stack with single-family source CIDR
	if _, err := env.svc.CreateFirewallRule(ctx, s1.Server.UUID, UpsertFirewallRuleRequest{
		Action:   "allow",
		Protocol: "tcp",
		Port:     "9000",
		Stack:    "dual",
		Source:   "198.51.100.1/32",
	}); err == nil {
		t.Fatalf("expected validation error when combining stack=dual with single-family source CIDR")
	}

	// 2. SSH 2FA Knock Test: fails when not configured, rejects wrong code, succeeds with real RFC 6238 TOTP
	if _, err := env.svc.VerifyAndExecuteSSHKnock(ctx, s1.Server.UUID, SSHKnockTestRequest{
		Action:   "open",
		Scope:    "all",
		TTLSec:   900,
		TOTPCode: "123456",
	}); err == nil {
		t.Fatalf("expected knock-test failure before SSH TOTP secret configured")
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Lite-Plus SSH Knock",
		AccountName: "ssh-2fa",
		Period:      30,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("totp generate: %v", err)
	}
	enc, err := env.keys.Encrypt(crypto.PurposeTOTPSecret, []byte(key.Secret()), []byte("cf_edge_config:ssh_totp_secret"))
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	_, err = env.store.DB.ExecContext(ctx, `
		INSERT INTO cf_edge_config(id, sub_mode, sub_base_url, sub_path, probe_push_interval_min, ssh_totp_secret_enc, updated_at)
		VALUES(1, 'panel', '', 's', 3, ?, ?)
		ON CONFLICT(id) DO UPDATE SET ssh_totp_secret_enc = excluded.ssh_totp_secret_enc
	`, enc, db.FormatUTC(*env.now))
	if err != nil {
		t.Fatalf("seed ssh_totp_secret_enc: %v", err)
	}

	if _, err := env.svc.VerifyAndExecuteSSHKnock(ctx, s1.Server.UUID, SSHKnockTestRequest{
		Action:   "open",
		Scope:    "all",
		TTLSec:   900,
		TOTPCode: "000000",
	}); err == nil {
		t.Fatalf("expected invalid TOTP code rejection")
	}

	validCode, err := totp.GenerateCodeCustom(key.Secret(), env.now.UTC(), totp.ValidateOpts{
		Period:    30,
		Skew:      0,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("GenerateCodeCustom: %v", err)
	}
	grant, err := env.svc.VerifyAndExecuteSSHKnock(ctx, s1.Server.UUID, SSHKnockTestRequest{
		Action:   "open",
		Scope:    "my_ip",
		ClientIP: "198.51.100.77",
		TTLSec:   1800,
		TOTPCode: validCode,
	})
	if err != nil {
		t.Fatalf("expected valid TOTP knock-test to succeed, got %v", err)
	}
	if grant.Source != "cf_2fa" || grant.ClientIP != "198.51.100.77" {
		t.Fatalf("unexpected knock grant: %+v", grant)
	}

	// 3. Protection Group Broadcast Ban fans out to ALL group members (both s1 & s2) when sourceNodeUUID=""
	grp, err := env.svc.CreateProtectionGroup(ctx, "Edge-Shield")
	if err != nil {
		t.Fatalf("CreateProtectionGroup: %v", err)
	}
	for _, nodeID := range []string{s1.Server.UUID, s2.Server.UUID} {
		if _, err := env.svc.UpdateProtectionConfig(ctx, nodeID, ProtectionNodeConfig{
			Enabled:        true,
			RuntimeEnabled: true,
			Policies: []ProtectionPolicy{
				{ID: "p-" + nodeID[:4], Name: "HTTPS", Mode: "enforce", Protocol: "tcp", Port: 443, GroupID: grp.ID},
			},
		}); err != nil {
			t.Fatalf("attach node %s to group: %v", nodeID, err)
		}
	}
	n, err := env.svc.BroadcastGroupBan(ctx, grp.ID, "", "198.51.100.99", 600, "group manual ban")
	if err != nil {
		t.Fatalf("BroadcastGroupBan: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected broadcast ban across 2 group members, got %d", n)
	}
	bans1, _ := env.svc.ListProtectionBans(ctx, s1.Server.UUID, false)
	bans2, _ := env.svc.ListProtectionBans(ctx, s2.Server.UUID, false)
	if len(bans1) != 1 || len(bans2) != 1 || bans1[0].IP != "198.51.100.99" || bans2[0].IP != "198.51.100.99" {
		t.Fatalf("expected shared ban on both group members, got b1=%+v b2=%+v", bans1, bans2)
	}
}
