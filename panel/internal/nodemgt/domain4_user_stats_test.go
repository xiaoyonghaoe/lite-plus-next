package nodemgt_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestDomain4KickDisconnectOnlyRotateSubPathAndStatsBoundaryFloor(t *testing.T) {
	ctx := context.Background()
	store, _, hub, cfSvc, svc := setupTestEnv(t)

	// 1. Configure custom sub_path = "my-nodes"
	subMode := "panel"
	subBaseURL := "https://panel.example.com:29779"
	subPath := "my-nodes"
	if _, err := cfSvc.UpdateEdgeConfig(ctx, cf.EdgeConfigInput{
		SubMode:    &subMode,
		SubBaseURL: &subBaseURL,
		SubPath:    &subPath,
	}); err != nil {
		t.Fatalf("update edge config: %v", err)
	}

	inb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay",
		Name:     "Relay-SS",
		Core:     "sing-box",
		Protocol: "shadowsocks",
		Port:     28101,
		Settings: nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm"},
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	grants := []nodemgt.GrantRef{{InboundID: inb.ID}}
	user, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "d4user",
		Grants:   &grants,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 2. RotateUserSubscription returns custom sub_path URL (NEVER hardcoded /s/)
	subSum, err := svc.RotateUserSubscription(ctx, user.ID)
	if err != nil {
		t.Fatalf("RotateUserSubscription: %v", err)
	}
	wantPrefix := "https://panel.example.com:29779/my-nodes/"
	if !strings.HasPrefix(subSum.SubscriptionURL, wantPrefix) {
		t.Fatalf("expected rotated subscription_url with custom sub_path prefix %q, got %q", wantPrefix, subSum.SubscriptionURL)
	}

	// 3. KickUser sends DisconnectOnly=true frame
	hub.mu.Lock()
	hub.sent = nil
	hub.mu.Unlock()
	if _, err := svc.KickUser(ctx, user.ID); err != nil {
		t.Fatalf("KickUser: %v", err)
	}
	hub.mu.Lock()
	var gotRevoke wsproto.ProxyUserRevokePayload
	foundRevoke := false
	for _, sf := range hub.sent {
		if sf.Frame.Type == wsproto.TypeProxyUserRevoke {
			_ = sf.Frame.DecodePayload(&gotRevoke)
			foundRevoke = true
		}
	}
	hub.mu.Unlock()
	if !foundRevoke || !gotRevoke.DisconnectOnly || gotRevoke.UserID != user.ID {
		t.Fatalf("expected DisconnectOnly=true proxy.user.revoke for %s, got found=%v payload=%+v", user.ID, foundRevoke, gotRevoke)
	}

	// 4. ResetUserUsage records usage_reset_at and zeros used_bytes
	_, _ = store.DB.ExecContext(ctx, `UPDATE proxy_users SET used_bytes = 999999 WHERE id = ?`, user.ID)
	resetU, err := svc.ResetUserUsage(ctx, user.ID)
	if err != nil || resetU.UsedBytes != 0 {
		t.Fatalf("ResetUserUsage failed: %+v err=%v", resetU, err)
	}
	var resetAt string
	if err := store.DB.QueryRowContext(ctx, `SELECT COALESCE(usage_reset_at, '') FROM proxy_users WHERE id = ?`, user.ID).Scan(&resetAt); err != nil || resetAt == "" {
		t.Fatalf("expected non-empty usage_reset_at after ResetUserUsage, got %q err=%v", resetAt, err)
	}

	// 5. QueryDomainStats floors fromTime to exact 5m bucket boundary so boundary bucket is NEVER clipped!
	// Fix clock at 12:32:30 UTC -> 30m window raw fromTime is 12:02:30 UTC;
	// bucket starting at 12:00:00Z MUST be included!
	now := time.Date(2026, 6, 15, 12, 32, 30, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })
	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO domain_stats_buckets(granularity, bucket_start, node_uuid, user_id, root_domain, upload_bytes, download_bytes)
		VALUES('5m', ?, 'node-relay', ?, 'example.com', 1024, 2048)
	`, db.FormatUTC(time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)), user.ID)
	if err != nil {
		t.Fatalf("insert boundary bucket: %v", err)
	}
	domRes, err := svc.QueryDomainStats(ctx, "30m", "node-relay", user.ID, "", "", "")
	if err != nil {
		t.Fatalf("QueryDomainStats: %v", err)
	}
	if len(domRes.Series) != 1 || domRes.Series[0].DownloadBytes != 2048 {
		t.Fatalf("expected boundary 5m bucket 12:00:00Z included in 30m query, got %+v", domRes.Series)
	}
}
