package nodemgt_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestLinkedOutboundSyncOnInboundMoveAndEdit(t *testing.T) {
	ctx := context.Background()
	store, _, hub, _, svc := setupTestEnv(t)

	insertServer(t, store.DB, "node1", "节点1", "203.0.113.10", "", true, true)
	insertServer(t, store.DB, "node2", "节点2", "198.51.100.20", "", true, true)
	hub.online["node1"] = true
	hub.online["node2"] = true

	var pushMu sync.Mutex
	var pushOrder []string
	lastSnap := make(map[string]wsproto.ProxyConfigApplyPayload)
	hub.rpcHandler = func(nodeUUID, frameType string, payload any) (wsproto.Frame, error) {
		if frameType == wsproto.TypeProxyConfigApply {
			if p, ok := payload.(wsproto.ProxyConfigApplyPayload); ok {
				pushMu.Lock()
				pushOrder = append(pushOrder, nodeUUID)
				lastSnap[nodeUUID] = p
				pushMu.Unlock()
			}
		}
		return wsproto.NewFrame(frameType, "r", 1, wsproto.GenericAckResponse{OK: true})
	}

	// 1. Create SS-2022 inbound originally on node2:46840 (exact production workflow).
	ssInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node2",
		Name:     "ss-2022",
		Protocol: "shadowsocks",
		Core:     "xray",
		Port:     46840,
		Settings: nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm"},
	})
	if err != nil {
		t.Fatalf("create ss-2022 inbound: %v", err)
	}

	// 2. Import inbound into outbound bound to node2.
	draft, err := svc.BuildOutboundFromInbound(ctx, ssInb.ID)
	if err != nil {
		t.Fatalf("BuildOutboundFromInbound: %v", err)
	}
	if draft.Address != "198.51.100.20" || draft.Port != 46840 || draft.SourceInboundID != ssInb.ID {
		t.Fatalf("unexpected initial draft: %+v", draft)
	}
	draft.NodeUUIDs = []string{"node2"}
	ob, _, err := svc.CreateOutbound(ctx, *draft)
	if err != nil {
		t.Fatalf("create linked outbound: %v", err)
	}

	// 3. Dry-run move from node2 -> node1 should include both nodes.
	dry, err := func() (*nodemgt.DryRunResult, error) {
		_, d, e := svc.UpdateInbound(ctx, ssInb.ID, nodemgt.InboundInput{
			NodeUUID: "node1",
			DryRun:   true,
		})
		return d, e
	}()
	if err != nil || dry == nil || len(dry.AffectedNodes) < 2 {
		t.Fatalf("expected dry-run affected nodes to include node1 & node2, got dry=%+v err=%v", dry, err)
	}

	// 4. Move inbound ss-2022 from node2 -> node1.
	pushMu.Lock()
	pushOrder = nil
	pushMu.Unlock()

	if _, _, err := svc.UpdateInbound(ctx, ssInb.ID, nodemgt.InboundInput{
		NodeUUID: "node1",
	}); err != nil {
		t.Fatalf("move inbound to node1: %v", err)
	}

	updatedOB, err := svc.GetOutbound(ctx, ob.ID)
	if err != nil {
		t.Fatalf("GetOutbound after move: %v", err)
	}
	if updatedOB.Address != "203.0.113.10" || updatedOB.Port != 46840 {
		t.Fatalf("expected linked outbound to auto-update to node1 IP 203.0.113.10:46840, got %s:%d", updatedOB.Address, updatedOB.Port)
	}

	pushMu.Lock()
	orderCopy := append([]string(nil), pushOrder...)
	node2Snap := lastSnap["node2"]
	pushMu.Unlock()
	if len(orderCopy) < 2 || orderCopy[0] != "node1" || orderCopy[1] != "node2" {
		t.Fatalf("expected landing node1 pushed before relay node2, got pushOrder=%v", orderCopy)
	}
	if len(node2Snap.Outbounds) != 1 || node2Snap.Outbounds[0].Address != "203.0.113.10" || node2Snap.Outbounds[0].Port != 46840 {
		t.Fatalf("expected node2 pushed snapshot outbound updated to 203.0.113.10:46840, got %+v", node2Snap.Outbounds)
	}

	// 5. Change port & cipher (128 -> 256 regenerates SS-2022 server key) on source inbound -> linked outbound must follow.
	if _, _, err := svc.UpdateInbound(ctx, ssInb.ID, nodemgt.InboundInput{
		Port:     46841,
		Settings: nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-256-gcm"},
	}); err != nil {
		t.Fatalf("update inbound port & method: %v", err)
	}

	updatedOB, err = svc.GetOutbound(ctx, ob.ID)
	if err != nil {
		t.Fatalf("GetOutbound after cipher change: %v", err)
	}
	if updatedOB.Port != 46841 || updatedOB.Settings["method"] != "2022-blake3-aes-256-gcm" {
		t.Fatalf("expected linked outbound port=46841 method=2022-blake3-aes-256-gcm, got port=%d settings=%+v", updatedOB.Port, updatedOB.Settings)
	}

	node1Snap, err := svc.CompileNodeSnapshot(ctx, "node1")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot(node1): %v", err)
	}
	node2SnapAfter, err := svc.CompileNodeSnapshot(ctx, "node2")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot(node2): %v", err)
	}
	srvKey256, _ := node1Snap.Inbounds[0].Settings["server_password"].(string)
	obPass256, _ := node2SnapAfter.Outbounds[0].Settings["password"].(string)
	var relayCred256 *wsproto.ExplicitCredential
	for i := range node1Snap.Inbounds[0].Credentials {
		if node1Snap.Inbounds[0].Credentials[i].AuthUser == wsproto.InternalRelayAuthUser(ob.ID) {
			relayCred256 = &node1Snap.Inbounds[0].Credentials[i]
			break
		}
	}
	if srvKey256 == "" || relayCred256 == nil || relayCred256.Password == "" || obPass256 != srvKey256+":"+relayCred256.Password {
		t.Fatalf("expected linked outbound 256-gcm password %q to match server_key:relay_user_key (%q:%+v)", obPass256, srvKey256, relayCred256)
	}

	// 6. Public IP change on node1 -> linked outbound on node2 must update automatically.
	if _, err := store.DB.ExecContext(ctx, `UPDATE servers SET ipv4 = ? WHERE uuid = ?`, "206.187.197.99", "node1"); err != nil {
		t.Fatalf("update node1 ipv4: %v", err)
	}
	if err := svc.OnServerIPChanged(ctx, "node1"); err != nil {
		t.Fatalf("OnServerIPChanged: %v", err)
	}
	updatedOB, err = svc.GetOutbound(ctx, ob.ID)
	if err != nil {
		t.Fatalf("GetOutbound after IP change: %v", err)
	}
	if updatedOB.Address != "206.187.197.99" {
		t.Fatalf("expected linked outbound address updated to 206.187.197.99 on IP change, got %s", updatedOB.Address)
	}
}

func TestSS2022OutboundFromInboundSingleAndMultiUserTransitions(t *testing.T) {
	ctx := context.Background()
	store, _, hub, _, svc := setupTestEnv(t)

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })

	insertServer(t, store.DB, "node1", "落地节点", "203.0.113.10", "", true, true)
	insertServer(t, store.DB, "node2", "入口节点", "198.51.100.20", "", true, true)
	hub.online["node1"] = true
	hub.online["node2"] = true

	ssInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node1",
		Name:     "ss-2022",
		Protocol: "shadowsocks",
		Core:     "xray",
		Port:     46840,
		Settings: nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm"},
	})
	if err != nil {
		t.Fatalf("create ss-2022 inbound: %v", err)
	}

	// Phase 1: CreateOutbound linked to ssInb automatically allocates a dedicated __relay:<ob.ID> credential
	// (NEVER borrowing any regular proxy user) and injects it into node1's landing inbound.
	draft0, err := svc.BuildOutboundFromInbound(ctx, ssInb.ID)
	if err != nil {
		t.Fatalf("BuildOutboundFromInbound (0 users): %v", err)
	}
	srvKey, _ := draft0.Secrets["server_key"].(string)
	if srvKey == "" {
		t.Fatalf("expected server_key in draft, got %+v", draft0.Secrets)
	}

	draft0.NodeUUIDs = []string{"node2"}
	ob, _, err := svc.CreateOutbound(ctx, *draft0)
	if err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}

	findRelayCred := func(snap wsproto.ProxyConfigApplyPayload, obID string) (wsproto.ExplicitCredential, bool) {
		wantAuth := wsproto.InternalRelayAuthUser(obID)
		for _, c := range snap.Inbounds[0].Credentials {
			if c.AuthUser == wantAuth {
				return c, true
			}
		}
		return wsproto.ExplicitCredential{}, false
	}

	snap1, err := svc.CompileNodeSnapshot(ctx, "node1")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot(node1): %v", err)
	}
	relayCred, ok := findRelayCred(snap1, ob.ID)
	if !ok || relayCred.UserID != "" || relayCred.Password == "" {
		t.Fatalf("expected injected __relay credential on node1 with empty UserID, got creds=%+v", snap1.Inbounds[0].Credentials)
	}
	wantRelayPass := srvKey + ":" + relayCred.Password

	snap2, err := svc.CompileNodeSnapshot(ctx, "node2")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot(node2): %v", err)
	}
	if gotPass, _ := snap2.Outbounds[0].Settings["password"].(string); gotPass != wantRelayPass {
		t.Fatalf("expected linked outbound to use dedicated relay pass %q, got %q", wantRelayPass, gotPass)
	}

	// Phase 2: Grant regular user alice -> alice gets her own user_key, while outbound STILL uses its own
	// dedicated __relay credential (zero coupling to alice!).
	grants := []nodemgt.GrantRef{{InboundID: ssInb.ID}}
	alice, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "alice",
		Grants:   &grants,
	})
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}

	snap1, _ = svc.CompileNodeSnapshot(ctx, "node1")
	if len(snap1.Inbounds[0].Credentials) != 2 {
		t.Fatalf("expected 2 credentials on node1 (alice + __relay), got %+v", snap1.Inbounds[0].Credentials)
	}
	var aliceKey string
	for _, c := range snap1.Inbounds[0].Credentials {
		if c.UserID == alice.ID {
			aliceKey = c.Password
		}
	}
	if aliceKey == "" || aliceKey == relayCred.Password {
		t.Fatalf("expected distinct alice key (%q) and relay key (%q)", aliceKey, relayCred.Password)
	}
	snap2, _ = svc.CompileNodeSnapshot(ctx, "node2")
	if gotPass, _ := snap2.Outbounds[0].Settings["password"].(string); gotPass != wantRelayPass {
		t.Fatalf("expected linked outbound to keep dedicated relay pass %q unaffected by alice, got %q", wantRelayPass, gotPass)
	}

	// Phase 3: Rotate, revoke, and expire alice -> linked outbound's dedicated __relay credential remains 100% stable!
	if _, err := svc.RotateUserCredentials(ctx, alice.ID, ssInb.ID, nil); err != nil {
		t.Fatalf("RotateUserCredentials: %v", err)
	}
	expStr := db.FormatUTC(now.Add(1 * time.Hour))
	if _, _, err := svc.UpdateUser(ctx, alice.ID, nodemgt.ProxyUserInput{
		Grants:    &grants,
		ExpiresAt: &expStr,
	}); err != nil {
		t.Fatalf("set alice expiry: %v", err)
	}
	svc.SetClock(func() time.Time { return now.Add(2 * time.Hour) })
	snap1, _ = svc.CompileNodeSnapshot(ctx, "node1")
	if len(snap1.Inbounds[0].Credentials) != 1 || snap1.Inbounds[0].Credentials[0].AuthUser != wsproto.InternalRelayAuthUser(ob.ID) {
		t.Fatalf("expected only __relay credential after alice expires, got %+v", snap1.Inbounds[0].Credentials)
	}
	snap2, _ = svc.CompileNodeSnapshot(ctx, "node2")
	if gotPass, _ := snap2.Outbounds[0].Settings["password"].(string); gotPass != wantRelayPass {
		t.Fatalf("expected linked outbound to keep dedicated relay pass %q after alice expires, got %q", wantRelayPass, gotPass)
	}

	// Phase 4: Deleting the linked outbound removes __relay:<ob.ID> from landing node1.
	if err := svc.DeleteOutbound(ctx, ob.ID); err != nil {
		t.Fatalf("DeleteOutbound: %v", err)
	}
	snap1, _ = svc.CompileNodeSnapshot(ctx, "node1")
	if len(snap1.Inbounds[0].Credentials) != 0 {
		t.Fatalf("expected __relay credential removed after DeleteOutbound, got %+v", snap1.Inbounds[0].Credentials)
	}

	// Phase 5: Also verify VLESS landing inbound + linked outbound uses dedicated __relay UUID (works for all protocols)
	// and HandleMetricsUsage ignores any __relay: records (defense-in-depth against double-counting).
	vlessInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node1",
		Name:     "vless-land",
		Protocol: "vless",
		Core:     "xray",
		Port:     46850,
	})
	if err != nil {
		t.Fatalf("create vless landing inbound: %v", err)
	}
	vlessOB, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:             "vless-relay",
		Protocol:        "vless",
		Address:         "203.0.113.10",
		Port:            46850,
		SourceInboundID: vlessInb.ID,
		NodeUUIDs:       []string{"node2"},
	})
	if err != nil {
		t.Fatalf("create linked vless outbound: %v", err)
	}
	snap1, _ = svc.CompileNodeSnapshot(ctx, "node1")
	snap2, _ = svc.CompileNodeSnapshot(ctx, "node2")
	var vlessInbSpec *wsproto.ProxyInboundSpec
	for i := range snap1.Inbounds {
		if snap1.Inbounds[i].ID == vlessInb.ID {
			vlessInbSpec = &snap1.Inbounds[i]
		}
	}
	if vlessInbSpec == nil || len(vlessInbSpec.Credentials) != 1 || vlessInbSpec.Credentials[0].AuthUser != wsproto.InternalRelayAuthUser(vlessOB.ID) {
		t.Fatalf("expected dedicated __relay credential injected into VLESS landing inbound, got %+v", vlessInbSpec)
	}
	if snap2.Outbounds[0].Settings["uuid"] != vlessInbSpec.Credentials[0].UUID {
		t.Fatalf("expected VLESS linked outbound UUID %v to match injected __relay UUID %s", snap2.Outbounds[0].Settings["uuid"], vlessInbSpec.Credentials[0].UUID)
	}

	// Defense-in-depth: HandleMetricsUsage MUST drop any __relay: records/domains/onlineIPs.
	relayUID := wsproto.InternalRelayAuthUser(vlessOB.ID)
	usageFrame, _ := wsproto.NewFrame(wsproto.TypeMetricsUsage, "req-relay-drop", 1, wsproto.UsageMetricsPayload{
		BatchID:    "batch-relay-test",
		WindowFrom: now.Unix() - 15,
		WindowTo:   now.Unix(),
		Records:    []wsproto.UsageDeltaRecord{{UserID: relayUID, InboundID: vlessInb.ID, UploadBytes: 99999, DownloadBytes: 88888}},
		TopDomains: []wsproto.DomainUsageEntry{{UserID: relayUID, InboundID: vlessInb.ID, RootDomain: "google.com", UploadBytes: 99999, DownloadBytes: 88888}},
		OnlineIPs:  []wsproto.UserOnlineIP{{UserID: relayUID, IP: "198.51.100.20", SeenAt: now.Unix()}},
	})
	if _, err := svc.HandleMetricsUsage(ctx, "node1", usageFrame); err != nil {
		t.Fatalf("HandleMetricsUsage: %v", err)
	}
	var bucketCnt, domainCnt, ipCnt int
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM traffic_stats_buckets WHERE user_id = ?`, relayUID).Scan(&bucketCnt)
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM domain_stats_buckets WHERE user_id = ?`, relayUID).Scan(&domainCnt)
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM user_online_ips WHERE user_id = ?`, relayUID).Scan(&ipCnt)
	if bucketCnt != 0 || domainCnt != 0 || ipCnt != 0 {
		t.Fatalf("expected 0 stats/ip rows for __relay user, got buckets=%d domains=%d ips=%d", bucketCnt, domainCnt, ipCnt)
	}
}

func TestCompileNodeSnapshotRouteSourceIsolation(t *testing.T) {
	ctx := context.Background()
	store, _, _, _, svc := setupTestEnv(t)

	insertServer(t, store.DB, "node2", "节点2", "198.51.100.20", "", true, true)

	inb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node2",
		Name:     "节点2",
		Protocol: "vless",
		Core:     "xray",
		Port:     44420,
	})
	if err != nil {
		t.Fatalf("create vless inbound: %v", err)
	}
	vi, err := svc.CreateVirtualInbound(ctx, inb.ID, "home")
	if err != nil {
		t.Fatalf("create virtual inbound home: %v", err)
	}
	if _, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:       "ss-2022",
		Protocol:  "shadowsocks",
		Address:   "203.0.113.10",
		Port:      46840,
		NodeUUIDs: []string{"node2"},
		Settings:  map[string]any{"method": "2022-blake3-aes-128-gcm"},
		Secrets:   map[string]any{"password": "AAAAAAAAAAAAAAAAAAAAAA=="},
	}); err != nil {
		t.Fatalf("create outbound: %v", err)
	}

	// Bare user granted to physical inbound (NOT virtual inbound 'home').
	bareGrants := []nodemgt.GrantRef{{InboundID: inb.ID}}
	if _, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{Username: "bare-user", Grants: &bareGrants}); err != nil {
		t.Fatalf("create bare user: %v", err)
	}

	// Catch-all route scoped ONLY to virtual inbound 'home'.
	if _, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name:              "家宽",
		NodeUUIDs:         []string{"node2"},
		Sources:           []nodemgt.RouteSourceRef{{InboundID: inb.ID, VirtualInboundID: &vi.ID}},
		TargetOutboundTag: "ss-2022",
	}); err != nil {
		t.Fatalf("create virtual-inbound catch-all route: %v", err)
	}

	// While 'home' has 0 granted users, snapshot MUST NOT emit a user-less rule that would hijack bare-user!
	snapBefore, err := svc.CompileNodeSnapshot(ctx, "node2")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot before home grant: %v", err)
	}
	if len(snapBefore.Routes) != 0 {
		raw, _ := json.Marshal(snapBefore.Routes)
		t.Fatalf("expected 0 compiled routes when virtual inbound source has 0 active users, got %s", string(raw))
	}

	// Once a user is granted to 'home', snapshot MUST emit the catch-all route scoped strictly to <user>@v<vid>.
	homeGrants := []nodemgt.GrantRef{{InboundID: inb.ID, VirtualInboundID: &vi.ID}}
	homeUser, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{Username: "home-user", Grants: &homeGrants})
	if err != nil {
		t.Fatalf("create home user: %v", err)
	}
	snapAfter, err := svc.CompileNodeSnapshot(ctx, "node2")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot after home grant: %v", err)
	}
	if len(snapAfter.Routes) != 1 {
		t.Fatalf("expected 1 compiled route after home grant, got %+v", snapAfter.Routes)
	}
	rt := snapAfter.Routes[0]
	wantAuth := nodemgt.AuthUserKey(homeUser.ID, &vi.ID)
	if len(rt.AuthUsers) != 1 || rt.AuthUsers[0] != wantAuth || rt.OutboundTag != "ss-2022" {
		t.Fatalf("unexpected compiled virtual-inbound route: %+v (want auth_user=%s)", rt, wantAuth)
	}
}
