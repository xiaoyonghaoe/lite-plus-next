package nodemgt_test

import (
	"context"
	"encoding/json"
	"strings"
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
	if srvKey256 == "" || obPass256 != srvKey256 {
		t.Fatalf("expected linked outbound single-user 256-gcm password %q to match regenerated server key %q", obPass256, srvKey256)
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

	// Phase 1: 0 granted users -> single-user SS-2022 mode (password == server_key, no ':').
	draft0, err := svc.BuildOutboundFromInbound(ctx, ssInb.ID)
	if err != nil {
		t.Fatalf("BuildOutboundFromInbound (0 users): %v", err)
	}
	pass0, _ := draft0.Secrets["password"].(string)
	srvKey, _ := draft0.Secrets["server_key"].(string)
	if srvKey == "" || pass0 != srvKey || strings.Contains(pass0, ":") {
		t.Fatalf("expected single-user password == server_key (no ':') with 0 users, got pass=%q srvKey=%q", pass0, srvKey)
	}

	draft0.NodeUUIDs = []string{"node2"}
	ob, _, err := svc.CreateOutbound(ctx, *draft0)
	if err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}

	// Phase 2: Grant user alice -> inbound switches to multi-user EIH; linked outbound MUST auto-upgrade to server_key:user_key!
	grants := []nodemgt.GrantRef{{InboundID: ssInb.ID}}
	alice, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "alice",
		Grants:   &grants,
	})
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}

	snap1, err := svc.CompileNodeSnapshot(ctx, "node1")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot(node1): %v", err)
	}
	if len(snap1.Inbounds) != 1 || len(snap1.Inbounds[0].Credentials) != 1 {
		t.Fatalf("expected 1 active credential on node1, got %+v", snap1.Inbounds)
	}
	aliceKey := snap1.Inbounds[0].Credentials[0].Password
	wantMultiPass := srvKey + ":" + aliceKey

	snap2, err := svc.CompileNodeSnapshot(ctx, "node2")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot(node2): %v", err)
	}
	if gotPass, _ := snap2.Outbounds[0].Settings["password"].(string); gotPass != wantMultiPass {
		t.Fatalf("expected linked outbound auto-upgraded to %q, got %q", wantMultiPass, gotPass)
	}

	// BuildOutboundFromInbound while alice is granted must return server_key:user_key directly.
	draftMulti, err := svc.BuildOutboundFromInbound(ctx, ssInb.ID)
	if err != nil {
		t.Fatalf("BuildOutboundFromInbound (multi-user): %v", err)
	}
	if draftMulti.Secrets["password"] != wantMultiPass {
		t.Fatalf("expected BuildOutboundFromInbound password=%q, got %+v", wantMultiPass, draftMulti.Secrets)
	}

	// CreateOutbound passing ONLY server_key while source inbound is multi-user must auto-upgrade to server_key:user_key!
	ob2, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:             "ss-2022-extra",
		Protocol:        "shadowsocks",
		Address:         "203.0.113.10",
		Port:            46840,
		SourceInboundID: ssInb.ID,
		NodeUUIDs:       []string{"node2"},
		Settings:        map[string]any{"method": "2022-blake3-aes-128-gcm"},
		Secrets:         map[string]any{"password": srvKey},
	})
	if err != nil {
		t.Fatalf("CreateOutbound with single key against multi-user inbound: %v", err)
	}
	snap2, _ = svc.CompileNodeSnapshot(ctx, "node2")
	foundUpgraded := false
	for _, o := range snap2.Outbounds {
		if o.ID == ob2.ID {
			if o.Settings["password"] != wantMultiPass {
				t.Fatalf("expected CreateOutbound to auto-upgrade single key to %q, got %v", wantMultiPass, o.Settings["password"])
			}
			foundUpgraded = true
		}
	}
	if !foundUpgraded {
		t.Fatalf("outbound %s not found in snapshot", ob2.ID)
	}
	_ = svc.DeleteOutbound(ctx, ob2.ID)

	// Phase 3: Rotate alice's credential -> linked outbound must update to server_key:new_alice_key!
	if _, err := svc.RotateUserCredentials(ctx, alice.ID, ssInb.ID, nil); err != nil {
		t.Fatalf("RotateUserCredentials: %v", err)
	}
	snap1, _ = svc.CompileNodeSnapshot(ctx, "node1")
	newAliceKey := snap1.Inbounds[0].Credentials[0].Password
	if newAliceKey == aliceKey {
		t.Fatalf("expected rotated key to differ from previous key")
	}
	snap2, _ = svc.CompileNodeSnapshot(ctx, "node2")
	if gotPass, _ := snap2.Outbounds[0].Settings["password"].(string); gotPass != srvKey+":"+newAliceKey {
		t.Fatalf("expected linked outbound updated to rotated key %q, got %q", srvKey+":"+newAliceKey, gotPass)
	}

	// Phase 4: Revoke alice's grant -> 0 active users -> linked outbound must downgrade back to single-user server_key!
	emptyGrants := []nodemgt.GrantRef{}
	if _, _, err := svc.UpdateUser(ctx, alice.ID, nodemgt.ProxyUserInput{Grants: &emptyGrants}); err != nil {
		t.Fatalf("revoke alice grant: %v", err)
	}
	snap2, _ = svc.CompileNodeSnapshot(ctx, "node2")
	if gotPass, _ := snap2.Outbounds[0].Settings["password"].(string); gotPass != srvKey {
		t.Fatalf("expected linked outbound downgraded to single-user %q, got %q", srvKey, gotPass)
	}

	// Phase 5: User expires silently (no API call) -> CompileNodeSnapshot must self-heal outbound back to single-user server_key!
	expStr := db.FormatUTC(now.Add(1 * time.Hour))
	if _, _, err := svc.UpdateUser(ctx, alice.ID, nodemgt.ProxyUserInput{
		Grants:    &grants,
		ExpiresAt: &expStr,
	}); err != nil {
		t.Fatalf("re-grant alice with 1h expiry: %v", err)
	}
	// Advance clock past expiry without calling any API.
	svc.SetClock(func() time.Time { return now.Add(2 * time.Hour) })
	snap1, _ = svc.CompileNodeSnapshot(ctx, "node1")
	if len(snap1.Inbounds[0].Credentials) != 0 {
		t.Fatalf("expected expired alice filtered out of node1 credentials, got %+v", snap1.Inbounds[0].Credentials)
	}
	snap2, _ = svc.CompileNodeSnapshot(ctx, "node2")
	if gotPass, _ := snap2.Outbounds[0].Settings["password"].(string); gotPass != srvKey {
		t.Fatalf("expected CompileNodeSnapshot to self-heal expired multi-user outbound back to %q, got %q (ob=%s)", srvKey, gotPass, ob.ID)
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
