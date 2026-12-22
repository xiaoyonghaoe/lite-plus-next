package ops

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestReconnectReconciliationReplaysAllOfflineOpsState(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	// Wire WSS handlers onto Hub (as production RegisterRoutes does).
	env.svc.RegisterWSHandlers(env.hub)

	// 1. Create an OFFLINE server (agent not connected yet).
	created, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name: "offline-reconcile-node",
		IPv4: "203.0.113.55",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	nodeUUID := created.Server.UUID
	agentToken := created.AgentToken

	// 2. Offline Firewall policy + rule mutation -> verify PushFirewallApply says queued_offline.
	tr := true
	if _, err := env.svc.UpdateFirewallPolicy(ctx, nodeUUID, UpdateFirewallPolicyRequest{
		DefaultDeny:       &tr,
		BlockPing:         &tr,
		SkipSnapshotCheck: true,
	}); err != nil {
		t.Fatalf("UpdateFirewallPolicy: %v", err)
	}
	if _, err := env.svc.CreateFirewallRule(ctx, nodeUUID, UpsertFirewallRuleRequest{
		Action: "allow", Protocol: "tcp", Port: "443", Stack: "v4", Comment: "offline-https",
	}); err != nil {
		t.Fatalf("CreateFirewallRule: %v", err)
	}
	ack, err := env.svc.PushFirewallApply(ctx, nodeUUID)
	if err != nil || ack.Detail != "queued_offline" {
		t.Fatalf("expected queued_offline while offline, got ack=%+v err=%v", ack, err)
	}

	// 3. Offline unexpired SSH temp grant.
	if _, err := env.svc.ApplySSHTempAccess(ctx, nodeUUID, SSHTempAccessRequest{
		Action: "open", Scope: "my_ip", ClientIP: "198.51.100.88", TTLSec: 900,
	}, "panel"); err != nil {
		t.Fatalf("ApplySSHTempAccess offline: %v", err)
	}

	// 4. Offline Protection: create active group + left group, configure policies, broadcast ban, leave second group, add local ban.
	activeGrp, err := env.svc.CreateProtectionGroup(ctx, "active-group")
	if err != nil {
		t.Fatalf("CreateProtectionGroup active: %v", err)
	}
	leftGrp, err := env.svc.CreateProtectionGroup(ctx, "left-group")
	if err != nil {
		t.Fatalf("CreateProtectionGroup left: %v", err)
	}
	if _, err := env.svc.UpdateProtectionConfig(ctx, nodeUUID, ProtectionNodeConfig{
		Enabled:        true,
		RuntimeEnabled: true,
		Whitelist:      []string{"10.0.0.1/32"},
		Policies: []ProtectionPolicy{
			{ID: "p-active", Mode: "enforce", Protocol: "tcp", Port: 443, ConnLimit: 50, GroupID: activeGrp.ID},
			{ID: "p-left", Mode: "enforce", Protocol: "tcp", Port: 8443, ConnLimit: 50, GroupID: leftGrp.ID},
		},
	}); err != nil {
		t.Fatalf("UpdateProtectionConfig offline: %v", err)
	}
	// Shared ban in active group recorded while node is offline.
	if _, err := env.svc.CreateProtectionBan(ctx, nodeUUID, CreateBanRequest{
		IP: "198.51.100.200", DurationSec: 600, GroupID: activeGrp.ID, Detail: "offline shared ban",
	}, "shared"); err != nil {
		t.Fatalf("CreateProtectionBan shared: %v", err)
	}
	// Local manual ban recorded while node is offline.
	if _, err := env.svc.CreateProtectionBan(ctx, nodeUUID, CreateBanRequest{
		IP: "198.51.100.201", DurationSec: 600, Detail: "offline manual ban",
	}, "manual"); err != nil {
		t.Fatalf("CreateProtectionBan manual: %v", err)
	}
	// Leave leftGrp while offline -> must replay empty group_snapshot for leftGrp on reconnect!
	if err := env.svc.LeaveProtectionGroup(ctx, leftGrp.ID, nodeUUID); err != nil {
		t.Fatalf("LeaveProtectionGroup offline: %v", err)
	}

	// 5. Offline deployment profile saved -> apply_status == "saved".
	prof, err := env.svc.UpdateDeploymentProfile(ctx, nodeUUID, DeploymentConfig{
		Platform:          "linux",
		ReportIntervalSec: 8,
		EnableGPU:         true,
	})
	if err != nil || prof.ApplyStatus != "saved" {
		t.Fatalf("UpdateDeploymentProfile offline: prof=%+v err=%v", prof, err)
	}

	// 6. Start WSS server and connect mock Agent!
	ts := httptest.NewServer(env.hub)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	wsCtx, wsCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wsCancel()
	conn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + agentToken}},
	})
	if err != nil {
		t.Fatalf("dial agent ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	var mu sync.Mutex
	var gotFirewall *wsproto.FirewallApplyPayload
	var gotSSHTemp *wsproto.FirewallSSHTempPayload
	var gotProtApply *wsproto.ProtectionApplyPayload
	gotGroupSnaps := make(map[string]wsproto.ProtectionGroupSnapshotPayload)
	var gotLocalBan *wsproto.ProtectionBanPayload
	var gotAgentCfg *wsproto.AgentConfigApplyPayload

	doneReading := make(chan struct{})
	go func() {
		defer close(doneReading)
		for {
			_, data, err := conn.Read(wsCtx)
			if err != nil {
				return
			}
			f, err := wsproto.UnmarshalFrame(data)
			if err != nil {
				continue
			}
			mu.Lock()
			switch f.Type {
			case wsproto.TypeFirewallApply:
				var p wsproto.FirewallApplyPayload
				if f.DecodePayload(&p) == nil {
					gotFirewall = &p
				}
			case wsproto.TypeFirewallSSHTemp:
				var p wsproto.FirewallSSHTempPayload
				if f.DecodePayload(&p) == nil {
					gotSSHTemp = &p
				}
			case wsproto.TypeProtectionApply:
				var p wsproto.ProtectionApplyPayload
				if f.DecodePayload(&p) == nil {
					gotProtApply = &p
				}
			case wsproto.TypeProtectionGroupSnapshot:
				var p wsproto.ProtectionGroupSnapshotPayload
				if f.DecodePayload(&p) == nil {
					gotGroupSnaps[p.GroupID] = p
				}
			case wsproto.TypeProtectionBan:
				var p wsproto.ProtectionBanPayload
				if f.DecodePayload(&p) == nil && p.IP == "198.51.100.201" {
					gotLocalBan = &p
				}
			case wsproto.TypeAgentConfigApply:
				var p wsproto.AgentConfigApplyPayload
				if f.DecodePayload(&p) == nil {
					gotAgentCfg = &p
				}
			}
			mu.Unlock()

			// ACK synchronous RPCs (such as agent.config.apply from ApplyDeploymentProfile).
			if f.RequestID != "" {
				rep, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.GenericAckResponse{OK: true})
				raw, _ := wsproto.MarshalFrame(rep)
				_ = conn.Write(wsCtx, websocket.MessageText, raw)
			}
		}
	}()

	// Wait for all 6 reconciled state types + deployment apply_status == "applied".
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		allGot := gotFirewall != nil &&
			gotSSHTemp != nil &&
			gotProtApply != nil &&
			gotLocalBan != nil &&
			gotAgentCfg != nil &&
			len(gotGroupSnaps) == 2
		mu.Unlock()
		if allGot {
			pCheck, _ := env.svc.GetDeploymentProfile(ctx, nodeUUID)
			if pCheck != nil && pCheck.ApplyStatus == "applied" {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotFirewall == nil || !gotFirewall.DefaultDenyV4 || len(gotFirewall.Rules) == 0 {
		t.Fatalf("expected replayed firewall.apply with offline rule & policy, got %+v", gotFirewall)
	}
	if gotSSHTemp == nil || gotSSHTemp.Action != "open" || gotSSHTemp.IP != "198.51.100.88" || gotSSHTemp.TTLSec <= 0 {
		t.Fatalf("expected replayed unexpired firewall.ssh_temp, got %+v", gotSSHTemp)
	}
	if gotProtApply == nil || !gotProtApply.Enabled || !gotProtApply.RuntimeEnabled {
		t.Fatalf("expected replayed protection.apply, got %+v", gotProtApply)
	}
	activeSnap, okActive := gotGroupSnaps[activeGrp.ID]
	if !okActive || len(activeSnap.Bans) != 1 || activeSnap.Bans[0].IP != "198.51.100.200" {
		t.Fatalf("expected active group snapshot with offline ban, got ok=%v snap=%+v", okActive, activeSnap)
	}
	leftSnap, okLeft := gotGroupSnaps[leftGrp.ID]
	if !okLeft || len(leftSnap.Bans) != 0 {
		t.Fatalf("expected empty leave group snapshot for left group, got ok=%v snap=%+v", okLeft, leftSnap)
	}
	if gotLocalBan == nil || gotLocalBan.Action != "ban" {
		t.Fatalf("expected offline local manual protection.ban replayed, got %+v", gotLocalBan)
	}
	if gotAgentCfg == nil || !gotAgentCfg.EnableGPU || gotAgentCfg.ReportIntervalSec != 8 {
		t.Fatalf("expected replayed deployment agent.config.apply, got %+v", gotAgentCfg)
	}
	profAfter, err := env.svc.GetDeploymentProfile(ctx, nodeUUID)
	if err != nil || profAfter.ApplyStatus != "applied" {
		t.Fatalf("expected deployment apply_status updated to 'applied', got %+v err=%v", profAfter, err)
	}
}

func TestActivityTrackerFastIdleBroadcast(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()
	env.svc.RegisterWSHandlers(env.hub)
	env.svc.SetAdminActivityWindow(150 * time.Millisecond)

	created, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name: "adaptive-mode-node",
		IPv4: "203.0.113.77",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	ts := httptest.NewServer(env.hub)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	wsCtx, wsCancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer wsCancel()
	conn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + created.AgentToken}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	modes := make(chan string, 4)
	go func() {
		for {
			_, data, err := conn.Read(wsCtx)
			if err != nil {
				return
			}
			f, err := wsproto.UnmarshalFrame(data)
			if err != nil {
				continue
			}
			if f.RequestID != "" {
				rep, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.GenericAckResponse{OK: true})
				raw, _ := wsproto.MarshalFrame(rep)
				_ = conn.Write(wsCtx, websocket.MessageText, raw)
				continue
			}
			if f.Type == wsproto.TypeAgentConfigApply {
				var p wsproto.AgentConfigApplyPayload
				if f.DecodePayload(&p) == nil && p.IntervalMode != "" {
					modes <- p.IntervalMode
				}
			}
		}
	}()

	// Wait briefly for hub to register node and finish initial connect hooks.
	deadline := time.Now().Add(2 * time.Second)
	for len(env.hub.OnlineNodes()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	// Trigger admin activity -> should immediately transition idle -> fast and broadcast "fast".
	env.svc.TouchAdminActivity()
	if got := env.svc.CurrentIntervalMode(); got != wsproto.IntervalModeFast {
		t.Fatalf("expected CurrentIntervalMode=fast after Touch, got %q", got)
	}

	select {
	case m := <-modes:
		if m != wsproto.IntervalModeFast {
			t.Fatalf("expected first mode broadcast 'fast', got %q", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for 'fast' mode broadcast")
	}

	// After inactivity window (150ms), should transition fast -> idle and broadcast "idle".
	timeout := time.After(2 * time.Second)
	gotIdle := false
	for !gotIdle {
		select {
		case m := <-modes:
			if m == wsproto.IntervalModeIdle {
				gotIdle = true
			}
		case <-timeout:
			t.Fatal("timed out waiting for 'idle' mode broadcast")
		}
	}
	if got := env.svc.CurrentIntervalMode(); got != wsproto.IntervalModeIdle {
		t.Fatalf("expected CurrentIntervalMode=idle after timeout, got %q", got)
	}
}
