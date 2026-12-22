package nodemgt_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestDomain3OutboundCredentialsEditProbeAndRouteSourceNames(t *testing.T) {
	ctx := context.Background()
	store, _, hub, _, svc := setupTestEnv(t)
	insertServer(t, store.DB, "node-d3", "东京节点", "203.0.113.10", "", true, true)
	hub.online["node-d3"] = true

	// 1. Create a VLESS REALITY inbound + Chinese virtual inbound + authorized user
	inb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:  "node-d3",
		Name:      "日本落地VLESS",
		Core:      "sing-box",
		Protocol:  "vless",
		Listen:    "0.0.0.0",
		Stack:     "ipv4",
		Port:      24443,
		Transport: "tcp",
		Security:  "reality",
		Settings: nodemgt.InboundSettings{
			SNI:              "www.apple.com",
			RealityDest:      "www.apple.com:443",
			RealityShortID:   "a1b2c3d4",
			Fingerprint:      "chrome",
		},
	})
	if err != nil {
		t.Fatalf("create vless inbound: %v", err)
	}
	vi, err := svc.CreateVirtualInbound(ctx, inb.ID, "流媒体专线")
	if err != nil {
		t.Fatalf("create virtual inbound: %v", err)
	}

	// Authorize an active user so BuildOutboundFromInbound resolves active user_inbound_credentials
	grants := []nodemgt.GrantRef{
		{InboundID: inb.ID, VirtualInboundID: &vi.ID},
	}
	user, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "alice",
		Grants:   &grants,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 2. Verify BuildOutboundFromInbound returns REALITY metadata AND active user UUID
	draft, err := svc.BuildOutboundFromInbound(ctx, inb.ID)
	if err != nil {
		t.Fatalf("BuildOutboundFromInbound: %v", err)
	}
	if draft.Secrets["uuid"] == nil || draft.Secrets["uuid"] == "" {
		t.Fatalf("expected active user uuid in BuildOutboundFromInbound secrets, got %+v", draft.Secrets)
	}
	if draft.Settings["reality_public_key"] == "" || draft.Settings["reality_short_id"] != "a1b2c3d4" {
		t.Fatalf("expected reality metadata in BuildOutboundFromInbound settings, got %+v", draft.Settings)
	}

	// 3. Verify ParseShareURI returns BOTH method & ss_method for ss:// and full fields for vless:// & tuic://
	ssParsed, err := nodemgt.ParseShareURI("ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206cGFzc3dvcmQ=@198.51.100.1:8388#SSNode")
	if err != nil {
		t.Fatalf("ParseShareURI ss: %v", err)
	}
	if ssParsed.Settings["method"] != "2022-blake3-aes-128-gcm" || ssParsed.Settings["ss_method"] != "2022-blake3-aes-128-gcm" {
		t.Fatalf("expected both method and ss_method, got %+v", ssParsed.Settings)
	}
	tuicParsed, err := nodemgt.ParseShareURI("tuic://11111111-1111-4111-8111-111111111111:tuicpass@198.51.100.2:443?congestion_control=bbr&sni=tuic.example.com#TUIC")
	if err != nil {
		t.Fatalf("ParseShareURI tuic: %v", err)
	}
	if tuicParsed.Secrets["uuid"] != "11111111-1111-4111-8111-111111111111" || tuicParsed.Secrets["password"] != "tuicpass" {
		t.Fatalf("expected tuic uuid+password, got %+v", tuicParsed.Secrets)
	}

	// 4. Create saved outbound with encrypted secrets, then run edit-mode "probe before save"
	//    with OutboundID + Draft (blank Secrets) and verify stored secret is merged!
	ob, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:       "us-home",
		Protocol:  "shadowsocks",
		Address:   "198.51.100.5",
		Port:      9000,
		NodeUUIDs: []string{"node-d3"},
		Settings:  map[string]any{"method": "2022-blake3-aes-128-gcm"},
		Secrets:   map[string]any{"password": "stored-secret-key"},
	})
	if err != nil {
		t.Fatalf("create outbound: %v", err)
	}

	var capturedSpec wsproto.ProxyOutboundSpec
	hub.online["node-d3"] = true
	hub.rpcHandler = func(nodeUUID, frameType string, payload any) (wsproto.Frame, error) {
		if frameType == wsproto.TypeProxyOutboundProbe {
			req := payload.(wsproto.ProxyOutboundProbeRequest)
			capturedSpec = req.Outbound
			tcpMs, httpMs := 12.4, 48.9
			return wsproto.NewFrame(frameType, "r", 1, wsproto.ProxyOutboundProbeResponse{
				OK: true, TCPRTTMs: &tcpMs, HTTPRTTMs: &httpMs, EgressIP: "198.51.100.5",
			})
		}
		return wsproto.NewFrame(frameType, "r", 1, wsproto.GenericAckResponse{OK: true})
	}

	probeRes, err := svc.ProbeOutbound(ctx, nodemgt.OutboundProbeRequest{
		OutboundID: ob.ID,
		NodeUUIDs:  []string{"node-d3"},
		Draft: &nodemgt.OutboundInput{
			Tag:      "us-home-edited",
			Protocol: "shadowsocks",
			Address:  "198.51.100.6",
			Port:     9001,
			Settings: map[string]any{"ss_method": "2022-blake3-aes-128-gcm"},
			// Secrets intentionally omitted (blank password in edit modal)!
		},
	})
	if err != nil || len(probeRes) != 1 || !probeRes[0].OK {
		t.Fatalf("edit-mode ProbeOutbound failed: res=%+v err=%v", probeRes, err)
	}
	if capturedSpec.Settings["password"] != "stored-secret-key" {
		t.Fatalf("expected stored secret password to be merged into edit-mode probe, got %+v", capturedSpec.Settings)
	}
	if capturedSpec.Address != "198.51.100.6" || capturedSpec.Port != 9001 {
		t.Fatalf("expected edited draft address/port to override stored outbound, got %+v", capturedSpec)
	}

	// 5. Verify offline probe returns JSON null (nil pointer) for tcp_rtt_ms and http_rtt_ms (NEVER 0.0!)
	hub.online["node-d3"] = false
	offlineRes, err := svc.ProbeOutbound(ctx, nodemgt.OutboundProbeRequest{
		OutboundID: ob.ID,
		NodeUUIDs:  []string{"node-d3"},
	})
	if err != nil || len(offlineRes) != 1 {
		t.Fatalf("offline probe failed: %v", err)
	}
	if offlineRes[0].TCPRTTMs != nil || offlineRes[0].HTTPRTTMs != nil {
		t.Fatalf("expected nil RTT pointers when agent offline, got %+v", offlineRes[0])
	}
	rawJSON, _ := json.Marshal(offlineRes[0])
	var jsonMap map[string]any
	_ = json.Unmarshal(rawJSON, &jsonMap)
	if jsonMap["tcp_rtt_ms"] != nil || jsonMap["http_rtt_ms"] != nil {
		t.Fatalf("expected JSON null for offline RTTs, got %s", string(rawJSON))
	}

	// 6. Verify Route source enrichment returns human inbound_name & virtual_inbound_name AND TestRoute matches virtual_inbound_id
	rt, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name:              "虚拟入站流媒体分流",
		NodeUUIDs:         []string{"node-d3"},
		Sources:           []nodemgt.RouteSourceRef{{InboundID: inb.ID, VirtualInboundID: &vi.ID}},
		Domains:           []string{"domain:netflix.com"},
		TargetOutboundTag: "us-home",
		FailoverPolicy:    "failover",
		BackupOutboundTag: "direct",
	})
	if err != nil {
		t.Fatalf("create route: %v", err)
	}
	if len(rt.Sources) != 1 || rt.Sources[0].InboundName != "日本落地VLESS" || rt.Sources[0].VirtualInboundName != "流媒体专线" {
		t.Fatalf("expected enriched source names, got %+v", rt.Sources)
	}

	testHit, err := svc.TestRoute(ctx, nodemgt.RouteTestRequest{
		NodeUUID:         "node-d3",
		InboundID:        inb.ID,
		VirtualInboundID: &vi.ID,
		UserID:           user.ID,
		Target:           "www.netflix.com",
		Port:             443,
		Network:          "tcp",
	})
	if err != nil {
		t.Fatalf("TestRoute: %v", err)
	}
	if testHit.FinalOutbound != "us-home" || !testHit.GrantCheck.Checked || !testHit.GrantCheck.Allowed {
		t.Fatalf("expected virtual inbound route hit + user grant allowed, got %+v", testHit)
	}
}
