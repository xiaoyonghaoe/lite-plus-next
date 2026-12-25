package nodemgt_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/panel/internal/ops"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestTopologyGeoFirewallRouteGroups1To1AndMultiHopTrace(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "topology.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	var masterKey [32]byte
	for i := range masterKey {
		masterKey[i] = byte(i + 71)
	}
	keys, err := crypto.NewKeyRing(masterKey[:])
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}

	svc := nodemgt.NewService(store.DB, keys, nil, nil)
	opsSvc := ops.NewService(store.DB, keys, nil, nil, nil, nil)

	now := db.FormatUTC(db.NowUTC())
	capsJSON := `{"remote_protocol":2,"firewall":true,"firewall_version":1,"firewall_geoip":true}`
	for _, s := range []struct {
		uuid, name, ip4 string
	}{
		{"node-hk", "HK-Entry", "43.132.10.5"},
		{"node-jp", "JP-Relay", "45.76.12.34"},
		{"node-us", "US-Landing", "104.21.88.12"},
	} {
		if _, err := store.DB.ExecContext(ctx, `
			INSERT INTO servers(uuid, name, token_hash, ipv4, capabilities_json, online, created_at, updated_at)
			VALUES(?, ?, ?, ?, ?, 1, ?, ?)
		`, s.uuid, s.name, "hash-"+s.uuid, s.ip4, capsJSON, now, now); err != nil {
			t.Fatalf("insert server %s: %v", s.uuid, err)
		}
	}

	// 1. Create physical inbounds across 3 layers; HK uses dynamic geodata exclude:cn rule!
	geoNonCN := []nodemgt.FirewallGeoRule{{Mode: "exclude", Code: "cn"}}
	inbHK, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:         "node-hk",
		Name:             "HK主入口",
		Protocol:         "vless",
		Core:             "xray",
		Port:             443,
		Stack:            "ipv4",
		Security:         "none",
		Transport:        "tcp",
		FirewallGeoRules: &geoNonCN,
	})
	if err != nil {
		t.Fatalf("create HK inbound with geoip exclude:cn: %v", err)
	}
	if len(inbHK.FirewallGeoRules) != 1 || inbHK.FirewallGeoRules[0].Mode != "exclude" || inbHK.FirewallGeoRules[0].Code != "cn" {
		t.Fatalf("expected persisted firewall_geo_rules exclude:cn, got %+v", inbHK.FirewallGeoRules)
	}

	// Verify ops ListFirewallRules sees the generated geoip_not rule.
	hkRules, err := opsSvc.ListFirewallRules(ctx, "node-hk", "")
	if err != nil {
		t.Fatalf("list HK firewall rules: %v", err)
	}
	foundGeoNot := false
	for _, r := range hkRules {
		if r.SourceKind == "geoip_not" && r.SourceRef == "cn" && r.Port == "443" {
			foundGeoNot = true
		}
	}
	if !foundGeoNot {
		t.Fatalf("expected geoip_not cn firewall rule for HK:443, got %+v", hkRules)
	}

	vinbHK, err := svc.CreateVirtualInbound(ctx, inbHK.ID, "三层日常")
	if err != nil {
		t.Fatalf("create virtual inbound: %v", err)
	}

	inbJP, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:  "node-jp",
		Name:      "JP接力",
		Protocol:  "shadowsocks",
		Core:      "sing-box",
		Port:      20443,
		Stack:     "ipv4",
		Security:  "none",
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("create JP inbound: %v", err)
	}

	inbUS, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:  "node-us",
		Name:      "US原生落地",
		Protocol:  "shadowsocks",
		Core:      "sing-box",
		Port:      30443,
		Stack:     "ipv4",
		Security:  "none",
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("create US inbound: %v", err)
	}

	// Create user granted HK virtual inbound so snapshot & grant check pass.
	grants := []nodemgt.GrantRef{{InboundID: inbHK.ID, VirtualInboundID: &vinbHK.ID}}
	user, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "zhangsan",
		Grants:   &grants,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 2. Batch Dry-Run first: link HK -> JP and JP -> US via TopologyApplyBatch
	autoTrue := true
	batchOps := []nodemgt.TopologyOperation{
		{
			Kind:             "link_relay_to_landing",
			RelayNodeUUID:    "node-hk",
			LandingInboundID: inbJP.ID,
			OutboundTag:      "to-jp",
			FirewallAuto:     &autoTrue,
			Source:           &nodemgt.RouteSourceRef{InboundID: inbHK.ID, VirtualInboundID: &vinbHK.ID},
		},
		{
			Kind:             "link_relay_to_landing",
			RelayNodeUUID:    "node-jp",
			LandingInboundID: inbUS.ID,
			OutboundTag:      "to-us",
			FirewallAuto:     &autoTrue,
		},
	}

	dryRes, err := svc.ApplyTopologyBatch(ctx, nodemgt.TopologyApplyRequest{DryRun: true, Operations: batchOps})
	if err != nil {
		t.Fatalf("dry-run apply batch failed: %v", err)
	}
	if !dryRes.DryRun || len(dryRes.Changes) != 2 || dryRes.AppliedCount != 0 {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	// Verify zero outbounds persisted during dry-run.
	if obs, _ := svc.ListOutbounds(ctx, ""); len(obs) != 0 {
		t.Fatalf("dry-run must not mutate DB, found %d outbounds", len(obs))
	}

	// Execute real batch apply!
	applyRes, err := svc.ApplyTopologyBatch(ctx, nodemgt.TopologyApplyRequest{DryRun: false, Operations: batchOps})
	if err != nil {
		t.Fatalf("real apply batch failed: %v", err)
	}
	if applyRes.AppliedCount != 2 {
		t.Fatalf("expected 2 applied changes, got %+v", applyRes)
	}

	// Verify JP landing inbound now has auto-whitelist for HK (43.132.10.5/32) + [deny-others],
	// and US landing inbound has auto-whitelist for JP (45.76.12.34/32)!
	jpFWRules, _ := opsSvc.ListFirewallRules(ctx, "node-jp", "")
	usFWRules, _ := opsSvc.ListFirewallRules(ctx, "node-us", "")
	hasHKOnJP := false
	for _, r := range jpFWRules {
		if r.Origin == "outbound" && r.Source == "43.132.10.5/32" && r.Port == "20443" {
			hasHKOnJP = true
		}
	}
	hasJPOnUS := false
	for _, r := range usFWRules {
		if r.Origin == "outbound" && r.Source == "45.76.12.34/32" && r.Port == "30443" {
			hasJPOnUS = true
		}
	}
	if !hasHKOnJP || !hasJPOnUS {
		t.Fatalf("expected onion whitelist chain HK->JP->US, hasHKOnJP=%v hasJPOnUS=%v", hasHKOnJP, hasJPOnUS)
	}

	// 3. Create Global Base RouteGroup (block advertising) + JP RouteGroup (AI -> to-us) and verify 1:1 binding swap!
	isGlobal := true
	_, err = svc.CreateRouteGroup(ctx, nodemgt.RouteGroupInput{
		Name:         "全局公共前置",
		IsGlobalBase: &isGlobal,
		Rules: &[]nodemgt.RouteGroupRuleInput{
			{Name: "广告拦截", Domains: []string{"geosite:advertising"}, TargetOutboundTag: "block"},
		},
	})
	if err != nil {
		t.Fatalf("create global base route group: %v", err)
	}

	inherit := true
	jpGroup, err := svc.CreateRouteGroup(ctx, nodemgt.RouteGroupInput{
		Name:              "JP分流开关板",
		InheritGlobalBase: &inherit,
		FinalOutboundTag:  "direct",
		Bindings:          &[]nodemgt.RouteSourceRef{{InboundID: inbJP.ID}},
		Rules: &[]nodemgt.RouteGroupRuleInput{
			{Name: "AI去美国", Domains: []string{"geosite:openai"}, TargetOutboundTag: "to-us"},
		},
	})
	if err != nil {
		t.Fatalf("create JP route group: %v", err)
	}

	// Verify 1:1 binding enforcement: binding inbJP to a second group replaces the first binding!
	jpGroupAlt, err := svc.CreateRouteGroup(ctx, nodemgt.RouteGroupInput{
		Name:             "临时替换组",
		FinalOutboundTag: "direct",
	})
	if err != nil {
		t.Fatalf("create alt group: %v", err)
	}
	if err := svc.BindSourceToRouteGroup(ctx, nodemgt.RouteSourceRef{InboundID: inbJP.ID}, jpGroupAlt.ID); err != nil {
		t.Fatalf("bind to alt group: %v", err)
	}
	g1After, _ := svc.GetRouteGroup(ctx, jpGroup.ID)
	if len(g1After.Bindings) != 0 {
		t.Fatalf("expected 1:1 enforcement to unbind previous group, still has %+v", g1After.Bindings)
	}
	// Re-bind back to jpGroup for multi-hop test.
	if err := svc.BindSourceToRouteGroup(ctx, nodemgt.RouteSourceRef{InboundID: inbJP.ID}, jpGroup.ID); err != nil {
		t.Fatalf("rebind to jpGroup: %v", err)
	}

	// 4. Verify CompileNodeSnapshot on JP includes Global Base (advertising -> block) -> Group Rule (openai -> to-us) -> Final (direct)
	jpSnap, err := svc.CompileNodeSnapshot(ctx, "node-jp")
	if err != nil {
		t.Fatalf("compile JP snapshot: %v", err)
	}
	if len(jpSnap.Routes) < 3 {
		t.Fatalf("expected >=3 compiled group routes on JP (global_base + openai + final), got %+v", jpSnap.Routes)
	}
	if jpSnap.Routes[0].OutboundTag != "block" || jpSnap.Routes[1].OutboundTag != "to-us" || jpSnap.Routes[2].OutboundTag != "direct" {
		t.Fatalf("unexpected compiled route order on JP: %+v", jpSnap.Routes)
	}

	// 5. Verify 3-hop TestRoute: user zhangsan on HK [三层日常] -> chatgpt.com -> HK -> JP -> jpGroup(openai) -> US!
	testRes, err := svc.TestRoute(ctx, nodemgt.RouteTestRequest{
		NodeUUID:         "node-hk",
		InboundID:        inbHK.ID,
		VirtualInboundID: &vinbHK.ID,
		UserID:           user.ID,
		Target:           "https://chatgpt.com",
		Port:             443,
		Network:          "tcp",
	})
	if err != nil {
		t.Fatalf("TestRoute failed: %v", err)
	}
	if !testRes.GrantCheck.Allowed {
		t.Fatalf("expected user grant allowed, got %+v", testRes.GrantCheck)
	}
	reachedUS := false
	for _, h := range testRes.TraceHops {
		if h.NodeUUID == "node-us" {
			reachedUS = true
		}
	}
	if !reachedUS {
		t.Fatalf("expected multi-hop trace to reach node-us across HK->JP->US, got %+v", testRes.TraceHops)
	}

	// 6. Verify GetTopologyGraph & SaveTopologyLayout
	if _, err := svc.SaveTopologyLayout(ctx, nodemgt.TopologyLayout{
		ViewKey:   "default",
		Viewport:  map[string]any{"x": 12, "y": 24, "zoom": 0.9},
		Positions: map[string]any{"srv:node-hk": map[string]any{"x": 100, "y": 200}},
	}); err != nil {
		t.Fatalf("save layout: %v", err)
	}
	graph, err := svc.GetTopologyGraph(ctx, "default")
	if err != nil {
		t.Fatalf("GetTopologyGraph failed: %v", err)
	}
	if len(graph.Servers) != 3 || len(graph.Inbounds) != 3 || len(graph.Users) != 1 || len(graph.GeoCatalog.GeoIPs) == 0 {
		t.Fatalf("unexpected graph summary: servers=%d inbounds=%d users=%d geoips=%d",
			len(graph.Servers), len(graph.Inbounds), len(graph.Users), len(graph.GeoCatalog.GeoIPs))
	}
	if graph.Layout.Positions["srv:node-hk"] == nil {
		t.Fatalf("expected persisted layout position for srv:node-hk, got %+v", graph.Layout)
	}
}
