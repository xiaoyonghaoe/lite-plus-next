package nodemgt_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

func slicePtr(v []string) *[]string { return &v }

func TestPanelAccessPublicLockdownGate(t *testing.T) {
	_, _, _, _, svc := setupTestEnv(t)
	ctx := context.Background()
	svc.SetPanelRuntimeEndpoint("0.0.0.0:27902", "panel.example.com", "198.51.100.10")

	// Default: public access is open.
	extReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com:27902/api/v1/servers", nil)
	extReq.RemoteAddr = "203.0.113.99:54321"
	if !svc.IsPanelRequestAllowed(extReq) {
		t.Fatal("expected external request allowed when block_public_panel=false")
	}

	// Enable Switch 1: close public panel access.
	cfg, err := svc.UpdatePanelAccessConfig(ctx, nodemgt.PanelAccessConfigInput{
		BlockPublicPanel: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("enable block_public_panel: %v", err)
	}
	if !cfg.BlockPublicPanel {
		t.Fatal("expected block_public_panel=true")
	}

	// Arbitrary external IP is blocked.
	if svc.IsPanelRequestAllowed(extReq) {
		t.Fatal("expected arbitrary external IP blocked when block_public_panel=true")
	}

	// Loopback is allowed.
	loReq := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:27902/api/v1/servers", nil)
	loReq.RemoteAddr = "127.0.0.1:50000"
	if !svc.IsPanelRequestAllowed(loReq) {
		t.Fatal("expected loopback request allowed")
	}

	// Managed server IP (node-relay = 1.1.1.10) is allowed so proxy traffic reaches panel.
	proxyReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com:27902/api/v1/servers", nil)
	proxyReq.RemoteAddr = "1.1.1.10:41234"
	if !svc.IsPanelRequestAllowed(proxyReq) {
		t.Fatal("expected managed server IP allowed")
	}

	// Agent WS endpoint is always allowed from any IP.
	agentReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com:27902/api/agent/ws", nil)
	agentReq.RemoteAddr = "203.0.113.99:54321"
	if !svc.IsPanelRequestAllowed(agentReq) {
		t.Fatal("expected /api/agent/ws allowed even when block_public_panel=true")
	}

	// Re-open public access (as Telegram bot /panel does).
	if _, err := svc.SetPublicPanelAccess(ctx, true); err != nil {
		t.Fatalf("SetPublicPanelAccess(true): %v", err)
	}
	if !svc.IsPanelRequestAllowed(extReq) {
		t.Fatal("expected external request allowed again after SetPublicPanelAccess(true)")
	}
}

func TestPanelAccessKernelFirewallDropRules(t *testing.T) {
	_, _, hub, _, svc := setupTestEnv(t)
	ctx := context.Background()
	// Pretend panel runs on node-relay (1.1.1.10:27902).
	svc.SetPanelRuntimeEndpoint("0.0.0.0:27902", "panel.example.com", "1.1.1.10")

	// Before enabling Switch 1: no lockdown firewall rules.
	if rules := svc.PanelLockdownFirewallRules(ctx, "node-relay"); len(rules) != 0 {
		t.Fatalf("expected 0 lockdown firewall rules when disabled, got %d", len(rules))
	}

	// Enable Switch 1 -> panel host detected as node-relay, firewall_enforced=true, firewall.apply pushed!
	cfg, err := svc.UpdatePanelAccessConfig(ctx, nodemgt.PanelAccessConfigInput{
		BlockPublicPanel: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("enable block_public_panel: %v", err)
	}
	if !cfg.FirewallEnforced || cfg.PanelHostNodeUUID != "node-relay" {
		t.Fatalf("expected FirewallEnforced=true on node-relay, got %+v", cfg)
	}
	if hub.countFrames("node-relay", "firewall.apply") == 0 {
		t.Fatal("expected firewall.apply pushed to panel host node-relay")
	}

	// Verify generated Priority-1 allow rules for managed server IPs + DROP rules for v4/v6.
	rules := svc.PanelLockdownFirewallRules(ctx, "node-relay")
	var allowRelay, allowLand, denyV4, denyV6 bool
	for _, r := range rules {
		if r.Priority != 1 || r.Port != "27902" || r.Protocol != "tcp" {
			t.Fatalf("unexpected lockdown rule metadata: %+v", r)
		}
		if r.Action == "allow" && r.Source == "1.1.1.10/32" {
			allowRelay = true
		}
		if r.Action == "allow" && r.Source == "2.2.2.20/32" {
			allowLand = true
		}
		if r.ID == "sys-panel-z-deny-v4" && r.Action == "deny" && r.Stack == "v4" && r.Source == "" {
			denyV4 = true
		}
		if r.ID == "sys-panel-z-deny-v6" && r.Action == "deny" && r.Stack == "v6" && r.Source == "" {
			denyV6 = true
		}
	}
	if !allowRelay || !allowLand || !denyV4 || !denyV6 {
		t.Fatalf("missing expected lockdown firewall rules: allowRelay=%v allowLand=%v denyV4=%v denyV6=%v rules=%+v",
			allowRelay, allowLand, denyV4, denyV6, rules)
	}

	// Non-host node (node-land) must NOT receive panel lockdown rules.
	if otherRules := svc.PanelLockdownFirewallRules(ctx, "node-land"); len(otherRules) != 0 {
		t.Fatalf("expected 0 panel lockdown rules on non-host node-land, got %d", len(otherRules))
	}
}

func TestPanelAccessAdminProxySystemRoutesAndSnapshot(t *testing.T) {
	_, _, _, _, svc := setupTestEnv(t)
	ctx := context.Background()
	svc.SetPanelRuntimeEndpoint("0.0.0.0:27902", "panel.example.com", "198.51.100.10")

	// Create an inbound + virtual inbound on node-relay.
	inb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay",
		Core:     "sing-box",
		Protocol: "vless",
		Name:     "Relay-VLESS",
		Port:     44300,
		Enabled:  boolPtr(true),
		Security: "none",
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	vinb, err := svc.CreateVirtualInbound(ctx, inb.ID, "VIP-Line")
	if err != nil {
		t.Fatalf("create virtual inbound: %v", err)
	}

	vid := vinb.ID
	grants := []nodemgt.GrantRef{
		{InboundID: inb.ID},
		{InboundID: inb.ID, VirtualInboundID: &vid},
	}
	// Create two proxy users: adminUser and normalUser, both granted physical + virtual inbounds.
	adminUser, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "alice-admin",
		Status:   "active",
		Grants:   &grants,
	})
	if err != nil {
		t.Fatalf("create admin user: %v", err)
	}
	normalUser, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "bob-normal",
		Status:   "active",
		Grants:   &grants,
	})
	if err != nil {
		t.Fatalf("create normal user: %v", err)
	}

	// Turning on Switch 2 with empty user list must fail validation.
	if _, err := svc.UpdatePanelAccessConfig(ctx, nodemgt.PanelAccessConfigInput{
		AdminProxyOnly:    boolPtr(true),
		AdminProxyUserIDs: slicePtr([]string{}),
	}); err == nil {
		t.Fatal("expected error when admin_proxy_only=true with empty user list")
	}

	// Enable Switch 2 for alice-admin only.
	cfg, err := svc.UpdatePanelAccessConfig(ctx, nodemgt.PanelAccessConfigInput{
		AdminProxyOnly:    boolPtr(true),
		AdminProxyUserIDs: slicePtr([]string{adminUser.ID}),
		PanelHostOverride: strPtr("panel.example.com, 198.51.100.10"),
	})
	if err != nil {
		t.Fatalf("enable admin_proxy_only: %v", err)
	}
	if !cfg.AdminProxyOnly || len(cfg.AdminProxyUserIDs) != 1 || cfg.EffectivePort != 27902 {
		t.Fatalf("unexpected panel access cfg: %+v", cfg)
	}

	// Verify two system-managed routes appear in ListRoutes.
	routes, err := svc.ListRoutes(ctx, "")
	if err != nil {
		t.Fatalf("list routes: %v", err)
	}
	var allowRoute, blockRoute *nodemgt.Route
	for i := range routes {
		if routes[i].ID == nodemgt.SystemRouteIDPanelAdminAllow {
			allowRoute = &routes[i]
		}
		if routes[i].ID == nodemgt.SystemRouteIDPanelAdminBlock {
			blockRoute = &routes[i]
		}
	}
	if allowRoute == nil || blockRoute == nil {
		t.Fatalf("expected both system routes, got %+v", routes)
	}
	if !allowRoute.SystemManaged || !blockRoute.SystemManaged {
		t.Fatal("expected SystemManaged=true on both system routes")
	}
	if allowRoute.Priority >= blockRoute.Priority {
		t.Fatalf("expected allow priority (%d) < block priority (%d)", allowRoute.Priority, blockRoute.Priority)
	}
	if len(allowRoute.UserNames) != 1 || allowRoute.UserNames[0] != "alice-admin" {
		t.Fatalf("expected resolved UserNames=[alice-admin], got %+v", allowRoute.UserNames)
	}

	// System-managed routes cannot be edited or deleted via regular route APIs.
	if _, _, err := svc.UpdateRoute(ctx, allowRoute.ID, nodemgt.RouteInput{
		Name:              "tamper",
		TargetOutboundTag: "direct",
	}); err == nil {
		t.Fatal("expected 403 updating system route, got nil")
	} else {
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusForbidden {
			t.Fatalf("expected 403 updating system route, got %v", err)
		}
	}
	if err := svc.DeleteRoute(ctx, blockRoute.ID); err == nil {
		t.Fatal("expected 403 deleting system route, got nil")
	} else {
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusForbidden {
			t.Fatalf("expected 403 deleting system route, got %v", err)
		}
	}

	// Compile snapshot for node-relay and verify split :dom + :ip rules and physical+virtual auth_users.
	snap, err := svc.CompileNodeSnapshot(ctx, "node-relay")
	if err != nil {
		t.Fatalf("compile snapshot: %v", err)
	}
	var allowDom, allowIP, blockDom, blockIP bool
	for _, rr := range snap.Routes {
		switch rr.ID {
		case nodemgt.SystemRouteIDPanelAdminAllow + ":dom":
			allowDom = true
			if rr.OutboundTag != "direct" || rr.Ports != "27902" {
				t.Fatalf("unexpected allow:dom route: %+v", rr)
			}
			// Must contain BOTH physical (<uid>) and virtual (<uid>@v<vid>) auth_users for alice-admin, and NOT bob-normal.
			joined := strings.Join(rr.AuthUsers, ",")
			if !strings.Contains(joined, adminUser.ID) || !strings.Contains(joined, adminUser.ID+"@v") {
				t.Fatalf("expected physical + virtual auth_user for alice-admin, got %+v", rr.AuthUsers)
			}
			if strings.Contains(joined, normalUser.ID) {
				t.Fatalf("bob-normal must NOT be in admin allow auth_users: %+v", rr.AuthUsers)
			}
		case nodemgt.SystemRouteIDPanelAdminAllow + ":ip":
			allowIP = true
		case nodemgt.SystemRouteIDPanelAdminBlock + ":dom":
			blockDom = true
			if rr.OutboundTag != "block" {
				t.Fatalf("expected block outbound on block:dom, got %+v", rr)
			}
		case nodemgt.SystemRouteIDPanelAdminBlock + ":ip":
			blockIP = true
		}
	}
	if !allowDom || !allowIP || !blockDom || !blockIP {
		t.Fatalf("expected all 4 split panel routes (dom+ip allow & block), got allowDom=%v allowIP=%v blockDom=%v blockIP=%v", allowDom, allowIP, blockDom, blockIP)
	}

	// Turning off Switch 2 removes both system-managed routes.
	if _, err := svc.UpdatePanelAccessConfig(ctx, nodemgt.PanelAccessConfigInput{
		AdminProxyOnly: boolPtr(false),
	}); err != nil {
		t.Fatalf("disable admin_proxy_only: %v", err)
	}
	routesAfter, err := svc.ListRoutes(ctx, "")
	if err != nil {
		t.Fatalf("list routes after disable: %v", err)
	}
	for _, r := range routesAfter {
		if r.SystemManaged {
			t.Fatalf("expected system routes removed after disable, still found %+v", r)
		}
	}
}
