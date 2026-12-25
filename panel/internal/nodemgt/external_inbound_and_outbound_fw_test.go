package nodemgt_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/panel/internal/ops"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestExternalInboundAndOutboundAutoFirewallLifecycle(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "ext-inb-fw.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	var masterKey [32]byte
	for i := range masterKey {
		masterKey[i] = byte(i + 31)
	}
	keys, err := crypto.NewKeyRing(masterKey[:])
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}

	svc := nodemgt.NewService(store.DB, keys, nil, nil)
	opsSvc := ops.NewService(store.DB, keys, nil, nil, nil, nil)

	now := db.FormatUTC(db.NowUTC())
	capsJSON := `{"remote_protocol":2,"firewall":true,"firewall_version":1}`
	for _, s := range []struct {
		uuid, name, ip4, ip6 string
	}{
		{"node-relay-1", "relay1", "198.51.100.10", "2001:db8:1::10"},
		{"node-landing-1", "landing1", "198.51.100.20", "2001:db8:2::20"},
	} {
		if _, err := store.DB.ExecContext(ctx, `
			INSERT INTO servers(uuid, name, token_hash, ipv4, ipv6, capabilities_json, created_at, updated_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		`, s.uuid, s.name, "hash-"+s.uuid, s.ip4, s.ip6, capsJSON, now, now); err != nil {
			t.Fatalf("insert server %s: %v", s.uuid, err)
		}
	}

	// 1. Parse external share URI (Hysteria2 with insecure=1 and IP host -> auto-populates egress_ips).
	parsed, err := nodemgt.ParseShareURIForInbound("hy2://extpass123@203.0.113.9:8443?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=obfspw#外部中转HY2")
	if err != nil {
		t.Fatalf("parse share uri for inbound: %v", err)
	}
	if parsed.SourceType != nodemgt.InboundSourceExternal || parsed.Protocol != "hysteria2" || parsed.PublicHost != "203.0.113.9" || parsed.Port != 8443 {
		t.Fatalf("unexpected parsed draft: %+v", parsed)
	}
	if !parsed.Settings.Insecure || len(parsed.Settings.EgressIPs) != 1 || parsed.Settings.EgressIPs[0] != "203.0.113.9" {
		t.Fatalf("expected insecure=true and egress_ips=[203.0.113.9], got %+v", parsed.Settings)
	}

	// 1b. Parse Shadowrocket Base64 VLESS PQ + XHTTP + REALITY URI (remarks/obfs/peer/pbk/sid/fingerprint/obfsParam).
	srAuth := "bWxrZW03Njh4MjU1MTlwbHVzLm5hdGl2ZS4wcnR0LlRFU1RLRVk6MTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1QDIwMy4wLjExMy43NDozMTc2OA"
	srURI := "vless://" + srAuth + "?path=/CdgU9hCjq8n7JT&remarks=%E9%97%AA%E7%9B%BE%E4%B8%AD%E8%BD%AC&obfsParam=%7B%22%22:%7B%22xPaddingBytes%22:%22100-1000%22%7D%7D&obfs=xhttp&tls=1&peer=notes.example.com&udp=1&mode=auto&pbk=TestPubKey123&sid=6a&fingerprint=chrome"
	srParsed, err := nodemgt.ParseShareURIForInbound(srURI)
	if err != nil {
		t.Fatalf("parse Shadowrocket base64 vless uri: %v", err)
	}
	if srParsed.Protocol != "vless" || srParsed.PublicHost != "203.0.113.74" || srParsed.Port != 31768 ||
		srParsed.Name != "闪盾中转" || srParsed.ExternalUUID != "11111111-2222-3333-4444-555555555555" ||
		srParsed.Transport != "xhttp" || srParsed.Security != "reality" {
		t.Fatalf("unexpected Shadowrocket parsed top fields: %+v", srParsed)
	}
	if srParsed.Settings.SNI != "notes.example.com" || srParsed.Settings.Fingerprint != "chrome" ||
		srParsed.Settings.RealityPublicKey != "TestPubKey123" || srParsed.Settings.RealityShortID != "6a" ||
		srParsed.Settings.HTTPPath != "/CdgU9hCjq8n7JT" || srParsed.Settings.HTTPMode != "auto" ||
		srParsed.Settings.VLESSEncryption != "mlkem768x25519plus.native.0rtt.TESTKEY" ||
		srParsed.Settings.XHTTPExtra == "" ||
		len(srParsed.Settings.EgressIPs) != 1 || srParsed.Settings.EgressIPs[0] != "203.0.113.74" {
		t.Fatalf("unexpected Shadowrocket parsed settings: %+v", srParsed.Settings)
	}

	extInb, _, err := svc.CreateInbound(ctx, *parsed)
	if err != nil {
		t.Fatalf("create external inbound: %v", err)
	}
	if extInb.SourceType != nodemgt.InboundSourceExternal || extInb.NodeUUID != "" || !extInb.HasExternalSecret {
		t.Fatalf("unexpected created external inbound: %+v", extInb)
	}

	// External inbound must NEVER appear in managed server snapshots, virtual inbounds, or routing sources.
	snap, err := svc.CompileNodeSnapshot(ctx, "node-landing-1")
	if err != nil {
		t.Fatalf("compile snapshot: %v", err)
	}
	if len(snap.Inbounds) != 0 {
		t.Fatalf("external inbound leaked into managed node snapshot: %+v", snap.Inbounds)
	}
	if _, err := svc.CreateVirtualInbound(ctx, extInb.ID, "非法虚拟入站"); err == nil {
		t.Fatalf("expected virtual inbound creation to be rejected on external inbound")
	}
	if _, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name:              "bad-ext-route",
		TargetOutboundTag: "direct",
		Sources:           []nodemgt.RouteSourceRef{{InboundID: extInb.ID}},
	}); err == nil {
		t.Fatalf("expected route referencing external inbound to be rejected")
	}

	// Granting external inbound to a proxy user must succeed without creating user_inbound_credentials.
	grants := []nodemgt.GrantRef{{InboundID: extInb.ID}}
	user, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "ext-tester",
		Grants:   &grants,
	})
	if err != nil {
		t.Fatalf("create user with external inbound grant: %v", err)
	}
	var credCnt int
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM user_inbound_credentials WHERE user_id = ?`, user.ID).Scan(&credCnt)
	if credCnt != 0 {
		t.Fatalf("expected 0 user_inbound_credentials for external inbound grant, got %d", credCnt)
	}

	// Updating external inbound with blank password must preserve its existing encrypted secret.
	extUpdated, _, err := svc.UpdateInbound(ctx, extInb.ID, nodemgt.InboundInput{
		Name: "外部中转HY2-改名",
	})
	if err != nil {
		t.Fatalf("update external inbound preserving secret: %v", err)
	}
	if !extUpdated.HasExternalSecret {
		t.Fatalf("expected external secret preserved after partial update")
	}

	// 2. Create managed landing inbound L with firewall_public = true (public open).
	landingInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:       "node-landing-1",
		Name:           "落地-VLESS",
		Protocol:       "vless",
		Port:           443,
		Stack:          "ipv4",
		Transport:      "tcp",
		Security:       "reality",
		FirewallPublic: boolPtr(true),
		Settings: nodemgt.InboundSettings{
			RealityDest: "www.apple.com:443",
			SNI:         "www.apple.com",
		},
	})
	if err != nil {
		t.Fatalf("create landing inbound: %v", err)
	}
	if !landingInb.FirewallPublic || !landingInb.FirewallAllow {
		t.Fatalf("expected landing inbound firewall_public=true firewall_allow=true, got %+v", landingInb)
	}

	// 3. Create outbound O1 on node-relay-1 importing landingInb with firewall_auto_allow = true
	//    WHILE landingInb is still PUBLIC!
	obDraft, err := svc.BuildOutboundFromInbound(ctx, landingInb.ID)
	if err != nil {
		t.Fatalf("build outbound from inbound: %v", err)
	}
	obDraft.Tag = "to-landing-1"
	obDraft.NodeUUIDs = []string{"node-relay-1"}
	obDraft.FirewallAutoAllow = boolPtr(true)
	ob1, _, err := svc.CreateOutbound(ctx, *obDraft)
	if err != nil {
		t.Fatalf("create outbound with firewall_auto_allow: %v", err)
	}
	if !ob1.FirewallAutoAllow {
		t.Fatalf("expected ob1.FirewallAutoAllow=true")
	}

	// Verify landingInb immediately reports ob1 in FirewallLinkedOutbounds even while public,
	// AND Firewall Management immediately records BOTH the outbound allow rule and public allow rule (NO deny-others).
	landingReloaded, err := svc.GetInbound(ctx, landingInb.ID)
	if err != nil {
		t.Fatalf("get landing inbound: %v", err)
	}
	if len(landingReloaded.FirewallLinkedOutbounds) != 1 || landingReloaded.FirewallLinkedOutbounds[0].OutboundID != ob1.ID {
		t.Fatalf("expected 1 linked outbound while public, got %+v", landingReloaded.FirewallLinkedOutbounds)
	}
	rules, err := opsSvc.ListFirewallRules(ctx, "node-landing-1", "")
	if err != nil {
		t.Fatalf("list firewall rules: %v", err)
	}
	var sawOutboundRule, sawPublicRule, sawDenyRule bool
	var outboundRuleID string
	for _, r := range rules {
		if r.Origin == "outbound" && r.OutboundID != nil && *r.OutboundID == ob1.ID && r.Source == "198.51.100.10/32" && r.Action == "allow" {
			sawOutboundRule = true
			outboundRuleID = r.ID
			if r.OutboundTag != "to-landing-1" {
				t.Fatalf("expected OutboundTag=to-landing-1, got %q", r.OutboundTag)
			}
		}
		if r.Origin == "inbound" && r.Action == "allow" && r.Source == "" {
			sawPublicRule = true
		}
		if r.Action == "deny" {
			sawDenyRule = true
		}
	}
	if !sawOutboundRule || !sawPublicRule || sawDenyRule {
		raw, _ := json.Marshal(rules)
		t.Fatalf("while public expected outbound+public allow and no deny, got: %s", string(raw))
	}

	// Firewall Management must protect origin='outbound' rules from direct deletion.
	if err := opsSvc.DeleteFirewallRule(ctx, "node-landing-1", outboundRuleID); err == nil {
		t.Fatalf("expected direct deletion of outbound-linked firewall rule to be rejected")
	}

	// 4. Turn OFF firewall_public on landingInb -> outbound allow rule MUST STAY OPEN + [deny-others] added!
	landingPrivate, _, err := svc.UpdateInbound(ctx, landingInb.ID, nodemgt.InboundInput{
		FirewallPublic: boolPtr(false),
	})
	if err != nil {
		t.Fatalf("close public on landing inbound: %v", err)
	}
	if landingPrivate.FirewallPublic || !landingPrivate.FirewallAllow {
		t.Fatalf("expected firewall_public=false and firewall_allow=true (outbound still active), got public=%v allow=%v",
			landingPrivate.FirewallPublic, landingPrivate.FirewallAllow)
	}
	rules, err = opsSvc.ListFirewallRules(ctx, "node-landing-1", "")
	if err != nil {
		t.Fatalf("list firewall rules after closing public: %v", err)
	}
	sawOutboundRule, sawPublicRule, sawDenyRule = false, false, false
	for _, r := range rules {
		if r.Origin == "outbound" && r.OutboundID != nil && *r.OutboundID == ob1.ID && r.Source == "198.51.100.10/32" && r.Action == "allow" {
			sawOutboundRule = true
		}
		if r.Origin == "inbound" && r.Action == "allow" && r.Source == "" {
			sawPublicRule = true
		}
		if r.Origin == "inbound" && r.Action == "deny" && r.Source == "" {
			sawDenyRule = true
		}
	}
	if !sawOutboundRule || sawPublicRule || !sawDenyRule {
		raw, _ := json.Marshal(rules)
		t.Fatalf("after closing public expected outbound allow + deny-others (no public allow), got: %s", string(raw))
	}

	// 5. Attach external inbound E1 to landingInb whitelist, then update E1 egress_ips -> landing rules cascade!
	if _, _, err := svc.UpdateInbound(ctx, landingInb.ID, nodemgt.InboundInput{
		FirewallAllowExternalInbounds: []string{extInb.ID},
	}); err != nil {
		t.Fatalf("attach external inbound to landing whitelist: %v", err)
	}
	rules, _ = opsSvc.ListFirewallRules(ctx, "node-landing-1", "")
	sawExt := false
	for _, r := range rules {
		if r.SourceInboundID != nil && *r.SourceInboundID == extInb.ID && r.Source == "203.0.113.9/32" {
			sawExt = true
		}
	}
	if !sawExt {
		raw, _ := json.Marshal(rules)
		t.Fatalf("expected external inbound 203.0.113.9/32 rule, got: %s", string(raw))
	}

	if _, _, err := svc.UpdateInbound(ctx, extInb.ID, nodemgt.InboundInput{
		Settings: nodemgt.InboundSettings{EgressIPs: []string{"203.0.113.88"}},
	}); err != nil {
		t.Fatalf("update external inbound egress_ips: %v", err)
	}
	rules, _ = opsSvc.ListFirewallRules(ctx, "node-landing-1", "")
	sawUpdatedExt := false
	for _, r := range rules {
		if r.SourceInboundID != nil && *r.SourceInboundID == extInb.ID && r.Source == "203.0.113.88/32" {
			sawUpdatedExt = true
		}
	}
	if !sawUpdatedExt {
		raw, _ := json.Marshal(rules)
		t.Fatalf("expected cascaded external inbound 203.0.113.88/32 rule, got: %s", string(raw))
	}

	// 6. Delete outbound O1 -> outbound rule disappears, external rule + deny-others stay.
	if err := svc.DeleteOutbound(ctx, ob1.ID); err != nil {
		t.Fatalf("delete outbound ob1: %v", err)
	}
	rules, _ = opsSvc.ListFirewallRules(ctx, "node-landing-1", "")
	for _, r := range rules {
		if r.Origin == "outbound" {
			t.Fatalf("expected outbound rule removed after deleting ob1, got: %+v", r)
		}
	}
	if len(rules) != 2 {
		raw, _ := json.Marshal(rules)
		t.Fatalf("expected 2 rules remaining (external allow + deny-others), got: %s", string(raw))
	}

	// 7. Delete external inbound E1 -> landingInb has 0 allowlists and is not public -> 0 firewall rules!
	if _, err := svc.DeleteInbound(ctx, extInb.ID, false); err != nil {
		t.Fatalf("delete external inbound: %v", err)
	}
	rules, _ = opsSvc.ListFirewallRules(ctx, "node-landing-1", "")
	if len(rules) != 0 {
		raw, _ := json.Marshal(rules)
		t.Fatalf("expected 0 firewall rules after removing all linked sources while not public, got: %s", string(raw))
	}
}
