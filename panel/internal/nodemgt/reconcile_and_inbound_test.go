package nodemgt_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestReconnectReplaysCertsBeforeSnapshot(t *testing.T) {
	_, _, hub, cfSvc, svc := setupTestEnv(t)
	ctx := context.Background()
	svc.RegisterWSSHandlers(hub)

	cred, err := cfSvc.CreateCredential(ctx, cf.CredentialInput{
		Name: "ReconcileCF", RootDomain: "reconcile.example.com", ZoneID: "z-rec", Token: "cf_token_secret_rec",
	})
	if err != nil {
		t.Fatalf("create cf cred: %v", err)
	}

	// Create root wildcard cert (issued via fake ACME) and bind it to node-land while offline.
	rootCert, _, err := svc.CreateCert(ctx, nodemgt.CertInput{
		Mode: "root", Domain: "*.reconcile.example.com", CFCredentialID: cred.ID,
	})
	if err != nil {
		t.Fatalf("CreateCert root: %v", err)
	}

	// Disconnect node-land BEFORE binding so cert is NOT pushed live.
	hub.mu.Lock()
	delete(hub.online, "node-land")
	hub.mu.Unlock()

	bound, err := svc.BindRootCertToNode(ctx, rootCert.ID, nodemgt.BindRootCertInput{
		NodeUUID:    "node-land",
		ShareDomain: "edge.reconcile.example.com",
	})
	if err != nil {
		t.Fatalf("BindRootCertToNode offline: %v", err)
	}

	// Clear any sent frames and bring node-land back online -> fire OnNodeState(true).
	hub.mu.Lock()
	hub.sent = nil
	hub.online["node-land"] = true
	hooks := append([]func(context.Context, string, bool){}, func(c context.Context, u string, o bool) {
		for _, fn := range hub.stateHooks {
			fn(c, u, o)
		}
	})
	hub.mu.Unlock()

	for _, fn := range hooks {
		fn(ctx, "node-land", true)
	}

	hub.mu.Lock()
	frames := append([]sentFrame(nil), hub.sent...)
	hub.mu.Unlock()

	certIdx := -1
	snapIdx := -1
	for i, sf := range frames {
		if sf.NodeUUID != "node-land" {
			continue
		}
		f := sf.Frame
		if f.Type == wsproto.TypeProxyCertApply && certIdx == -1 {
			var p wsproto.ProxyCertApplyPayload
			if err := f.DecodePayload(&p); err != nil {
				t.Fatalf("decode cert apply: %v", err)
			}
			if p.CertID == bound.ID && p.CertPEM != "" && p.KeyPEM != "" && p.Domain == "edge.reconcile.example.com" {
				certIdx = i
			}
		}
		if f.Type == wsproto.TypeProxyConfigApply && snapIdx == -1 {
			snapIdx = i
		}
	}
	if certIdx == -1 || snapIdx == -1 {
		t.Fatalf("expected both proxy.cert.apply and proxy.config.apply on reconnect, got frames=%v", frames)
	}
	if certIdx > snapIdx {
		t.Fatalf("expected proxy.cert.apply (idx %d) BEFORE proxy.config.apply (idx %d)", certIdx, snapIdx)
	}
}

func TestCertReloadedEventCanonicalAndLegacyParsing(t *testing.T) {
	_, _, _, _, svc := setupTestEnv(t)
	ctx := context.Background()

	cert, _, err := svc.CreateCert(ctx, nodemgt.CertInput{
		Mode: "file", Domain: "watch.example.com", NodeUUID: "node-relay",
		CertPath: "/etc/ssl/watch.crt", KeyPath: "/etc/ssl/watch.key",
	})
	if err != nil {
		t.Fatalf("CreateCert file: %v", err)
	}

	// 1. Canonical format: fingerprint_sha256 + RFC3339 string expires_at.
	expCanonical := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	f1, _ := wsproto.NewFrame(wsproto.TypeEventNotify, "", 1, wsproto.EventNotifyPayload{
		Kind: wsproto.EventCertReloaded,
		Meta: map[string]any{
			"cert_id":            cert.ID,
			"fingerprint_sha256": "aaaa1111bbbb2222",
			"issuer":             "Let's Encrypt R10",
			"expires_at":         expCanonical.Format(time.RFC3339),
		},
	})
	if _, err := svc.HandleEventNotify(ctx, "node-relay", f1); err != nil {
		t.Fatalf("HandleEventNotify canonical: %v", err)
	}
	got1, err := svc.GetCert(ctx, cert.ID)
	if err != nil {
		t.Fatalf("GetCert 1: %v", err)
	}
	if got1.FingerprintSHA256 != "aaaa1111bbbb2222" || got1.Issuer != "Let's Encrypt R10" || got1.ExpiresAt == nil || *got1.ExpiresAt != "2027-03-01T12:00:00Z" {
		t.Fatalf("canonical cert_reloaded did not update cert: %+v", got1)
	}

	// 2. Legacy format: sha256 + unix int64 expires_at (JSON unmarshals as float64).
	expLegacy := time.Date(2028, 6, 15, 8, 30, 0, 0, time.UTC)
	f2, _ := wsproto.NewFrame(wsproto.TypeEventNotify, "", 2, wsproto.EventNotifyPayload{
		Kind: wsproto.EventCertReloaded,
		Meta: map[string]any{
			"cert_id":    cert.ID,
			"sha256":     "cccc3333dddd4444",
			"issuer":     "ZeroSSL",
			"expires_at": expLegacy.Unix(),
		},
	})
	if _, err := svc.HandleEventNotify(ctx, "node-relay", f2); err != nil {
		t.Fatalf("HandleEventNotify legacy: %v", err)
	}
	got2, err := svc.GetCert(ctx, cert.ID)
	if err != nil {
		t.Fatalf("GetCert 2: %v", err)
	}
	if got2.FingerprintSHA256 != "cccc3333dddd4444" || got2.Issuer != "ZeroSSL" || got2.ExpiresAt == nil || *got2.ExpiresAt != "2028-06-15T08:30:00Z" {
		t.Fatalf("legacy cert_reloaded did not update cert: %+v", got2)
	}
}

func TestInboundValidationTLSCertRequiredAndUsableIPChecks(t *testing.T) {
	store, _, _, _, svc := setupTestEnv(t)
	ctx := context.Background()

	// 1. security == "tls" with empty cert_id MUST be rejected.
	_, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "tls-no-cert", Protocol: "trojan", Core: "xray",
		Port: 28443, Stack: "ipv4", Security: "tls",
	})
	apiErr, ok := err.(*apierr.Error)
	if !ok || apiErr.Code != apierr.CodeValidationFailed || apiErr.Field != "cert_id" {
		t.Fatalf("expected VALIDATION_FAILED on cert_id for TLS without cert_id, got %v", err)
	}

	// 2. Server with loopback/unspecified/link-local IPv4 or IPv6 MUST fail stack validation.
	badIPCases := []struct {
		uuid  string
		ipv4  string
		ipv6  string
		stack string
	}{
		{"node-loop4", "127.0.0.1", "", "ipv4"},
		{"node-unspec4", "0.0.0.0", "", "ipv4"},
		{"node-ll4", "169.254.10.1", "", "ipv4"},
		{"node-loop6", "203.0.113.1", "::1", "ipv6"},
		{"node-unspec6", "203.0.113.1", "::", "dual"},
		{"node-ll6", "203.0.113.1", "fe80::1", "dual"},
	}
	for _, tc := range badIPCases {
		_, err := store.DB.Exec(`
			INSERT INTO servers(uuid, name, token_hash, ipv4, ipv6, online, created_at, updated_at)
			VALUES(?, ?, ?, ?, ?, 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
		`, tc.uuid, tc.uuid, "tok-"+tc.uuid, tc.ipv4, tc.ipv6)
		if err != nil {
			t.Fatalf("insert %s: %v", tc.uuid, err)
		}
		_, _, err = svc.CreateInbound(ctx, nodemgt.InboundInput{
			NodeUUID: tc.uuid, Name: "bad-stack-" + tc.uuid, Protocol: "shadowsocks",
			Port: 29001, Stack: tc.stack,
		})
		if err == nil {
			t.Fatalf("expected stack=%s to fail for server %s (ipv4=%q ipv6=%q)", tc.stack, tc.uuid, tc.ipv4, tc.ipv6)
		}
	}
}

func TestSS2022CipherSwitchRegeneratesUserCredentialsAndCustomServerKey(t *testing.T) {
	_, _, _, _, svc := setupTestEnv(t)
	ctx := context.Background()

	// 1. Custom SS-2022 server key validation: reject wrong byte length (32B key for 128-bit cipher).
	key32, _ := crypto.RandomSS2022Key("2022-blake3-aes-256-gcm")
	if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "ss-bad-key", Protocol: "shadowsocks", Port: 29100,
		SSServerKey: key32,
		Settings:    nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm"},
	}); err == nil {
		t.Fatal("expected 32-byte ss_server_key to fail for 2022-blake3-aes-128-gcm")
	}

	// 2. Valid 16-byte custom ss_server_key accepted and reflected in HasSSServerKey + snapshot.
	key16, _ := crypto.RandomSS2022Key("2022-blake3-aes-128-gcm")
	ssInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "SS-2022-Switch", Protocol: "shadowsocks", Port: 29101,
		SSServerKey: key16,
		Settings:    nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm"},
	})
	if err != nil {
		t.Fatalf("CreateInbound ss-2022: %v", err)
	}
	if !ssInb.HasSSServerKey {
		t.Fatalf("expected HasSSServerKey=true on Inbound response")
	}
	snap1, err := svc.CompileNodeSnapshot(ctx, "node-relay")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot 1: %v", err)
	}
	if snap1.Inbounds[0].Settings["server_password"] != key16 {
		t.Fatalf("expected custom ss_server_key %q in snapshot, got %v", key16, snap1.Inbounds[0].Settings["server_password"])
	}

	// Create a virtual inbound and grant a user BOTH physical and virtual inbounds.
	vinb, err := svc.CreateVirtualInbound(ctx, ssInb.ID, "专线虚拟入站")
	if err != nil {
		t.Fatalf("CreateVirtualInbound: %v", err)
	}
	vid := vinb.ID
	grants := []nodemgt.GrantRef{
		{InboundID: ssInb.ID},
		{InboundID: ssInb.ID, VirtualInboundID: &vid},
	}
	_, _, err = svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "ss-user-1",
		Grants:   &grants,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Verify initial user credentials decode to 16 bytes.
	snap16, err := svc.CompileNodeSnapshot(ctx, "node-relay")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot 16B: %v", err)
	}
	if len(snap16.Inbounds[0].Credentials) != 2 {
		t.Fatalf("expected 2 credentials, got %d", len(snap16.Inbounds[0].Credentials))
	}
	for _, c := range snap16.Inbounds[0].Credentials {
		raw, derr := base64.StdEncoding.DecodeString(c.Password)
		if derr != nil || len(raw) != 16 {
			t.Fatalf("expected 16B SS-2022 user credential, got len=%d err=%v", len(raw), derr)
		}
	}

	// Editing name with empty ss_server_key and same cipher MUST preserve custom key16.
	if _, _, err := svc.UpdateInbound(ctx, ssInb.ID, nodemgt.InboundInput{
		Name: "SS-2022-Renamed",
	}); err != nil {
		t.Fatalf("UpdateInbound rename: %v", err)
	}
	snapRenamed, _ := svc.CompileNodeSnapshot(ctx, "node-relay")
	if snapRenamed.Inbounds[0].Settings["server_password"] != key16 {
		t.Fatalf("expected custom ss_server_key preserved on rename edit")
	}

	// 3. Switch cipher 128 -> 256: BOTH server key AND ALL user credentials MUST regenerate to 32B!
	if _, _, err := svc.UpdateInbound(ctx, ssInb.ID, nodemgt.InboundInput{
		Settings: nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-256-gcm"},
	}); err != nil {
		t.Fatalf("UpdateInbound 128->256: %v", err)
	}
	snap32, err := svc.CompileNodeSnapshot(ctx, "node-relay")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot 32B: %v", err)
	}
	srvKeyAfter, _ := snap32.Inbounds[0].Settings["server_password"].(string)
	if raw, derr := base64.StdEncoding.DecodeString(srvKeyAfter); derr != nil || len(raw) != 32 {
		t.Fatalf("expected 32B regenerated server key after 128->256 switch, got len=%d err=%v", len(raw), derr)
	}
	for _, c := range snap32.Inbounds[0].Credentials {
		raw, derr := base64.StdEncoding.DecodeString(c.Password)
		if derr != nil || len(raw) != 32 {
			t.Fatalf("expected 32B regenerated user credential after 128->256 switch, got len=%d err=%v", len(raw), derr)
		}
	}

	// 4. Switch back 256 -> 128 with custom key16 -> server key = key16 and user credentials = 16B!
	if _, _, err := svc.UpdateInbound(ctx, ssInb.ID, nodemgt.InboundInput{
		SSServerKey: key16,
		Settings:    nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm"},
	}); err != nil {
		t.Fatalf("UpdateInbound 256->128: %v", err)
	}
	snapBack16, _ := svc.CompileNodeSnapshot(ctx, "node-relay")
	if snapBack16.Inbounds[0].Settings["server_password"] != key16 {
		t.Fatalf("expected custom key16 on 256->128 switch")
	}
	for _, c := range snapBack16.Inbounds[0].Credentials {
		raw, derr := base64.StdEncoding.DecodeString(c.Password)
		if derr != nil || len(raw) != 16 {
			t.Fatalf("expected 16B regenerated user credential after 256->128 switch, got len=%d err=%v", len(raw), derr)
		}
	}
}

func TestHTTPSocksEditPreservesAccountsAndMetadataExposure(t *testing.T) {
	_, _, _, _, svc := setupTestEnv(t)
	ctx := context.Background()

	// Create SOCKS inbound with 2 explicit accounts.
	socksInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "SOCKS-Static", Protocol: "socks", Port: 29201,
		Accounts: []nodemgt.StaticAccount{
			{User: "alice", Pass: "alice-secret-1"},
			{User: "bob", Pass: "bob-secret-2"},
		},
	})
	if err != nil {
		t.Fatalf("CreateInbound socks: %v", err)
	}
	if socksInb.AccountsCount != 2 {
		t.Fatalf("expected AccountsCount=2, got %d", socksInb.AccountsCount)
	}

	// Update SOCKS inbound omitting Accounts (nil) -> MUST PRESERVE stored alice & bob accounts!
	updated, _, err := svc.UpdateInbound(ctx, socksInb.ID, nodemgt.InboundInput{
		Name: "SOCKS-Static-Edited",
	})
	if err != nil {
		t.Fatalf("UpdateInbound socks omit accounts: %v", err)
	}
	if updated.AccountsCount != 2 {
		t.Fatalf("expected AccountsCount=2 preserved after edit with nil accounts, got %d", updated.AccountsCount)
	}
	snap, err := svc.CompileNodeSnapshot(ctx, "node-relay")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot: %v", err)
	}
	if len(snap.Inbounds[0].Credentials) != 2 ||
		snap.Inbounds[0].Credentials[0].AuthUser != "alice" ||
		snap.Inbounds[0].Credentials[0].Password != "alice-secret-1" ||
		snap.Inbounds[0].Credentials[1].AuthUser != "bob" ||
		snap.Inbounds[0].Credentials[1].Password != "bob-secret-2" {
		t.Fatalf("stored SOCKS accounts were overwritten on edit: %+v", snap.Inbounds[0].Credentials)
	}

	// Update SOCKS inbound with explicit non-nil Accounts -> replaces stored accounts.
	replaced, _, err := svc.UpdateInbound(ctx, socksInb.ID, nodemgt.InboundInput{
		Accounts: []nodemgt.StaticAccount{{User: "charlie", Pass: "charlie-pass"}},
	})
	if err != nil {
		t.Fatalf("UpdateInbound socks replace accounts: %v", err)
	}
	if replaced.AccountsCount != 1 {
		t.Fatalf("expected AccountsCount=1 after replace, got %d", replaced.AccountsCount)
	}
	snap2, _ := svc.CompileNodeSnapshot(ctx, "node-relay")
	if len(snap2.Inbounds[0].Credentials) != 1 || snap2.Inbounds[0].Credentials[0].AuthUser != "charlie" {
		t.Fatalf("expected replaced account charlie, got %+v", snap2.Inbounds[0].Credentials)
	}

	// Verify RealityPublicKey top-level metadata on REALITY inbound.
	realityInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "VLESS-REALITY-Meta", Protocol: "vless", Core: "xray",
		Port: 29202, Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443"},
	})
	if err != nil {
		t.Fatalf("CreateInbound reality: %v", err)
	}
	if realityInb.RealityPublicKey == "" || realityInb.RealityPublicKey != realityInb.Settings.RealityPublicKey {
		t.Fatalf("expected non-empty top-level RealityPublicKey matching settings, got %q vs %q",
			realityInb.RealityPublicKey, realityInb.Settings.RealityPublicKey)
	}
}
