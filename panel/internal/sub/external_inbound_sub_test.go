package sub_test

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/panel/internal/sub"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestExternalInboundSubscriptionCompilation(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "sub-ext.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	var masterKey [32]byte
	for i := range masterKey {
		masterKey[i] = byte(i + 41)
	}
	keys, err := crypto.NewKeyRing(masterKey[:])
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}

	nmSvc := nodemgt.NewService(store.DB, keys, nil, nil)
	subSvc := sub.NewService(store.DB, keys, nil)

	now := db.FormatUTC(db.NowUTC())
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO servers(uuid, name, token_hash, ipv4, created_at, updated_at)
		VALUES('srv-1', 'US-Node', 'hash-srv-1', '198.51.100.5', ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert server: %v", err)
	}

	managedInb, _, err := nmSvc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:  "srv-1",
		Name:      "托管-VLESS",
		Protocol:  "vless",
		Port:      443,
		Transport: "tcp",
		Security:  "reality",
		Settings: nodemgt.InboundSettings{
			RealityDest: "www.apple.com:443",
			SNI:         "www.apple.com",
		},
	})
	if err != nil {
		t.Fatalf("create managed inbound: %v", err)
	}

	extHy2, _, err := nmSvc.CreateInbound(ctx, nodemgt.InboundInput{
		SourceType:       nodemgt.InboundSourceExternal,
		Name:             "外部-HY2自签",
		Protocol:         "hysteria2",
		PublicHost:       "ext-hy2.example.com",
		Port:             8443,
		Security:         "tls",
		ExternalPassword: "hy2-fixed-secret",
		Settings: nodemgt.InboundSettings{
			SNI:      "ext-hy2.example.com",
			Insecure: true,
		},
	})
	if err != nil {
		t.Fatalf("create external hy2 inbound: %v", err)
	}

	grants := []nodemgt.GrantRef{
		{InboundID: managedInb.ID},
		{InboundID: extHy2.ID},
	}
	user, _, err := nmSvc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "sub-user",
		Grants:   &grants,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	uCtx, err := subSvc.LoadUserSubContext(ctx, user.ID, "", "")
	if err != nil {
		t.Fatalf("load sub context: %v", err)
	}
	if len(uCtx.Nodes) != 2 {
		t.Fatalf("expected 2 compiled nodes (1 managed + 1 external), got %d: %+v", len(uCtx.Nodes), uCtx.Nodes)
	}
	if uCtx.Nodes[1].Name != "外部-HY2自签" || uCtx.Nodes[1].Password != "hy2-fixed-secret" || !uCtx.Nodes[1].Insecure {
		t.Fatalf("unexpected external sub node: %+v", uCtx.Nodes[1])
	}

	// Verify Mihomo YAML contains skip-cert-verify: true and external credentials.
	mihomo := sub.CompileTarget(sub.TargetMihomo, uCtx.Nodes, "test")
	if !strings.Contains(mihomo.Body, "外部-HY2自签") || !strings.Contains(mihomo.Body, "hy2-fixed-secret") || !strings.Contains(mihomo.Body, "skip-cert-verify: true") {
		t.Fatalf("mihomo output missing external node fields:\n%s", mihomo.Body)
	}

	// Verify Sing-box JSON contains "insecure": true.
	sbOut := sub.CompileTarget(sub.TargetSingBox, uCtx.Nodes, "test")
	if !strings.Contains(sbOut.Body, "外部-HY2自签") || !strings.Contains(sbOut.Body, `"insecure": true`) {
		t.Fatalf("sing-box output missing external node fields:\n%s", sbOut.Body)
	}

	// Verify V2Ray Base64 URI contains insecure=1.
	v2 := sub.CompileTarget(sub.TargetV2Ray, uCtx.Nodes, "test")
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v2.Body))
	if err != nil {
		t.Fatalf("decode v2ray base64: %v", err)
	}
	if !strings.Contains(string(dec), "hysteria2://hy2-fixed-secret@ext-hy2.example.com:8443") || !strings.Contains(string(dec), "insecure=1") {
		t.Fatalf("v2ray URI missing external hy2 node:\n%s", string(dec))
	}

	// Disabling external inbound immediately removes it from user's subscription.
	f := false
	if _, _, err := nmSvc.UpdateInbound(ctx, extHy2.ID, nodemgt.InboundInput{Enabled: &f}); err != nil {
		t.Fatalf("disable external inbound: %v", err)
	}
	uCtx2, err := subSvc.LoadUserSubContext(ctx, user.ID, "", "")
	if err != nil {
		t.Fatalf("reload sub context: %v", err)
	}
	if len(uCtx2.Nodes) != 1 || uCtx2.Nodes[0].Name != "托管-VLESS" {
		t.Fatalf("expected only managed node after disabling external inbound, got %+v", uCtx2.Nodes)
	}
}
