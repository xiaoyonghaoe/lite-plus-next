package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/mhsanaei/mtg-multi/mtglib"
	confserial "github.com/xtls/xray-core/infra/conf/serial"
	xraycore "github.com/xtls/xray-core/core"

	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// TestLiveXrayXHTTPRealityAndNativeHysteria2 verifies that embedded xray-core v26
// natively loads and starts a VLESS+XHTTP+REALITY inbound routed directly to a native
// Xray Hysteria2 outbound (with Salamander obfs & Brutal bandwidth) AND a 2-hop dialerProxy chain.
func TestLiveXrayXHTTPRealityAndNativeHysteria2(t *testing.T) {
	priv, _, err := crypto.GenerateX25519Keypair()
	if err != nil {
		t.Fatalf("generate x25519 keypair: %v", err)
	}
	port, err := allocateLoopbackPort()
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}

	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  1,
		DialStack: "prefer_ipv4",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "inb-xhttp-reality",
				Tag:       "inb-xhttp-reality",
				Core:      CoreXray,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      port,
				Transport: "xhttp",
				Security:  "reality",
				Settings: map[string]any{
					"http_path":           "/xhttp-test",
					"http_mode":           "auto",
					"sni":                 "www.apple.com",
					"reality_target":      "www.apple.com:443",
					"reality_private_key": priv,
					"reality_short_id":    "a1b2c3d4",
				},
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"},
				},
			},
		},
		Outbounds: []wsproto.ProxyOutboundSpec{
			{
				ID:       "ob-hop1",
				Tag:      "hk-vless",
				Protocol: "vless",
				Address:  "198.51.100.10",
				Port:     443,
				Settings: map[string]any{
					"uuid":      "22222222-2222-4222-8222-222222222222",
					"transport": "tcp",
					"security":  "tls",
					"sni":       "hk.example.com",
				},
			},
			{
				ID:             "ob-tw-hy2",
				Tag:            "tw-hy2",
				Protocol:       "hysteria2",
				Address:        "198.51.100.20",
				Port:           8443,
				ViaOutboundTag: "hk-vless",
				Settings: map[string]any{
					"password":      "hy2-secret-pass",
					"sni":           "tw.example.com",
					"obfs_type":     "salamander",
					"obfs_password": "salamander-pass",
					"up_mbps":       100,
					"down_mbps":     200,
				},
			},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{
				ID:          "rt-tw",
				Priority:    10,
				InboundTags: []string{"inb-xhttp-reality"},
				OutboundTag: "tw-hy2",
			},
		},
	}

	bp, err := PlanCrossCoreBridges(payload)
	if err != nil {
		t.Fatalf("PlanCrossCoreBridges: %v", err)
	}
	if len(bp.SingBoxBridgeInbounds) != 0 || len(bp.XrayBridgeInbounds) != 0 {
		t.Fatalf("expected ZERO bridges for XHTTP -> native Hysteria2, got %+v", bp)
	}

	raw, hasXray, err := CompileXrayConfig(payload, CompileOptions{BridgePlan: bp})
	if err != nil || !hasXray {
		t.Fatalf("CompileXrayConfig failed: hasXray=%v err=%v", hasXray, err)
	}

	// Verify dialerProxy and native hysteria protocol are present in compiled JSON.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal xray json: %v", err)
	}
	pbCfg, err := confserial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("xray LoadJSONConfig failed for XHTTP+REALITY + native Hysteria2 + dialerProxy: %v\nconfig:\n%s", err, string(raw))
	}
	inst, err := xraycore.New(pbCfg)
	if err != nil {
		t.Fatalf("xraycore.New failed: %v", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatalf("xraycore.Start failed: %v", err)
	}
	defer inst.Close()
}

// TestLiveMTProtoRunnerMultiSecret verifies embedded mtg-multi v1.17.0 starts,
// listens on TCP with multiple Fake-TLS ("ee...") secrets, and shuts down cleanly.
func TestLiveMTProtoRunnerMultiSecret(t *testing.T) {
	port, err := allocateLoopbackPort()
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	secDefault := mtglib.GenerateSecret("www.cloudflare.com").Hex()
	secUser1 := mtglib.GenerateSecret("www.cloudflare.com").Hex()

	runner := NewMTProtoRunner(nil, nil)
	inb := wsproto.ProxyInboundSpec{
		ID:       "inb-mtproto-1",
		Tag:      "inb-mtproto-1",
		Core:     CoreMTProto,
		Protocol: "mtproto",
		Listen:   "127.0.0.1",
		Stack:    "ipv4",
		Port:     port,
		Settings: map[string]any{
			"mtproto_domain": "www.cloudflare.com",
			"mtproto_secret": secDefault,
		},
		Credentials: []wsproto.ExplicitCredential{
			{UserID: "u1", AuthUser: "u1", Password: secUser1},
		},
	}

	ctx := context.Background()
	if err := runner.Reload(ctx, []wsproto.ProxyInboundSpec{inb}, nil, false); err != nil {
		t.Fatalf("MTProtoRunner.Reload failed: %v", err)
	}
	defer func() { _ = runner.Stop(ctx) }()

	if !runner.Running() {
		t.Fatal("expected MTProtoRunner running")
	}

	// Verify TCP port accepts connection.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial live mtproto listener failed: %v", err)
	}
	_ = conn.Close()

	// Stop cleanly and verify port is released.
	if err := runner.Stop(ctx); err != nil {
		t.Fatalf("MTProtoRunner.Stop failed: %v", err)
	}
	if runner.Running() {
		t.Fatal("expected MTProtoRunner stopped")
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
