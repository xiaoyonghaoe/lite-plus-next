package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	xraycore "github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestCompileSingBoxOutboundStreamAndFailoverValidatesInRealCore(t *testing.T) {
	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  1001,
		DialStack: "dual",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "inb-1",
				Tag:       "inb-1",
				Core:      CoreSingBox,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      18443,
				Transport: "tcp",
				Security:  "none",
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"},
				},
			},
		},
		Outbounds: []wsproto.ProxyOutboundSpec{
			{
				ID:       "ob-vless",
				Tag:      "hk-reality",
				Protocol: "vless",
				Address:  "198.51.100.10",
				Port:     443,
				Settings: map[string]any{
					"uuid":               "22222222-2222-4222-8222-222222222222",
					"flow":               "xtls-rprx-vision",
					"transport":          "ws",
					"ws_path":            "/ray",
					"ws_host":            "cdn.example.com",
					"security":           "reality",
					"sni":                "www.apple.com",
					"fingerprint":        "chrome",
					"reality_public_key": "rW6s5e2B5b3t4v7z8y9x0w1v2u3t4s5r6q7p8o9n0mI",
					"reality_short_id":   "a1b2c3d4",
				},
			},
			{
				ID:       "ob-ss",
				Tag:      "us-ss2022",
				Protocol: "shadowsocks",
				Address:  "198.51.100.11",
				Port:     8388,
				Settings: map[string]any{
					"ss_method": "2022-blake3-aes-128-gcm",
					"password":  "AAAAAAAAAAAAAAAAAAAAAA==:BBBBBBBBBBBBBBBBBBBBBB==",
				},
			},
			{
				ID:       "ob-hy2",
				Tag:      "jp-hy2",
				Protocol: "hysteria2",
				Address:  "198.51.100.12",
				Port:     8443,
				Settings: map[string]any{
					"password":      "hy2-secret",
					"sni":           "jp.example.com",
					"obfs_type":     "salamander",
					"obfs_password": "obfs-pass",
					"up_mbps":       50,
					"down_mbps":     200,
				},
			},
			{
				ID:       "ob-tuic",
				Tag:      "sg-tuic",
				Protocol: "tuic",
				Address:  "198.51.100.13",
				Port:     9443,
				Settings: map[string]any{
					"uuid":               "33333333-3333-4333-8333-333333333333",
					"password":           "tuic-secret",
					"sni":                "sg.example.com",
					"congestion_control": "bbr",
				},
			},
			{
				ID:       "ob-http",
				Tag:      "corp-http",
				Protocol: "http",
				Address:  "198.51.100.14",
				Port:     8080,
				Settings: map[string]any{
					"username": "alice",
					"password": "secret",
				},
			},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{
				ID:             "rt-failover-1",
				Priority:       10,
				InboundTags:    []string{"inb-1"},
				Domains:        []string{"domain:openai.com"},
				OutboundTag:    "hk-reality",
				FailoverPolicy: "failover",
				BackupOutbound: "direct",
			},
		},
	}

	raw, ok, err := CompileSingBoxConfig(payload, CompileOptions{GeodataDir: t.TempDir(), CertsDir: t.TempDir()})
	if err != nil || !ok {
		t.Fatalf("CompileSingBoxConfig failed: ok=%v err=%v", ok, err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal sing-box json: %v", err)
	}
	rawStr := string(raw)
	for _, want := range []string{`"type": "urltest"`, `"failover-rt-failover-1-0"`, `"type": "ws"`, `"public_key"`, `"salamander"`, `"username": "alice"`} {
		if !strings.Contains(rawStr, want) {
			t.Fatalf("expected compiled sing-box JSON to contain %s, got:\n%s", want, rawStr)
		}
	}

	// Validate compiled JSON directly against embedded sing-box v1.14.3 schema parser!
	boxCtx := NewSingBoxContext(context.Background())
	if _, err := singjson.UnmarshalExtendedContext[option.Options](boxCtx, raw); err != nil {
		t.Fatalf("real sing-box schema rejected compiled config: %v\nJSON:\n%s", err, rawStr)
	}
}

func TestCompileXrayOutboundStreamAndFailoverValidatesInRealCore(t *testing.T) {
	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  1002,
		DialStack: "dual",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "inb-x1",
				Tag:       "inb-x1",
				Core:      CoreXray,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      18444,
				Transport: "tcp",
				Security:  "none",
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"},
				},
			},
		},
		Outbounds: []wsproto.ProxyOutboundSpec{
			{
				ID:       "ob-x-vless",
				Tag:      "us-xhttp",
				Protocol: "vless",
				Address:  "198.51.100.20",
				Port:     443,
				Settings: map[string]any{
					"uuid":               "22222222-2222-4222-8222-222222222222",
					"transport":          "xhttp",
					"http_path":          "/xh",
					"http_host":          "xh.example.com",
					"http_mode":          "packet-up",
					"security":           "reality",
					"sni":                "www.microsoft.com",
					"fingerprint":        "chrome",
					"reality_public_key": "rW6s5e2B5b3t4v7z8y9x0w1v2u3t4s5r6q7p8o9n0mI",
					"reality_short_id":   "a1b2c3d4",
				},
			},
			{
				ID:       "ob-x-freedom",
				Tag:      "ipv4-only-direct",
				Protocol: "freedom",
				Settings: map[string]any{
					"domain_strategy": "UseIPv4",
				},
			},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{
				ID:             "rt-x-fo",
				Priority:       10,
				InboundTags:    []string{"inb-x1"},
				Domains:        []string{"domain:claude.ai"},
				OutboundTag:    "us-xhttp",
				FailoverPolicy: "failover",
				BackupOutbound: "direct",
			},
		},
	}

	raw, ok, err := CompileXrayConfig(payload, CompileOptions{GeodataDir: t.TempDir(), CertsDir: t.TempDir()})
	if err != nil || !ok {
		t.Fatalf("CompileXrayConfig failed: ok=%v err=%v", ok, err)
	}
	rawStr := string(raw)
	for _, want := range []string{`"streamSettings"`, `"xhttpSettings"`, `"realitySettings"`, `"balancers"`, `"balancerTag"`, `"observatory"`, `"UseIPv4"`} {
		if !strings.Contains(rawStr, want) {
			t.Fatalf("expected compiled xray JSON to contain %s, got:\n%s", want, rawStr)
		}
	}

	// Validate compiled JSON directly against embedded xray-core loader!
	pbCfg, err := confserial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("real xray-core JSON loader rejected compiled config: %v\nJSON:\n%s", err, rawStr)
	}
	inst, err := xraycore.New(pbCfg)
	if err != nil {
		t.Fatalf("real xraycore.New rejected compiled config: %v", err)
	}
	_ = inst.Close()
}
