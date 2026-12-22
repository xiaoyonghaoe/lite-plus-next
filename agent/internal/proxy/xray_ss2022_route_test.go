package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	xraycore "github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestCompileXraySS2022OutboundAndVirtualInboundCatchAllRoute(t *testing.T) {
	ssServerKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	ssUserKey := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210"))

	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  2026,
		DialStack: "ipv4",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "8c53858d",
				Tag:       "inb-8c53858d",
				Core:      CoreXray,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      44420,
				Transport: "tcp",
				Security:  "none",
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u-home", AuthUser: "u-home@v1", VirtualInboundID: "1", UUID: "11111111-1111-4111-8111-111111111111"},
				},
			},
		},
		Outbounds: []wsproto.ProxyOutboundSpec{
			{
				ID:       "ob-ss-2022",
				Tag:      "ss-2022",
				Protocol: "shadowsocks",
				Address:  "203.0.113.10",
				Port:     46840,
				Settings: map[string]any{
					"ss_method": "2022-blake3-aes-128-gcm",
					"password":  ssServerKey + ":" + ssUserKey,
				},
			},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{
				ID:          "rt-home-catchall",
				Priority:    100,
				InboundTags: []string{"inb-8c53858d"},
				AuthUsers:   []string{"u-home@v1"},
				// Empty Domains & IPs: catch-all virtual inbound route.
				OutboundTag: "ss-2022",
			},
			{
				// Dangling route pointing to a disabled/missing outbound must be skipped cleanly.
				ID:          "rt-dangling",
				Priority:    200,
				InboundTags: []string{"inb-8c53858d"},
				Domains:     []string{"domain:example.com"},
				OutboundTag: "disabled-outbound",
			},
		},
	}

	raw, ok, err := CompileXrayConfig(payload, CompileOptions{GeodataDir: t.TempDir(), CertsDir: t.TempDir()})
	if err != nil || !ok {
		t.Fatalf("CompileXrayConfig failed: ok=%v err=%v", ok, err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal xray json: %v", err)
	}
	rawStr := string(raw)
	if !strings.Contains(rawStr, ssServerKey+":"+ssUserKey) {
		t.Fatalf("expected SS-2022 server_key:user_key in compiled Xray outbound, got:\n%s", rawStr)
	}
	if strings.Contains(rawStr, "disabled-outbound") {
		t.Fatalf("expected dangling disabled-outbound rule to be skipped, got:\n%s", rawStr)
	}

	// Validate compiled JSON directly with real embedded xray-core!
	pbCfg, err := confserial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("real xray-core JSON loader rejected compiled config: %v\nJSON:\n%s", err, rawStr)
	}
	inst, err := xraycore.New(pbCfg)
	if err != nil {
		t.Fatalf("real xraycore.New rejected compiled config: %v", err)
	}
	_ = inst.Close()

	// Also validate sing-box skips dangling outbound routes cleanly.
	sbPayload := payload
	sbPayload.Inbounds[0].Core = CoreSingBox
	sbRaw, sbOK, err := CompileSingBoxConfig(sbPayload, CompileOptions{GeodataDir: t.TempDir(), CertsDir: t.TempDir()})
	if err != nil || !sbOK {
		t.Fatalf("CompileSingBoxConfig failed: ok=%v err=%v", sbOK, err)
	}
	if strings.Contains(string(sbRaw), "disabled-outbound") {
		t.Fatalf("expected sing-box dangling route skipped, got:\n%s", string(sbRaw))
	}
	if _, err := singjson.UnmarshalExtendedContext[option.Options](NewSingBoxContext(context.Background()), sbRaw); err != nil {
		t.Fatalf("real sing-box schema rejected compiled config: %v\nJSON:\n%s", err, string(sbRaw))
	}
}

func TestLiveEmbeddedXrayVirtualInboundRouteToSS2022MultiAndSingleUser(t *testing.T) {
	targetPayload := "LIVE-SS2022-ROUTE-OK-GOOGLE-REACHABLE"
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(targetPayload))
	}))
	defer targetSrv.Close()

	ssServerKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	ssUserKey := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210"))
	vlessHomeUUID := "11111111-1111-4111-8111-111111111111"
	vlessBareUUID := "22222222-2222-4222-8222-222222222222"

	runCase := func(t *testing.T, multiUser bool) {
		t.Helper()

		node1Port := reserveFreeTCPPort(t)
		node2Port := reserveFreeTCPPort(t)

		node1Layout := agentrt.NewLayout(t.TempDir())
		_ = node1Layout.EnsureDirs()
		node1Mgr := NewManager(ManagerConfig{Layout: node1Layout})
		defer node1Mgr.Stop(context.Background())

		node2Layout := agentrt.NewLayout(t.TempDir())
		_ = node2Layout.EnsureDirs()
		node2Mgr := NewManager(ManagerConfig{Layout: node2Layout})
		defer node2Mgr.Stop(context.Background())

		var landingCreds []wsproto.ExplicitCredential
		outboundPass := ssServerKey
		if multiUser {
			landingCreds = []wsproto.ExplicitCredential{
				{UserID: "u-land", AuthUser: "u-land", Password: ssUserKey},
			}
			outboundPass = ssServerKey + ":" + ssUserKey
		}

		// Node 1: Xray SS-2022 landing inbound.
		if _, err := node1Mgr.ApplyConfig(context.Background(), wsproto.ProxyConfigApplyPayload{
			Revision:  1,
			DialStack: "ipv4",
			StatsOn:   true,
			Inbounds: []wsproto.ProxyInboundSpec{
				{
					ID:       "1f66c96d",
					Tag:      "inb-1f66c96d",
					Core:     CoreXray,
					Protocol: "shadowsocks",
					Listen:   "127.0.0.1",
					Stack:    "ipv4",
					Port:     node1Port,
					Settings: map[string]any{
						"method":          "2022-blake3-aes-128-gcm",
						"server_password": ssServerKey,
						"ss_network":      "tcp",
					},
					Credentials: landingCreds,
				},
			},
		}); err != nil {
			t.Fatalf("node1 ApplyConfig failed: %v", err)
		}

		// Node 2: Xray VLESS inbound (virtual 'home' + bare user) + catch-all route for 'home' -> SS-2022 outbound -> Node 1!
		if _, err := node2Mgr.ApplyConfig(context.Background(), wsproto.ProxyConfigApplyPayload{
			Revision:  1,
			DialStack: "ipv4",
			StatsOn:   true,
			Inbounds: []wsproto.ProxyInboundSpec{
				{
					ID:        "8c53858d",
					Tag:       "inb-8c53858d",
					Core:      CoreXray,
					Protocol:  "vless",
					Listen:    "127.0.0.1",
					Stack:     "ipv4",
					Port:      node2Port,
					Transport: "tcp",
					Security:  "none",
					Credentials: []wsproto.ExplicitCredential{
						{UserID: "u-home", AuthUser: "u-home@v1", VirtualInboundID: "1", UUID: vlessHomeUUID},
						{UserID: "u-bare", AuthUser: "u-bare", UUID: vlessBareUUID},
					},
				},
			},
			Outbounds: []wsproto.ProxyOutboundSpec{
				{
					ID:       "53f58fb8",
					Tag:      "ss-2022",
					Protocol: "shadowsocks",
					Address:  "127.0.0.1",
					Port:     node1Port,
					Settings: map[string]any{
						"method":   "2022-blake3-aes-128-gcm",
						"password": outboundPass,
					},
				},
			},
			Routes: []wsproto.ProxyRouteSpec{
				{
					ID:          "bd859a27",
					Priority:    100,
					InboundTags: []string{"inb-8c53858d"},
					AuthUsers:   []string{"u-home@v1"},
					OutboundTag: "ss-2022",
				},
			},
		}); err != nil {
			t.Fatalf("node2 ApplyConfig failed: %v", err)
		}

		// 1. Virtual inbound 'home' user routes through node2 -> ss-2022 -> node1 -> targetSrv!
		code, body := dialThroughSingBoxClient(t, map[string]any{
			"type":        "vless",
			"tag":         "client",
			"server":      "127.0.0.1",
			"server_port": node2Port,
			"uuid":        vlessHomeUUID,
		}, targetSrv.URL)
		if code != http.StatusOK || body != targetPayload {
			t.Fatalf("virtual inbound route via SS-2022 (multiUser=%v) failed: code=%d body=%q", multiUser, code, body)
		}

		// Verify node1 actually carried the relayed traffic (proving it went through ss-2022, not direct!).
		node1Batch := node1Mgr.Interceptor().FlushUsageBatch()
		var node1Bytes int64
		for _, rec := range node1Batch.Records {
			node1Bytes += rec.UploadBytes + rec.DownloadBytes
		}
		if multiUser && node1Bytes == 0 {
			t.Fatalf("expected node1 SS-2022 multi-user inbound to record relayed traffic, got 0 bytes (records=%+v)", node1Batch.Records)
		}

		// 2. Bare user on node2 bypasses 'home' route and reaches targetSrv directly without hitting node1.
		code, body = dialThroughSingBoxClient(t, map[string]any{
			"type":        "vless",
			"tag":         "client",
			"server":      "127.0.0.1",
			"server_port": node2Port,
			"uuid":        vlessBareUUID,
		}, targetSrv.URL)
		if code != http.StatusOK || body != targetPayload {
			t.Fatalf("bare user direct path failed: code=%d body=%q", code, body)
		}
		node1AfterBare := node1Mgr.Interceptor().FlushUsageBatch()
		if len(node1AfterBare.Records) != 0 {
			t.Fatalf("expected bare user traffic to bypass node1 SS-2022, but node1 saw records=%+v", node1AfterBare.Records)
		}
	}

	t.Run("MultiUserEIH", func(t *testing.T) { runCase(t, true) })
	t.Run("SingleUser", func(t *testing.T) { runCase(t, false) })

	// Method 1 end-to-end verification: dedicated __relay:<obID> internal credential on node1
	// relays traffic cleanly with ZERO user usage/domain/IP double-counting on node1 while node2
	// still counts the real end-user u-home accurately!
	t.Run("InternalRelayZeroDoubleCount", func(t *testing.T) {
		node1Port := reserveFreeTCPPort(t)
		node2Port := reserveFreeTCPPort(t)

		node1Layout := agentrt.NewLayout(t.TempDir())
		_ = node1Layout.EnsureDirs()
		node1Mgr := NewManager(ManagerConfig{Layout: node1Layout})
		defer node1Mgr.Stop(context.Background())

		node2Layout := agentrt.NewLayout(t.TempDir())
		_ = node2Layout.EnsureDirs()
		node2Mgr := NewManager(ManagerConfig{Layout: node2Layout})
		defer node2Mgr.Stop(context.Background())

		relayAuth := wsproto.InternalRelayAuthUser("53f58fb8")
		relayKey := base64.StdEncoding.EncodeToString([]byte("relaykey12345678"))
		regularUserKey := base64.StdEncoding.EncodeToString([]byte("regularuser12345"))

		if _, err := node1Mgr.ApplyConfig(context.Background(), wsproto.ProxyConfigApplyPayload{
			Revision:  1,
			DialStack: "ipv4",
			StatsOn:   true,
			Inbounds: []wsproto.ProxyInboundSpec{
				{
					ID:       "1f66c96d",
					Tag:      "inb-1f66c96d",
					Core:     CoreXray,
					Protocol: "shadowsocks",
					Listen:   "127.0.0.1",
					Stack:    "ipv4",
					Port:     node1Port,
					Settings: map[string]any{
						"method":          "2022-blake3-aes-128-gcm",
						"server_password": ssServerKey,
						"ss_network":      "tcp",
					},
					Credentials: []wsproto.ExplicitCredential{
						{UserID: "u-c", AuthUser: "u-c", Password: regularUserKey},
						{UserID: "", AuthUser: relayAuth, Password: relayKey},
					},
				},
			},
		}); err != nil {
			t.Fatalf("node1 ApplyConfig: %v", err)
		}

		if _, err := node2Mgr.ApplyConfig(context.Background(), wsproto.ProxyConfigApplyPayload{
			Revision:  1,
			DialStack: "ipv4",
			StatsOn:   true,
			Inbounds: []wsproto.ProxyInboundSpec{
				{
					ID:        "8c53858d",
					Tag:       "inb-8c53858d",
					Core:      CoreXray,
					Protocol:  "vless",
					Listen:    "127.0.0.1",
					Stack:     "ipv4",
					Port:      node2Port,
					Transport: "tcp",
					Security:  "none",
					Credentials: []wsproto.ExplicitCredential{
						{UserID: "u-home", AuthUser: "u-home@v1", VirtualInboundID: "1", UUID: vlessHomeUUID},
					},
				},
			},
			Outbounds: []wsproto.ProxyOutboundSpec{
				{
					ID:       "53f58fb8",
					Tag:      "ss-2022",
					Protocol: "shadowsocks",
					Address:  "127.0.0.1",
					Port:     node1Port,
					Settings: map[string]any{
						"method":   "2022-blake3-aes-128-gcm",
						"password": ssServerKey + ":" + relayKey,
					},
				},
			},
			Routes: []wsproto.ProxyRouteSpec{
				{
					ID:          "bd859a27",
					Priority:    100,
					InboundTags: []string{"inb-8c53858d"},
					AuthUsers:   []string{"u-home@v1"},
					OutboundTag: "ss-2022",
				},
			},
		}); err != nil {
			t.Fatalf("node2 ApplyConfig: %v", err)
		}

		code, body := dialThroughSingBoxClient(t, map[string]any{
			"type":        "vless",
			"tag":         "client",
			"server":      "127.0.0.1",
			"server_port": node2Port,
			"uuid":        vlessHomeUUID,
		}, targetSrv.URL)
		if code != http.StatusOK || body != targetPayload {
			t.Fatalf("internal relay path failed: code=%d body=%q", code, body)
		}

		// Entry node2 MUST account traffic once under u-home!
		node2Batch := node2Mgr.Interceptor().FlushUsageBatch()
		var uHomeBytes int64
		for _, rec := range node2Batch.Records {
			if rec.UserID == "u-home" {
				uHomeBytes += rec.UploadBytes + rec.DownloadBytes
			}
		}
		if uHomeBytes == 0 {
			t.Fatalf("expected entry node2 to record u-home traffic, got records=%+v", node2Batch.Records)
		}

		// Landing node1 MUST record ZERO user/domain/IP stats for __relay:53f58fb8 (and ZERO for user u-c)!
		node1Batch := node1Mgr.Interceptor().FlushUsageBatch()
		if len(node1Batch.Records) != 0 || len(node1Batch.TopDomains) != 0 || len(node1Batch.OnlineIPs) != 0 {
			t.Fatalf("expected ZERO double-counted stats on landing node1 for __relay traffic, got records=%+v domains=%+v ips=%+v",
				node1Batch.Records, node1Batch.TopDomains, node1Batch.OnlineIPs)
		}
	})
}
