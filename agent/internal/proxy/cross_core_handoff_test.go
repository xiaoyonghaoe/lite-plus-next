package proxy

import (
	"context"
	"encoding/json"
	"testing"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type orderedStubRunner struct {
	name    string
	running bool
	events  *[]string
	active  []byte
}

func (r *orderedStubRunner) Name() string    { return r.name }
func (r *orderedStubRunner) Version() string { return "stub" }
func (r *orderedStubRunner) Start(ctx context.Context, cfg []byte) error {
	return r.Reload(ctx, cfg)
}
func (r *orderedStubRunner) Reload(_ context.Context, cfg []byte) error {
	*r.events = append(*r.events, r.name+":reload")
	r.running = true
	r.active = append([]byte(nil), cfg...)
	return nil
}
func (r *orderedStubRunner) Stop(_ context.Context) error {
	if r.running {
		*r.events = append(*r.events, r.name+":stop")
	}
	r.running = false
	r.active = nil
	return nil
}
func (r *orderedStubRunner) DrainConnections(string) int { return 0 }
func (r *orderedStubRunner) ActiveConfig() []byte        { return r.active }
func (r *orderedStubRunner) Running() bool               { return r.running }

func TestCrossCorePortHandoffStopsOldCoreFirst(t *testing.T) {
	ctx := context.Background()
	layout := agentrt.NewLayout(t.TempDir())
	if err := layout.EnsureDirs(); err != nil {
		t.Fatalf("ensure dirs: %v", err)
	}
	var events []string
	sing := &orderedStubRunner{name: "sing-box", events: &events}
	xray := &orderedStubRunner{name: "xray", events: &events}
	mgr := NewManager(ManagerConfig{
		Layout:     layout,
		SingRunner: sing,
		XrayRunner: xray,
	})

	// 1. Initial snapshot: xray on port 443 + xray on port 46840.
	snap1 := wsproto.ProxyConfigApplyPayload{
		Revision: 1,
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID: "inb-1", Tag: "inb-1", Core: "xray", Protocol: "vless", Listen: "0.0.0.0", Stack: "ipv4", Port: 443,
				Transport: "tcp", Security: "none",
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"}},
			},
			{
				ID: "inb-2", Tag: "inb-2", Core: "xray", Protocol: "shadowsocks", Listen: "0.0.0.0", Stack: "ipv4", Port: 46840,
				Settings:    map[string]any{"method": "2022-blake3-aes-128-gcm", "server_password": "AAAAAAAAAAAAAAAAAAAAAA==", "ss_network": "tcp,udp"},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: "BBBBBBBBBBBBBBBBBBBBBB=="}},
			},
		},
	}
	if _, err := mgr.ApplyConfig(ctx, snap1); err != nil {
		t.Fatalf("apply snap1: %v", err)
	}

	// 2. Switch inb-1 on port 443 from xray -> sing-box while inb-2 stays on xray:46840!
	events = nil
	snap2 := wsproto.ProxyConfigApplyPayload{
		Revision: 2,
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID: "inb-1", Tag: "inb-1", Core: "sing-box", Protocol: "vless", Listen: "0.0.0.0", Stack: "ipv4", Port: 443,
				Transport: "tcp", Security: "none",
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"}},
			},
			{
				ID: "inb-2", Tag: "inb-2", Core: "xray", Protocol: "shadowsocks", Listen: "0.0.0.0", Stack: "ipv4", Port: 46840,
				Settings:    map[string]any{"method": "2022-blake3-aes-128-gcm", "server_password": "AAAAAAAAAAAAAAAAAAAAAA==", "ss_network": "tcp,udp"},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: "BBBBBBBBBBBBBBBBBBBBBB=="}},
			},
		},
	}
	if _, err := mgr.ApplyConfig(ctx, snap2); err != nil {
		t.Fatalf("apply snap2: %v", err)
	}
	// xray MUST be stopped BEFORE sing-box reloads port 443!
	got, _ := json.Marshal(events)
	want := `["xray:stop","sing-box:reload","xray:reload"]`
	if string(got) != want {
		t.Fatalf("expected cross-core handoff sequence %s, got %s", want, string(got))
	}

	// 3. Switch inb-1 on port 443 BACK from sing-box -> xray!
	events = nil
	if _, err := mgr.ApplyConfig(ctx, snap1); err != nil {
		t.Fatalf("apply snap1 back: %v", err)
	}
	got2, _ := json.Marshal(events)
	want2 := `["sing-box:stop","xray:reload"]`
	if string(got2) != want2 {
		t.Fatalf("expected reverse handoff sequence %s, got %s", want2, string(got2))
	}
}
