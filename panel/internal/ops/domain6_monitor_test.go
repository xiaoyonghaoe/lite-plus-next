package ops

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestDomain6EWMADefaultTriggersAt60sIntervalAndReturnRouteThreeTier(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)

	// 1. DefaultEWMAConfig MUST trigger under default 60s probe interval within 300s window (<= 5 samples)!
	cfg := DefaultEWMAConfig()
	if cfg.MinSamples > 5 || cfg.BaselineMinSamples > 5 {
		t.Fatalf("DefaultEWMAConfig MinSamples/BaselineMinSamples must be <=5 for 60s/300s window, got %+v", cfg)
	}
	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "D6-EWMA-Node", IPv4: "203.0.113.61"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	t0 := *env.now
	// Warmup 5 samples at 50ms (60s apart)
	for i := 0; i < 5; i++ {
		env.svc.RecordPingResult(ctx, srv.Server.UUID, "tgt-1", wsproto.NetPingResponse{
			OK: true, AvgRTTMs: 50, LossPct: 0,
		}, t0.Add(time.Duration(i)*time.Minute))
	}
	// Spike 5 samples at 150ms (60s apart) -> must trigger alert_high using DEFAULT config!
	for i := 0; i < 5; i++ {
		env.svc.RecordPingResult(ctx, srv.Server.UUID, "tgt-1", wsproto.NetPingResponse{
			OK: true, AvgRTTMs: 150, LossPct: 0,
		}, t0.Add(time.Duration(10+i)*time.Minute))
	}
	events, err := env.svc.ListAlertEvents(ctx, "latency", 20)
	if err != nil {
		t.Fatalf("ListAlertEvents: %v", err)
	}
	foundHigh := false
	for _, ev := range events {
		if ev.NodeUUID != nil && *ev.NodeUUID == srv.Server.UUID && strings.Contains(ev.Title, "延迟异常升高") {
			foundHigh = true
		}
	}
	if !foundHigh {
		t.Fatalf("expected default EWMA config to fire ewma_latency alert under 60s interval, got events=%+v", events)
	}

	// 2. Builtin Tier-1 prefixes detect CMIN2 (AS58807) & CUG (AS10099) even when agent hops omit ASN!
	if got := ClassifyReturnRoute("mobile", []wsproto.TracerouteHop{{TTL: 1, IP: "223.118.10.1"}}, nil); got != "CMIN2" {
		t.Fatalf("expected CMIN2 from Tier-1 AS58807 prefix, got %q", got)
	}
	if got := ClassifyReturnRoute("unicom", []wsproto.TracerouteHop{
		{TTL: 1, IP: "218.105.1.1"},
		{TTL: 2, IP: "203.160.1.1"},
	}, nil); got != "CUG VIP" {
		t.Fatalf("expected CUG VIP from Tier-1 AS9929+AS10099 prefixes, got %q", got)
	}
	if got := ClassifyReturnRoute("unicom", []wsproto.TracerouteHop{
		{TTL: 1, IP: "203.160.1.1"},
		{TTL: 2, IP: "219.158.1.1"},
	}, nil); got != "CUG 优化" {
		t.Fatalf("expected CUG 优化 from Tier-1 AS10099+AS4837 prefixes, got %q", got)
	}

	// 3. Tier-2 BGPPrefixes + Tier-3 Lookup wired on ops.Service!
	c := &ReturnRouteClassifier{
		BGPPrefixes: []BGPPrefixRule{
			{Prefix: netip.MustParsePrefix("198.51.100.0/24"), ASN: "AS58807"},
		},
		Tier3Lookup: func(ip string) string {
			if ip == "192.0.2.55" {
				return "AS4809"
			}
			return ""
		},
	}
	env.svc.SetReturnRouteClassifier(c)
	if got := ClassifyReturnRoute("mobile", []wsproto.TracerouteHop{{TTL: 1, IP: "198.51.100.9"}}, env.svc.getReturnRouteClassifier()); got != "CMIN2" {
		t.Fatalf("expected Tier-2 BGPPrefix CMIN2, got %q", got)
	}
	if got := ClassifyReturnRoute("telecom", []wsproto.TracerouteHop{{TTL: 1, IP: "192.0.2.55"}}, env.svc.getReturnRouteClassifier()); got != "CN2 GIA" {
		t.Fatalf("expected Tier-3 lookup CN2 GIA, got %q", got)
	}
}
