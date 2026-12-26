package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestReturnRouteRealTopologiesAndHonesty(t *testing.T) {
	t.Run("telecom detour via unicom without distinguishing hop", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 1, IP: "162.255.48.230", RTTMs: 1.2},
			{TTL: 2, IP: "210.78.30.166", RTTMs: 5.4},
			{TTL: 3, IP: "219.141.162.214", RTTMs: 28.0, ASN: "AS4847"},
		}
		origIP := hops[0].IP
		res := ClassifyReturnRouteDetailed("telecom", hops, nil)
		if res.Route != "联通借道 (未区分9929/4837)" {
			t.Fatalf("expected route 联通借道 (未区分9929/4837), got %q (reason=%q)", res.Route, res.Reason)
		}
		if res.Confidence != "partial" {
			t.Fatalf("expected confidence partial, got %q", res.Confidence)
		}
		if len(res.Hops) != 3 {
			t.Fatalf("expected 3 enriched hops, got %d", len(res.Hops))
		}
		if res.Hops[0].ASN != "" || res.Hops[0].Org != "UNICOM-HK" || res.Hops[0].ASNSource != "builtin_org" {
			t.Fatalf("unexpected hop[0] enrichment: %+v", res.Hops[0])
		}
		if res.Hops[1].ASN != "" || res.Hops[1].Org != "UNICOM-CN" || res.Hops[1].ASNSource != "builtin_org" {
			t.Fatalf("unexpected hop[1] enrichment: %+v", res.Hops[1])
		}
		if res.Hops[2].ASN != "AS4847" || res.Hops[2].ASNSource != "hop" {
			t.Fatalf("unexpected hop[2] enrichment: %+v", res.Hops[2])
		}
		// Ensure caller slice was not mutated.
		if hops[0].Org != "" || hops[0].ASNSource != "" || hops[0].IP != origIP {
			t.Fatalf("caller hops slice was mutated: %+v", hops[0])
		}
	})

	t.Run("unicom without distinguishing hop", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 1, IP: "162.255.48.205", RTTMs: 1.5},
			{TTL: 2, IP: "210.78.30.158", RTTMs: 4.8},
			{TTL: 3, IP: "124.64.212.54", RTTMs: 26.2, ASN: "AS4808"},
		}
		res := ClassifyReturnRouteDetailed("unicom", hops, nil)
		if res.Route != "联通 (未区分9929/4837)" || res.Confidence != "partial" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if res.Hops[0].ASN != "" || res.Hops[1].ASN != "" {
			t.Fatalf("builtin_org must never write hop.ASN: %+v", res.Hops)
		}
	})

	t.Run("only telecom province AS4847", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "219.141.162.214", ASN: "AS4847"},
		}, nil)
		if res.Route != "电信 (仅见 AS4847)" || res.Confidence != "partial" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("only unicom province AS4808", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("unicom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "124.64.212.54", ASN: "AS4808"},
		}, nil)
		if res.Route != "联通 (仅见 AS4808)" || res.Confidence != "partial" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("mobile CMI", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("mobile", []wsproto.TracerouteHop{
			{TTL: 1, IP: "223.120.175.69"},
			{TTL: 2, IP: "221.183.92.141"},
		}, nil)
		if res.Route != "CMI" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("telecom 163", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "202.97.70.33"},
			{TTL: 2, IP: "202.97.12.202"},
		}, nil)
		if res.Route != "163" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("telecom CN2 GT via AS4809 + AS4134 without 202.97 prefix", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.1", ASN: "AS4809"},
			{TTL: 2, IP: "198.51.100.2", ASN: "AS4134"},
		}, nil)
		if res.Route != "CN2 GT" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("cross-carrier high confidence not dropped to UNKNOWN", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.10", ASN: "AS58807"},
		}, nil)
		if res.Route != "CMIN2" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !strings.Contains(res.Reason, "跨网命中实际骨干线路") {
			t.Fatalf("expected cross-carrier reason note, got %q", res.Reason)
		}
	})

	t.Run("2402:4e00::1 is no longer misclassified as AS58807", func(t *testing.T) {
		def := DefaultReturnRouteClassifier()
		for _, r := range def.BGPPrefixes {
			if r.Prefix.Contains(netip.MustParseAddr("2402:4e00::1")) {
				t.Fatalf("expected 2402:4e00::/32 to be removed from default BGPPrefixes, found %+v", r)
			}
		}
		// Classify with BGPPrefixes only (no external lookups).
		offline := &ReturnRouteClassifier{BGPPrefixes: def.BGPPrefixes}
		res := ClassifyReturnRouteDetailed("mobile", []wsproto.TracerouteHop{
			{TTL: 1, IP: "2402:4e00::1"},
		}, offline)
		if res.Route == "CMIN2" || res.Hops[0].ASN == "AS58807" {
			t.Fatalf("2402:4e00::1 must not be misclassified as AS58807/CMIN2: %+v", res)
		}
	})

	t.Run("all empty or timeout hops return UNKNOWN none", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: ""},
			{TTL: 2, IP: "*"},
		}, nil)
		if res.Route != "UNKNOWN" || res.Confidence != "none" {
			t.Fatalf("unexpected result: %+v", res)
		}
		empty := ClassifyReturnRouteDetailed("telecom", nil, nil)
		if empty.Route != "UNKNOWN" || empty.Confidence != "none" {
			t.Fatalf("unexpected empty result: %+v", empty)
		}
	})
}

func TestRDAPOrgExtractionAndCacheAndIPv6Filter(t *testing.T) {
	t.Run("extractRDAPOrg priority and validation", func(t *testing.T) {
		// 1. Top-level name wins
		bodyTop := []byte(`{"name":"  UNICOM-HK  ","entities":[{"handle":"OTHER"}]}`)
		if got := extractRDAPOrg(bodyTop); got != "UNICOM-HK" {
			t.Fatalf("expected UNICOM-HK, got %q", got)
		}
		// 2. Fallback to entities[].handle
		bodyHandle := []byte(`{"name":"   ","entities":[{"handle":"CHINANET-BJ"}]}`)
		if got := extractRDAPOrg(bodyHandle); got != "CHINANET-BJ" {
			t.Fatalf("expected CHINANET-BJ, got %q", got)
		}
		// 3. Fallback to vcardArray fn/org
		bodyVCard := []byte(`{"entities":[{"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","China Unicom Global"],["org",{},"text","CUG"]]]}]}`)
		if got := extractRDAPOrg(bodyVCard); got != "China Unicom Global" {
			t.Fatalf("expected China Unicom Global, got %q", got)
		}
		bodyVCardOrg := []byte(`{"entities":[{"vcardArray":["vcard",[["version",{},"text","4.0"],["org",{},"text","CHINA UNICOM-CN"]]]}]}`)
		if got := extractRDAPOrg(bodyVCardOrg); got != "CHINA UNICOM-CN" {
			t.Fatalf("expected CHINA UNICOM-CN, got %q", got)
		}
		// 4. Invalid JSON & truncation over 80 chars
		if got := extractRDAPOrg([]byte(`{not-json`)); got != "" {
			t.Fatalf("expected empty for invalid json, got %q", got)
		}
		longName := strings.Repeat("A", 120)
		if got := extractRDAPOrg([]byte(`{"name":"` + longName + `"}`)); len([]rune(got)) != 80 {
			t.Fatalf("expected truncated length 80, got %d (%q)", len([]rune(got)), got)
		}
		// 5. >256KiB truncated JSON fails cleanly
		big := `{"name":"` + strings.Repeat("B", 260*1024) + `"}`
		if len(big) <= 256*1024 {
			t.Fatalf("expected oversized test payload")
		}
		if got := extractRDAPOrg([]byte(big[:256*1024])); got != "" {
			t.Fatalf("expected empty for truncated >256KiB json, got %q", got)
		}
	})

	t.Run("isPublicRoutableIP filters special ranges", func(t *testing.T) {
		blocked := []string{
			"100.64.0.1",
			"10.0.0.1",
			"192.0.2.1",
			"198.51.100.1",
			"203.0.113.1",
			"2001:db8::1",
			"fe80::1",
			"127.0.0.1",
			"0.0.0.0",
			"::1",
			"fc00::1",
			"224.0.0.1",
			"ff02::1",
		}
		for _, ip := range blocked {
			if isPublicRoutableIP(netip.MustParseAddr(ip)) {
				t.Fatalf("expected %s to be blocked", ip)
			}
		}
		allowed := []string{
			"1.1.1.1",
			"8.8.8.8",
			"59.43.10.1",
			"240e:1f:1::1",
			"2606:4700:4700::1111",
		}
		for _, ip := range allowed {
			if !isPublicRoutableIP(netip.MustParseAddr(ip)) {
				t.Fatalf("expected %s to be allowed", ip)
			}
		}
	})

	t.Run("boundedTTLCache expiry-first eviction", func(t *testing.T) {
		c := newBoundedTTLCache[string](3)
		t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		c.set("pos", "AS4809", 30*time.Minute, t0)
		c.set("neg", "", 45*time.Second, t0)
		c.set("soon", "AS4134", 10*time.Minute, t0)

		// At t0+60s, "neg" is expired, "pos" and "soon" are still valid.
		t1 := t0.Add(60 * time.Second)
		if _, ok := c.get("neg", t1); ok {
			t.Fatalf("expected neg entry to be expired at +60s")
		}
		if v, ok := c.get("pos", t1); !ok || v != "AS4809" {
			t.Fatalf("expected pos entry valid at +60s, got %q %v", v, ok)
		}

		// Adding "new1" should purge expired "neg" first and keep "pos" & "soon".
		c.set("new1", "AS9929", 20*time.Minute, t1)
		if _, ok := c.get("pos", t1); !ok {
			t.Fatalf("expected pos kept after purging expired neg")
		}
		if _, ok := c.get("soon", t1); !ok {
			t.Fatalf("expected soon kept after purging expired neg")
		}

		// Now full with 3 valid entries: "soon" (t0+10m), "new1" (t1+20m), "pos" (t0+30m).
		// Adding "new2" must evict ONLY earliest expiring ("soon"), NOT wipe the table.
		c.set("new2", "AS4837", 40*time.Minute, t1)
		if _, ok := c.get("soon", t1); ok {
			t.Fatalf("expected earliest-expiring entry 'soon' to be evicted")
		}
		if _, ok := c.get("pos", t1); !ok {
			t.Fatalf("expected 'pos' to remain (no full-table wipe)")
		}
		if _, ok := c.get("new1", t1); !ok {
			t.Fatalf("expected 'new1' to remain (no full-table wipe)")
		}
		if _, ok := c.get("new2", t1); !ok {
			t.Fatalf("expected 'new2' to be present")
		}
	})

	t.Run("tier4 triggered only when tier1 tier2 tier3 miss", func(t *testing.T) {
		var t3Calls, t4Calls atomic.Int32
		cls := &ReturnRouteClassifier{
			BGPPrefixes: []BGPPrefixRule{
				{Prefix: netip.MustParsePrefix("198.51.100.0/24"), ASN: "AS58807"},
			},
			Tier3Lookup: func(ip string) string {
				t3Calls.Add(1)
				if ip == "192.0.2.10" {
					return "AS4809"
				}
				return ""
			},
			Tier4RDAPLookup: func(ip string) string {
				t4Calls.Add(1)
				if ip == "192.0.2.20" {
					return "UNICOM-HK"
				}
				return ""
			},
		}
		hops := []wsproto.TracerouteHop{
			{TTL: 1, IP: "59.43.1.1"},     // Tier-1 hit
			{TTL: 2, IP: "198.51.100.5"},  // Tier-2 hit
			{TTL: 3, IP: "192.0.2.10"},    // Tier-3 hit
			{TTL: 4, IP: "192.0.2.20"},    // Tier-4 hit
		}
		res := ClassifyReturnRouteDetailed("", hops, cls)
		if t3Calls.Load() != 2 {
			t.Fatalf("expected Tier-3 called for 2 IPs (miss T1/T2), got %d", t3Calls.Load())
		}
		if t4Calls.Load() != 1 {
			t.Fatalf("expected Tier-4 called for 1 IP (miss T1/T2/T3), got %d", t4Calls.Load())
		}
		if res.Hops[0].ASNSource != "tier1" || res.Hops[1].ASNSource != "tier2" || res.Hops[2].ASNSource != "tier3" {
			t.Fatalf("unexpected asn sources: %+v", res.Hops)
		}
		if res.Hops[3].Org != "UNICOM-HK" || res.Hops[3].ASNSource != "rdap" {
			t.Fatalf("expected hop[3] rdap enrichment, got %+v", res.Hops[3])
		}
	})

	t.Run("reverseIPv6CymruQuery nibble reversal", func(t *testing.T) {
		addr := netip.MustParseAddr("2001:db8::1")
		got := reverseIPv6CymruQuery(addr)
		want := "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com"
		if got != want {
			t.Fatalf("reverseIPv6CymruQuery mismatch:\ngot:  %s\nwant: %s", got, want)
		}
	})
}

func TestProcessReturnRouteCheckConfidenceMatrix(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "RR-Matrix-Node", IPv4: "203.0.113.71"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	tgt, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind:          "return_route",
		Name:          "Test-CT",
		Target:        "198.51.100.100",
		ISP:           "telecom",
		ExpectedRoute: "CN2 GIA",
		NodeUUIDs:     []string{srv.Server.UUID},
	})
	if err != nil {
		t.Fatalf("CreateMonitorTarget: %v", err)
	}
	t0 := *env.now

	// 1. First-time "none" -> observing, no alert, cf_bridge ok=false.
	act, st, err := env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, tgt.ID, "UNKNOWN", "none", "CN2 GIA", 2, 3, t0)
	if err != nil {
		t.Fatalf("ProcessReturnRouteCheckWithConfidence: %v", err)
	}
	if act != "" || st.State != "observing" || st.CurrentRoute != "UNKNOWN" || st.NotifiedAnomaly {
		t.Fatalf("unexpected initial none state: act=%q st=%+v", act, st)
	}
	if env.notifier.count() != 0 {
		t.Fatalf("expected 0 alerts on initial none, got %d", env.notifier.count())
	}
	live, _, _, err := env.svc.BuildSanitizedProbeSnapshots(ctx)
	if err != nil {
		t.Fatalf("BuildSanitizedProbeSnapshots: %v", err)
	}
	if len(live.Nodes) != 1 || len(live.Nodes[0].ReturnRoutes) != 1 || live.Nodes[0].ReturnRoutes[0].OK {
		t.Fatalf("expected cf_bridge ok=false for UNKNOWN/observing, got %+v", live.Nodes)
	}

	// 2. Partial while observing updates CurrentRoute, keeps observing, cf_bridge ok=false.
	act, st, err = env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, tgt.ID, "联通借道 (未区分9929/4837)", "partial", "CN2 GIA", 2, 3, t0.Add(time.Minute))
	if err != nil || act != "" || st.State != "observing" || st.CurrentRoute != "联通借道 (未区分9929/4837)" || st.NotifiedAnomaly {
		t.Fatalf("unexpected partial-on-observing state: act=%q st=%+v err=%v", act, st, err)
	}
	live, _, _, _ = env.svc.BuildSanitizedProbeSnapshots(ctx)
	if live.Nodes[0].ReturnRoutes[0].OK {
		t.Fatalf("expected cf_bridge ok=false for observing+partial")
	}

	// 3. Observing -> high match expected_route -> normal with NO recovered alert.
	act, st, err = env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, tgt.ID, "CN2 GIA", "high", "CN2 GIA", 2, 3, t0.Add(2*time.Minute))
	if err != nil || act != "" || st.State != "normal" || st.CurrentRoute != "CN2 GIA" || st.NotifiedAnomaly {
		t.Fatalf("unexpected high-match-from-observing: act=%q st=%+v err=%v", act, st, err)
	}
	if env.notifier.count() != 0 {
		t.Fatalf("expected 0 recovered alerts from observing->normal, got %d", env.notifier.count())
	}

	// 4. Existing normal (CN2 GIA) receiving 5 none/partial checks -> unchanged normal, 0 alerts.
	for i := 0; i < 5; i++ {
		route, conf := "UNKNOWN", "none"
		if i%2 == 1 {
			route, conf = "联通借道 (未区分9929/4837)", "partial"
		}
		act, st, err = env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, tgt.ID, route, conf, "CN2 GIA", 2, 3, t0.Add(time.Duration(3+i)*time.Minute))
		if err != nil || act != "" {
			t.Fatalf("unexpected action on normal+lowconf[%d]: act=%q err=%v", i, act, err)
		}
		if st.State != "normal" || st.CurrentRoute != "CN2 GIA" || st.ConsecutiveMismatch != 0 || st.NotifiedAnomaly {
			t.Fatalf("normal state corrupted on lowconf[%d]: %+v", i, st)
		}
	}
	if env.notifier.count() != 0 {
		t.Fatalf("expected 0 alerts on normal+lowconf, got %d", env.notifier.count())
	}

	// 5. Switch to "163" (high) -> 2 mismatches => switched + 1 alert.
	_, _, _ = env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, tgt.ID, "163", "high", "CN2 GIA", 2, 3, t0.Add(10*time.Minute))
	act, st, _ = env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, tgt.ID, "163", "high", "CN2 GIA", 2, 3, t0.Add(11*time.Minute))
	if act != "switched" || st.State != "switched" || !st.NotifiedAnomaly {
		t.Fatalf("expected switched+notified, got act=%q st=%+v", act, st)
	}
	// 1 high recovery match -> ConsecutiveRecovery = 1.
	act, st, _ = env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, tgt.ID, "CN2 GIA", "high", "CN2 GIA", 2, 3, t0.Add(12*time.Minute))
	if act != "" || st.State != "switched" || st.ConsecutiveRecovery != 1 {
		t.Fatalf("expected recovery=1, got act=%q st=%+v", act, st)
	}
	// Receive none & partial while switched with recovery=1 -> must stay switched, recovery=1 unchanged.
	for _, tc := range []struct{ route, conf string }{
		{"UNKNOWN", "none"},
		{"联通借道 (未区分9929/4837)", "partial"},
	} {
		act, st, err = env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, tgt.ID, tc.route, tc.conf, "CN2 GIA", 2, 3, t0.Add(13*time.Minute))
		if err != nil || act != "" || st.State != "switched" || st.ConsecutiveRecovery != 1 || !st.NotifiedAnomaly || st.CurrentRoute != "CN2 GIA" {
			t.Fatalf("switched state corrupted by %+v: act=%q st=%+v err=%v", tc, act, st, err)
		}
	}
}

func TestMainlandReachabilityPreservedOnAllEmptyHops(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Reach-Node", IPv4: "203.0.113.72"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	now := *env.now

	ctTarget, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind:          "return_route",
		Name:          "Reach-CT",
		Target:        "198.51.100.201",
		ISP:           "telecom",
		ExpectedRoute: "CN2 GIA",
	})
	if err != nil {
		t.Fatalf("CreateMonitorTarget ct: %v", err)
	}
	cuTarget, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind:          "return_route",
		Name:          "Reach-CU",
		Target:        "198.51.100.202",
		ISP:           "unicom",
		ExpectedRoute: "9929",
	})
	if err != nil {
		t.Fatalf("CreateMonitorTarget cu: %v", err)
	}
	if err := env.svc.SetBindingsByServer(ctx, srv.Server.UUID, SetServerBindingsRequest{
		Kind: "return_route",
		Bindings: []ServerBindingItem{
			{TargetID: ctTarget.ID, CheckCNReachability: true},
			{TargetID: cuTarget.ID, CheckCNReachability: true},
		},
	}); err != nil {
		t.Fatalf("SetBindingsByServer: %v", err)
	}

	// Simulate node online on hub for isNodeConnected(nodeUUID).
	wsSrv := httptest.NewServer(env.hub)
	defer wsSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	agentConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + srv.AgentToken}},
	})
	if err != nil {
		t.Fatalf("dial mock agent: %v", err)
	}
	defer func() { _ = agentConn.Close(websocket.StatusNormalClosure, "done") }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !env.svc.isNodeConnected(srv.Server.UUID) {
		time.Sleep(10 * time.Millisecond)
	}
	if !env.svc.isNodeConnected(srv.Server.UUID) {
		t.Fatalf("mock agent did not register on hub")
	}

	// Establish baseline with reachable hops and record 100% ping loss.
	env.svc.evaluateBoundMainlandReachability(ctx, srv.Server.UUID, *ctTarget, wsproto.NetTracerouteResponse{
		Target:  ctTarget.Target,
		Reached: true,
		Hops:    []wsproto.TracerouteHop{{TTL: 5, IP: "59.43.1.1", ASN: "AS4809"}},
	}, now)
	env.svc.evaluateBoundMainlandReachability(ctx, srv.Server.UUID, *cuTarget, wsproto.NetTracerouteResponse{
		Target:  cuTarget.Target,
		Reached: true,
		Hops:    []wsproto.TracerouteHop{{TTL: 5, IP: "218.105.1.1", ASN: "AS9929"}},
	}, now)

	// Record >=2 ping samples with 100% loss.
	env.svc.RecordPingResult(ctx, srv.Server.UUID, "ping-1", wsproto.NetPingResponse{OK: false, LossPct: 100}, now.Add(10*time.Second))
	env.svc.RecordPingResult(ctx, srv.Server.UUID, "ping-1", wsproto.NetPingResponse{OK: false, LossPct: 100}, now.Add(20*time.Second))

	emptyResp := wsproto.NetTracerouteResponse{
		Target:  ctTarget.Target,
		Reached: false,
		Hops: []wsproto.TracerouteHop{
			{TTL: 1, IP: ""},
			{TTL: 2, IP: ""},
			{TTL: 3, IP: ""},
			{TTL: 4, IP: ""},
		},
	}
	// Run 6 rounds of all-empty hops with 100% ping loss: 5 rounds fill the 5-sample window
	// (evicting initial false -> observing), and round 6 transitions observing -> suspected_blocked.
	for i := 0; i < 6; i++ {
		ts := now.Add(time.Duration(i+1) * time.Minute)
		env.svc.RecordPingResult(ctx, srv.Server.UUID, "ping-1", wsproto.NetPingResponse{OK: false, LossPct: 100}, ts)
		env.svc.evaluateBoundMainlandReachability(ctx, srv.Server.UUID, *ctTarget, emptyResp, ts)
		env.svc.evaluateBoundMainlandReachability(ctx, srv.Server.UUID, *cuTarget, wsproto.NetTracerouteResponse{
			Target:  cuTarget.Target,
			Reached: false,
			Hops:    emptyResp.Hops,
		}, ts)
	}

	events, err := env.svc.ListAlertEvents(ctx, "return_route", 10)
	if err != nil {
		t.Fatalf("ListAlertEvents: %v", err)
	}
	foundBlocked := false
	for _, ev := range events {
		if strings.Contains(ev.Title, "大陆可达性疑似阻断") {
			foundBlocked = true
			break
		}
	}
	if !foundBlocked {
		t.Fatalf("expected suspected_blocked alert on all-empty hops, got events=%+v", events)
	}
}

func TestHandleRunTracerouteRPCReturnsEnrichedAndNoFalseAlert(t *testing.T) {
	ctx := context.Background()
	env := setupOpsTest(t)
	env.svc.SetReturnRouteClassifier(&ReturnRouteClassifier{})

	srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "RPC-Trace-Node", IPv4: "203.0.113.73"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	tgt, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
		Kind:          "return_route",
		Name:          "BJ-CT",
		Target:        "198.51.100.210",
		ISP:           "telecom",
		ExpectedRoute: "CN2 GIA",
		NodeUUIDs:     []string{srv.Server.UUID},
	})
	if err != nil {
		t.Fatalf("CreateMonitorTarget: %v", err)
	}

	wsSrv := httptest.NewServer(env.hub)
	defer wsSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	agentConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + srv.AgentToken}},
	})
	if err != nil {
		t.Fatalf("dial mock agent: %v", err)
	}
	defer func() { _ = agentConn.Close(websocket.StatusNormalClosure, "done") }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !env.svc.isNodeConnected(srv.Server.UUID) {
		time.Sleep(10 * time.Millisecond)
	}
	if !env.svc.isNodeConnected(srv.Server.UUID) {
		t.Fatalf("mock agent did not register on hub")
	}

	gotMaxHops := make(chan int, 1)
	gotTimeoutMs := make(chan int, 1)
	go func() {
		for {
			_, data, readErr := agentConn.Read(ctx)
			if readErr != nil {
				return
			}
			f, uErr := wsproto.UnmarshalFrame(data)
			if uErr != nil || f.Type != wsproto.TypeNetTraceroute {
				continue
			}
			var req wsproto.NetTracerouteRequest
			_ = f.DecodePayload(&req)
			gotMaxHops <- req.MaxHops
			gotTimeoutMs <- req.TimeoutMs
			reply, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.NetTracerouteResponse{
				Target:  req.Target,
				Reached: true,
				Hops: []wsproto.TracerouteHop{
					{TTL: 1, IP: "162.255.48.230", RTTMs: 1.1},
					{TTL: 2, IP: "210.78.30.166", RTTMs: 4.5},
					{TTL: 3, IP: "219.141.162.214", RTTMs: 25.0, ASN: "AS4847"},
				},
			})
			raw, _ := wsproto.MarshalFrame(reply)
			_ = agentConn.Write(ctx, websocket.MessageText, raw)
		}
	}()

	body, _ := json.Marshal(map[string]any{
		"node_uuid":      srv.Server.UUID,
		"target_id":      tgt.ID,
		"target":         tgt.Target,
		"ip_version":     4,
		"isp":            "telecom",
		"expected_route": "CN2 GIA",
		// Omit max_hops / timeout_ms to verify defaults 30 / 900.
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/monitor/traceroute", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	env.svc.handleRunTracerouteRPC(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if mh := <-gotMaxHops; mh != 30 {
		t.Fatalf("expected default max_hops=30, got %d", mh)
	}
	if tm := <-gotTimeoutMs; tm != 900 {
		t.Fatalf("expected default timeout_ms=900, got %d", tm)
	}

	var resp wsproto.NetTracerouteResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.DetectedRoute != "联通借道 (未区分9929/4837)" || resp.Confidence != "partial" || resp.Reason == "" {
		t.Fatalf("expected enriched route/confidence/reason, got %+v", resp)
	}
	if len(resp.Hops) != 3 || resp.Hops[0].Org != "UNICOM-HK" || resp.Hops[0].ASNSource != "builtin_org" {
		t.Fatalf("expected enriched hops, got %+v", resp.Hops)
	}
	if env.notifier.count() != 0 {
		t.Fatalf("expected 0 false alerts for partial confidence, got %d", env.notifier.count())
	}
	states, err := env.svc.ListReturnRouteStates(ctx, srv.Server.UUID)
	if err != nil || len(states) != 1 || states[0].State != "observing" || states[0].NotifiedAnomaly {
		t.Fatalf("expected observing state without anomaly notification, got %+v err=%v", states, err)
	}
}

func TestReturnRouteReviewFixes(t *testing.T) {
	t.Run("normalizeASN strict decimal positive validation", func(t *testing.T) {
		rejects := []string{"", " ", "NA", "na", "AS0", "0", "-1", "AS-1", "AS12x", "12a", "AS", "AS4294967296"}
		for _, raw := range rejects {
			if got := normalizeASN(raw); got != "" {
				t.Fatalf("expected normalizeASN(%q) == \"\", got %q", raw, got)
			}
		}
		accepts := map[string]string{
			"4847":      "AS4847",
			"AS4847":    "AS4847",
			" as58807 ": "AS58807",
			"AS004847":  "AS4847",
		}
		for raw, want := range accepts {
			if got := normalizeASN(raw); got != want {
				t.Fatalf("expected normalizeASN(%q) == %q, got %q", raw, want, got)
			}
		}
	})

	t.Run("ipFlightGroup coalescing leader cancel and panic recovery", func(t *testing.T) {
		// 1. Concurrent coalescing: only 1 invocation for the same key.
		fg := newIPFlightGroup()
		var calls atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})

		var wg sync.WaitGroup
		results := make([]string, 3)
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				results[idx] = fg.do(context.Background(), "198.51.100.1", func() string {
					if calls.Add(1) == 1 {
						close(started)
						<-release
					}
					return "AS4809"
				})
			}(i)
		}
		<-started
		time.Sleep(20 * time.Millisecond)
		close(release)
		wg.Wait()
		if calls.Load() != 1 {
			t.Fatalf("expected single coalesced call, got %d", calls.Load())
		}
		for i, r := range results {
			if r != "AS4809" {
				t.Fatalf("expected result[%d]=AS4809, got %q", i, r)
			}
		}

		// 2. Leader ctx cancellation does not disrupt waiting follower.
		fg2 := newIPFlightGroup()
		leaderCtx, cancelLeader := context.WithCancel(context.Background())
		lStarted := make(chan struct{})
		lFinish := make(chan struct{})
		var leaderRes, followerRes string
		var wg2 sync.WaitGroup
		wg2.Add(2)
		go func() {
			defer wg2.Done()
			leaderRes = fg2.do(leaderCtx, "198.51.100.2", func() string {
				close(lStarted)
				<-lFinish
				return "AS9929"
			})
		}()
		<-lStarted
		go func() {
			defer wg2.Done()
			followerRes = fg2.do(context.Background(), "198.51.100.2", func() string {
				return "SHOULD_NOT_RUN"
			})
		}()
		time.Sleep(20 * time.Millisecond)
		cancelLeader()
		time.Sleep(20 * time.Millisecond)
		close(lFinish)
		wg2.Wait()
		if leaderRes != "" {
			t.Fatalf("expected canceled leader to return empty, got %q", leaderRes)
		}
		if followerRes != "AS9929" {
			t.Fatalf("expected follower to still receive AS9929, got %q", followerRes)
		}

		// 3. Panic inside fn() must not wedge key; next call succeeds cleanly.
		fg3 := newIPFlightGroup()
		panickedRes := fg3.do(context.Background(), "198.51.100.3", func() string {
			panic("boom")
		})
		if panickedRes != "" {
			t.Fatalf("expected empty on panic, got %q", panickedRes)
		}
		recoveredRes := fg3.do(context.Background(), "198.51.100.3", func() string {
			return "AS4837"
		})
		if recoveredRes != "AS4837" {
			t.Fatalf("expected subsequent call after panic to succeed with AS4837, got %q", recoveredRes)
		}
	})

	t.Run("ClassifyReturnRouteDetailedContext exits early on canceled ctx", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var t3, t4 atomic.Int32
		cls := &ReturnRouteClassifier{
			Tier3Lookup: func(string) string { t3.Add(1); return "AS4809" },
			Tier4RDAPLookup: func(string) string { t4.Add(1); return "UNICOM-HK" },
		}
		res := ClassifyReturnRouteDetailedContext(ctx, "telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "192.0.2.50"},
		}, cls)
		if t3.Load() != 0 || t4.Load() != 0 {
			t.Fatalf("expected zero external lookups on canceled ctx, got t3=%d t4=%d", t3.Load(), t4.Load())
		}
		if res.Confidence != "none" || res.Route != "UNKNOWN" {
			t.Fatalf("unexpected result on canceled ctx: %+v", res)
		}
	})

	t.Run("rdapCheckRedirect and IPv6 zone filter", func(t *testing.T) {
		if isPublicRoutableIP(netip.MustParseAddr("2606:4700::1%eth0")) {
			t.Fatalf("expected zoned IPv6 address to be rejected")
		}
		httpsReq := httptest.NewRequest(http.MethodGet, "https://rdap.example/ip/1", nil)
		httpReq := httptest.NewRequest(http.MethodGet, "http://rdap.example/ip/1", nil)
		// 1..3 HTTPS redirects allowed
		if err := rdapCheckRedirect(httpsReq, []*http.Request{httpsReq, httpsReq, httpsReq}); err != nil {
			t.Fatalf("expected 3rd HTTPS redirect to be allowed, got %v", err)
		}
		// 4th HTTPS redirect rejected
		if err := rdapCheckRedirect(httpsReq, []*http.Request{httpsReq, httpsReq, httpsReq, httpsReq}); err == nil {
			t.Fatalf("expected 4th redirect to be rejected")
		}
		// Non-HTTPS redirect rejected
		if err := rdapCheckRedirect(httpReq, []*http.Request{httpsReq}); err == nil {
			t.Fatalf("expected HTTP redirect downgrade to be rejected")
		}
	})

	t.Run("handleRunTracerouteRPC returns error on invalid RPC payload", func(t *testing.T) {
		ctx := context.Background()
		env := setupOpsTest(t)
		srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Bad-Payload-Node", IPv4: "203.0.113.74"})
		if err != nil {
			t.Fatalf("CreateServer: %v", err)
		}
		wsSrv := httptest.NewServer(env.hub)
		defer wsSrv.Close()
		wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
		agentConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + srv.AgentToken}},
		})
		if err != nil {
			t.Fatalf("dial mock agent: %v", err)
		}
		defer func() { _ = agentConn.Close(websocket.StatusNormalClosure, "done") }()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !env.svc.isNodeConnected(srv.Server.UUID) {
			time.Sleep(10 * time.Millisecond)
		}
		go func() {
			for {
				_, data, readErr := agentConn.Read(ctx)
				if readErr != nil {
					return
				}
				f, uErr := wsproto.UnmarshalFrame(data)
				if uErr != nil || f.Type != wsproto.TypeNetTraceroute {
					continue
				}
				// Send malformed payload (string instead of object)
				reply := wsproto.Frame{
					Type:      f.Type,
					RequestID: f.RequestID,
					Payload:   json.RawMessage(`"not-an-object"`),
				}
				raw, _ := wsproto.MarshalFrame(reply)
				_ = agentConn.Write(ctx, websocket.MessageText, raw)
			}
		}()
		body, _ := json.Marshal(map[string]any{
			"node_uuid":  srv.Server.UUID,
			"target":     "198.51.100.220",
			"ip_version": 4,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/monitor/traceroute", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		env.svc.handleRunTracerouteRPC(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 on invalid payload, got %d body=%s", rec.Code, rec.Body.String())
		}
	})
}

func TestReturnRouteOrderedCrossBorderBaseline(t *testing.T) {
	t.Run("01 bj-ct-v4 real order with 202.97 handover", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 4, IP: "162.255.48.230", RTTMs: 2.89, Org: "UNICOM-HK"},
			{TTL: 7, IP: "210.78.30.166", RTTMs: 132.8, Org: "UNICOM-CN"},
			{TTL: 9, IP: "202.97.100.105", RTTMs: 142.48},
			{TTL: 12, IP: "219.141.162.214", RTTMs: 146.1, ASN: "AS4847"},
		}
		res := ClassifyReturnRouteDetailed("telecom", hops, nil)
		if res.Route != "联通借道 (未区分9929/4837)" || res.Confidence != "partial" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !strings.Contains(res.Reason, "电信") || !strings.Contains(res.Reason, "163") {
			t.Fatalf("expected reason to mention 电信 and 163, got %q", res.Reason)
		}
	})

	t.Run("02 apac low latency bj-ct-v4 same classification", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 4, IP: "162.255.48.230", RTTMs: 1.2, Org: "UNICOM-HK"},
			{TTL: 7, IP: "210.78.30.166", RTTMs: 3.5, Org: "UNICOM-CN"},
			{TTL: 9, IP: "202.97.100.105", RTTMs: 5.8},
			{TTL: 12, IP: "219.141.162.214", RTTMs: 7.1, ASN: "AS4847"},
		}
		res := ClassifyReturnRouteDetailed("telecom", hops, nil)
		if res.Route != "联通借道 (未区分9929/4837)" || res.Confidence != "partial" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !strings.Contains(res.Reason, "电信") || !strings.Contains(res.Reason, "163") {
			t.Fatalf("expected reason to mention 电信 and 163, got %q", res.Reason)
		}
	})

	t.Run("03 apac CN2 GIA handover to 219.158", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 3, IP: "59.43.10.1", RTTMs: 3.0},
			{TTL: 6, IP: "219.158.20.1", RTTMs: 6.0},
		}
		res := ClassifyReturnRouteDetailed("unicom", hops, nil)
		if res.Route != "CN2 GIA" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !strings.Contains(res.Reason, "交接联通") {
			t.Fatalf("expected reason to contain 交接联通, got %q", res.Reason)
		}
	})

	t.Run("04 apac CMIN2 handover to 202.97", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 3, IP: "198.51.100.10", RTTMs: 2.0, ASN: "AS58807"},
			{TTL: 6, IP: "202.97.12.1", RTTMs: 7.0},
		}
		res := ClassifyReturnRouteDetailed("telecom", hops, nil)
		if res.Route != "CMIN2" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !strings.Contains(res.Reason, "交接电信") {
			t.Fatalf("expected reason to contain 交接电信, got %q", res.Reason)
		}
	})

	t.Run("05 apac 9929 handover to 202.97", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 3, IP: "218.105.1.1", RTTMs: 4.0, ASN: "AS9929"},
			{TTL: 6, IP: "202.97.12.1", RTTMs: 8.0},
		}
		res := ClassifyReturnRouteDetailed("telecom", hops, nil)
		if res.Route != "9929" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !strings.Contains(res.Reason, "交接电信") {
			t.Fatalf("expected reason to contain 交接电信, got %q", res.Reason)
		}
	})

	t.Run("06 sh-cu-v4 real structure hits 9929", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 3, IP: "162.255.48.205", RTTMs: 2.5, Org: "UNICOM-HK"},
			{TTL: 6, IP: "210.78.30.158", RTTMs: 120.0, Org: "UNICOM-CN"},
			{TTL: 8, IP: "218.105.131.102", RTTMs: 132.4, ASN: "AS9929"},
			{TTL: 9, IP: "218.105.2.150", RTTMs: 135.2, ASN: "AS9929"},
		}
		res := ClassifyReturnRouteDetailed("unicom", hops, nil)
		if res.Route != "9929" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("07 unsorted hops sorted by TTL without mutating caller slice", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 9, IP: "202.97.100.105", RTTMs: 142.48},
			{TTL: 4, IP: "162.255.48.230", RTTMs: 2.89},
			{TTL: 7, IP: "210.78.30.166", RTTMs: 132.8},
		}
		res := ClassifyReturnRouteDetailed("telecom", hops, nil)
		if res.Route != "联通借道 (未区分9929/4837)" || res.Confidence != "partial" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if hops[0].TTL != 9 || hops[1].TTL != 4 || hops[2].TTL != 7 {
			t.Fatalf("caller hops slice was reordered/mutated: %+v", hops)
		}
	})

	t.Run("08 primary carrier bounce back after handover ignored", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.1", ASN: "AS4809"},
			{TTL: 2, IP: "198.51.100.2", ASN: "AS4837"},
			{TTL: 3, IP: "198.51.100.3", ASN: "AS4134"},
		}
		res := ClassifyReturnRouteDetailed("telecom", hops, nil)
		if res.Route != "CN2 GIA" || res.Confidence != "high" {
			t.Fatalf("expected CN2 GIA (not CN2 GT), got %+v", res)
		}
	})

	t.Run("09 only AS56048 mobile prov and observing refresh", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("mobile", []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.56", ASN: "AS56048"},
		}, nil)
		if res.Route != "移动 (仅见 AS56048)" || res.Confidence != "partial" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !isLowConfidenceRouteLabel("移动 (仅见 AS56048)") {
			t.Fatalf("expected isLowConfidenceRouteLabel(移动 (仅见 AS56048)) == true")
		}

		ctx := context.Background()
		env := setupOpsTest(t)
		srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "CM-Prov-Node", IPv4: "203.0.113.88"})
		if err != nil {
			t.Fatalf("CreateServer: %v", err)
		}
		tgt, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
			Kind:          "return_route",
			Name:          "Test-CM",
			Target:        "198.51.100.188",
			ISP:           "mobile",
			ExpectedRoute: "CMIN2",
			NodeUUIDs:     []string{srv.Server.UUID},
		})
		if err != nil {
			t.Fatalf("CreateMonitorTarget: %v", err)
		}
		t0 := *env.now
		_, st, err := env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, tgt.ID, "移动 (仅见 AS56048)", "partial", "CMIN2", 2, 3, t0)
		if err != nil || st.State != "observing" || st.CurrentRoute != "移动 (仅见 AS56048)" {
			t.Fatalf("unexpected initial observing state: st=%+v err=%v", st, err)
		}
		_, st, err = env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, tgt.ID, "联通借道 (未区分9929/4837)", "partial", "CMIN2", 2, 3, t0.Add(time.Minute))
		if err != nil || st.State != "observing" || st.CurrentRoute != "联通借道 (未区分9929/4837)" {
			t.Fatalf("expected observing CurrentRoute to refresh from 移动 (仅见 AS56048), got st=%+v err=%v", st, err)
		}
	})

	t.Run("10 only AS10099 unicom", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("unicom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.99", ASN: "AS10099"},
		}, nil)
		if res.Route != "联通 (未区分9929/4837)" || res.Confidence != "partial" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("11 only AS4812 telecom prov without 202.97", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.12", ASN: "AS4812"},
		}, nil)
		if res.Route != "电信 (仅见 AS4812)" || res.Confidence != "partial" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("12 same hop conflict ASN AS4134 wins over Org UNICOM-HK", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.34", ASN: "AS4134", Org: "UNICOM-HK"},
		}, nil)
		if res.Route != "163" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("13 leading Org ECUGEN Networks does not hijack 202.97", func(t *testing.T) {
		res := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.40", Org: "ECUGEN Networks"},
			{TTL: 2, IP: "202.97.50.1"},
		}, nil)
		if res.Route != "163" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("14 CNCGROUP-BJ treated as pure provincial unicom", func(t *testing.T) {
		onlyProv := ClassifyReturnRouteDetailed("unicom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.41", Org: "CNCGROUP-BJ"},
		}, nil)
		if onlyProv.Route != "联通 (仅见 AS4808)" || onlyProv.Confidence != "partial" {
			t.Fatalf("unexpected only-prov result: %+v", onlyProv)
		}
		withBackbone := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.41", Org: "CNCGROUP-BJ"},
			{TTL: 2, IP: "202.97.50.1"},
		}, nil)
		if withBackbone.Route != "163" || withBackbone.Confidence != "high" {
			t.Fatalf("unexpected backbone result: %+v", withBackbone)
		}
	})

	t.Run("15 mixed TTL 0 sorted after positive TTLs", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 0, IP: "162.255.48.230", Org: "UNICOM-HK"},
			{TTL: 1, IP: "59.43.1.1"},
		}
		res := ClassifyReturnRouteDetailed("telecom", hops, nil)
		if res.Route != "CN2 GIA" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("16 multi-carrier handover deterministic order without leading semicolon", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.1", ASN: "AS4809"},
			{TTL: 2, IP: "198.51.100.2", ASN: "AS4837"},
			{TTL: 3, IP: "198.51.100.3", ASN: "AS58453"},
		}
		res := ClassifyReturnRouteDetailed("telecom", hops, nil)
		if res.Route != "CN2 GIA" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
		wantReason := "后段交接联通 (4837)、移动 (CMI)落地"
		if res.Reason != wantReason {
			t.Fatalf("expected reason %q, got %q", wantReason, res.Reason)
		}
	})

	t.Run("17 mobile detour via unicom", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 1, IP: "162.255.48.230", Org: "UNICOM-HK"},
			{TTL: 2, IP: "210.78.30.166", Org: "UNICOM-CN"},
			{TTL: 3, IP: "198.51.100.56", ASN: "AS56048"},
		}
		res := ClassifyReturnRouteDetailed("mobile", hops, nil)
		if res.Route != "联通借道 (未区分9929/4837)" || res.Confidence != "partial" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !strings.Contains(res.Reason, "移动") {
			t.Fatalf("expected reason to mention 移动, got %q", res.Reason)
		}
	})

	t.Run("18 same-carrier overlay 59.43 plus AS4134 yields CN2 GT", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 1, IP: "59.43.1.1", ASN: "AS4134"},
		}
		res := ClassifyReturnRouteDetailed("telecom", hops, nil)
		if res.Route != "CN2 GT" || res.Confidence != "high" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})
}

func TestAggregateCarrierReturnRoutesAndCFBridge(t *testing.T) {
	t.Run("1 partial observing plus high normal falls back to 9929", func(t *testing.T) {
		targets := map[string]MonitorTarget{
			"bj-cu-v4": {ID: "bj-cu-v4", Name: "北京联通", ISP: "unicom", IPVersion: 4},
			"sh-cu-v4": {ID: "sh-cu-v4", Name: "上海联通", ISP: "unicom", IPVersion: 4},
		}
		states := []ReturnRouteStateRow{
			{NodeUUID: "node-1", TargetID: "bj-cu-v4", CurrentRoute: "联通 (未区分9929/4837)", State: "observing", LastCheckedAt: "2026-12-25T10:01:00Z"},
			{NodeUUID: "node-1", TargetID: "sh-cu-v4", CurrentRoute: "9929", State: "normal", LastCheckedAt: "2026-12-25T10:00:00Z"},
		}
		got := AggregateCarrierReturnRoutes(states, targets)
		if len(got) != 1 {
			t.Fatalf("expected 1 aggregated summary, got %d: %+v", len(got), got)
		}
		s := got[0]
		if s.NodeUUID != "node-1" || s.ISP != "unicom" || s.IPVersion != 4 {
			t.Fatalf("unexpected key fields: %+v", s)
		}
		if s.Route != "9929" || s.State != "normal" || !s.OK {
			t.Fatalf("expected 9929/normal/ok=true, got %+v", s)
		}
		if !s.FallbackUsed || s.HighConfTargets != 1 || s.TotalTargets != 2 || s.SourceTargetID != "sh-cu-v4" {
			t.Fatalf("unexpected fallback metadata: %+v", s)
		}
	})

	t.Run("2 high normal plus high switched preserves switched alert", func(t *testing.T) {
		targets := map[string]MonitorTarget{
			"sh-cu-v4": {ID: "sh-cu-v4", Name: "上海联通", ISP: "unicom", IPVersion: 4},
			"gz-cu-v4": {ID: "gz-cu-v4", Name: "广州联通", ISP: "unicom", IPVersion: 4},
		}
		states := []ReturnRouteStateRow{
			{NodeUUID: "node-1", TargetID: "sh-cu-v4", CurrentRoute: "9929", State: "normal", LastCheckedAt: "2026-12-25T10:05:00Z"},
			{NodeUUID: "node-1", TargetID: "gz-cu-v4", CurrentRoute: "4837", State: "switched", LastCheckedAt: "2026-12-25T10:04:00Z"},
		}
		got := AggregateCarrierReturnRoutes(states, targets)
		if len(got) != 1 {
			t.Fatalf("expected 1 summary, got %+v", got)
		}
		s := got[0]
		if s.Route != "4837" || s.State != "switched" || s.OK || s.FallbackUsed {
			t.Fatalf("expected switched alert preserved (fallback_used=false, ok=false), got %+v", s)
		}
		if s.HighConfTargets != 2 || s.TotalTargets != 2 || s.SourceTargetID != "gz-cu-v4" {
			t.Fatalf("unexpected counts/source: %+v", s)
		}
	})

	t.Run("3 high normal plus suspected_blocked UNKNOWN never masked", func(t *testing.T) {
		targets := map[string]MonitorTarget{
			"sh-cu-v4": {ID: "sh-cu-v4", Name: "上海联通", ISP: "unicom", IPVersion: 4},
			"gz-cu-v4": {ID: "gz-cu-v4", Name: "广州联通", ISP: "unicom", IPVersion: 4},
		}
		states := []ReturnRouteStateRow{
			{NodeUUID: "node-1", TargetID: "sh-cu-v4", CurrentRoute: "9929", State: "normal", LastCheckedAt: "2026-12-25T10:05:00Z"},
			{NodeUUID: "node-1", TargetID: "gz-cu-v4", CurrentRoute: "UNKNOWN", State: "suspected_blocked", LastCheckedAt: "2026-12-25T10:04:00Z"},
		}
		got := AggregateCarrierReturnRoutes(states, targets)
		if len(got) != 1 {
			t.Fatalf("expected 1 summary, got %+v", got)
		}
		s := got[0]
		if s.State != "suspected_blocked" || s.OK || s.SourceTargetID != "gz-cu-v4" {
			t.Fatalf("expected suspected_blocked preserved with ok=false, got %+v", s)
		}
	})

	t.Run("4 partial preferred over UNKNOWN with ok false", func(t *testing.T) {
		targets := map[string]MonitorTarget{
			"bj-cu-v4": {ID: "bj-cu-v4", Name: "北京联通", ISP: "unicom", IPVersion: 4},
			"gz-cu-v4": {ID: "gz-cu-v4", Name: "广州联通", ISP: "unicom", IPVersion: 4},
		}
		states := []ReturnRouteStateRow{
			{NodeUUID: "node-1", TargetID: "bj-cu-v4", CurrentRoute: "UNKNOWN", State: "observing", LastCheckedAt: "2026-12-25T10:06:00Z"},
			{NodeUUID: "node-1", TargetID: "gz-cu-v4", CurrentRoute: "联通 (未区分9929/4837)", State: "observing", LastCheckedAt: "2026-12-25T10:05:00Z"},
		}
		got := AggregateCarrierReturnRoutes(states, targets)
		if len(got) != 1 {
			t.Fatalf("expected 1 summary, got %+v", got)
		}
		s := got[0]
		if s.Route != "联通 (未区分9929/4837)" || s.OK || s.HighConfTargets != 0 || s.FallbackUsed {
			t.Fatalf("expected partial preferred over UNKNOWN with ok=false, got %+v", s)
		}
	})

	t.Run("5 6 7 cf_bridge dual-stack labels, multi-city dedup, orphan fallback, and HTTP handler", func(t *testing.T) {
		ctx := context.Background()
		env := setupOpsTest(t)
		srv, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "Agg-Node", IPv4: "203.0.113.90"})
		if err != nil {
			t.Fatalf("CreateServer: %v", err)
		}
		t0 := *env.now

		bjCU, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
			Kind: "return_route", Name: "北京联通", Target: "198.51.100.11", ISP: "unicom", IPVersion: 4, ExpectedRoute: "9929",
			NodeUUIDs: []string{srv.Server.UUID},
		})
		if err != nil {
			t.Fatalf("CreateMonitorTarget bjCU: %v", err)
		}
		shCU, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
			Kind: "return_route", Name: "上海联通", Target: "198.51.100.12", ISP: "unicom", IPVersion: 4, ExpectedRoute: "9929",
			NodeUUIDs: []string{srv.Server.UUID},
		})
		if err != nil {
			t.Fatalf("CreateMonitorTarget shCU: %v", err)
		}
		cuV6, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
			Kind: "return_route", Name: "北京联通v6", Target: "2001:db8::12", ISP: "unicom", IPVersion: 6, ExpectedRoute: "9929",
			NodeUUIDs: []string{srv.Server.UUID},
		})
		if err != nil {
			t.Fatalf("CreateMonitorTarget cuV6: %v", err)
		}
		ctV4, err := env.svc.CreateMonitorTarget(ctx, UpsertMonitorTargetRequest{
			Kind: "return_route", Name: "上海电信", Target: "198.51.100.13", ISP: "telecom", IPVersion: 4, ExpectedRoute: "CN2 GIA",
			NodeUUIDs: []string{srv.Server.UUID},
		})
		if err != nil {
			t.Fatalf("CreateMonitorTarget ctV4: %v", err)
		}

		if _, _, err := env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, bjCU.ID, "联通 (未区分9929/4837)", "partial", "9929", 2, 3, t0); err != nil {
			t.Fatalf("check bjCU: %v", err)
		}
		if _, _, err := env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, shCU.ID, "9929", "high", "9929", 2, 3, t0.Add(time.Minute)); err != nil {
			t.Fatalf("check shCU: %v", err)
		}
		if _, _, err := env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, cuV6.ID, "4837", "high", "4837", 2, 3, t0.Add(2*time.Minute)); err != nil {
			t.Fatalf("check cuV6: %v", err)
		}
		if _, _, err := env.svc.ProcessReturnRouteCheckWithConfidence(ctx, srv.Server.UUID, ctV4.ID, "CN2 GIA", "high", "CN2 GIA", 2, 3, t0.Add(3*time.Minute)); err != nil {
			t.Fatalf("check ctV4: %v", err)
		}
		// Insert orphan row directly into return_route_states (simulating legacy/deleted target without FK).
		conn, err := env.svc.db.Conn(ctx)
		if err != nil {
			t.Fatalf("acquire db conn: %v", err)
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
			_ = conn.Close()
			t.Fatalf("disable fk pragma: %v", err)
		}
		_, insertErr := conn.ExecContext(ctx, `
			INSERT INTO return_route_states(node_uuid, target_id, current_route, expected_route, state, consecutive_mismatch, consecutive_recovery, notified_anomaly, last_checked_at, updated_at)
			VALUES(?, ?, ?, ?, ?, 0, 0, 0, ?, ?)
		`, srv.Server.UUID, "orphan-target-1", "CMI", "CMI", "normal", t0.UTC().Format(time.RFC3339), t0.UTC().Format(time.RFC3339))
		_, _ = conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
		_ = conn.Close()
		if insertErr != nil {
			t.Fatalf("insert orphan state: %v", insertErr)
		}

		live, _, _, err := env.svc.BuildSanitizedProbeSnapshots(ctx)
		if err != nil {
			t.Fatalf("BuildSanitizedProbeSnapshots: %v", err)
		}
		if len(live.Nodes) != 1 {
			t.Fatalf("expected 1 node, got %d", len(live.Nodes))
		}
		rr := live.Nodes[0].ReturnRoutes
		if len(rr) != 4 {
			t.Fatalf("expected 4 deduplicated sanitized routes (telecom, unicom, unicom-v6, orphan-target-1), got %d: %+v", len(rr), rr)
		}
		byISP := make(map[string]SanitizedRouteItem, len(rr))
		for _, item := range rr {
			byISP[item.ISP] = item
		}
		if got, ok := byISP["unicom"]; !ok || got.Route != "9929" || !got.OK {
			t.Fatalf("expected unicom -> 9929 ok=true, got %+v (all=%+v)", got, rr)
		}
		if got, ok := byISP["unicom-v6"]; !ok || got.Route != "4837" || !got.OK {
			t.Fatalf("expected unicom-v6 -> 4837 ok=true, got %+v (all=%+v)", got, rr)
		}
		if got, ok := byISP["telecom"]; !ok || got.Route != "CN2 GIA" || !got.OK {
			t.Fatalf("expected telecom (single-stack no -v6) -> CN2 GIA ok=true, got %+v (all=%+v)", got, rr)
		}
		if got, ok := byISP["orphan-target-1"]; !ok || got.Route != "CMI" || !got.OK {
			t.Fatalf("expected orphan-target-1 fallback -> CMI ok=true, got %+v (all=%+v)", got, rr)
		}

		req := httptest.NewRequest(http.MethodGet, "/api/v1/monitor/return-routes?node_uuid="+srv.Server.UUID, nil)
		rec := httptest.NewRecorder()
		env.svc.handleListReturnRouteStates(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
		}
		var payload struct {
			Items      []ReturnRouteStateRow       `json:"items"`
			Aggregated []CarrierReturnRouteSummary `json:"aggregated"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode return-routes response: %v", err)
		}
		if len(payload.Items) != 5 {
			t.Fatalf("expected 5 raw items, got %d", len(payload.Items))
		}
		if len(payload.Aggregated) != 4 {
			t.Fatalf("expected 4 aggregated summaries, got %d: %+v", len(payload.Aggregated), payload.Aggregated)
		}
	})
}
