package ops

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestIdentifyBackboneAndDomainBoundaries(t *testing.T) {
	t.Run("ASN mappings international and CN", func(t *testing.T) {
		cases := []struct {
			asn      string
			wantLbl  string
			wantRole string
		}{
			// China 3-carrier backbone & provincial
			{"AS4809", "CN2", NetworkRoleCNBackbone},
			{"AS4134", "163", NetworkRoleCNBackbone},
			{"AS9929", "9929", NetworkRoleCNBackbone},
			{"AS10099", "10099", NetworkRoleCNBackbone},
			{"AS4837", "4837", NetworkRoleCNBackbone},
			{"AS58807", "CMIN2", NetworkRoleCNBackbone},
			{"AS58453", "CMI", NetworkRoleCNBackbone},
			{"AS9808", "CMNET", NetworkRoleCNBackbone},
			{"AS4847", "telecom_prov", NetworkRoleCNProv},
			{"AS4812", "telecom_prov", NetworkRoleCNProv},
			{"AS4808", "unicom_prov", NetworkRoleCNProv},
			{"AS56048", "mobile_prov", NetworkRoleCNProv},
			// International Tier-1 / transit / CDN
			{"AS137409", "GSL", NetworkRoleTier1},
			{"AS2914", "NTT", NetworkRoleTier1},
			{"AS1299", "Arelion", NetworkRoleTier1},
			{"AS3356", "Lumen", NetworkRoleTier1},
			{"AS174", "Cogent", NetworkRoleTier1},
			{"AS3257", "GTT", NetworkRoleTier1},
			{"AS3491", "PCCW", NetworkRoleTier1},
			{"AS6939", "HE", NetworkRoleTier1},
			{"AS6453", "TATA", NetworkRoleTier1},
			{"AS6461", "Zayo", NetworkRoleTier1},
			{"AS9002", "RETN", NetworkRoleTransit},
			{"AS6762", "Sparkle", NetworkRoleTier1},
			{"AS17676", "SoftBank", NetworkRoleTransit},
			{"AS2497", "IIJ", NetworkRoleTransit},
			{"AS2516", "KDDI", NetworkRoleTransit},
			{"AS13335", "Cloudflare", NetworkRoleCDN},
			{"AS60068", "CDN77", NetworkRoleCDN},
		}
		for _, tc := range cases {
			lbl, role := IdentifyBackbone(tc.asn, "", "")
			if lbl != tc.wantLbl || role != tc.wantRole {
				t.Errorf("IdentifyBackbone(%q) = (%q, %q), want (%q, %q)", tc.asn, lbl, role, tc.wantLbl, tc.wantRole)
			}
		}
	})

	t.Run("PTR positive domain suffix matches", func(t *testing.T) {
		cases := []struct {
			ptr      string
			wantLbl  string
			wantRole string
		}{
			{"ae-1.r21.tokyjp05.jp.gin.ntt.net.", "NTT", NetworkRoleTier1},
			{"xe-0.gslnetworks.com", "GSL", NetworkRoleTier1},
			{"hk-b2-link.ip.twelve99.net", "", NetworkRoleUnknown}, // only listed suffixes
			{"sjo-b23-link.arelion.com", "Arelion", NetworkRoleTier1},
			{"adm-bb4.telia.net", "Arelion", NetworkRoleTier1},
			{"ae1.3502.edge1.Tokyo1.level3.net", "Lumen", NetworkRoleTier1},
			{"be2000.ccr41.hkg01.atlas.cogentco.com", "Cogent", NetworkRoleTier1},
			{"xe-3-1-0.cr2-hkg1.ip4.gtt.net", "GTT", NetworkRoleTier1},
			{"HundredGE0-0-0-1.br01.hkg12.pccwglobal.com", "PCCW", NetworkRoleTier1},
			{"pos0-0.btnaccess.net", "PCCW", NetworkRoleTier1},
			{"100ge1-1.core1.hkg1.he.net", "HE", NetworkRoleTier1},
			{"if-ae-2-2.tcore1.hk2-hongkong.as6453.net", "TATA", NetworkRoleTier1},
			{"ae1.cs1.hkg1.tatacommunications.com", "TATA", NetworkRoleTier1},
			{"ae10.cr1.lax112.us.zip.zayo.com", "Zayo", NetworkRoleTier1},
			{"et-0-0-1.tyo.retn.net", "RETN", NetworkRoleTransit},
			{"et-1-0-0.hkg10.seabone.net", "Sparkle", NetworkRoleTier1},
			{"ae-1.bbtec.net", "SoftBank", NetworkRoleTransit},
			{"tky001bb01.iij.ad.jp", "IIJ", NetworkRoleTransit},
			{"o-tky.dion.ne.jp", "KDDI", NetworkRoleTransit},
			{"o-tky.kddi.ne.jp", "KDDI", NetworkRoleTransit},
			{"one.one.cloudflare.com", "Cloudflare", NetworkRoleCDN},
			{"edge.datapacket.com", "CDN77", NetworkRoleCDN},
			{"pop.cdn77.com", "CDN77", NetworkRoleCDN},
			{"peering.ix.equinix.net", "Equinix-IX", NetworkRoleIX},
			{"peer.ix.equinix.net", "Equinix-IX", NetworkRoleIX},
			{"r1.ix.equinix.com", "Equinix-IX", NetworkRoleIX},
			{"ix.equinix.com", "Equinix-IX", NetworkRoleIX},
		}
		for _, tc := range cases {
			lbl, role := IdentifyBackbone("", "", tc.ptr)
			if lbl != tc.wantLbl || role != tc.wantRole {
				t.Errorf("IdentifyBackbone(ptr=%q) = (%q, %q), want (%q, %q)", tc.ptr, lbl, role, tc.wantLbl, tc.wantRole)
			}
		}
	})

	t.Run("PTR domain boundary negative cases", func(t *testing.T) {
		negatives := []string{
			"mygsl-blog.example.com",
			"notntt.net",
			"my-he.net.evil.com",
			"evil-he.net",
			"fakegslnetworks.com",
			"gin.ntt.net.attacker.com",
			"colocation.myequinix.com",
			"customer.equinix-colo.example.com",
			"dc1.equinix.com",
			"portal.equinix.com",
			"ix.equinix.attacker.com",
			"a.ix.equinix.evil.net",
		}
		for _, ptr := range negatives {
			lbl, role := IdentifyBackbone("", "", ptr)
			if lbl != "" || role != NetworkRoleUnknown {
				t.Errorf("IdentifyBackbone(ptr=%q) = (%q, %q), want (\"\", %q)", ptr, lbl, role, NetworkRoleUnknown)
			}
		}
	})

	t.Run("Org fallback and strict non-confusion", func(t *testing.T) {
		positives := []struct {
			org      string
			wantLbl  string
			wantRole string
		}{
			{"GLOBAL SECURE LAYER PTY LTD", "GSL", NetworkRoleTier1},
			{"GSLNETWORKS", "GSL", NetworkRoleTier1},
			{"NTT-LTD-2914, US", "NTT", NetworkRoleTier1},
			{"NTT COMMUNICATIONS", "NTT", NetworkRoleTier1},
			{"ARELION SWEDEN AB", "Arelion", NetworkRoleTier1},
			{"COGENT-174", "Cogent", NetworkRoleTier1},
			{"PCCW GLOBAL, INC.", "PCCW", NetworkRoleTier1},
			{"EQUINIX-IX", "Equinix-IX", NetworkRoleIX},
		}
		for _, tc := range positives {
			lbl, role := IdentifyBackbone("", tc.org, "")
			if lbl != tc.wantLbl || role != tc.wantRole {
				t.Errorf("IdentifyBackbone(org=%q) = (%q, %q), want (%q, %q)", tc.org, lbl, role, tc.wantLbl, tc.wantRole)
			}
		}

		// Plain Equinix colocation, English word "HE", and overly broad substrings must not match.
		for _, org := range []string{
			"EQUINIX HONG KONG",
			"THE NETWORK LTD",
			"MYGSL HOSTING",
			"SPARKLE HOSTING",
			"DATACAMP, INC.",
			"NOTCLOUDFLARE RESELLER",
			"LEVEL300",
		} {
			lbl, role := IdentifyBackbone("", org, "")
			if lbl != "" || role != NetworkRoleUnknown {
				t.Errorf("IdentifyBackbone(org=%q) = (%q, %q), want (\"\", %q)", org, lbl, role, NetworkRoleUnknown)
			}
		}
	})

	t.Run("priority ASN > PTR > Org", func(t *testing.T) {
		lbl, role := IdentifyBackbone("AS2914", "COGENT-174", "ae1.gslnetworks.com")
		if lbl != "NTT" || role != NetworkRoleTier1 {
			t.Fatalf("expected ASN priority NTT, got (%q, %q)", lbl, role)
		}
		lbl, role = IdentifyBackbone("", "COGENT-174", "ae1.gslnetworks.com")
		if lbl != "GSL" || role != NetworkRoleTier1 {
			t.Fatalf("expected PTR priority GSL over Org, got (%q, %q)", lbl, role)
		}
	})
}

func TestExtractTransitPathAndCleanPTR(t *testing.T) {
	hops := []wsproto.TracerouteHop{
		{TTL: 5, Backbone: "GSL"},
		{TTL: 1, Backbone: "GSL"},
		{TTL: 2, Backbone: "GSL"},
		{TTL: 3, Backbone: "unknown"},
		{TTL: 4, Backbone: "NTT"},
		{TTL: 6, Backbone: "163"},
		{TTL: 0, Backbone: "CMI"},
	}
	got := ExtractTransitPath(hops)
	want := []string{"GSL", "NTT", "GSL", "163", "CMI"}
	if strings.Join(got, "->") != strings.Join(want, "->") {
		t.Fatalf("ExtractTransitPath = %v, want %v", got, want)
	}
	// Verify caller slice order was not mutated.
	if hops[0].TTL != 5 || hops[1].TTL != 1 {
		t.Fatalf("caller slice mutated: %+v", hops)
	}

	if empty := ExtractTransitPath([]wsproto.TracerouteHop{{TTL: 1, Backbone: ""}, {TTL: 2, Backbone: "unknown"}}); len(empty) != 0 {
		t.Fatalf("expected empty transit path, got %v", empty)
	}

	longPTR := "  " + strings.Repeat("a", 150) + ".example.com.  "
	cleaned := cleanPTR(longPTR)
	if len([]rune(cleaned)) != 128 {
		t.Fatalf("expected cleanPTR length 128, got %d", len([]rune(cleaned)))
	}
	if strings.HasSuffix(cleaned, ".") || strings.HasPrefix(cleaned, " ") {
		t.Fatalf("cleanPTR did not trim properly: %q", cleaned)
	}
	for _, bad := range []string{"\x00", "\x1b[31mgin.ntt.net", "a\r\nb.com", "a\tb.com", "a b.com"} {
		if got := cleanPTR(bad); got != "" {
			t.Fatalf("cleanPTR(%q) = %q, want \"\"", bad, got)
		}
	}
}

func TestClassifyBackbonePipelinesAndParallelPTR(t *testing.T) {
	t.Run("GSL -> NTT -> 163 and domestic route unchanged", func(t *testing.T) {
		cls := &ReturnRouteClassifier{
			PTRLookup: func(ip string) string {
				switch ip {
				case "198.51.100.1":
					return "ae1.gslnetworks.com."
				case "198.51.100.2":
					return "ae2.r21.tokyjp05.jp.gin.ntt.net."
				default:
					return ""
				}
			},
		}
		hops := []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.1"},
			{TTL: 2, IP: "198.51.100.2"},
			{TTL: 3, IP: "202.97.50.1"},
		}
		res := ClassifyReturnRouteDetailed("telecom", hops, cls)
		if res.Route != "163" || res.Confidence != "high" {
			t.Fatalf("expected domestic route 163/high, got %+v", res)
		}
		wantPath := []string{"GSL", "NTT", "163"}
		if strings.Join(res.TransitPath, "->") != strings.Join(wantPath, "->") {
			t.Fatalf("expected TransitPath %v, got %v", wantPath, res.TransitPath)
		}
		// PTR-only hops must NOT get hop.ASN written.
		if res.Hops[0].ASN != "" || res.Hops[1].ASN != "" {
			t.Fatalf("PTR must never write hop.ASN: %+v", res.Hops)
		}
		if res.Hops[0].PTR != "ae1.gslnetworks.com" || res.Hops[0].Backbone != "GSL" || res.Hops[0].NetworkRole != NetworkRoleTier1 {
			t.Fatalf("unexpected hop[0]: %+v", res.Hops[0])
		}
		if res.Hops[2].Backbone != "163" || res.Hops[2].NetworkRole != NetworkRoleCNBackbone {
			t.Fatalf("unexpected hop[2]: %+v", res.Hops[2])
		}
	})

	t.Run("NTT -> CMI transit path", func(t *testing.T) {
		hops := []wsproto.TracerouteHop{
			{TTL: 1, IP: "198.51.100.29", ASN: "AS2914"},
			{TTL: 2, IP: "223.120.10.1"},
		}
		res := ClassifyReturnRouteDetailed("mobile", hops, nil)
		if res.Route != "CMI" || res.Confidence != "high" {
			t.Fatalf("expected CMI/high, got %+v", res)
		}
		wantPath := []string{"NTT", "CMI"}
		if strings.Join(res.TransitPath, "->") != strings.Join(wantPath, "->") {
			t.Fatalf("expected TransitPath %v, got %v", wantPath, res.TransitPath)
		}
	})

	t.Run("tier1 and hop ASN hits still run PTR in parallel with tier3", func(t *testing.T) {
		ptrStarted := make(chan struct{})
		tier3Started := make(chan struct{})
		var ptrCalls sync.Map

		cls := &ReturnRouteClassifier{
			Tier3Lookup: func(ip string) string {
				if ip == "192.0.2.50" {
					close(tier3Started)
					select {
					case <-ptrStarted:
					case <-time.After(2 * time.Second):
					}
					return "AS137409"
				}
				return ""
			},
			PTRLookup: func(ip string) string {
				ptrCalls.Store(ip, true)
				if ip == "59.43.1.1" {
					close(ptrStarted)
					select {
					case <-tier3Started:
					case <-time.After(2 * time.Second):
					}
					return "ct-cn2.example.net."
				}
				if ip == "198.51.100.2" {
					return "ae1.gin.ntt.net."
				}
				return ""
			},
		}
		hops := []wsproto.TracerouteHop{
			{TTL: 1, IP: "59.43.1.1"},                    // tier1 hit
			{TTL: 2, IP: "198.51.100.2", ASN: "AS2914"},  // hop ASN hit
			{TTL: 3, IP: "192.0.2.50"},                   // tier3 hit
		}
		res := ClassifyReturnRouteDetailedContext(context.Background(), "telecom", hops, cls)
		for _, ip := range []string{"59.43.1.1", "198.51.100.2", "192.0.2.50"} {
			if _, ok := ptrCalls.Load(ip); !ok {
				t.Fatalf("expected PTR lookup to run for %s", ip)
			}
		}
		if res.Hops[0].PTR != "ct-cn2.example.net" || res.Hops[0].ASNSource != "tier1" {
			t.Fatalf("expected tier1 hop to retain ASNSource and gain PTR: %+v", res.Hops[0])
		}
		if res.Hops[1].PTR != "ae1.gin.ntt.net" || res.Hops[1].ASNSource != "hop" {
			t.Fatalf("expected hop ASN hop to retain ASNSource and gain PTR: %+v", res.Hops[1])
		}
		if res.Hops[2].ASN != "AS137409" || res.Hops[2].Backbone != "GSL" {
			t.Fatalf("expected tier3 hop GSL enrichment: %+v", res.Hops[2])
		}
	})

	t.Run("ASNMMDBLookup beats tier3/tier4 and sets asn_mmdb + Org", func(t *testing.T) {
		var t3Calls, t4Calls atomic.Int32
		cls := &ReturnRouteClassifier{
			ASNMMDBLookup: func(ip string) (georule.ASNRecord, bool) {
				if ip == "192.0.2.77" {
					return georule.ASNRecord{Number: 2914, Org: "NTT-LTD-2914"}, true
				}
				return georule.ASNRecord{}, false
			},
			Tier3Lookup:     func(string) string { t3Calls.Add(1); return "AS174" },
			Tier4RDAPLookup: func(string) string { t4Calls.Add(1); return "COGENT" },
		}
		res := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "192.0.2.77"},
		}, cls)
		if t3Calls.Load() != 0 || t4Calls.Load() != 0 {
			t.Fatalf("expected tier3/tier4 skipped when ASNMMDB hits, got t3=%d t4=%d", t3Calls.Load(), t4Calls.Load())
		}
		h := res.Hops[0]
		if h.ASN != "AS2914" || h.ASNSource != "asn_mmdb" || h.Org != "NTT-LTD-2914" || h.Backbone != "NTT" {
			t.Fatalf("unexpected asn_mmdb hop: %+v", h)
		}
	})

	t.Run("ASNameLookup fills Org after tier3 hit", func(t *testing.T) {
		var asNameCalls atomic.Int32
		cls := &ReturnRouteClassifier{
			Tier3Lookup: func(ip string) string {
				if ip == "192.0.2.88" {
					return "AS137409"
				}
				return ""
			},
			ASNameLookup: func(asn string) string {
				asNameCalls.Add(1)
				if asn == "AS137409" {
					return "GSLNETWORKS - Global Secure Layer"
				}
				return ""
			},
		}
		res := ClassifyReturnRouteDetailed("telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "192.0.2.88"},
			{TTL: 2, IP: "198.51.100.29", ASN: "AS2914", Org: "EXISTING"},
		}, cls)
		if asNameCalls.Load() != 1 {
			t.Fatalf("expected ASNameLookup called once for tier3 hit, got %d", asNameCalls.Load())
		}
		if res.Hops[0].Org != "GSLNETWORKS - Global Secure Layer" || res.Hops[0].ASNSource != "tier3" {
			t.Fatalf("unexpected tier3 hop: %+v", res.Hops[0])
		}
		if res.Hops[1].Org != "EXISTING" {
			t.Fatalf("existing Org must be preserved: %+v", res.Hops[1])
		}
	})

	t.Run("RDAP skipped when ctx deadline remaining <= 1s", func(t *testing.T) {
		var t4Calls atomic.Int32
		cls := &ReturnRouteClassifier{
			Tier4RDAPLookup: func(string) string {
				t4Calls.Add(1)
				return "UNICOM-HK"
			},
		}
		shortCtx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		defer cancel()
		_ = ClassifyReturnRouteDetailedContext(shortCtx, "telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "192.0.2.99"},
		}, cls)
		if t4Calls.Load() != 0 {
			t.Fatalf("expected RDAP skipped with <1s ctx budget, got %d calls", t4Calls.Load())
		}

		longCtx, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel2()
		res := ClassifyReturnRouteDetailedContext(longCtx, "telecom", []wsproto.TracerouteHop{
			{TTL: 1, IP: "192.0.2.99"},
		}, cls)
		if t4Calls.Load() != 1 {
			t.Fatalf("expected RDAP called with >1s ctx budget, got %d calls", t4Calls.Load())
		}
		if res.Hops[0].ASN != "" || res.Hops[0].ASNSource != "rdap" {
			t.Fatalf("RDAP must never write hop.ASN: %+v", res.Hops[0])
		}
	})

	t.Run("parseCymruASNameTXT", func(t *testing.T) {
		got := parseCymruASNameTXT("2914 | US | arin | 2000-01-01 | NTT-LTD-2914, US")
		if got != "NTT-LTD-2914, US" {
			t.Fatalf("got %q, want %q", got, "NTT-LTD-2914, US")
		}
		if bad := parseCymruASNameTXT("2914 | US | arin"); bad != "" {
			t.Fatalf("expected empty for short txt, got %q", bad)
		}
	})
}

func TestServiceASNMMDBConcurrencyAndShallowCopy(t *testing.T) {
	env := setupOpsTest(t)
	if env.svc.HasASNMMDB() {
		t.Fatalf("expected HasASNMMDB() == false initially")
	}
	base := &ReturnRouteClassifier{}
	env.svc.SetReturnRouteClassifier(base)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if (id+j)%2 == 0 {
					env.svc.SetASNMMDB(&georule.ASNMMDB{})
				} else {
					env.svc.SetASNMMDB(nil)
				}
				_ = env.svc.HasASNMMDB()
				_ = env.svc.getReturnRouteClassifier()
			}
		}(i)
	}
	wg.Wait()

	env.svc.SetASNMMDB(&georule.ASNMMDB{})
	if !env.svc.HasASNMMDB() {
		t.Fatalf("expected HasASNMMDB() == true after setting non-nil DB")
	}
	got := env.svc.getReturnRouteClassifier()
	if got == nil || got.ASNMMDBLookup == nil {
		t.Fatalf("expected cloned classifier with ASNMMDBLookup injected")
	}
	if base.ASNMMDBLookup != nil {
		t.Fatalf("shared base classifier must not be mutated")
	}
}

func TestDefaultPtrRejectsNonPublic(t *testing.T) {
	cls := DefaultReturnRouteClassifier()
	ctx := context.Background()
	for _, ip := range []string{"10.0.0.1", "127.0.0.1", "192.168.1.1", "100.64.0.1", "198.51.100.1"} {
		if got := cls.ptrLookupCtx(ctx, ip); got != "" {
			t.Fatalf("expected empty PTR for non-public IP %s, got %q", ip, got)
		}
	}
}

func TestTruncatedPTRCannotSpoofBackbone(t *testing.T) {
	spoof := strings.Repeat("a", 58) + "." + strings.Repeat("b", 57) + ".gin.ntt.net.attacker.com"
	if len(spoof) != 141 {
		t.Fatalf("expected 141-byte spoof PTR, got %d", len(spoof))
	}
	if lbl, role := IdentifyBackbone("", "", spoof); lbl != "" || role != NetworkRoleUnknown {
		t.Fatalf("IdentifyBackbone spoofed: (%q, %q), want (\"\", %q)", lbl, role, NetworkRoleUnknown)
	}
	cls := &ReturnRouteClassifier{
		PTRLookup: func(ip string) string {
			return spoof
		},
	}
	res := ClassifyReturnRouteDetailedContext(context.Background(), "telecom", []wsproto.TracerouteHop{
		{TTL: 1, IP: "198.51.100.10"},
		{TTL: 2, IP: "198.51.100.11", PTR: spoof},
	}, cls)
	for i, h := range res.Hops {
		if h.Backbone != "" || h.NetworkRole != "" {
			t.Fatalf("hop[%d] spoofed backbone from truncated PTR: %+v", i, h)
		}
	}
	// Legitimate long FQDN (<=253 bytes) still matches on untruncated value.
	legitLong := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".gin.ntt.net"
	if lbl, role := IdentifyBackbone("", "", legitLong); lbl != "NTT" || role != NetworkRoleTier1 {
		t.Fatalf("expected legitimate long FQDN to match NTT, got (%q, %q)", lbl, role)
	}
}

func TestASNameNegCacheTTL(t *testing.T) {
	if ttl, ok := asNameNegCacheTTL(context.Canceled); ok || ttl != 0 {
		t.Fatalf("Canceled: got (%v, %v), want (0, false)", ttl, ok)
	}
	if ttl, ok := asNameNegCacheTTL(context.DeadlineExceeded); !ok || ttl != returnRouteCymruNegTTL {
		t.Fatalf("DeadlineExceeded: got (%v, %v), want (%v, true)", ttl, ok, returnRouteCymruNegTTL)
	}
	if ttl, ok := asNameNegCacheTTL(nil); !ok || ttl != returnRouteASNameNegTTL {
		t.Fatalf("nil: got (%v, %v), want (%v, true)", ttl, ok, returnRouteASNameNegTTL)
	}
}

func TestPickNormalizedPTRPreservesFullFQDNForMatch(t *testing.T) {
	spoofRaw := strings.Repeat("a", 58) + "." + strings.Repeat("b", 57) + ".gin.ntt.net.attacker.com."
	spoof := pickNormalizedPTR([]string{"\x00", "bad ptr", spoofRaw})
	if len(spoof) != 141 || !strings.HasSuffix(spoof, ".attacker.com") {
		t.Fatalf("expected full 141-byte normalized spoof FQDN, got len=%d %q", len(spoof), spoof)
	}
	spoofCls := &ReturnRouteClassifier{
		PTRLookup: func(string) string { return spoof },
	}
	spoofRes := ClassifyReturnRouteDetailedContext(context.Background(), "telecom", []wsproto.TracerouteHop{
		{TTL: 1, IP: "198.51.100.21"},
	}, spoofCls)
	if spoofRes.Hops[0].Backbone != "" || spoofRes.Hops[0].NetworkRole != "" {
		t.Fatalf("spoofed backbone from full FQDN returned by pickNormalizedPTR: %+v", spoofRes.Hops[0])
	}
	if len([]rune(spoofRes.Hops[0].PTR)) > 128 {
		t.Fatalf("display h.PTR must be truncated to <= 128 runes, got %d", len([]rune(spoofRes.Hops[0].PTR)))
	}

	legitRaw := strings.Repeat("x", 60) + "." + strings.Repeat("y", 60) + ".gin.ntt.net."
	legit := pickNormalizedPTR([]string{legitRaw})
	if len(legit) <= 128 || len(legit) > 200 || !strings.HasSuffix(legit, ".gin.ntt.net") {
		t.Fatalf("expected full 130..200 byte normalized legit FQDN, got len=%d %q", len(legit), legit)
	}
	legitCls := &ReturnRouteClassifier{
		PTRLookup: func(string) string { return legit },
	}
	legitRes := ClassifyReturnRouteDetailedContext(context.Background(), "telecom", []wsproto.TracerouteHop{
		{TTL: 1, IP: "198.51.100.22"},
	}, legitCls)
	if legitRes.Hops[0].Backbone != "NTT" || legitRes.Hops[0].NetworkRole != NetworkRoleTier1 {
		t.Fatalf("expected legit long FQDN to match NTT/tier1, got %+v", legitRes.Hops[0])
	}
	if len([]rune(legitRes.Hops[0].PTR)) > 128 {
		t.Fatalf("display h.PTR must be truncated to <= 128 runes, got %d", len([]rune(legitRes.Hops[0].PTR)))
	}
}
