package georule

import "testing"

func TestParseDomainRule(t *testing.T) {
	cases := []struct {
		in   string
		kind DomainRuleKind
		val  string
	}{
		{"geosite:openai", DomainKindGeosite, "openai"},
		{"geosite:geolocation-!cn", DomainKindGeosite, "geolocation-!cn"},
		{"full:api.openai.com", DomainKindFull, "api.openai.com"},
		{"keyword:google", DomainKindKeyword, "google"},
		{"regexp:^.*\\.example\\.com$", DomainKindRegexp, "^.*\\.example\\.com$"},
		{"domain:github.com", DomainKindDomain, "github.com"},
		{"example.org", DomainKindDomain, "example.org"},
	}
	for _, tc := range cases {
		got, err := ParseDomainRule(tc.in)
		if err != nil {
			t.Fatalf("ParseDomainRule(%q) unexpected error: %v", tc.in, err)
		}
		if got.Kind != tc.kind || got.Value != tc.val {
			t.Fatalf("ParseDomainRule(%q) = %+v, want kind=%s val=%s", tc.in, got, tc.kind, tc.val)
		}
	}

	invalid := []string{"", "unknown:abc", "geosite:bad space", "regexp:[invalid", "full:1.2.3.4", "1.2.3.4"}
	for _, bad := range invalid {
		if _, err := ParseDomainRule(bad); err == nil {
			t.Fatalf("expected error for invalid domain rule %q", bad)
		}
	}
}

func TestParseIPRule(t *testing.T) {
	r1, err := ParseIPRule("geoip:private")
	if err != nil || r1.Kind != IPKindGeoIPPrivate {
		t.Fatalf("geoip:private failed: %+v %v", r1, err)
	}
	r2, err := ParseIPRule("geoip:cn")
	if err != nil || r2.Kind != IPKindGeoIP || r2.Value != "cn" {
		t.Fatalf("geoip:cn failed: %+v %v", r2, err)
	}
	r3, err := ParseIPRule("10.0.0.5/8")
	if err != nil || r3.Kind != IPKindCIDR || r3.Value != "10.0.0.0/8" {
		t.Fatalf("cidr failed: %+v %v", r3, err)
	}
	r4, err := ParseIPRule("2001:db8::1")
	if err != nil || r4.Kind != IPKindIP || r4.Value != "2001:db8::1" {
		t.Fatalf("ipv6 failed: %+v %v", r4, err)
	}

	for _, bad := range []string{"", "geoip:", "999.1.1.1", "10.0.0.1/99"} {
		if _, err := ParseIPRule(bad); err == nil {
			t.Fatalf("expected error for invalid IP rule %q", bad)
		}
	}
}

func TestParsePortsNetworkProtocolsAndCatalog(t *testing.T) {
	ports, err := ParsePorts("80, 443, 8000-8080")
	if err != nil || len(ports) != 3 || ports[2].Start != 8000 || ports[2].End != 8080 {
		t.Fatalf("unexpected ports: %+v err=%v", ports, err)
	}
	if _, err := ParsePorts("9000-8000"); err == nil {
		t.Fatalf("expected reversed port range error")
	}
	if _, err := ParsePorts("0"); err == nil {
		t.Fatalf("expected port 0 error")
	}

	netVal, err := ParseNetwork("udp,tcp")
	if err != nil || netVal != "tcp,udp" {
		t.Fatalf("unexpected network: %q err=%v", netVal, err)
	}
	if _, err := ParseNetwork("icmp"); err == nil {
		t.Fatalf("expected icmp network error")
	}

	protos, err := ParseProtocols("http, tls, http, quic")
	if err != nil || len(protos) != 3 {
		t.Fatalf("unexpected protocols: %+v err=%v", protos, err)
	}
	if _, err := ParseProtocols("ssh"); err == nil {
		t.Fatalf("expected invalid protocol error")
	}

	if len(BuiltinGeosites) < 21 {
		t.Fatalf("expected at least 21 built-in geosites, got %d", len(BuiltinGeosites))
	}
	if len(BuiltinGeoIPs) != 4 {
		t.Fatalf("expected 4 built-in geoips, got %d", len(BuiltinGeoIPs))
	}
}
