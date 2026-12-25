package firewall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestDynamicGeoIPNFTablesRenderingAndOrder(t *testing.T) {
	dir := t.TempDir()
	layout := agentrt.NewLayout(dir)
	if err := layout.EnsureDirs(); err != nil {
		t.Fatalf("ensure dirs: %v", err)
	}

	// Pre-seed cached local geoip/cn.srs and geoip/lan.srs (JSON SRS format supported by ExtractSRSIPSet).
	geoDir := filepath.Join(layout.GeodataDir(), "srs", "geoip")
	if err := os.MkdirAll(geoDir, 0o750); err != nil {
		t.Fatalf("mkdir geoip: %v", err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "cn.srs"), []byte(`{"version":1,"rules":[{"ip_cidr":["1.0.1.0/24","2001:250::/35"]}]}`), 0o640); err != nil {
		t.Fatalf("write cn.srs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "lan.srs"), []byte(`{"version":1,"rules":[{"ip_cidr":["100.64.0.0/10"]}]}`), 0o640); err != nil {
		t.Fatalf("write lan.srs: %v", err)
	}

	bk := &mockBackend{kind: BackendNFTables}
	mgr := NewManager(Config{Layout: layout, Backend: bk})
	if !mgr.GeoIPSupported(context.Background()) {
		t.Fatal("expected GeoIPSupported=true on nftables backend")
	}

	payload := wsproto.FirewallApplyPayload{
		Revision: 2,
		SSHPort:  22,
		Rules: []wsproto.FirewallRuleSpec{
			{
				ID:         "r-wl",
				Action:     "allow",
				Protocol:   "udp",
				Port:       "8443",
				Source:     "203.0.113.10/32",
				SourceKind: "cidr",
				Stack:      "v4",
				Priority:   101,
				Enabled:    true,
				Origin:     "outbound",
				Comment:    "relay-whitelist",
			},
			{
				ID:         "r-noncn",
				Action:     "allow",
				Protocol:   "udp",
				Port:       "8443",
				SourceKind: "geoip_not",
				SourceRef:  "cn",
				Stack:      "v4",
				Priority:   102,
				Enabled:    true,
				Origin:     "inbound",
				Comment:    "non-cn-allow",
			},
			{
				ID:         "r-lan",
				Action:     "allow",
				Protocol:   "tcp",
				Port:       "8080",
				SourceKind: "geoip",
				SourceRef:  "lan",
				Stack:      "v4",
				Priority:   103,
				Enabled:    true,
				Origin:     "web",
				Comment:    "lan-only",
			},
		},
	}

	ack, err := mgr.Apply(context.Background(), payload)
	if err != nil || !ack.OK {
		t.Fatalf("apply geoip firewall failed: ack=%+v err=%v", ack, err)
	}
	if len(bk.applied) != 1 {
		t.Fatalf("expected 1 applied script, got %d", len(bk.applied))
	}
	script := bk.applied[0]
	for _, want := range []string{
		"set geoip_cn_4 {",
		"1.0.1.0/24",
		"set geoip_cn_6 {",
		"2001:250::/35",
		"set geoip_lan_4 {",
		"100.64.0.0/10",
		`ip saddr 203.0.113.10/32 udp dport 8443 accept comment "relay-whitelist"`,
		`ip saddr @geoip_cn_4 udp dport 8443 drop comment "non-cn-allow"`,
		`meta nfproto ipv4 udp dport 8443 accept comment "non-cn-allow"`,
		`ip saddr @geoip_lan_4 tcp dport 8080 accept comment "lan-only"`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing expected nftables fragment %q in:\n%s", want, script)
		}
	}

	// Verify whitelist rule appears strictly BEFORE geoip_cn drop rule!
	idxWL := strings.Index(script, "relay-whitelist")
	idxDropCN := strings.Index(script, "ip saddr @geoip_cn_4 udp dport 8443 drop")
	idxAcceptAll := strings.Index(script, "meta nfproto ipv4 udp dport 8443 accept")
	if !(idxWL < idxDropCN && idxDropCN < idxAcceptAll) {
		t.Fatalf("rule order invalid: wl=%d dropCN=%d acceptAll=%d\n%s", idxWL, idxDropCN, idxAcceptAll, script)
	}
}
