package nodemgt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestGeoDataSchemaV1AndDefaultRepo(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "geo.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()
	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x42}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	svc := NewService(store.DB, kr, nil, nil)

	// 1. Default config points to xiaoyonghaoe/geo-rules.
	defCfg, err := svc.GetGeoDataConfig(ctx)
	if err != nil {
		t.Fatalf("get default geodata config: %v", err)
	}
	if defCfg.OwnerRepo != "xiaoyonghaoe/geo-rules" || defCfg.Branch != "release" {
		t.Fatalf("unexpected default geodata config: %+v", defCfg)
	}

	// 2. Full GitHub URL is normalized cleanly to owner/repo.
	manifestBody := `{
		"schema_version": 1,
		"version": "2026.12.22-0159",
		"ref": "r-2026.12.22-0159",
		"content_sha256": "261bcf30ce8ead7c383aa08cafce0a437364a8e6a923d6a6915f243a5233354f",
		"generated_at": "2026-12-22T01:59:29Z",
		"strict_parity": true,
		"dat": {
			"geosite": {"path": "dat/geosite.dat", "sha256": "sha-gs-dat", "size": 100},
			"geoip": {"path": "dat/geoip.dat", "sha256": "sha-gi-dat", "size": 50}
		},
		"rules": {
			"geosite": [
				{"code": "netbird", "label": "NetBird 虚拟局域网域名", "group": "直连", "count": 2, "srs": {"path": "srs/geosite/netbird.srs", "sha256": "sha-nb"}}
			],
			"geoip": [
				{"code": "private", "label": "局域网 / 私有保留 IP", "group": "直连", "count": 17, "srs": {"path": "srs/geoip/private.srs", "sha256": "sha-priv"}}
			]
		}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/manifest.json") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(manifestBody))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	svc.SetHTTPClient(srv.Client())

	saved, err := svc.UpdateGeoDataConfig(ctx, GeoDataConfig{
		OwnerRepo:            "https://github.com/xiaoyonghaoe/geo-rules.git",
		Branch:               "release",
		MirrorBaseURL:        srv.URL + "/{repo}@{branch}/{path}",
		RefreshIntervalHours: 24,
	})
	if err != nil {
		t.Fatalf("update geodata config: %v", err)
	}
	if saved.OwnerRepo != "xiaoyonghaoe/geo-rules" {
		t.Fatalf("expected normalized owner_repo xiaoyonghaoe/geo-rules, got %q", saved.OwnerRepo)
	}

	m, changed, err := svc.SyncGeoManifest(ctx)
	if err != nil {
		t.Fatalf("sync geo manifest: %v", err)
	}
	if !changed || m.BuiltAt != "2026-12-22T01:59:29Z" || len(m.Assets) != 4 {
		t.Fatalf("unexpected synced manifest: changed=%v builtAt=%q assets=%d", changed, m.BuiltAt, len(m.Assets))
	}

	if a, ok := svc.findManifestAsset(ctx, "geosite_srs", "netbird"); !ok || !strings.HasSuffix(a.URL, "/xiaoyonghaoe/geo-rules@release/srs/geosite/netbird.srs") {
		t.Fatalf("expected netbird geosite_srs asset, got ok=%v asset=%+v", ok, a)
	}
	if a, ok := svc.findManifestAsset(ctx, "geosite_dat", "geosite"); !ok || a.SHA256 != "sha-gs-dat" {
		t.Fatalf("expected geosite_dat asset, got ok=%v asset=%+v", ok, a)
	}

	cat, err := svc.GetGeoCatalog(ctx)
	if err != nil {
		t.Fatalf("get geo catalog: %v", err)
	}
	if len(cat.Geosites) != 1 || cat.Geosites[0].Code != "netbird" || len(cat.GeoIPs) != 1 || cat.GeoIPs[0].Code != "private" {
		t.Fatalf("expected dynamic catalog from manifest, got geosites=%+v geoips=%+v", cat.Geosites, cat.GeoIPs)
	}
}

func TestGetGeoRuleContent(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "geo-content.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()
	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x42}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	svc := NewService(store.DB, kr, nil, nil)

	srsJSON := `{"version":2,"rules":[{"domain_suffix":["openai.com","chatgpt.com"],"domain":["api.openai.com"],"domain_keyword":["oai"],"ip_cidr":["10.0.0.0/8"]}]}`
	sum := sha256.Sum256([]byte(srsJSON))
	srsSHA := hex.EncodeToString(sum[:])

	manifestBody := `{
		"schema_version": 1,
		"version": "2026.12.22-0200",
		"content_sha256": "deadbeef",
		"strict_parity": true,
		"rules": {
			"geosite": [
				{"code": "openai", "label": "OpenAI", "group": "AI", "count": 4, "srs": {"path": "srs/geosite/openai.srs", "sha256": "` + srsSHA + `"}}
			]
		}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifest.json"):
			_, _ = w.Write([]byte(manifestBody))
		case strings.HasSuffix(r.URL.Path, "/srs/geosite/openai.srs"):
			_, _ = w.Write([]byte(srsJSON))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	svc.SetHTTPClient(srv.Client())

	if _, err := svc.UpdateGeoDataConfig(ctx, GeoDataConfig{
		OwnerRepo:     "xiaoyonghaoe/geo-rules",
		Branch:        "release",
		MirrorBaseURL: srv.URL + "/{repo}@{branch}/{path}",
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	if _, _, err := svc.SyncGeoManifest(ctx); err != nil {
		t.Fatalf("sync manifest: %v", err)
	}

	full, err := svc.GetGeoRuleContent(ctx, "geosite", "openai", "", 0, 50)
	if err != nil {
		t.Fatalf("get geo rule content: %v", err)
	}
	if full.Source != "srs" || full.Total != 5 || full.Filtered != 5 || len(full.Items) != 5 {
		t.Fatalf("unexpected rule content: %+v", full)
	}
	if full.TypeCounts["domain"] != 2 || full.TypeCounts["full"] != 1 || full.TypeCounts["keyword"] != 1 || full.TypeCounts["ip_cidr"] != 1 {
		t.Fatalf("unexpected type counts: %+v", full.TypeCounts)
	}

	filtered, err := svc.GetGeoRuleContent(ctx, "geosite", "openai", "chatgpt", 0, 50)
	if err != nil {
		t.Fatalf("filtered get geo rule content: %v", err)
	}
	if filtered.Total != 5 || filtered.Filtered != 1 || len(filtered.Items) != 1 || filtered.Items[0].Value != "chatgpt.com" {
		t.Fatalf("unexpected filtered result: %+v", filtered)
	}
}

func TestReorderRoutes(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "routes-reorder.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()
	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x42}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	svc := NewService(store.DB, kr, nil, nil)

	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO servers(uuid, name, token_hash, created_at, updated_at)
		VALUES('node-r1', 'node-r1', 'hash', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
	`)
	if err != nil {
		t.Fatalf("insert server: %v", err)
	}

	p10, p20, p30 := 10, 20, 30
	r1, _, err := svc.CreateRoute(ctx, RouteInput{Name: "R1", Priority: &p10, NodeUUIDs: []string{"node-r1"}, TargetOutboundTag: "direct"})
	if err != nil {
		t.Fatalf("create r1: %v", err)
	}
	r2, _, err := svc.CreateRoute(ctx, RouteInput{Name: "R2", Priority: &p20, NodeUUIDs: []string{"node-r1"}, TargetOutboundTag: "direct"})
	if err != nil {
		t.Fatalf("create r2: %v", err)
	}
	r3, _, err := svc.CreateRoute(ctx, RouteInput{Name: "R3", Priority: &p30, NodeUUIDs: []string{"node-r1"}, TargetOutboundTag: "block"})
	if err != nil {
		t.Fatalf("create r3: %v", err)
	}

	if err := svc.ReorderRoutes(ctx, []string{r3.ID, r1.ID, r2.ID}); err != nil {
		t.Fatalf("reorder routes: %v", err)
	}
	list, err := svc.ListRoutes(ctx, "")
	if err != nil {
		t.Fatalf("list routes: %v", err)
	}
	if len(list) != 3 || list[0].ID != r3.ID || list[0].Priority != 1 || list[1].ID != r1.ID || list[1].Priority != 2 || list[2].ID != r2.ID || list[2].Priority != 3 {
		t.Fatalf("unexpected reordered routes: %+v", list)
	}
}

func TestParseRealOfficialSRSv2Netbird(t *testing.T) {
	// Exact official sing-box v2 .srs binary bytes for geosite:netbird (netbird.cloud, netbird.io)
	rawHex := "5352530278da62646062606460606060726060606460db1a1a1a1a1a2299925f9a99af9793925ca4979992545492999a9457c2959ac7f59f01100000ffffec040cf2"
	raw, err := hex.DecodeString(rawHex)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	m, err := ParseSRS(raw)
	if err != nil {
		t.Fatalf("ParseSRS real v2 netbird.srs failed: %v", err)
	}
	items := m.ExportRuleItems()
	if len(items) != 2 {
		t.Fatalf("expected 2 domain_suffix items, got %+v", items)
	}
	if items[0].Type != "domain" || items[0].Value != "netbird.cloud" || items[1].Type != "domain" || items[1].Value != "netbird.io" {
		t.Fatalf("unexpected decoded netbird items: %+v", items)
	}
	if !m.MatchDomain("app.netbird.io") || !m.MatchDomain("netbird.cloud") || m.MatchDomain("example.com") {
		t.Fatalf("unexpected domain match behavior on real v2 .srs")
	}
}
