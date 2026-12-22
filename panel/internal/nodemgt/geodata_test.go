package nodemgt

import (
	"bytes"
	"context"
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
