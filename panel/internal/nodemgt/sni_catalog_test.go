package nodemgt

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestParseCatEaccSNIScriptAndStatusMD(t *testing.T) {
	sampleScript := `
GLOBAL_POOL = [
    ("www.kernel.org",     "Linux 内核官网"),
    ("addons.mozilla.org", "Firefox 扩展商店"),
]
REGIONAL = {
    "US": ("美国", [
        ("www.ebay.com",    "eBay 国际电商"),
        ("www.harvard.edu", "哈佛大学官网"),
    ]),
    "JP": ("日本", [
        ("www.sony.jp", "索尼日本官网"),
    ]),
}
`
	groups := ParseCatEaccSNIScript(sampleScript)
	if len(groups) != 3 {
		t.Fatalf("expected 3 groups, got %d (%+v)", len(groups), groups)
	}
	if groups[0].Code != "GLOBAL" || len(groups[0].Items) != 2 || groups[0].Items[0].Domain != "www.kernel.org" {
		t.Fatalf("unexpected GLOBAL group: %+v", groups[0])
	}
	if groups[1].Code != "US" || len(groups[1].Items) != 2 || groups[2].Code != "JP" || groups[2].Items[0].Domain != "www.sony.jp" {
		t.Fatalf("unexpected regional groups: %+v", groups[1:])
	}

	sampleMD := `
## 全球通用兜底池 (Global)
| 域名 | 说明 | 状态 |
| ` + "`www.kernel.org`" + ` | Linux 内核官网 | **PASS** |
| ` + "`bad.example.com`" + ` | 故障站 | **WARN** |
## 日本 (JP)
| ` + "`www.sony.jp`" + ` | 索尼日本官网 | **PASS** |
`
	mdGroups := ParseCatEaccSNIStatusMD(sampleMD)
	if len(mdGroups) != 2 || len(mdGroups[0].Items) != 1 || mdGroups[0].Items[0].Domain != "www.kernel.org" {
		t.Fatalf("unexpected markdown groups: %+v", mdGroups)
	}
}

func TestRefreshRealitySNICatalog_PersistsToSQLite(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "sni.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x66}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	svc := NewService(store.DB, kr, nil, nil)

	// Default offline catalog has 10 groups (GLOBAL + 9 regions).
	def := svc.GetRealitySNICatalog(ctx)
	if len(def.Groups) != 10 {
		t.Fatalf("expected 10 default groups, got %d", len(def.Groups))
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`
GLOBAL_POOL = [
    ("www.kernel.org", "Linux 内核官网"),
]
REGIONAL = {
    "HK": ("香港", [
        ("www.hku.hk", "香港大学官网"),
    ]),
}
`))
	}))
	defer ts.Close()

	cat, err := svc.refreshRealitySNICatalogFromURLs(ctx, ts.URL, "")
	if err != nil {
		t.Fatalf("refreshRealitySNICatalogFromURLs: %v", err)
	}
	if !cat.FromRemote || cat.SyncedAt == "" || len(cat.Groups) != 2 {
		t.Fatalf("unexpected refreshed catalog: %+v", cat)
	}

	reloaded := svc.GetRealitySNICatalog(ctx)
	if !reloaded.FromRemote || len(reloaded.Groups) != 2 || reloaded.Groups[1].Items[0].Domain != "www.hku.hk" {
		t.Fatalf("expected persisted catalog on reload, got %+v", reloaded)
	}
}
