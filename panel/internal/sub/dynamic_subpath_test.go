package sub_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/panel/internal/sub"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestDynamicSubPathTakesEffectWithoutRestart(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "dyn_sub.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, _ := crypto.NewKeyRing(bytes.Repeat([]byte{0x44}, crypto.MasterKeyLen))
	cfSvc := cf.NewService(store.DB, kr, newKVMockCFAPI())
	nodeSvc := nodemgt.NewService(store.DB, kr, nil, cfSvc)
	subSvc := sub.NewService(store.DB, kr, cfSvc)

	nowStr := db.FormatUTC(db.NowUTC())
	_, _ = store.DB.Exec(`INSERT INTO servers(uuid, name, token_hash, ipv4, created_at, updated_at) VALUES('n1','US-1','h1','1.2.3.4',?,?)`, nowStr, nowStr)
	inb, _, err := nodeSvc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "n1", Name: "US-Entry", Protocol: "vless", Core: "xray", Port: 443, Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443", SNI: "www.apple.com"},
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	user, _, err := nodeSvc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "dynuser",
		Grants:   &[]nodemgt.GrantRef{{InboundID: inb.ID}},
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	rawToken := user.Subscriptions[0].Token

	// Start server BEFORE changing sub_path.
	cfg := config.Config{RPID: "localhost", RPDisplayName: "Lite-Plus", SessionTTL: time.Hour, SessionIdleTTL: time.Hour, StepUpTTL: time.Minute}
	srv := api.NewServer(cfg, auth.NewService(store.DB, kr, cfg), audit.NewService(store.DB), ws.NewHub(store.DB, kr, nil), subSvc.RegisterRoutes)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Before updating sub_path, /custom-sub/<token> must return 404.
	req0, _ := http.NewRequest(http.MethodGet, ts.URL+"/custom-sub/"+rawToken, nil)
	req0.Header.Set("User-Agent", "Clash.Meta")
	resp0, err := ts.Client().Do(req0)
	if err != nil || resp0.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 before sub_path change, got %v err=%v", resp0, err)
	}
	_ = resp0.Body.Close()

	// Dynamically update cf_edge_config.sub_path WITHOUT restarting server!
	newPath := "custom-sub"
	if _, err := cfSvc.UpdateEdgeConfig(ctx, cf.EdgeConfigInput{SubPath: &newPath}); err != nil {
		t.Fatalf("update sub_path: %v", err)
	}

	req1, _ := http.NewRequest(http.MethodGet, ts.URL+"/custom-sub/"+rawToken, nil)
	req1.Header.Set("User-Agent", "Clash.Meta")
	resp1, err := ts.Client().Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 immediately after sub_path change, got %v err=%v", resp1, err)
	}
	body, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if !strings.Contains(string(body), "US-Entry") {
		t.Fatalf("expected subscription YAML body, got: %s", string(body))
	}
}
