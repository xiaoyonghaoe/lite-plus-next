package sub

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

type countingKVAPI struct {
	mu   sync.Mutex
	puts int
}

func (c *countingKVAPI) VerifyToken(context.Context, string, string) (cf.VerifyResult, error) {
	return cf.VerifyResult{Valid: true, Status: "active"}, nil
}
func (c *countingKVAPI) ListDNSRecords(context.Context, string, string, string, string) ([]cf.DNSRecord, error) {
	return nil, nil
}
func (c *countingKVAPI) CreateDNSRecord(context.Context, string, string, cf.DNSRecord) (cf.DNSRecord, error) {
	return cf.DNSRecord{}, nil
}
func (c *countingKVAPI) UpdateDNSRecord(context.Context, string, string, string, cf.DNSRecord) (cf.DNSRecord, error) {
	return cf.DNSRecord{}, nil
}
func (c *countingKVAPI) DeleteDNSRecord(context.Context, string, string, string) error { return nil }
func (c *countingKVAPI) PutKV(context.Context, string, string, string, string, []byte) error {
	c.mu.Lock()
	c.puts++
	c.mu.Unlock()
	return nil
}
func (c *countingKVAPI) GetKV(context.Context, string, string, string, string) ([]byte, bool, error) {
	return nil, false, nil
}
func (c *countingKVAPI) DeleteKV(context.Context, string, string, string, string) error { return nil }

func TestDomain4SubResetUserinfoCustomSubPath404KVThrottleAndURIParse(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "sub.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x66}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	curNow := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	kvAPI := &countingKVAPI{}
	cfSvc := cf.NewService(store.DB, kr, kvAPI)
	subSvc := NewService(store.DB, kr, cfSvc)
	subSvc.now = func() time.Time { return curNow }
	nodeSvc := nodemgt.NewService(store.DB, kr, nil, cfSvc)
	nodeSvc.SetClock(func() time.Time { return curNow })

	// Seed server, user, historical quota_ledger BEFORE reset
	_, _ = store.DB.ExecContext(ctx, `
		INSERT INTO servers(uuid, name, token_hash, ipv4, online, created_at, updated_at)
		VALUES('n1', 'Node1', 'h1', '203.0.113.1', 1, '2026-06-01T00:00:00Z', '2026-06-01T00:00:00Z')
	`)
	quota := int64(100 * 1024 * 1024)
	used := int64(5000)
	u, _, err := nodeSvc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username:   "subtest",
		QuotaBytes: &quota,
		UsedBytes:  &used,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	tok := u.Subscriptions[0].Token
	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO quota_ledgers(dedup_key, user_id, node_uuid, batch_id, upload_bytes, download_bytes, created_at)
		VALUES('dk-old', ?, 'n1', 'b1', 2000, 3000, ?)
	`, u.ID, db.FormatUTC(curNow.Add(-5*time.Minute)))
	if err != nil {
		t.Fatalf("insert old ledger: %v", err)
	}

	// 1. Before reset: Subscription-Userinfo has upload=2000; download=3000
	uCtxBefore, err := subSvc.LoadUserSubContext(ctx, u.ID, "", tok)
	if err != nil || uCtxBefore.UploadBytes != 2000 || uCtxBefore.DownloadBytes != 3000 {
		t.Fatalf("expected pre-reset 2000/3000, got %+v err=%v", uCtxBefore, err)
	}

	// 2. Call ResetUserUsage -> Subscription-Userinfo & landing MUST immediately zero to 0/0!
	if _, err := nodeSvc.ResetUserUsage(ctx, u.ID); err != nil {
		t.Fatalf("ResetUserUsage: %v", err)
	}
	uCtxAfter, err := subSvc.LoadUserSubContext(ctx, u.ID, "", tok)
	if err != nil {
		t.Fatalf("LoadUserSubContext after reset: %v", err)
	}
	if uCtxAfter.UploadBytes != 0 || uCtxAfter.DownloadBytes != 0 || uCtxAfter.UsedBytes != 0 {
		t.Fatalf("expected 0/0/0 immediately after reset-usage, got up=%d down=%d used=%d",
			uCtxAfter.UploadBytes, uCtxAfter.DownloadBytes, uCtxAfter.UsedBytes)
	}
	if hdr := uCtxAfter.BuildUserinfoHeader(); !strings.Contains(hdr, "upload=0; download=0;") {
		t.Fatalf("expected upload=0; download=0; in header, got %q", hdr)
	}

	// 3. New usage AFTER reset cutoff is counted cleanly without old 2000/3000 bleeding back!
	_, _ = store.DB.ExecContext(ctx, `UPDATE proxy_users SET used_bytes = 700 WHERE id = ?`, u.ID)
	_, _ = store.DB.ExecContext(ctx, `
		INSERT INTO quota_ledgers(dedup_key, user_id, node_uuid, batch_id, upload_bytes, download_bytes, created_at)
		VALUES('dk-new', ?, 'n1', 'b2', 300, 400, ?)
	`, u.ID, db.FormatUTC(curNow.Add(1*time.Minute)))
	uCtxNew, _ := subSvc.LoadUserSubContext(ctx, u.ID, "", tok)
	if uCtxNew.UploadBytes != 300 || uCtxNew.DownloadBytes != 400 {
		t.Fatalf("expected only post-reset ledger 300/400, got %d/%d", uCtxNew.UploadBytes, uCtxNew.DownloadBytes)
	}

	// 4. Custom sub_path makes /custom-p/{token} return 200 AND old /s/{token} return 404!
	subMode := "panel"
	subPath := "custom-p"
	acctID := "acct-1"
	nsID := "ns-1"
	kvTok := "tok-1"
	if _, err := cfSvc.UpdateEdgeConfig(ctx, cf.EdgeConfigInput{
		SubMode:             &subMode,
		SubPath:             &subPath,
		PublicKVAccountID:   &acctID,
		PublicKVNamespaceID: &nsID,
		PublicKVToken:       &kvTok,
	}); err != nil {
		t.Fatalf("update edge config: %v", err)
	}

	cfg := config.Config{RPID: "localhost", RPOrigins: []string{"http://localhost:8080"}}
	authSvc := auth.NewService(store.DB, kr, cfg)
	auditSvc := audit.NewService(store.DB)
	hub := ws.NewHub(store.DB, kr, nil)
	srv := api.NewServer(cfg, authSvc, auditSvc, hub, subSvc.RegisterRoutes)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	respOld, err := http.Get(ts.URL + "/s/" + tok)
	if err != nil {
		t.Fatalf("GET /s/token: %v", err)
	}
	_ = respOld.Body.Close()
	if respOld.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on legacy /s/{token} when sub_path=custom-p, got %d", respOld.StatusCode)
	}

	respCustom, err := http.Get(ts.URL + "/custom-p/" + tok)
	if err != nil {
		t.Fatalf("GET /custom-p/token: %v", err)
	}
	_ = respCustom.Body.Close()
	if respCustom.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /custom-p/{token}, got %d", respCustom.StatusCode)
	}

	// 5. kv_sync usageOnly throttle pushes back debounceAt so 1s sweeps don't busy-loop!
	pushed, err := subSvc.SyncUserToKV(ctx, u.ID, true)
	if err != nil || !pushed {
		t.Fatalf("initial forced KV push failed: pushed=%v err=%v", pushed, err)
	}
	subSvc.MarkDirty(ctx, []string{u.ID}, true)
	// Advance past 2s debounce
	curNow = curNow.Add(3 * time.Second)
	n1, _ := subSvc.SweepPendingKVSync(ctx)
	if n1 != 0 {
		t.Fatalf("expected throttled usageOnly push=0, got %d", n1)
	}
	// Verify debounceAt was pushed back (NOT ready 1s later!)
	curNow = curNow.Add(1 * time.Second)
	subSvc.kvMu.Lock()
	st := subSvc.kvPending[u.ID]
	subSvc.kvMu.Unlock()
	if st == nil || !st.debounceAt.After(curNow) {
		t.Fatalf("expected usageOnly debounceAt pushed back past +1s to prevent busy-loop, got %+v", st)
	}

	// 6. parseExtraURI extracts gRPC, xhttp, obfs, congestion_control, spx
	grpcNode, ok := parseExtraURI("vless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?type=grpc&serviceName=mygun&security=reality&pbk=PK&sid=ab&spx=%2Fsp#GRPC", "", "")
	if !ok || grpcNode.GRPCService != "mygun" || grpcNode.SpiderX != "/sp" {
		t.Fatalf("parseExtraURI grpc failed: ok=%v node=%+v", ok, grpcNode)
	}
	xhttpNode, ok := parseExtraURI("vless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?type=xhttp&path=%2Fxh&host=xh.example.com&security=tls#XH", "", "")
	if !ok || xhttpNode.HTTPPath != "/xh" || xhttpNode.HTTPHost != "xh.example.com" || xhttpNode.WSPath != "" {
		t.Fatalf("parseExtraURI xhttp failed: ok=%v node=%+v", ok, xhttpNode)
	}
	hy2Node, ok := parseExtraURI("hy2://secret@1.2.3.4:443?obfs=salamander&obfs-password=opw&sni=hy.example.com#HY", "", "")
	if !ok || hy2Node.ObfsType != "salamander" || hy2Node.ObfsPassword != "opw" {
		t.Fatalf("parseExtraURI hy2 failed: ok=%v node=%+v", ok, hy2Node)
	}
	tuicNode, ok := parseExtraURI("tuic://11111111-1111-4111-8111-111111111111:pw@1.2.3.4:443?congestion_control=bbr#TUIC", "", "")
	if !ok || tuicNode.CongestionCtrl != "bbr" || tuicNode.UUID == "" || tuicNode.Password != "pw" {
		t.Fatalf("parseExtraURI tuic failed: ok=%v node=%+v", ok, tuicNode)
	}
}

func TestUpstreamFetcherSingleflightPreservesUsedStaleForWaiters(t *testing.T) {
	f := NewUpstreamFetcher()
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	f.now = func() time.Time { return now }

	rawURL := "https://example.invalid/sub"
	// Seed expired stale body in cache
	f.cache[rawURL] = &upstreamCacheEntry{
		body:      []byte("old"),
		expiresAt: now.Add(-1 * time.Minute),
		hasStale:  true,
		staleBody: []byte("vless://stale-node"),
	}

	// Simulate slow failing flight
	blockCh := make(chan struct{})
	f.resolver = stubResolver{fn: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		<-blockCh
		return nil, errors.New("upstream down")
	}}

	type res struct {
		body  string
		stale bool
		err   error
	}
	ch := make(chan res, 2)
	for i := 0; i < 2; i++ {
		go func() {
			b, stale, err := f.Fetch(context.Background(), rawURL)
			ch <- res{body: string(b), stale: stale, err: err}
		}()
	}
	// Let both goroutines enter singleflight
	time.Sleep(30 * time.Millisecond)
	close(blockCh)

	r1 := <-ch
	r2 := <-ch
	if !r1.stale || !r2.stale || r1.body != "vless://stale-node" || r2.body != "vless://stale-node" {
		t.Fatalf("expected BOTH singleflight leader and waiter to receive usedStale=true and stale body, got r1=%+v r2=%+v", r1, r2)
	}
}

type stubResolver struct {
	fn func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func (s stubResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return s.fn(ctx, network, host)
}
