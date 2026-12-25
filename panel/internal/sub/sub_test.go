package sub_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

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

type kvMockCFAPI struct {
	mu      sync.Mutex
	kv      map[string][]byte
	putCnt  int
	delCnt  int
}

func newKVMockCFAPI() *kvMockCFAPI {
	return &kvMockCFAPI{kv: make(map[string][]byte)}
}
func (m *kvMockCFAPI) VerifyToken(context.Context, string, string) (cf.VerifyResult, error) {
	return cf.VerifyResult{Valid: true, Status: "active"}, nil
}
func (m *kvMockCFAPI) ListDNSRecords(context.Context, string, string, string, string) ([]cf.DNSRecord, error) {
	return nil, nil
}
func (m *kvMockCFAPI) CreateDNSRecord(_ context.Context, _, _ string, r cf.DNSRecord) (cf.DNSRecord, error) {
	return r, nil
}
func (m *kvMockCFAPI) UpdateDNSRecord(_ context.Context, _, _, _ string, r cf.DNSRecord) (cf.DNSRecord, error) {
	return r, nil
}
func (m *kvMockCFAPI) DeleteDNSRecord(context.Context, string, string, string) error { return nil }
func (m *kvMockCFAPI) PutKV(_ context.Context, _, _, _, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kv[key] = append([]byte(nil), value...)
	m.putCnt++
	return nil
}
func (m *kvMockCFAPI) GetKV(_ context.Context, _, _, _, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.kv[key]
	return append([]byte(nil), v...), ok, nil
}
func (m *kvMockCFAPI) DeleteKV(_ context.Context, _, _, _, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.kv, key)
	m.delCnt++
	return nil
}

func TestUADetection8LevelPriorityAndLanding(t *testing.T) {
	cases := []struct {
		ua     string
		expect string
	}{
		{"Loon/3.2.1 (iOS)", sub.TargetLoon},
		{"Surge Mac/5.6.0", sub.TargetSurgeMac},
		{"Surge/5.8.0 (iOS)", sub.TargetSurge},
		{"Stash/2.6.0", sub.TargetStash},
		{"SFA/1.10.0 (sing-box)", sub.TargetSingBox},
		{"HiddifyNext/2.0", sub.TargetSingBox},
		{"Shadowrocket/2.2.50", sub.TargetV2Ray},
		{"v2rayNG/1.9.0", sub.TargetV2Ray},
		{"Clash-Verge/1.7.7 (Clash.Meta)", sub.TargetMihomo},
		{"FlClash/0.8.0", sub.TargetMihomo},
		{"ClashX/1.118.0", sub.TargetClash},
	}
	for _, tc := range cases {
		got, ok := sub.DetectClientFromUA(tc.ua)
		if !ok || got != tc.expect {
			t.Fatalf("UA %q: want %s, got %s (ok=%v)", tc.ua, tc.expect, got, ok)
		}
	}

	// Browser Accept: text/html -> landing; explicit ?target= overrides UA & Accept; unmatched -> v2ray.
	reqBrowser := httptest.NewRequest(http.MethodGet, "/s/tok", nil)
	reqBrowser.Header.Set("User-Agent", "Mozilla/5.0 Chrome/130.0")
	reqBrowser.Header.Set("Accept", "text/html,application/xhtml+xml")
	if got := sub.ResolveRequestTarget(reqBrowser); got != sub.TargetLanding {
		t.Fatalf("expected landing for browser, got %s", got)
	}

	reqOverride := httptest.NewRequest(http.MethodGet, "/s/tok?target=sing-box", nil)
	reqOverride.Header.Set("User-Agent", "Mozilla/5.0 Chrome/130.0")
	reqOverride.Header.Set("Accept", "text/html")
	if got := sub.ResolveRequestTarget(reqOverride); got != sub.TargetSingBox {
		t.Fatalf("expected explicit ?target=sing-box override, got %s", got)
	}

	reqCurl := httptest.NewRequest(http.MethodGet, "/s/tok", nil)
	reqCurl.Header.Set("User-Agent", "curl/8.4.0")
	if got := sub.ResolveRequestTarget(reqCurl); got != sub.TargetV2Ray {
		t.Fatalf("expected unmatched fallback v2ray, got %s", got)
	}
}

func TestAll8CompilersCompatFilteringAndFallbackDirect(t *testing.T) {
	nodes := []sub.SubNode{
		{
			Name: "JP - AnyTLS-REALITY", Protocol: "anytls", Server: "jp.example.com", Port: 443,
			Password: "pw1", Security: "reality", SNI: "www.apple.com", RealityPublicKey: "pbk1", RealityShortID: "01020304",
			AnyTLSKeepalive: "30,30,0",
		},
		{
			Name: "HK - Trojan", Protocol: "trojan", Server: "hk.example.com", Port: 443,
			Password: "pw2", Transport: "tcp", Security: "tls", SNI: "hk.example.com",
		},
	}

	for _, target := range sub.AllTargets {
		res := sub.CompileTarget(target, nodes, "alice")
		if res.Body == "" {
			t.Fatalf("target %s produced empty output", target)
		}
		if target == sub.TargetSurge || target == sub.TargetSurgeMac {
			if strings.Contains(res.Body, "JP - AnyTLS-REALITY") {
				t.Fatalf("Surge must filter out AnyTLS+REALITY node")
			}
			if !strings.Contains(res.Body, "HK - Trojan") {
				t.Fatalf("Surge should retain compatible Trojan node")
			}
		}
		if target == sub.TargetSingBox {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(res.Body), &parsed); err != nil {
				t.Fatalf("sing-box target produced invalid JSON: %v", err)
			}
		}
		if target == sub.TargetV2Ray {
			raw, err := base64.StdEncoding.DecodeString(res.Body)
			if err != nil || !strings.Contains(string(raw), "anytls://") || !strings.Contains(string(raw), "keepalive=30%2C30%2C0") {
				t.Fatalf("v2ray base64 missing expected anytls URI with keepalive: %s err=%v", string(raw), err)
			}
		}
	}

	// When ALL nodes are filtered out for Surge, fallback to DIRECT so config remains valid!
	onlyAnyTLSReality := []sub.SubNode{nodes[0]}
	surgeFallback := sub.CompileTarget(sub.TargetSurge, onlyAnyTLSReality, "alice")
	if surgeFallback.NodeCount != 0 || !strings.Contains(surgeFallback.Body, "Proxy = select, DIRECT") || len(surgeFallback.Warnings) == 0 {
		t.Fatalf("expected DIRECT fallback & warning for Surge, got %+v", surgeFallback)
	}
}

func TestSSRF25RangesRedirectsAndCacheFallback(t *testing.T) {
	if sub.ReservedSSRFPrefixCount() != 25 {
		t.Fatalf("expected exactly 25 locked SSRF reserved CIDR ranges, got %d", sub.ReservedSSRFPrefixCount())
	}

	// Test representative IPs from all 25 reserved IPv4/IPv6 ranges.
	blockedIPs := []string{
		"0.0.0.1", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254",
		"172.16.0.1", "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1",
		"198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "::ffff:127.0.0.1", "64:ff9b::1.1.1.1", "100::1",
		"2001::1", "2001:db8::1", "fc00::1", "fe80::1", "ff02::1",
	}
	for _, ip := range blockedIPs {
		addr := netip.MustParseAddr(ip)
		if !sub.IsBlockedSSRFIP(addr) {
			t.Fatalf("expected reserved SSRF IP %s to be blocked", ip)
		}
	}
	// Public IPs must be allowed.
	for _, pub := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if sub.IsBlockedSSRFIP(netip.MustParseAddr(pub)) {
			t.Fatalf("expected public IP %s to be allowed", pub)
		}
	}

	// Non-HTTP scheme and localhost rejected.
	ctx := context.Background()
	for _, badURL := range []string{"file:///etc/passwd", "ftp://example.com/sub", "http://localhost/sub", "http://127.0.0.1/sub", "http://169.254.169.254/latest/meta-data/"} {
		if _, _, err := sub.ValidateUpstreamURL(ctx, badURL, nil); err == nil {
			t.Fatalf("expected SSRF URL %q to be blocked", badURL)
		}
	}

	// Test stale-while-error cache fallback using a local httptest server bridged via mocked public resolver & dialFunc.
	var failUpstream atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failUpstream.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("trojan://extpw@ext.example.com:443#ExtNode\n"))
	}))
	defer upstream.Close()

	// Build a custom fetcher that resolves "sub-upstream.test" to a public IP (1.1.1.1) and dials the local httptest addr.
	fetcher := sub.NewUpstreamFetcher()
	uAddr := strings.TrimPrefix(upstream.URL, "http://")
	setTestFetcherHooks(fetcher, uAddr)

	body1, stale1, err := fetcher.Fetch(ctx, "http://sub-upstream.test/feed")
	if err != nil || stale1 || !strings.Contains(string(body1), "ExtNode") {
		t.Fatalf("initial fetch failed: body=%q stale=%v err=%v", string(body1), stale1, err)
	}

	// Expire positive cache and trigger upstream failure -> MUST degrade gracefully to stale body!
	failUpstream.Store(true)
	advanceTestFetcherClock(fetcher, 10*time.Minute)
	body2, stale2, err := fetcher.Fetch(ctx, "http://sub-upstream.test/feed")
	if err == nil || !stale2 || !strings.Contains(string(body2), "ExtNode") {
		t.Fatalf("expected stale fallback on upstream error: body=%q stale=%v err=%v", string(body2), stale2, err)
	}
}

func TestPanelDirectServeHeadersLandingAndCFKVDebounceSync(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "sub.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, _ := crypto.NewKeyRing(bytes.Repeat([]byte{0x88}, crypto.MasterKeyLen))
	kvMock := newKVMockCFAPI()
	cfSvc := cf.NewService(store.DB, kr, kvMock)
	nodeSvc := nodemgt.NewService(store.DB, kr, nil, cfSvc)
	subSvc := sub.NewService(store.DB, kr, cfSvc)
	nodeSvc.OnSubscriptionDirty = subSvc.MarkDirty
	nodeSvc.OnSubscriptionDeleted = func(ctx context.Context, tok string) { _ = subSvc.DeleteSubscriptionFromKV(ctx, tok) }

	// Configure PUBLIC_KV + sub_path
	mode := "cf_kv"
	base := "https://sub.example.com"
	pathSeg := "s"
	acc, ns, tok := "acc1", "ns1", "pub-kv-token-123456"
	_, err = cfSvc.UpdateEdgeConfig(ctx, cf.EdgeConfigInput{
		SubMode: &mode, SubBaseURL: &base, SubPath: &pathSeg,
		PublicKVAccountID: &acc, PublicKVNamespaceID: &ns, PublicKVToken: &tok,
	})
	if err != nil {
		t.Fatalf("edge config: %v", err)
	}

	// Seed server, inbound, Chinese virtual inbound, user + quota ledger with real upload/download split.
	now := db.NowUTC()
	nowStr := db.FormatUTC(now)
	_, _ = store.DB.Exec(`INSERT INTO servers(uuid, name, token_hash, ipv4, created_at, updated_at) VALUES('n1','US-1','h1','1.2.3.4',?,?)`, nowStr, nowStr)
	inb, _, err := nodeSvc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "n1", Name: "美国入口", Protocol: "vless", Core: "xray", Port: 443, Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443", SNI: "www.apple.com"},
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	vinb, err := nodeSvc.CreateVirtualInbound(ctx, inb.ID, "芝加哥家宽")
	if err != nil {
		t.Fatalf("create vinb: %v", err)
	}
	quota := int64(10 * 1024 * 1024 * 1024)
	expFuture := db.FormatUTC(now.Add(30 * 24 * time.Hour))
	user, _, err := nodeSvc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "carol", QuotaBytes: &quota, ExpiresAt: &expFuture,
		Grants: &[]nodemgt.GrantRef{{InboundID: inb.ID, VirtualInboundID: &vinb.ID}},
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	rawToken := user.Subscriptions[0].Token
	_, _ = store.DB.Exec(`INSERT INTO quota_ledgers(dedup_key, user_id, node_uuid, batch_id, upload_bytes, download_bytes, created_at) VALUES('dk1',?,'n1','b1',1234,5678,?)`, user.ID, nowStr)

	// Mount HTTP server
	cfg := config.Config{RPID: "localhost", RPDisplayName: "Lite-Plus", SessionTTL: time.Hour, SessionIdleTTL: time.Hour, StepUpTTL: time.Minute}
	srv := api.NewServer(cfg, auth.NewService(store.DB, kr, cfg), audit.NewService(store.DB), ws.NewHub(store.DB, kr, nil), subSvc.RegisterRoutes)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Mihomo UA gets YAML with virtual inbound name "美国入口 [芝加哥家宽]" & all locked headers!
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/s/"+rawToken, nil)
	req.Header.Set("User-Agent", "Clash-Verge/2.0 (Clash.Meta)")
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("sub fetch failed: %v %v", resp, err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.Header.Get("Cache-Control") != "no-store" ||
		resp.Header.Get("Vary") != "User-Agent" ||
		resp.Header.Get("X-Subscription-Client") != sub.TargetMihomo ||
		resp.Header.Get("Profile-Update-Interval") != "24" ||
		!strings.Contains(resp.Header.Get("Subscription-Userinfo"), "upload=1234; download=5678;") {
		t.Fatalf("missing locked headers: %+v", resp.Header)
	}
	if !strings.Contains(string(bodyBytes), "美国入口 [芝加哥家宽]") {
		t.Fatalf("expected virtual inbound node name in mihomo output, got:\n%s", string(bodyBytes))
	}

	// 2. Browser landing page is strictly READ-ONLY (ZERO token rotation buttons!) and includes concrete nodes, interactive client filter cards (without per-client import/direct-link buttons), execCommand fallback & QR modal.
	reqHTML, _ := http.NewRequest(http.MethodGet, ts.URL+"/s/"+rawToken, nil)
	reqHTML.Header.Set("User-Agent", "Mozilla/5.0")
	reqHTML.Header.Set("Accept", "text/html")
	respHTML, _ := ts.Client().Do(reqHTML)
	htmlBytes, _ := io.ReadAll(respHTML.Body)
	_ = respHTML.Body.Close()
	htmlStr := string(htmlBytes)
	if respHTML.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 landing HTML, got %d", respHTML.StatusCode)
	}
	for _, mustHave := range []string{
		"carol",
		"美国入口 [芝加哥家宽]",
		"vless://",
		"1.2.3.4:443",
		"VLESS",
		"REALITY",
		"可用节点列表",
		`data-client-filter="mihomo"`,
		`data-client-filter="sing-box"`,
		`data-client-filter="v2ray"`,
		`data-client-filter="surge"`,
		`data-client-filter="loon"`,
		`data-client-filter="stash"`,
		`data-client-filter="telegram"`,
		"applyNodeFilters",
		"client-filter-reset",
		"execCommand('copy')",
		"已复制 ✓",
		"qr-modal",
		"renderQRSVG",
		"lite_sub_theme",
	} {
		if !strings.Contains(htmlStr, mustHave) {
			t.Fatalf("landing HTML missing required element %q", mustHave)
		}
	}
	for _, forbidden := range []string{"rotate", "换链接", "/api/v1/", "<script src=", "一键导入 App", "复制直链", "clash://install-config?url="} {
		if strings.Contains(strings.ToLower(htmlStr), strings.ToLower(forbidden)) {
			t.Fatalf("RED LINE VIOLATION: read-only landing page must NEVER contain %q", forbidden)
		}
	}

	// 3. CF KV pre-rendered multi-target sync & usage throttle (10MB / 60m).
	pushed, err := subSvc.SyncUserToKV(ctx, user.ID, false)
	if err != nil || !pushed {
		t.Fatalf("initial KV sync failed: pushed=%v err=%v", pushed, err)
	}
	kvRaw, ok, _ := kvMock.GetKV(ctx, "", "", "", "sub:"+rawToken)
	if !ok {
		t.Fatalf("expected sub:<token> written to PUBLIC_KV")
	}
	var kvPayload sub.KVSubPayload
	if err := json.Unmarshal(kvRaw, &kvPayload); err != nil || len(kvPayload.Targets) != 8 {
		t.Fatalf("expected all 8 pre-rendered targets in CF KV, got %d err=%v", len(kvPayload.Targets), err)
	}
	if kvPayload.UploadBytes != 1234 || kvPayload.DownloadBytes != 5678 || kvPayload.QuotaBytes != quota || kvPayload.ExpiresAt == nil || *kvPayload.ExpiresAt == "" {
		t.Fatalf("expected cf-pages numeric KV fields (upload/download/quota/expires_at), got %+v", kvPayload)
	}
	if len(kvPayload.NodesPreview) != 1 {
		t.Fatalf("expected 1 concrete node in KV nodes_preview, got %+v", kvPayload.NodesPreview)
	}
	np := kvPayload.NodesPreview[0]
	if np.Name != "美国入口 [芝加哥家宽]" || np.Protocol != "vless" || np.Security != "reality" || np.Address != "1.2.3.4" || np.Port != 443 || !strings.HasPrefix(np.URI, "vless://") {
		t.Fatalf("unexpected nodes_preview[0]: %+v", np)
	}

	// Small usage change (1 MB < 10 MB threshold) MUST be throttled (not pushed)!
	_, _ = store.DB.Exec(`UPDATE proxy_users SET used_bytes = 1048576 WHERE id = ?`, user.ID)
	pushedSmall, _ := subSvc.SyncUserToKV(ctx, user.ID, false)
	if pushedSmall {
		t.Fatalf("expected 1 MiB usage-only change to be throttled (<10 MiB)")
	}
	// Large usage change (12 MiB >= 10 MiB) MUST push!
	_, _ = store.DB.Exec(`UPDATE proxy_users SET used_bytes = 12582912 WHERE id = ?`, user.ID)
	pushedBig, _ := subSvc.SyncUserToKV(ctx, user.ID, false)
	if !pushedBig {
		t.Fatalf("expected 12 MiB usage change to trigger KV push")
	}

	// 4. Expired user returns 404 and lazily updates status='expired'.
	_, _ = store.DB.Exec(`UPDATE proxy_users SET expires_at = ? WHERE id = ?`, db.FormatUTC(now.Add(-time.Hour)), user.ID)
	rExp, _ := ts.Client().Get(ts.URL + "/s/" + rawToken)
	_ = rExp.Body.Close()
	if rExp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for expired user, got %d", rExp.StatusCode)
	}
	var statusAfter string
	_ = store.DB.QueryRow(`SELECT status FROM proxy_users WHERE id = ?`, user.ID).Scan(&statusAfter)
	if statusAfter != "expired" {
		t.Fatalf("expected lazy status update to 'expired', got %q", statusAfter)
	}
}

func TestMigrateLegacySubsReadOnlyPreservesTokenAndSubPath(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// Create a simulated legacy lite.db + lite-instance.key with AES-GCM encrypted 32-hex subscription token
	// AND legacy inbound tables that MUST NOT be migrated!
	legacyKeyHex := hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	legacyKeyPath := filepath.Join(tmpDir, "lite-instance.key")
	if err := os.WriteFile(legacyKeyPath, []byte(legacyKeyHex+"\n"), 0o600); err != nil {
		t.Fatalf("write legacy key: %v", err)
	}

	legacyDBPath := filepath.Join(tmpDir, "lite.db")
	legacyDB, err := sql.Open("sqlite", legacyDBPath)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	_, err = legacyDB.Exec(`
		CREATE TABLE nodemgt_settings (sub_path TEXT);
		INSERT INTO nodemgt_settings(sub_path) VALUES('a1b2c3d4');
		CREATE TABLE nodemgt_users (id INTEGER PRIMARY KEY, username TEXT, status TEXT, quota_bytes INTEGER, used_bytes INTEGER, expires_at TEXT, remark TEXT);
		CREATE TABLE nodemgt_subscriptions (id INTEGER PRIMARY KEY, user_id INTEGER, token TEXT, enabled INTEGER);
		CREATE TABLE nodemgt_inbounds (id INTEGER PRIMARY KEY, name TEXT);
		INSERT INTO nodemgt_inbounds(id, name) VALUES(99, 'legacy-do-not-migrate');
	`)
	if err != nil {
		t.Fatalf("init legacy schema: %v", err)
	}

	// Encrypt original 32-hex token with legacy AES-256-GCM key ("enc:<base64(nonce||ct)>").
	origToken := "0123456789abcdef0123456789abcdef"
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x11}, 32))
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = io.ReadFull(rand.Reader, nonce)
	ct := gcm.Seal(nonce, nonce, []byte(origToken), nil)
	encLegacyToken := "enc:" + base64.StdEncoding.EncodeToString(ct)

	_, err = legacyDB.Exec(`
		INSERT INTO nodemgt_users(id, username, status, quota_bytes, used_bytes, expires_at, remark)
		VALUES(1, 'legacy_alice', 'active', 53687091200, 1024, '', 'vip');
		INSERT INTO nodemgt_subscriptions(id, user_id, token, enabled)
		VALUES(1, 1, ?, 1);
	`, encLegacyToken)
	if err != nil {
		t.Fatalf("seed legacy data: %v", err)
	}
	_ = legacyDB.Close()

	// Initialize brand-new Lite-Plus Next DB & different MasterKey.
	store, err := db.Open(ctx, filepath.Join(tmpDir, "new.db"))
	if err != nil {
		t.Fatalf("open new db: %v", err)
	}
	defer store.Close()

	newKR, _ := crypto.NewKeyRing(bytes.Repeat([]byte{0x99}, crypto.MasterKeyLen))
	kvMock := newKVMockCFAPI()
	cfSvc := cf.NewService(store.DB, newKR, kvMock)
	acc, ns, tok := "acc1", "ns1", "pub-kv-token-123456"
	_, _ = cfSvc.UpdateEdgeConfig(ctx, cf.EdgeConfigInput{
		PublicKVAccountID: &acc, PublicKVNamespaceID: &ns, PublicKVToken: &tok,
	})
	subSvc := sub.NewService(store.DB, newKR, cfSvc)

	res, err := subSvc.MigrateLegacySubs(ctx, sub.LegacyMigrateOptions{
		LegacyDBPath:  legacyDBPath,
		LegacyKeyPath: legacyKeyPath,
		SyncCFKV:      true,
	})
	if err != nil {
		t.Fatalf("migrate legacy subs failed: %v", err)
	}
	if res.UsersImported != 1 || res.TokensImported != 1 || res.MigratedSubPath != "a1b2c3d4" || res.KVKeysSynced != 1 {
		t.Fatalf("unexpected migration result: %+v", res)
	}

	// Verify original 32-hex token works seamlessly on the new Panel, re-encrypted with new MasterKey,
	// sub:<origToken> exists in CF KV, and ZERO legacy inbounds were imported!
	uCtx, err := subSvc.LookupByRawToken(ctx, origToken)
	if err != nil || uCtx == nil || uCtx.Username != "legacy_alice" || uCtx.SubPath != "a1b2c3d4" {
		t.Fatalf("migrated token lookup failed: %+v err=%v", uCtx, err)
	}
	if _, ok, _ := kvMock.GetKV(ctx, "", "", "", "sub:"+origToken); !ok {
		t.Fatalf("expected migrated sub:%s synced to CF KV", origToken)
	}
	var inbCnt int
	_ = store.DB.QueryRow(`SELECT COUNT(1) FROM inbounds`).Scan(&inbCnt)
	if inbCnt != 0 {
		t.Fatalf("RED LINE: legacy inbounds must NOT be migrated, found %d", inbCnt)
	}
}

func TestRenderLandingHTMLRichMultiProtocolNodesAndNoLeak(t *testing.T) {
	exp := time.Now().UTC().Add(15 * 24 * time.Hour)
	nodes := []sub.SubNode{
		{
			Name: "node1", Protocol: "vless", Server: "203.0.113.10", Port: 443,
			UUID: "11111111-2222-3333-4444-555555555555", Transport: "tcp", Security: "reality",
			Flow: "xtls-rprx-vision", SNI: "www.apple.com", RealityPublicKey: "pbk-test", RealityShortID: "01020304",
		},
		{
			Name: "node1 - 测试", Protocol: "anytls", Server: "node1.example.com", Port: 8443,
			Password: "pw-anytls", Security: "tls", SNI: "node1.example.com",
		},
		{
			Name: "node1 - 测试2", Protocol: "hysteria2", Server: "node1.example.com", Port: 9443,
			Password: "pw-hy2", SNI: "node1.example.com",
		},
		{
			Name: "外部中转节点", Protocol: "trojan", Server: "relay.example.com", Port: 443,
			Password: "pw-tr", Transport: "ws", Security: "tls", SNI: "relay.example.com",
		},
		{
			Name: "tg", Protocol: "mtproto", Server: "203.0.113.10", Port: 8444,
			Password: "ee0123456789abcdef0123456789abcdef7777772e636c6f7564666c6172652e636f6d",
			Transport: "tcp", Security: "faketls",
		},
	}

	preview := sub.BuildNodesPreview(nodes)
	if len(preview) != 5 {
		t.Fatalf("expected 5 preview nodes (incl. mtproto), got %d", len(preview))
	}
	if preview[2].Transport != "quic" || preview[2].Security != "tls" {
		t.Fatalf("expected hysteria2 default quic/tls, got %+v", preview[2])
	}
	if preview[4].Protocol != "mtproto" || !strings.HasPrefix(preview[4].URI, "tg://proxy?") {
		t.Fatalf("expected mtproto preview with tg://proxy URI, got %+v", preview[4])
	}
	// Verify Surge compatibility: VLESS+REALITY & MTProto excluded, AnyTLS+TLS / Hysteria2 / Trojan+WS+TLS included.
	if strings.Contains(strings.Join(preview[0].Targets, ","), sub.TargetSurge) {
		t.Fatalf("expected VLESS+REALITY NOT to list surge target, got %+v", preview[0].Targets)
	}
	if !strings.Contains(strings.Join(preview[3].Targets, ","), sub.TargetSurge) {
		t.Fatalf("expected Trojan+WS+TLS to list surge target, got %+v", preview[3].Targets)
	}
	if strings.Join(preview[4].Targets, ",") != sub.TargetTelegram {
		t.Fatalf("expected MTProto targets=[telegram], got %+v", preview[4].Targets)
	}

	htmlDoc := sub.RenderLandingHTML(sub.LandingPageData{
		Username:      "alice",
		Status:        "active",
		UniversalURL:  "https://node1.example.com:37888/s/abcdef0123456789abcdef0123456789",
		UploadBytes:   512 * 1024 * 1024,
		DownloadBytes: 1536 * 1024 * 1024,
		UsedBytes:     2 * 1024 * 1024 * 1024,
		QuotaBytes:    10 * 1024 * 1024 * 1024,
		ExpiresAt:     &exp,
		NodeCount:     len(preview),
		Nodes:         preview,
	})

	for _, want := range []string{
		"node1", "node1 - 测试", "node1 - 测试2", "外部中转节点", "tg",
		"VLESS", "AnyTLS", "Hysteria2", "Trojan", "MTProto",
		"REALITY", "TLS", "Fake-TLS", "QUIC", "WS",
		"203.0.113.10:443", "node1.example.com:8443", "node1.example.com:9443", "203.0.113.10:8444",
		"vless://", "anytls://", "hysteria2://", "trojan://", "tg://proxy?",
		`data-client-filter="mihomo"`,
		`data-client-filter="sing-box"`,
		`data-client-filter="v2ray"`,
		`data-client-filter="surge"`,
		`data-client-filter="loon"`,
		`data-client-filter="stash"`,
		`data-client-filter="telegram"`,
		"打开 Telegram",
		"execCommand('copy')",
		"已复制 ✓",
		"qr-modal",
	} {
		if !strings.Contains(htmlDoc, want) {
			t.Fatalf("expected landing HTML to contain %q", want)
		}
	}

	for _, forbid := range []string{"rotate", "换链接", "/api/v1/", "<script src=", "一键导入 App", "复制直链"} {
		if strings.Contains(strings.ToLower(htmlDoc), strings.ToLower(forbid)) {
			t.Fatalf("forbidden string %q found in read-only landing HTML", forbid)
		}
	}
}

func TestMTProtoGrantVisibleInLandingAndExcludedFromProxyTargets(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, _ := crypto.NewKeyRing(bytes.Repeat([]byte{0x44}, crypto.MasterKeyLen))
	cfSvc := cf.NewService(store.DB, kr, nil)
	nodeSvc := nodemgt.NewService(store.DB, kr, nil, cfSvc)
	subSvc := sub.NewService(store.DB, kr, cfSvc)
	now := db.FormatUTC(time.Now().UTC())

	_, _ = store.DB.Exec(`INSERT INTO servers(uuid, name, token_hash, ipv4, created_at, updated_at) VALUES('srv-1','node1','h1','203.0.113.10',?,?)`, now, now)

	inbVLESS, _, err := nodeSvc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "srv-1", Name: "vless-reality", Protocol: "vless", Core: "xray", Port: 443, Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443", SNI: "www.apple.com"},
	})
	if err != nil {
		t.Fatalf("create vless inbound: %v", err)
	}
	inbSS, _, err := nodeSvc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "srv-1", Name: "ss-surge-ok", Protocol: "shadowsocks", Core: "sing-box", Port: 8443, Security: "none",
	})
	if err != nil {
		t.Fatalf("create shadowsocks inbound: %v", err)
	}
	inbTG, _, err := nodeSvc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "srv-1", Name: "tg", Protocol: "mtproto", Port: 8444, Security: "none",
		Settings: nodemgt.InboundSettings{MTProtoDomain: "www.cloudflare.com"},
	})
	if err != nil {
		t.Fatalf("create mtproto inbound: %v", err)
	}

	user, _, err := nodeSvc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "bob",
		Grants: &[]nodemgt.GrantRef{
			{InboundID: inbVLESS.ID},
			{InboundID: inbSS.ID},
			{InboundID: inbTG.ID},
		},
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	uCtx, err := subSvc.LoadUserSubContext(ctx, user.ID, "", "")
	if err != nil {
		t.Fatalf("LoadUserSubContext: %v", err)
	}
	if len(uCtx.Nodes) != 3 {
		t.Fatalf("expected 3 nodes (vless, shadowsocks, mtproto), got %d: %+v", len(uCtx.Nodes), uCtx.Nodes)
	}

	// Verify MTProto carries a valid ee-prefixed secret and formats tg://proxy?...
	var foundTG bool
	for _, n := range uCtx.Nodes {
		if n.Protocol == "mtproto" {
			foundTG = true
			if !strings.HasPrefix(n.Password, "ee") || len(n.Password) < 34 {
				t.Fatalf("expected valid ee Fake-TLS mtproto secret, got %q", n.Password)
			}
			uri := sub.FormatNodeShareURI(n)
			if !strings.Contains(uri, "tg://proxy?") || !strings.Contains(uri, n.Password) {
				t.Fatalf("unexpected tg URI: %s", uri)
			}
		}
	}
	if !foundTG {
		t.Fatalf("expected mtproto node in LoadUserSubContext")
	}

	// Proxy clients must only receive supported nodes and never receive MTProto.
	surgeOut := sub.CompileTarget(sub.TargetSurge, uCtx.Nodes, uCtx.Username)
	if surgeOut.NodeCount != 1 || !strings.Contains(surgeOut.Body, "ss-surge-ok") || strings.Contains(surgeOut.Body, "vless-reality") || strings.Contains(surgeOut.Body, "tg =") {
		t.Fatalf("unexpected Surge compiled output (count=%d):\n%s", surgeOut.NodeCount, surgeOut.Body)
	}
	mihomoOut := sub.CompileTarget(sub.TargetMihomo, uCtx.Nodes, uCtx.Username)
	if mihomoOut.NodeCount != 2 || strings.Contains(mihomoOut.Body, "mtproto") {
		t.Fatalf("unexpected Mihomo compiled output (count=%d):\n%s", mihomoOut.NodeCount, mihomoOut.Body)
	}
	v2rayOut := sub.CompileTarget(sub.TargetV2Ray, uCtx.Nodes, uCtx.Username)
	if v2rayOut.NodeCount != 2 {
		t.Fatalf("expected 2 nodes for V2Ray (excluding mtproto), got %d", v2rayOut.NodeCount)
	}

	// Landing page & KV payload must include tg with tg://proxy? and accurate client filter counts.
	kvPayload := subSvc.BuildKVPayload(uCtx)
	if !strings.Contains(kvPayload.LandingHTML, "tg://proxy?") || !strings.Contains(kvPayload.LandingHTML, "打开 Telegram") {
		t.Fatalf("expected landing HTML to show tg://proxy? and 打开 Telegram")
	}
	if !strings.Contains(kvPayload.LandingHTML, `data-client-filter="surge"`) || !strings.Contains(kvPayload.LandingHTML, "支持 1 节点") {
		t.Fatalf("expected landing HTML to show Surge supporting 1 node")
	}
}

// Local helper using exported test-friendly hooks? Wait — let's check if UpstreamFetcher needs exported setters!
// We'll add a small internal test file in package sub for unexported field overrides.
func setTestFetcherHooks(f *sub.UpstreamFetcher, localAddr string) {
	sub.ConfigureFetcherForTest(f, staticPublicResolver{}, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, localAddr)
	}, nil)
}

func advanceTestFetcherClock(f *sub.UpstreamFetcher, delta time.Duration) {
	future := time.Now().UTC().Add(delta)
	sub.ConfigureFetcherForTest(f, nil, nil, func() time.Time { return future })
}

type staticPublicResolver struct{}

func (staticPublicResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
}
