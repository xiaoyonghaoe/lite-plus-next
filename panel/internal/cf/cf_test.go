package cf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

type mockCFAPI struct {
	mu      sync.Mutex
	records map[string][]cf.DNSRecord // zoneID -> records
	kv      map[string][]byte         // "acc:ns:key" -> value
	nextID  int
	valid   bool
}

func newMockCFAPI() *mockCFAPI {
	return &mockCFAPI{
		records: make(map[string][]cf.DNSRecord),
		kv:      make(map[string][]byte),
		valid:   true,
	}
}

func (m *mockCFAPI) VerifyToken(_ context.Context, token, _ string) (cf.VerifyResult, error) {
	if !m.valid || strings.Contains(token, "bad") {
		return cf.VerifyResult{Valid: false, Status: "invalid", Message: "rejected"}, nil
	}
	return cf.VerifyResult{Valid: true, Status: "active"}, nil
}

func (m *mockCFAPI) ListDNSRecords(_ context.Context, _, zoneID, recordType, name string) ([]cf.DNSRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []cf.DNSRecord
	for _, r := range m.records[zoneID] {
		if (recordType == "" || r.Type == recordType) && (name == "" || r.Name == name) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *mockCFAPI) CreateDNSRecord(_ context.Context, _, zoneID string, rec cf.DNSRecord) (cf.DNSRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	rec.ID = "rec-" + string(rune('0'+m.nextID))
	m.records[zoneID] = append(m.records[zoneID], rec)
	return rec, nil
}

func (m *mockCFAPI) UpdateDNSRecord(_ context.Context, _, zoneID, recordID string, rec cf.DNSRecord) (cf.DNSRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.ID = recordID
	for i := range m.records[zoneID] {
		if m.records[zoneID][i].ID == recordID {
			m.records[zoneID][i] = rec
			return rec, nil
		}
	}
	return rec, nil
}

func (m *mockCFAPI) DeleteDNSRecord(_ context.Context, _, zoneID, recordID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var kept []cf.DNSRecord
	for _, r := range m.records[zoneID] {
		if r.ID != recordID {
			kept = append(kept, r)
		}
	}
	m.records[zoneID] = kept
	return nil
}

func (m *mockCFAPI) PutKV(_ context.Context, accountID, namespaceID, _, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kv[accountID+":"+namespaceID+":"+key] = append([]byte(nil), value...)
	return nil
}

func (m *mockCFAPI) GetKV(_ context.Context, accountID, namespaceID, _, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.kv[accountID+":"+namespaceID+":"+key]
	if !ok {
		return nil, false, nil
	}
	return append([]byte(nil), v...), true, nil
}

func (m *mockCFAPI) DeleteKV(_ context.Context, accountID, namespaceID, _, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.kv, accountID+":"+namespaceID+":"+key)
	return nil
}

type mockTXTResolver struct {
	mu      sync.Mutex
	records map[string][]string
}

func (r *mockTXTResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.records[name]...), nil
}

func TestCFCredentialsPoolDNSACMEAndIsolatedEdgeKV(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "cf.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x44}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	mockAPI := newMockCFAPI()
	svc := cf.NewService(store.DB, kr, mockAPI)

	// 1. Create two credentials (root + subdomain zone) and verify masking + encryption at rest.
	cRoot, err := svc.CreateCredential(ctx, cf.CredentialInput{
		Name:       "Main Zone",
		RootDomain: "example.com",
		ZoneID:     "zone-root",
		Token:      "cf_secret_token_root_1234567890",
	})
	if err != nil {
		t.Fatalf("create root cred: %v", err)
	}
	if strings.Contains(cRoot.TokenMasked, "secret_token") {
		t.Fatalf("token was not masked: %q", cRoot.TokenMasked)
	}
	var rawEnc string
	_ = store.DB.QueryRow(`SELECT token_enc FROM cf_credentials WHERE id = ?`, cRoot.ID).Scan(&rawEnc)
	if !strings.HasPrefix(rawEnc, "v1:") || strings.Contains(rawEnc, "cf_secret_token") {
		t.Fatalf("token_enc not AES-GCM encrypted: %q", rawEnc)
	}

	cSub, err := svc.CreateCredential(ctx, cf.CredentialInput{
		Name:       "Sub Zone",
		RootDomain: "edge.example.com",
		ZoneID:     "zone-sub",
		Token:      "cf_secret_token_sub_0987654321",
	})
	if err != nil {
		t.Fatalf("create sub cred: %v", err)
	}

	// Suffix auto-match prefers the most specific root domain.
	matched, err := svc.MatchCredentialByDomain(ctx, "us1.edge.example.com")
	if err != nil || matched == nil || matched.ID != cSub.ID {
		t.Fatalf("expected sub zone match, got %+v err=%v", matched, err)
	}
	matched2, err := svc.MatchCredentialByDomain(ctx, "jp1.example.com")
	if err != nil || matched2 == nil || matched2.ID != cRoot.ID {
		t.Fatalf("expected root zone match, got %+v err=%v", matched2, err)
	}

	// Verify credential updates status to "valid".
	vres, err := svc.VerifyCredential(ctx, cRoot.ID)
	if err != nil || !vres.Valid {
		t.Fatalf("verify failed: %+v err=%v", vres, err)
	}
	refreshed, _ := svc.GetCredential(ctx, cRoot.ID)
	if refreshed.Status != "valid" || refreshed.LastVerifiedAt == nil {
		t.Fatalf("expected valid status persisted, got %+v", refreshed)
	}

	// 2. DNS sync (A + AAAA, proxied=false), update IP, and delete stale AAAA.
	if err := svc.SyncNodeDNS(ctx, cRoot.ID, "us1.example.com", "1.2.3.4", "2001:db8::1"); err != nil {
		t.Fatalf("sync dns: %v", err)
	}
	recs, _ := mockAPI.ListDNSRecords(ctx, "", "zone-root", "", "us1.example.com")
	if len(recs) != 2 {
		t.Fatalf("expected 2 DNS records (A+AAAA), got %d", len(recs))
	}
	for _, r := range recs {
		if r.Proxied {
			t.Fatalf("expected proxied=false for node DNS record")
		}
	}
	// Update IPv4 and drop IPv6
	if err := svc.SyncNodeDNS(ctx, cRoot.ID, "us1.example.com", "5.6.7.8", ""); err != nil {
		t.Fatalf("update dns: %v", err)
	}
	recs, _ = mockAPI.ListDNSRecords(ctx, "", "zone-root", "", "us1.example.com")
	if len(recs) != 1 || recs[0].Type != "A" || recs[0].Content != "5.6.7.8" {
		t.Fatalf("expected updated single A record 5.6.7.8, got %+v", recs)
	}

	// 3. ACME TXT create + 1.1.1.1 poll + defer cleanup.
	txtRes := &mockTXTResolver{records: map[string][]string{
		"_acme-challenge.example.com": {"challenge-token-abc"},
	}}
	svc.SetTXTResolver(txtRes, 5*time.Millisecond, 0)
	fqdn, cleanup, err := svc.PresentACMETXT(ctx, cRoot.ID, "*.example.com", "challenge-token-abc")
	if err != nil {
		t.Fatalf("present acme txt: %v", err)
	}
	if fqdn != "_acme-challenge.example.com" {
		t.Fatalf("unexpected fqdn %q", fqdn)
	}
	if err := svc.WaitACMETXT(ctx, fqdn, "challenge-token-abc", time.Second); err != nil {
		t.Fatalf("wait acme txt: %v", err)
	}
	if err := cleanup(ctx); err != nil {
		t.Fatalf("cleanup txt: %v", err)
	}
	txts, _ := mockAPI.ListDNSRecords(ctx, "", "zone-root", "TXT", fqdn)
	if len(txts) != 0 {
		t.Fatalf("expected TXT cleaned up, got %+v", txts)
	}

	// 4. Isolated Edge KV config: PUBLIC_KV vs SSH_SECRET_KV + probe_admin_uuid + SSH 2FA TOTP push.
	subMode := "cf_kv"
	subBase := "https://sub.example.com"
	subPath := "s"
	pubAcc, pubNS, pubTok := "acc-pub", "ns-pub", "pub-kv-token-1234"
	sshAcc, sshNS, sshTok := "acc-ssh", "ns-ssh", "ssh-kv-token-5678"
	ecfg, err := svc.UpdateEdgeConfig(ctx, cf.EdgeConfigInput{
		SubMode:             &subMode,
		SubBaseURL:          &subBase,
		SubPath:             &subPath,
		PublicKVAccountID:   &pubAcc,
		PublicKVNamespaceID: &pubNS,
		PublicKVToken:       &pubTok,
		SSHKVAccountID:      &sshAcc,
		SSHKVNamespaceID:    &sshNS,
		SSHKVToken:          &sshTok,
	})
	if err != nil {
		t.Fatalf("update edge config: %v", err)
	}
	if !ecfg.PublicKVTokenSet || !ecfg.SSHKVTokenSet || ecfg.PreviewSubPattern != "https://sub.example.com/s/<token>" {
		t.Fatalf("unexpected edge config: %+v", ecfg)
	}

	ecfg, err = svc.GenerateProbeAdminUUID(ctx)
	if err != nil || ecfg.ProbeAdminUUID == "" || !strings.HasSuffix(ecfg.PreviewAdminProbe, "/"+ecfg.ProbeAdminUUID) {
		t.Fatalf("generate probe uuid failed: %+v err=%v", ecfg, err)
	}

	totpRes, err := svc.GenerateSSHTOTP(ctx, "Lite-Plus", "ssh-knock")
	if err != nil || totpRes.Secret == "" || !strings.HasPrefix(totpRes.OTPAuthURL, "otpauth://totp/") {
		t.Fatalf("generate ssh totp failed: %+v err=%v", totpRes, err)
	}
	if err := svc.PushSSHTOTPToKV(ctx); err != nil {
		t.Fatalf("push ssh totp to kv: %v", err)
	}

	// Verify ssh:totp_secret & probe:admin_uuid exist ONLY in isolated SSH_SECRET_KV, NEVER in PUBLIC_KV!
	if got, ok, _ := svc.GetSSHKV(ctx, cf.KVKeySSHTOTPSecret); !ok || string(got) != totpRes.Secret {
		t.Fatalf("expected ssh:totp_secret in SSH KV, ok=%v", ok)
	}
	if _, ok, _ := svc.GetPublicKV(ctx, cf.KVKeySSHTOTPSecret); ok {
		t.Fatalf("SECURITY VIOLATION: ssh:totp_secret leaked into PUBLIC_KV!")
	}
	if got, ok, _ := svc.GetSSHKV(ctx, cf.KVKeyProbeAdminUUID); !ok || string(got) != ecfg.ProbeAdminUUID {
		t.Fatalf("expected probe:admin_uuid in SSH KV")
	}
}

func TestCFHTTPRoutesAndScopeEnforcement(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "cf_http.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, _ := crypto.NewKeyRing(bytes.Repeat([]byte{0x55}, crypto.MasterKeyLen))
	cfg := config.Config{
		RPID:           "localhost",
		RPDisplayName:  "Lite-Plus",
		SessionTTL:     24 * time.Hour,
		SessionIdleTTL: 4 * time.Hour,
		StepUpTTL:      10 * time.Minute,
	}
	auditSvc := audit.NewService(store.DB)
	authSvc := auth.NewService(store.DB, kr, cfg)
	hub := ws.NewHub(store.DB, kr, nil)
	cfSvc := cf.NewService(store.DB, kr, newMockCFAPI())

	srv := api.NewServer(cfg, authSvc, auditSvc, hub, cfSvc.RegisterRoutes)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Setup initial admin session + create an ai:operate token to confirm session-only enforcement on CF mutations.
	setupBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "StrongPassword123"})
	resp, err := ts.Client().Post(ts.URL+"/api/v1/install/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("install setup failed: %v %v", resp, err)
	}
	sessionCookie := resp.Cookies()[0]
	_ = resp.Body.Close()

	// Create ai:operate token
	tokReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/tokens", bytes.NewReader([]byte(`{"name":"ai-op","scope":"ai:operate"}`)))
	tokReq.Header.Set("Content-Type", "application/json")
	tokReq.AddCookie(sessionCookie)
	tokResp, err := ts.Client().Do(tokReq)
	if err != nil || tokResp.StatusCode != http.StatusCreated {
		t.Fatalf("create token failed")
	}
	var tokRes struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokRes)
	_ = tokResp.Body.Close()

	// AI token MUST be rejected on session-only POST /api/v1/cf/credentials
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/cf/credentials", bytes.NewReader([]byte(`{"name":"t","root_domain":"a.com","zone_id":"z","token":"tok"}`)))
	req.Header.Set("Authorization", "Bearer "+tokRes.Token)
	r, _ := ts.Client().Do(req)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for AI token on CF credential create, got %d", r.StatusCode)
	}

	// Session cookie succeeds on POST /api/v1/cf/credentials
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/cf/credentials", bytes.NewReader([]byte(`{"name":"t","root_domain":"a.com","zone_id":"z1","token":"secret12345678"}`)))
	req2.AddCookie(sessionCookie)
	r2, _ := ts.Client().Do(req2)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for session create, got %d", r2.StatusCode)
	}

	// AI read token succeeds on GET /api/v1/cf/credentials
	req3, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/cf/credentials", nil)
	req3.Header.Set("Authorization", "Bearer "+tokRes.Token)
	r3, _ := ts.Client().Do(req3)
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for AI read on list credentials, got %d", r3.StatusCode)
	}
}
