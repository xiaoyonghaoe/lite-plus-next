package cf_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

type mockCFWithAccount struct {
	*mockCFAPI
	accountID string
	calls     int
}

func (m *mockCFWithAccount) ResolveAccountID(_ context.Context, _ string) (string, error) {
	m.calls++
	return m.accountID, nil
}

func TestUpdateEdgeConfig_AutoResolvesPublicAccountID(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "cf_acc.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x44}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	mock := &mockCFWithAccount{mockCFAPI: newMockCFAPI(), accountID: "acc-auto-resolved-999"}
	svc := cf.NewService(store.DB, kr, mock)

	pubTok := "cf-public-kv-token-123456"
	emptyAcc := ""
	nsID := "ns-pub-1"
	cfg, err := svc.UpdateEdgeConfig(ctx, cf.EdgeConfigInput{
		PublicKVAccountID:   &emptyAcc,
		PublicKVNamespaceID: &nsID,
		PublicKVToken:       &pubTok,
	})
	if err != nil {
		t.Fatalf("UpdateEdgeConfig: %v", err)
	}
	if mock.calls != 1 {
		t.Fatalf("expected ResolveAccountID called once, got %d", mock.calls)
	}
	if cfg.PublicKVAccountID != "acc-auto-resolved-999" {
		t.Fatalf("expected auto-resolved account_id, got %q", cfg.PublicKVAccountID)
	}
	if cfg.UpdatedAt == "" {
		t.Fatalf("expected updated_at populated on EdgeConfig")
	}
}

func TestHTTPClient_ResolveAccountID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/accounts" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			t.Fatalf("missing bearer header")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"acc-http-777","name":"Main"}]}`))
	}))
	defer srv.Close()

	client := cf.NewHTTPClient(srv.URL, srv.Client())
	id, err := client.ResolveAccountID(context.Background(), "test-tok")
	if err != nil {
		t.Fatalf("ResolveAccountID: %v", err)
	}
	if id != "acc-http-777" {
		t.Fatalf("expected acc-http-777, got %q", id)
	}
}

func TestHTTPClient_VerifyAccountAPIToken_cfat(t *testing.T) {
	var hitAccountVerify, hitZoneDNS bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/user/tokens/verify":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"Invalid access token"}]}`))
		case "/accounts/acc-123/tokens/verify":
			hitAccountVerify = true
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"tok1","status":"active"}}`))
		case "/zones/zone-456/dns_records":
			hitZoneDNS = true
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := cf.NewHTTPClient(srv.URL, srv.Client())
	res, err := client.VerifyTokenWithAccount(context.Background(), "cfat_example_account_token", "acc-123", "zone-456")
	if err != nil {
		t.Fatalf("VerifyTokenWithAccount: %v", err)
	}
	if !res.Valid || res.Status != "active" {
		t.Fatalf("expected valid active account token, got %+v", res)
	}
	if !hitAccountVerify || !hitZoneDNS {
		t.Fatalf("expected both /accounts/{id}/tokens/verify and /zones/{id}/dns_records called, got verify=%v dns=%v", hitAccountVerify, hitZoneDNS)
	}
}

func TestCreateCredential_AutoResolvesZoneByDomain(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "cf_zone_resolve.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x55}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/zones" && r.URL.Query().Get("name") == "example.com":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone-real-999","name":"example.com","account":{"id":"acc-real-888"}}]}`))
		case r.URL.Path == "/accounts/acc-real-888/tokens/verify":
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"tok1","status":"active"}}`))
		case r.URL.Path == "/zones/zone-real-999/dns_records":
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"forbidden"}]}`))
		}
	}))
	defer srv.Close()

	svc := cf.NewService(store.DB, kr, cf.NewHTTPClient(srv.URL, srv.Client()))
	cred, err := svc.CreateCredential(ctx, cf.CredentialInput{
		Name:       "xyz",
		RootDomain: "example.com",
		Token:      "cfat_auto_zone_token_12345",
	})
	if err != nil {
		t.Fatalf("CreateCredential without zone_id failed: %v", err)
	}
	if cred.ZoneID != "zone-real-999" || cred.AccountID != "acc-real-888" {
		t.Fatalf("expected auto-resolved zone/account, got zone=%q acc=%q", cred.ZoneID, cred.AccountID)
	}
	res, err := svc.VerifyCredential(ctx, cred.ID)
	if err != nil || !res.Valid {
		t.Fatalf("expected VerifyCredential valid, got res=%+v err=%v", res, err)
	}
}
