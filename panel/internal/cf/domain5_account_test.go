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
