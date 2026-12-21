package seed

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestEnsureDemoNodesIdempotentAndMatchesHMAC(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "panel.db")
	keyFile := filepath.Join(dir, "master.key")

	masterKey, err := crypto.LoadOrGenerateMasterKey(keyFile, "")
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	kr, err := crypto.NewKeyRing(masterKey)
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}

	// Pre-initialize DB + an admin row to confirm admin credentials are untouched.
	store, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	nowStr := db.FormatUTC(db.NowUTC())
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admins(id, username, password_hash, password_enabled, totp_enabled, created_at, updated_at)
		VALUES('adm-1', 'admin', 'existing-hash', 1, 0, ?, ?)
	`, nowStr, nowStr); err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	_ = store.Close()

	tok1, _ := crypto.RandomBase62(22)
	tok2, _ := crypto.RandomBase62(22)

	res1, err := EnsureDemoNodes(ctx, Options{
		DBPath:        dbPath,
		MasterKeyFile: keyFile,
		Nodes:         DefaultDemoNodes(tok1, tok2),
	})
	if err != nil {
		t.Fatalf("first seed failed: %v", err)
	}
	if len(res1.Nodes) != 2 || res1.Nodes[0].Action != "created" || res1.Nodes[1].Action != "created" {
		t.Fatalf("expected 2 created nodes, got %+v", res1.Nodes)
	}

	// Second run must be idempotent without creating duplicates.
	res2, err := EnsureDemoNodes(ctx, Options{
		DBPath:        dbPath,
		MasterKeyFile: keyFile,
		Nodes:         DefaultDemoNodes(tok1, tok2),
	})
	if err != nil {
		t.Fatalf("second seed failed: %v", err)
	}
	if len(res2.Nodes) != 2 || res2.Nodes[0].Action != "existing" || res2.Nodes[1].Action != "existing" {
		t.Fatalf("expected 2 existing nodes on re-run, got %+v", res2.Nodes)
	}
	if res1.Nodes[0].UUID != res2.Nodes[0].UUID || res1.Nodes[1].UUID != res2.Nodes[1].UUID {
		t.Fatalf("expected stable UUIDs across idempotent runs: %+v vs %+v", res1.Nodes, res2.Nodes)
	}

	// Verify HMAC lookup, ssh_whitelist_enabled=0, billing fields, and admin preservation.
	store, err = db.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer store.Close()

	h1, _ := kr.HMACToken(crypto.PurposeAgentTokenHMAC, tok1)
	var gotName string
	var sshWL int
	var priceMicros int64
	if err := store.DB.QueryRowContext(ctx, `
		SELECT name, ssh_whitelist_enabled, billing_price_micros FROM servers WHERE token_hash = ?
	`, h1).Scan(&gotName, &sshWL, &priceMicros); err != nil {
		t.Fatalf("lookup node1 by HMAC failed: %v", err)
	}
	if gotName != "东京-中转-01" || sshWL != 0 || priceMicros != 8500000 {
		t.Fatalf("unexpected node1 row: name=%q ssh_wl=%d price=%d", gotName, sshWL, priceMicros)
	}

	var adminHash string
	if err := store.DB.QueryRowContext(ctx, `SELECT password_hash FROM admins WHERE id = 'adm-1'`).Scan(&adminHash); err != nil || adminHash != "existing-hash" {
		t.Fatalf("admin row altered or missing: hash=%q err=%v", adminHash, err)
	}
}
