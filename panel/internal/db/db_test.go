package db

import (
	"context"
	"path/filepath"
	"testing"
)

func TestOpenMigrateCascadeAndPartialUniqueIndexes(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "panel.db")

	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	// Idempotent re-migration must succeed cleanly.
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("re-migrate: %v", err)
	}

	now := FormatUTC(NowUTC())

	// Insert server: verify ssh_port default 22 and ssh_whitelist_enabled default 0.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO servers(uuid, name, token_hash, created_at, updated_at)
		VALUES('node-1', 'US-West', 'hash-node-1', ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	var sshPort, sshWL int
	if err := store.DB.QueryRowContext(ctx, `SELECT ssh_port, ssh_whitelist_enabled FROM servers WHERE uuid = 'node-1'`).Scan(&sshPort, &sshWL); err != nil {
		t.Fatalf("query server defaults: %v", err)
	}
	if sshPort != 22 || sshWL != 0 {
		t.Fatalf("expected ssh_port=22 ssh_whitelist_enabled=0, got %d / %d", sshPort, sshWL)
	}

	// Insert physical inbound, Chinese virtual inbound, user, grants, and credentials.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO inbounds(id, node_uuid, name, protocol, core, port, created_at, updated_at)
		VALUES('inb-1', 'node-1', '美国-AnyTLS', 'anytls', 'sing-box', 443, ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert inbound: %v", err)
	}
	res, err := store.DB.ExecContext(ctx, `
		INSERT INTO virtual_inbounds(inbound_id, name, created_at)
		VALUES('inb-1', '芝加哥家宽', ?)
	`, now)
	if err != nil {
		t.Fatalf("insert virtual inbound: %v", err)
	}
	vinbID, _ := res.LastInsertId()

	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO proxy_users(id, username, quota_bytes, device_limit, created_at, updated_at)
		VALUES('u-1', 'alice', 107374182400, 3, ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert proxy_user: %v", err)
	}

	// Physical grant (virtual_inbound_id IS NULL) + duplicate rejection via partial unique index.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO user_grants(user_id, inbound_id, virtual_inbound_id, created_at)
		VALUES('u-1', 'inb-1', NULL, ?)
	`, now); err != nil {
		t.Fatalf("insert physical grant: %v", err)
	}
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO user_grants(user_id, inbound_id, virtual_inbound_id, created_at)
		VALUES('u-1', 'inb-1', NULL, ?)
	`, now); err == nil {
		t.Fatalf("expected duplicate physical grant to fail partial unique index")
	}

	// Virtual grant + credential.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO user_grants(user_id, inbound_id, virtual_inbound_id, created_at)
		VALUES('u-1', 'inb-1', ?, ?)
	`, vinbID, now); err != nil {
		t.Fatalf("insert virtual grant: %v", err)
	}
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO user_inbound_credentials(user_id, inbound_id, virtual_inbound_id, uuid, secret_enc, rotated_at, created_at)
		VALUES('u-1', 'inb-1', NULL, 'uuid-phys', 'v1:enc1', ?, ?),
		      ('u-1', 'inb-1', ?, 'uuid-virt', 'v1:enc2', ?, ?)
	`, now, now, vinbID, now, now); err != nil {
		t.Fatalf("insert credentials: %v", err)
	}

	// Deleting the virtual inbound must cascade only the virtual grant & credential.
	if _, err := store.DB.ExecContext(ctx, `DELETE FROM virtual_inbounds WHERE id = ?`, vinbID); err != nil {
		t.Fatalf("delete virtual inbound: %v", err)
	}
	var grantCnt, credCnt int
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM user_grants`).Scan(&grantCnt)
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM user_inbound_credentials`).Scan(&credCnt)
	if grantCnt != 1 || credCnt != 1 {
		t.Fatalf("expected 1 physical grant & 1 physical cred remaining, got grants=%d creds=%d", grantCnt, credCnt)
	}

	// Deleting the physical inbound must cascade the remaining physical grant & credential.
	if _, err := store.DB.ExecContext(ctx, `DELETE FROM inbounds WHERE id = 'inb-1'`); err != nil {
		t.Fatalf("delete inbound: %v", err)
	}
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM user_grants`).Scan(&grantCnt)
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM user_inbound_credentials`).Scan(&credCnt)
	if grantCnt != 0 || credCnt != 0 {
		t.Fatalf("expected 0 grants & 0 creds after inbound delete, got grants=%d creds=%d", grantCnt, credCnt)
	}

	// CHECK constraint check: invalid billing type must fail.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO billing_records(id, paid_date, type, amount_micros, created_at, updated_at)
		VALUES('b-bad', '2026-12-21', 'red_ink_void', 1000, ?, ?)
	`, now, now); err == nil {
		t.Fatalf("expected CHECK constraint failure on forbidden billing type")
	}

	// Migration 0008: external inbound allows NULL node_uuid and core='external',
	// while invalid combinations (external with node_uuid, or managed with NULL node_uuid) must fail.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO inbounds(id, source_type, node_uuid, name, protocol, core, port, share_strategy, public_host, created_at, updated_at)
		VALUES('ext-1', 'external', NULL, '外部节点-1', 'vless', 'external', 443, 'other', 'ext.example.com', ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert external inbound: %v", err)
	}
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO inbounds(id, source_type, node_uuid, name, protocol, core, port, created_at, updated_at)
		VALUES('ext-bad', 'external', 'node-1', '非法外部节点', 'vless', 'external', 443, ?, ?)
	`, now, now); err == nil {
		t.Fatalf("expected external inbound with non-null node_uuid to fail CHECK constraint")
	}
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO inbounds(id, source_type, node_uuid, name, protocol, core, port, created_at, updated_at)
		VALUES('mng-bad', 'managed', NULL, '非法托管节点', 'vless', 'xray', 443, ?, ?)
	`, now, now); err == nil {
		t.Fatalf("expected managed inbound with NULL node_uuid to fail CHECK constraint")
	}

	// Outbound-origin firewall rule with outbound_id & source_inbound_id must be accepted.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO outbounds(id, tag, protocol, address, port, firewall_auto_allow, created_at, updated_at)
		VALUES('out-1', 'to-landing', 'vless', '1.2.3.4', 443, 1, ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert outbound with firewall_auto_allow: %v", err)
	}
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO firewall_rules(id, node_uuid, origin, inbound_id, outbound_id, source_inbound_id, action, protocol, port, source, stack, priority, enabled, comment, created_at, updated_at)
		VALUES('fw-out-1', 'node-1', 'outbound', NULL, 'out-1', 'ext-1', 'allow', 'tcp', '443', '1.2.3.4/32', 'v4', 101, 1, 'test', ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert outbound firewall rule: %v", err)
	}
}
