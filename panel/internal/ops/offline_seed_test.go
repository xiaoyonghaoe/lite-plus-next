package ops

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

type captureNotifier struct {
	events []notify.Event
}

func (c *captureNotifier) ChannelName() string { return "test" }

func (c *captureNotifier) Send(_ context.Context, ev notify.Event) error {
	c.events = append(c.events, ev)
	return nil
}

func TestSeedOfflineStatesPreservesRecoveryAndDetectsStaleOnline(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "ops_seed.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	kr, err := crypto.NewKeyRing(make([]byte, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}

	now := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)
	lastSeen := now.Add(-10 * time.Minute)
	nowStr := db.FormatUTC(now)
	lastSeenStr := db.FormatUTC(lastSeen)

	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO servers(uuid, name, token_hash, online, last_seen_at, created_at, updated_at)
		VALUES
		  ('node-offline', 'Node-Offline', 'h1', 0, ?, ?, ?),
		  ('node-stale', 'Node-Stale', 'h2', 1, ?, ?, ?)
	`, lastSeenStr, nowStr, nowStr, lastSeenStr, nowStr, nowStr)
	if err != nil {
		t.Fatalf("seed servers: %v", err)
	}

	capNotif := &captureNotifier{}
	svc := NewService(store.DB, kr, nil, nil, capNotif, nil)
	svc.now = func() time.Time { return now }
	svc.SeedOfflineStates(ctx)

	// 1. Pre-existing offline node reconnects -> MUST emit recovery alert!
	svc.HandleOfflineOnlineTransition(ctx, "node-offline", true, now.Add(30*time.Second))
	if len(capNotif.events) != 1 || !capNotif.events[0].IsRecovery || capNotif.events[0].NodeUUID != "node-offline" {
		t.Fatalf("expected recovery event for node-offline, got %+v", capNotif.events)
	}

	// 2. Stale online node never reconnects -> after 180s grace MUST emit critical offline & flip DB online=0!
	fired := svc.CheckOfflineGrace(ctx, now.Add(185*time.Second), DefaultOfflineGrace)
	if len(fired) != 1 || fired[0] != "node-stale" {
		t.Fatalf("expected node-stale offline fired, got %+v", fired)
	}
	if len(capNotif.events) != 2 || capNotif.events[1].Severity != notify.SeverityCritical || capNotif.events[1].NodeUUID != "node-stale" {
		t.Fatalf("expected critical offline event for node-stale, got %+v", capNotif.events)
	}
	var online int
	if err := store.DB.QueryRowContext(ctx, `SELECT online FROM servers WHERE uuid = 'node-stale'`).Scan(&online); err != nil {
		t.Fatalf("query node-stale online: %v", err)
	}
	if online != 0 {
		t.Fatalf("expected node-stale online=0 after CheckOfflineGrace, got %d", online)
	}
}
