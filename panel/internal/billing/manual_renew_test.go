package billing

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
)

func TestManualRenewServerPeriodsDiscountsAndExpiryUpdate(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "billing_renew.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	now := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC) // 10:00 CST
	oldExp := time.Date(2027, 1, 31, 15, 59, 59, 0, time.UTC)
	nowStr := db.FormatUTC(now)
	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO servers(
			uuid, name, token_hash, billing_price_micros, billing_currency,
			billing_cycle_days, billing_expired_at, created_at, updated_at
		) VALUES('srv-1', 'Node-US', 'hash-1', 10000000, 'USD', 30, ?, ?, ?)
	`, db.FormatUTC(oldExp), nowStr, nowStr)
	if err != nil {
		t.Fatalf("seed server: %v", err)
	}

	svc := NewService(store.DB, nil, WithClock(func() time.Time { return now }))

	// 1. Monthly renewal (default 0% discount): $10.00, 2027-01-31 -> 2027-02-28 (clamped)
	r1, err := svc.ManualRenewServer(ctx, "srv-1", ManualRenewRequest{
		Period:   "monthly",
		PaidDate: "2026-12-23",
	})
	if err != nil {
		t.Fatalf("monthly renew: %v", err)
	}
	if r1.DiscountPercent != 0 || r1.Months != 1 || r1.Record.AmountMicros != 10_000_000 {
		t.Fatalf("unexpected monthly result: %+v", r1)
	}
	exp1, err := db.ParseUTC(r1.NewExpiredAt)
	if err != nil || exp1.In(BeijingTZ).Format("2006-01-02") != "2027-02-28" {
		t.Fatalf("expected 2027-02-28 CST, got %s", r1.NewExpiredAt)
	}

	// 2. Quarterly renewal (default 10% discount): 3 * $10 * 0.9 = $27.00, 2027-02-28 -> 2027-05-28
	r2, err := svc.ManualRenewServer(ctx, "srv-1", ManualRenewRequest{
		Period:   "quarterly",
		PaidDate: "2026-12-23",
	})
	if err != nil {
		t.Fatalf("quarterly renew: %v", err)
	}
	if r2.DiscountPercent != 10 || r2.Months != 3 || r2.Record.AmountMicros != 27_000_000 {
		t.Fatalf("unexpected quarterly result: %+v", r2)
	}

	// 3. Yearly renewal with manual custom discount (25% instead of default 20%): 12 * $10 * 0.75 = $90.00
	customDisc := 25.0
	r3, err := svc.ManualRenewServer(ctx, "srv-1", ManualRenewRequest{
		Period:          "yearly",
		DiscountPercent: &customDisc,
		PaidDate:        "2026-12-23",
		Note:            "黑五优惠码",
	})
	if err != nil {
		t.Fatalf("yearly renew: %v", err)
	}
	if r3.DiscountPercent != 25 || r3.Months != 12 || r3.Record.AmountMicros != 90_000_000 {
		t.Fatalf("unexpected yearly result: %+v", r3)
	}
	exp3, err := db.ParseUTC(r3.NewExpiredAt)
	if err != nil || exp3.In(BeijingTZ).Format("2006-01-02") != "2028-05-28" {
		t.Fatalf("expected 2028-05-28 CST, got %s", r3.NewExpiredAt)
	}

	// Verify DB servers.billing_expired_at & 3 billing_records rows
	var dbExp string
	if err := store.DB.QueryRowContext(ctx, `SELECT billing_expired_at FROM servers WHERE uuid = 'srv-1'`).Scan(&dbExp); err != nil {
		t.Fatalf("read server expiry: %v", err)
	}
	if dbExp != r3.NewExpiredAt {
		t.Fatalf("expected DB expiry %s, got %s", r3.NewExpiredAt, dbExp)
	}
	var cnt int
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM billing_records WHERE server_uuid = 'srv-1' AND type = 'renewal'`).Scan(&cnt)
	if cnt != 3 {
		t.Fatalf("expected 3 renewal billing records, got %d", cnt)
	}
}
