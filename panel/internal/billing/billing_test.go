package billing

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

type spyNotifier struct {
	events []notify.Event
}

func (s *spyNotifier) ChannelName() string { return "spy" }
func (s *spyNotifier) Send(_ context.Context, ev notify.Event) error {
	s.events = append(s.events, ev)
	return nil
}

func setupBillingTest(t *testing.T, initialNow time.Time) (*db.Store, *Service, *spyNotifier, *time.Time) {
	t.Helper()
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "billing.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	now := initialNow
	spy := &spyNotifier{}
	fxMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"base":"USD","rates":{"CNY":7.2,"EUR":0.92,"GBP":0.79,"CAD":1.36,"HKD":7.8}}`))
	}))
	t.Cleanup(fxMock.Close)

	svc := NewService(store.DB, spy,
		WithHTTPClient(fxMock.Client()),
		WithFXURL(fxMock.URL),
		WithClock(func() time.Time { return now }),
	)
	return store, svc, spy, &now
}

func insertTestServer(t *testing.T, store *db.Store, uuid, name string, priceMicros int64, currency string, cycleDays int, expiredAt *time.Time, autoRenew, online bool, trafficLimit int64) {
	t.Helper()
	nowStr := db.FormatUTC(time.Now().UTC())
	var expVal any
	if expiredAt != nil {
		expVal = db.FormatUTC(*expiredAt)
	}
	ar, on := 0, 0
	if autoRenew {
		ar = 1
	}
	if online {
		on = 1
	}
	_, err := store.DB.Exec(`
		INSERT INTO servers (
			uuid, name, token_hash, billing_price_micros, billing_currency,
			billing_cycle_days, billing_expired_at, auto_renewal, online,
			traffic_limit_bytes, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, uuid, name, "hash-"+uuid, priceMicros, currency, cycleDays, expVal, ar, on, trafficLimit, nowStr, nowStr)
	if err != nil {
		t.Fatalf("insert test server %s: %v", uuid, err)
	}
}

func TestMoneyMathAndPricePerTBCNY(t *testing.T) {
	if got := RoundRatHalfUp(big.NewRat(5, 2)); got != 3 {
		t.Fatalf("expected half-up 2.5 -> 3, got %d", got)
	}
	if got := RoundRatHalfUp(big.NewRat(3, 2)); got != 2 {
		t.Fatalf("expected half-up 1.5 -> 2, got %d", got)
	}
	if got := NormalizeCurrency("￥"); got != "CNY" {
		t.Fatalf("expected CNY, got %s", got)
	}
	if got := NormalizeCurrency("US$"); got != "USD" {
		t.Fatalf("expected USD, got %s", got)
	}

	// Exact formula test:
	// $10.00/month (30d => 1 month), 2 TiB limit, USD->CNY 7.20 => 10 * 7.2 / 2 = 36.00 CNY/TiB = 36_000_000 micros.
	rates := map[string]string{"USD": "1", "CNY": "7.2"}
	got, err := PricePerTBCNY(10_000_000, 30, 2*BytesPerTiB, "USD", rates)
	if err != nil || got == nil || *got != 36_000_000 {
		t.Fatalf("expected 36000000 micro-CNY/TiB, got %v err=%v", got, err)
	}

	// Annual $120 (365d => 12 months), 1 TiB/mo => 10 USD/mo * 7.2 = 72 CNY/TiB.
	got, err = PricePerTBCNY(120_000_000, 365, BytesPerTiB, "USD", rates)
	if err != nil || got == nil || *got != 72_000_000 {
		t.Fatalf("expected 72000000 micro-CNY/TiB, got %v err=%v", got, err)
	}

	// Unlimited traffic or free server returns nil.
	if nilPrice, _ := PricePerTBCNY(10_000_000, 30, 0, "USD", rates); nilPrice != nil {
		t.Fatalf("expected nil PricePerTBCNY for unlimited traffic")
	}
}

func TestFXFetchAndFreshnessTiers(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	_, svc, _, now := setupBillingTest(t, t0)
	ctx := context.Background()

	// Before any fetch => unavailable.
	snap, err := svc.GetLatestFX(ctx)
	if err != nil || snap.Freshness != FreshnessUnavailable {
		t.Fatalf("expected unavailable, got %+v err=%v", snap, err)
	}

	// Fetch => latest.
	snap, err = svc.FetchLatestFX(ctx)
	if err != nil || snap.Freshness != FreshnessLatest || snap.Rates["CNY"] != "7.2" {
		t.Fatalf("unexpected fx fetch: %+v err=%v", snap, err)
	}

	// +80h => cached (<= 7d).
	*now = t0.Add(80 * time.Hour)
	snap, _ = svc.GetLatestFX(ctx)
	if snap.Freshness != FreshnessCached {
		t.Fatalf("expected cached at +80h, got %s", snap.Freshness)
	}

	// +8d => expired (> 7d).
	*now = t0.Add(8 * 24 * time.Hour)
	snap, _ = svc.GetLatestFX(ctx)
	if snap.Freshness != FreshnessExpired {
		t.Fatalf("expected expired at +8d, got %s", snap.Freshness)
	}
}

func TestEndOfMonthClampingNeverDrifts(t *testing.T) {
	// Anchor: 2025-12-29 14:30:00 CST (non-leap year 2026 Feb has 28 days)
	anchor := time.Date(2025, 12, 29, 14, 30, 0, 0, BeijingTZ)
	step1 := AdvanceBillingDate(anchor, 30, 1) // Jan 29
	step2 := AdvanceBillingDate(anchor, 30, 2) // Feb 28 (clamped!)
	step3 := AdvanceBillingDate(anchor, 30, 3) // Mar 29 (MUST NOT drift to 28!)

	if step1.Format("2006-01-02 15:04") != "2026-01-29 14:30" {
		t.Fatalf("step1 mismatch: %s", step1)
	}
	if step2.Format("2006-01-02 15:04") != "2026-02-28 14:30" {
		t.Fatalf("step2 mismatch: %s", step2)
	}
	if step3.Format("2006-01-02 15:04") != "2026-03-29 14:30" {
		t.Fatalf("step3 drifted! expected 2026-03-29 14:30, got %s", step3)
	}
}

func TestCashBasisRecordsOverviewAndDirectDeletion(t *testing.T) {
	t0 := time.Date(2026, 5, 15, 2, 0, 0, 0, time.UTC)
	store, svc, _, _ := setupBillingTest(t, t0)
	ctx := context.Background()
	_, _ = svc.FetchLatestFX(ctx)

	exp := time.Date(2026, 5, 25, 0, 0, 0, 0, time.UTC)
	insertTestServer(t, store, "srv-1", "US-LAX", 10_000_000, "USD", 30, &exp, false, true, BytesPerTiB)

	srvID := "srv-1"
	amt1 := int64(10_000_000) // $10 => 72 CNY
	rec1, err := svc.CreateRecord(ctx, CreateRecordRequest{
		ServerUUID:   &srvID,
		PaidDate:     "2026-05-05",
		Type:         RecordTypeRenewal,
		AmountMicros: &amt1,
		Currency:     "USD",
	})
	if err != nil {
		t.Fatalf("create rec1: %v", err)
	}

	amt2 := int64(28_000_000) // 28 CNY
	rec2, err := svc.CreateRecord(ctx, CreateRecordRequest{
		ServerUUID:   &srvID,
		PaidDate:     "2026-05-10",
		Type:         RecordTypeIPChange,
		AmountMicros: &amt2,
		Currency:     "CNY",
	})
	if err != nil {
		t.Fatalf("create rec2: %v", err)
	}

	// Also add a 2025 record of 50 CNY so YoY = (100 - 50) / 50 = +100%.
	amtPrev := int64(50_000_000)
	_, err = svc.CreateRecord(ctx, CreateRecordRequest{
		ServerName:   "Old-Deleted-Box",
		PaidDate:     "2025-05-05",
		Type:         RecordTypeRenewal,
		AmountMicros: &amtPrev,
		Currency:     "CNY",
	})
	if err != nil {
		t.Fatalf("create prev year rec: %v", err)
	}

	ov, err := svc.GetOverview(ctx, 2026, 5, "CNY")
	if err != nil {
		t.Fatalf("get overview: %v", err)
	}
	if ov.TotalPaidMicros != 100_000_000 || ov.RecordCount != 2 {
		t.Fatalf("expected 100 CNY (100000000 micros) and 2 records, got %d (%d)", ov.TotalPaidMicros, ov.RecordCount)
	}
	if ov.YoYPercent == nil || *ov.YoYPercent != 100.0 {
		t.Fatalf("expected YoY +100%%, got %v", ov.YoYPercent)
	}
	if ov.MonthView[4].PaidMicros != 100_000_000 || ov.DayView[4].PaidMicros != 72_000_000 || ov.DayView[9].PaidMicros != 28_000_000 {
		t.Fatalf("calendar aggregation mismatch: month5=%+v day5=%+v day10=%+v", ov.MonthView[4], ov.DayView[4], ov.DayView[9])
	}

	// Direct delete rec2 immediately recalculates total to 72 CNY (ZERO red-ink).
	if err := svc.DeleteRecord(ctx, rec2.ID); err != nil {
		t.Fatalf("delete rec2: %v", err)
	}
	ov, _ = svc.GetOverview(ctx, 2026, 5, "CNY")
	if ov.TotalPaidMicros != 72_000_000 || ov.RecordCount != 1 {
		t.Fatalf("after direct delete expected 72 CNY & 1 record, got %d (%d)", ov.TotalPaidMicros, ov.RecordCount)
	}

	// Delete server: billing_records MUST survive with server_uuid = NULL and server_name preserved!
	if _, err := store.DB.Exec(`DELETE FROM servers WHERE uuid = 'srv-1'`); err != nil {
		t.Fatalf("delete server: %v", err)
	}
	recs, err := svc.ListRecords(ctx, RecordFilter{Year: 2026, DisplayCurrency: "CNY"})
	if err != nil || len(recs) != 1 || recs[0].ID != rec1.ID || recs[0].ServerUUID != nil || recs[0].ServerName != "US-LAX" {
		t.Fatalf("expected surviving billing record with server_name snapshot, got %+v err=%v", recs, err)
	}
}

func TestRenewalPlanMultiRenewalAndPersistedSelections(t *testing.T) {
	// Now = 2026-01-15 10:00 CST => default next month is 2026-02.
	t0 := time.Date(2026, 1, 15, 2, 0, 0, 0, time.UTC)
	store, svc, _, _ := setupBillingTest(t, t0)
	ctx := context.Background()
	_, _ = svc.FetchLatestFX(ctx)

	// Server A: monthly ($10), expires 2026-01-29 CST -> projected to 2026-02-28 CST (clamped).
	expA := time.Date(2026, 1, 29, 12, 0, 0, 0, BeijingTZ).UTC()
	insertTestServer(t, store, "srv-a", "Monthly-Clamped", 10_000_000, "USD", 30, &expA, true, true, BytesPerTiB)

	// Server B: 10-day cycle (20 CNY), expires 2026-02-05 CST -> renews on 02-05, 02-15, 02-25 (x3!).
	expB := time.Date(2026, 2, 5, 12, 0, 0, 0, BeijingTZ).UTC()
	insertTestServer(t, store, "srv-b", "TenDay-Multi", 20_000_000, "CNY", 10, &expB, false, true, BytesPerTiB)

	// Server C: already expired in 2025-12 -> MUST be excluded from 2026-02!
	expC := time.Date(2025, 12, 10, 12, 0, 0, 0, BeijingTZ).UTC()
	insertTestServer(t, store, "srv-c", "Expired-Old", 5_000_000, "USD", 30, &expC, false, false, BytesPerTiB)

	plan, err := svc.GetRenewalPlan(ctx, "", "CNY")
	if err != nil {
		t.Fatalf("get renewal plan: %v", err)
	}
	if plan.TargetMonth != "2026-02" {
		t.Fatalf("expected default target month 2026-02, got %s", plan.TargetMonth)
	}
	if len(plan.Items) != 2 {
		t.Fatalf("expected 2 items (srv-c excluded), got %d: %+v", len(plan.Items), plan.Items)
	}
	// Full total = $10 (72 CNY) + 3*20 CNY (60 CNY) = 132 CNY.
	if plan.FullTotalMicros != 132_000_000 || plan.PayableTotalMicros != 132_000_000 || plan.SavedTotalMicros != 0 {
		t.Fatalf("unexpected totals: full=%d payable=%d saved=%d", plan.FullTotalMicros, plan.PayableTotalMicros, plan.SavedTotalMicros)
	}

	var foundB bool
	for _, it := range plan.Items {
		if it.ServerUUID == "srv-b" {
			foundB = true
			if it.RenewalCount != 3 {
				t.Fatalf("expected srv-b renewal_count=3, got %d (%v)", it.RenewalCount, it.RenewalDates)
			}
		}
		if it.ServerUUID == "srv-a" {
			if !it.Projected || it.RenewalDates[0] != "2026-02-28" {
				t.Fatalf("expected srv-a projected on 2026-02-28, got %+v", it)
			}
		}
	}
	if !foundB {
		t.Fatalf("srv-b not found in renewal plan")
	}

	// Uncheck srv-b and verify persisted selection recalculates payable=72 CNY, saved=60 CNY.
	var upd RenewalSelectionUpdate
	upd.TargetMonth = "2026-02"
	upd.Selections = append(upd.Selections, struct {
		ServerUUID string `json:"server_uuid"`
		Selected   bool   `json:"selected"`
	}{ServerUUID: "srv-b", Selected: false})
	if err := svc.UpdateRenewalSelections(ctx, upd); err != nil {
		t.Fatalf("update selections: %v", err)
	}

	plan, _ = svc.GetRenewalPlan(ctx, "2026-02", "CNY")
	if plan.PayableTotalMicros != 72_000_000 || plan.SavedTotalMicros != 60_000_000 || plan.SelectedCount != 1 {
		t.Fatalf("after unchecking srv-b expected payable=72M saved=60M sel=1, got %+v", plan)
	}
}

func TestAutoRenewalOverdueReanchorAndExpiryReminder(t *testing.T) {
	t0 := time.Date(2026, 6, 15, 1, 0, 0, 0, time.UTC) // 09:00 CST
	store, svc, spy, _ := setupBillingTest(t, t0)
	ctx := context.Background()
	_, _ = svc.FetchLatestFX(ctx)

	// Server 1: online, auto_renewal=true, overdue by 45 days -> re-anchor to today (2026-06-15) + 1 month => 2026-07-15!
	expOverdue := time.Date(2026, 5, 1, 10, 0, 0, 0, BeijingTZ).UTC()
	insertTestServer(t, store, "srv-auto", "Auto-Overdue", 5_000_000, "USD", 30, &expOverdue, true, true, BytesPerTiB)

	// Server 2: offline, auto_renewal=true, expired -> MUST NOT auto-renew while offline!
	insertTestServer(t, store, "srv-off", "Auto-Offline", 5_000_000, "USD", 30, &expOverdue, true, false, BytesPerTiB)

	// Server 3: expiring in 3 days -> should appear in daily expiry reminder.
	expSoon := t0.Add(3 * 24 * time.Hour)
	insertTestServer(t, store, "srv-soon", "Expiring-Soon", 8_000_000, "USD", 30, &expSoon, false, true, BytesPerTiB)

	outcomes, err := svc.RunAutoRenewal(ctx, "")
	if err != nil {
		t.Fatalf("run auto renewal: %v", err)
	}
	if len(outcomes) != 1 || outcomes[0].ServerUUID != "srv-auto" || !outcomes[0].Reanchored {
		t.Fatalf("expected 1 reanchored auto-renewal for srv-auto, got %+v", outcomes)
	}
	newExp, _ := db.ParseUTC(outcomes[0].NewExpiredAt)
	if newExp.In(BeijingTZ).Format("2006-01-02") != "2026-07-15" {
		t.Fatalf("expected reanchored next expiry 2026-07-15, got %s", newExp.In(BeijingTZ).Format("2006-01-02"))
	}

	// Second run immediately must be a no-op (optimistic lock + updated expiry).
	outcomes2, _ := svc.RunAutoRenewal(ctx, "")
	if len(outcomes2) != 0 {
		t.Fatalf("expected 0 outcomes on immediate re-run, got %d", len(outcomes2))
	}

	// Daily expiry reminder catches srv-soon.
	expiring, err := svc.RunDailyExpiryReminder(ctx, 7)
	if err != nil || len(expiring) != 1 || expiring[0].ServerUUID != "srv-soon" {
		t.Fatalf("expected 1 expiring server srv-soon, got %+v err=%v", expiring, err)
	}
	if len(spy.events) != 2 {
		t.Fatalf("expected 2 notifications (1 auto-renewal + 1 expiry reminder), got %d", len(spy.events))
	}
}

func TestBillingHTTPRoutesAndIdempotency(t *testing.T) {
	t0 := time.Date(2026, 6, 15, 1, 0, 0, 0, time.UTC)
	store, svc, _, _ := setupBillingTest(t, t0)
	kr, _ := crypto.NewKeyRing(bytes.Repeat([]byte{0x33}, crypto.MasterKeyLen))
	cfg := config.Config{
		RPID:           "localhost",
		RPDisplayName:  "Lite-Plus Next",
		RPOrigins:      []string{"http://localhost:5173"},
		SessionTTL:     24 * time.Hour,
		SessionIdleTTL: 4 * time.Hour,
		StepUpTTL:      10 * time.Minute,
	}
	auditSvc := audit.NewService(store.DB)
	authSvc := auth.NewService(store.DB, kr, cfg)
	hub := ws.NewHub(store.DB, kr, nil)

	srv := api.NewServer(cfg, authSvc, auditSvc, hub, svc.RegisterRoutes)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	setupBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "StrongPass2026"})
	resp, err := ts.Client().Post(ts.URL+"/api/v1/install/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("install setup: status=%d err=%v", resp.StatusCode, err)
	}
	cookie := resp.Cookies()[0]
	_ = resp.Body.Close()

	// POST /api/v1/billing/records with Idempotency-Key returns same record ID on replay.
	amt := int64(15_000_000)
	recBody, _ := json.Marshal(CreateRecordRequest{
		ServerName:   "SG-SIN-01",
		PaidDate:     "2026-06-15",
		Type:         RecordTypeOneTime,
		AmountMicros: &amt,
		Currency:     "USD",
	})
	req1, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/billing/records", bytes.NewReader(recBody))
	req1.AddCookie(cookie)
	req1.Header.Set("Idempotency-Key", "idem-billing-1")
	r1, err := ts.Client().Do(req1)
	if err != nil || r1.StatusCode != http.StatusCreated {
		t.Fatalf("first create: status=%d err=%v", r1.StatusCode, err)
	}
	var out1 BillingRecord
	_ = json.NewDecoder(r1.Body).Decode(&out1)
	_ = r1.Body.Close()

	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/billing/records", bytes.NewReader(recBody))
	req2.AddCookie(cookie)
	req2.Header.Set("Idempotency-Key", "idem-billing-1")
	r2, err := ts.Client().Do(req2)
	if err != nil || r2.StatusCode != http.StatusCreated {
		t.Fatalf("replay create: status=%d err=%v", r2.StatusCode, err)
	}
	var out2 BillingRecord
	_ = json.NewDecoder(r2.Body).Decode(&out2)
	_ = r2.Body.Close()
	if out1.ID != out2.ID {
		t.Fatalf("idempotency replay returned different id: %s vs %s", out1.ID, out2.ID)
	}

	// GET /api/v1/billing/overview
	reqOv, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/billing/overview?year=2026&month=6&currency=USD", nil)
	reqOv.AddCookie(cookie)
	rOv, err := ts.Client().Do(reqOv)
	if err != nil || rOv.StatusCode != http.StatusOK {
		t.Fatalf("overview: status=%d err=%v", rOv.StatusCode, err)
	}
	_ = rOv.Body.Close()
}
