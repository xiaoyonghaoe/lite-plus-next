package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

// Cash-basis billing record types (ZERO red-ink / reversal / daily accrual).
const (
	RecordTypeRenewal      = "renewal"
	RecordTypeIPChange     = "ip_change"
	RecordTypeTrafficReset = "traffic_reset"
	RecordTypeOneTime      = "one_time"
)

// BeijingTZ is UTC+8 fixed zone so Beijing calendar math works even without OS tzdata.
var BeijingTZ = time.FixedZone("CST", 8*3600)

// ValidRecordTypes returns the 4 allowed cash-basis billing record types.
func ValidRecordTypes() []string {
	return []string{RecordTypeRenewal, RecordTypeIPChange, RecordTypeTrafficReset, RecordTypeOneTime}
}

func isValidRecordType(t string) bool {
	switch t {
	case RecordTypeRenewal, RecordTypeIPChange, RecordTypeTrafficReset, RecordTypeOneTime:
		return true
	default:
		return false
	}
}

// Service implements cash-basis billing records, FX snapshots, cost overview, renewal calculator, and jobs.
type Service struct {
	db         *sql.DB
	notifier   notify.Notifier
	httpClient *http.Client
	fxURL      string
	now        func() time.Time
}

// Option customizes billing.Service.
type Option func(*Service)

// WithHTTPClient injects an HTTP client for Frankfurter FX requests.
func WithHTTPClient(c *http.Client) Option {
	return func(s *Service) {
		if c != nil {
			s.httpClient = c
		}
	}
}

// WithFXURL overrides the Frankfurter FX endpoint URL (for tests or mirrors).
func WithFXURL(u string) Option {
	return func(s *Service) {
		if strings.TrimSpace(u) != "" {
			s.fxURL = strings.TrimSpace(u)
		}
	}
}

// WithClock injects a custom clock function.
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// NewService constructs a billing Service.
func NewService(sqlDB *sql.DB, notifier notify.Notifier, opts ...Option) *Service {
	s := &Service{
		db:       sqlDB,
		notifier: notifier,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
		fxURL: DefaultFrankfurterURL,
		now:   db.NowUTC,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// BillingRecord represents a single cash-basis payment row in billing_records.
type BillingRecord struct {
	ID                   string  `json:"id"`
	ServerUUID           *string `json:"server_uuid,omitempty"`
	ServerName           string  `json:"server_name"`
	PaidDate             string  `json:"paid_date"`
	Type                 string  `json:"type"`
	AmountMicros         int64   `json:"amount_micros"`
	Currency             string  `json:"currency"`
	FXRateUSD            string  `json:"fx_rate_usd"`
	DisplayCurrency      string  `json:"display_currency,omitempty"`
	DisplayAmountMicros  int64   `json:"display_amount_micros"`
	Note                 string  `json:"note,omitempty"`
	CreatedAt            string  `json:"created_at"`
	UpdatedAt            string  `json:"updated_at"`
}

// CreateRecordRequest creates a cash-basis billing record.
type CreateRecordRequest struct {
	ServerUUID   *string `json:"server_uuid,omitempty"`
	ServerName   string  `json:"server_name,omitempty"`
	PaidDate     string  `json:"paid_date"` // YYYY-MM-DD (Beijing date)
	Type         string  `json:"type"`
	AmountMicros *int64  `json:"amount_micros,omitempty"`
	Amount       string  `json:"amount,omitempty"` // optional decimal string alternative
	Currency     string  `json:"currency"`
	FXRateUSD    string  `json:"fx_rate_usd,omitempty"`
	Note         string  `json:"note,omitempty"`
	DryRun       bool    `json:"dry_run,omitempty"`
}

// RecordFilter filters cash-basis billing records.
type RecordFilter struct {
	Year            int
	Month           int // 1..12
	PaidDate        string
	Type            string
	ServerUUID      string
	DisplayCurrency string
}

// CreateRecord validates and inserts a cash-basis payment record.
func (s *Service) CreateRecord(ctx context.Context, req CreateRecordRequest) (*BillingRecord, error) {
	recType := strings.TrimSpace(req.Type)
	if !isValidRecordType(recType) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid billing record type").
			WithField("type").
			WithAllowedValues(ValidRecordTypes()...)
	}

	paidDate := strings.TrimSpace(req.PaidDate)
	if paidDate == "" {
		paidDate = s.now().In(BeijingTZ).Format("2006-01-02")
	}
	if _, err := time.Parse("2006-01-02", paidDate); err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "paid_date must be YYYY-MM-DD").
			WithField("paid_date")
	}

	var amountMicros int64
	if req.AmountMicros != nil {
		amountMicros = *req.AmountMicros
	} else if strings.TrimSpace(req.Amount) != "" {
		parsed, err := ParseAmountMicros(req.Amount)
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid amount decimal string").WithField("amount")
		}
		amountMicros = parsed
	} else {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "amount_micros or amount is required").WithField("amount_micros")
	}
	if amountMicros < 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "cash-basis billing amount must be >= 0 (delete records directly instead of red-ink entries)").
			WithField("amount_micros")
	}

	currency := NormalizeCurrency(req.Currency)
	fxSnap, err := s.GetLatestFX(ctx)
	if err != nil {
		return nil, err
	}

	fxRateUSD := strings.TrimSpace(req.FXRateUSD)
	if fxRateUSD == "" {
		if currency == "USD" {
			fxRateUSD = "1"
		} else if r, ok := fxSnap.Rates[currency]; ok && r != "" {
			fxRateUSD = r
		} else {
			fxRateUSD = "1"
		}
	} else if _, err := ParseRateRat(fxRateUSD); err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "fx_rate_usd must be a positive decimal string").WithField("fx_rate_usd")
	}

	var srvUUIDSQL sql.NullString
	var srvUUIDPtr *string
	serverName := strings.TrimSpace(req.ServerName)
	if req.ServerUUID != nil && strings.TrimSpace(*req.ServerUUID) != "" {
		u := strings.TrimSpace(*req.ServerUUID)
		var dbName string
		err := s.db.QueryRowContext(ctx, `SELECT name FROM servers WHERE uuid = ?`, u).Scan(&dbName)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "server not found").WithField("server_uuid")
		}
		if err != nil {
			return nil, fmt.Errorf("lookup server: %w", err)
		}
		srvUUIDSQL = sql.NullString{String: u, Valid: true}
		srvUUIDPtr = &u
		if serverName == "" {
			serverName = dbName
		}
	}

	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now().UTC())
	rec := &BillingRecord{
		ID:                  id,
		ServerUUID:          srvUUIDPtr,
		ServerName:          serverName,
		PaidDate:            paidDate,
		Type:                recType,
		AmountMicros:        amountMicros,
		Currency:            currency,
		FXRateUSD:           fxRateUSD,
		DisplayCurrency:     currency,
		DisplayAmountMicros: amountMicros,
		Note:                strings.TrimSpace(req.Note),
		CreatedAt:           nowStr,
		UpdatedAt:           nowStr,
	}

	if req.DryRun {
		return rec, nil
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO billing_records (
			id, server_uuid, server_name, paid_date, type,
			amount_micros, currency, fx_rate_usd, note, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.ID, srvUUIDSQL, rec.ServerName, rec.PaidDate, rec.Type,
		rec.AmountMicros, rec.Currency, rec.FXRateUSD, rec.Note, rec.CreatedAt, rec.UpdatedAt); err != nil {
		return nil, fmt.Errorf("insert billing_record: %w", err)
	}
	return rec, nil
}

// ListRecords queries cash-basis billing records with optional filters and currency conversion.
func (s *Service) ListRecords(ctx context.Context, f RecordFilter) ([]BillingRecord, error) {
	displayCur := NormalizeCurrency(f.DisplayCurrency)
	if f.DisplayCurrency == "" {
		displayCur = "CNY"
	}
	fxSnap, err := s.GetLatestFX(ctx)
	if err != nil {
		return nil, err
	}

	var where []string
	var args []any
	if f.PaidDate != "" {
		where = append(where, "paid_date = ?")
		args = append(args, f.PaidDate)
	} else if f.Year > 0 && f.Month >= 1 && f.Month <= 12 {
		prefix := fmt.Sprintf("%04d-%02d-", f.Year, f.Month)
		where = append(where, "paid_date LIKE ?")
		args = append(args, prefix+"%")
	} else if f.Year > 0 {
		prefix := fmt.Sprintf("%04d-", f.Year)
		where = append(where, "paid_date LIKE ?")
		args = append(args, prefix+"%")
	}
	if f.Type != "" {
		where = append(where, "type = ?")
		args = append(args, f.Type)
	}
	if f.ServerUUID != "" {
		where = append(where, "server_uuid = ?")
		args = append(args, f.ServerUUID)
	}

	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_uuid, server_name, paid_date, type,
		       amount_micros, currency, fx_rate_usd, note, created_at, updated_at
		FROM billing_records`+whereSQL+`
		ORDER BY paid_date DESC, created_at DESC
	`, args...)
	if err != nil {
		return nil, fmt.Errorf("list billing_records: %w", err)
	}
	defer rows.Close()

	out := make([]BillingRecord, 0)
	for rows.Next() {
		var r BillingRecord
		var srvUUID sql.NullString
		if err := rows.Scan(
			&r.ID, &srvUUID, &r.ServerName, &r.PaidDate, &r.Type,
			&r.AmountMicros, &r.Currency, &r.FXRateUSD, &r.Note, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if srvUUID.Valid && srvUUID.String != "" {
			v := srvUUID.String
			r.ServerUUID = &v
		}
		r.DisplayCurrency = displayCur
		if conv, convErr := ConvertMicrosUsingStoredUSD(r.AmountMicros, r.Currency, r.FXRateUSD, displayCur, fxSnap.Rates); convErr == nil {
			r.DisplayAmountMicros = conv
		} else {
			r.DisplayAmountMicros = r.AmountMicros
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteRecord directly deletes a cash-basis billing record (no red-ink/reversal);
// all summaries and calendars immediately recalculate on next read.
func (s *Service) DeleteRecord(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM billing_records WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete billing_record: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "billing record not found")
	}
	return nil
}

// TypeBreakdown summarizes spend by cash-basis billing type.
type TypeBreakdown struct {
	Type         string  `json:"type"`
	Count        int     `json:"count"`
	AmountMicros int64   `json:"amount_micros"`
	Percent      float64 `json:"percent"`
}

// ServerSpendRank ranks servers by total spend in the queried period.
type ServerSpendRank struct {
	ServerUUID   *string `json:"server_uuid,omitempty"`
	ServerName   string  `json:"server_name"`
	Count        int     `json:"count"`
	AmountMicros int64   `json:"amount_micros"`
	Percent      float64 `json:"percent"`
}

// MonthCalendarCell represents one month (1..12) in the billing overview month-view calendar.
type MonthCalendarCell struct {
	Month                string  `json:"month"` // YYYY-MM
	PaidMicros           int64   `json:"paid_micros"`
	PaidCount            int     `json:"paid_count"`
	Ratio                float64 `json:"ratio"`
	PendingRenewalCount  int     `json:"pending_renewal_count"`
	PendingRenewalMicros int64   `json:"pending_renewal_micros"`
}

// DayCalendarCell represents one day (YYYY-MM-DD) in the single-month day-view calendar.
type DayCalendarCell struct {
	Date                 string `json:"date"` // YYYY-MM-DD
	PaidMicros           int64  `json:"paid_micros"`
	PaidCount            int    `json:"paid_count"`
	PendingRenewalCount  int    `json:"pending_renewal_count"`
	PendingRenewalMicros int64  `json:"pending_renewal_micros"`
}

// ServerUnitPrice summarizes real-time prepaid value and PricePerTBCNY for a server.
type ServerUnitPrice struct {
	ServerUUID              string `json:"server_uuid"`
	ServerName              string `json:"server_name"`
	PricePerTBCNYMicros     *int64 `json:"price_per_tb_cny_micros,omitempty"`
	RemainingPrepaidMicros  int64  `json:"remaining_prepaid_micros"`
	BillingCurrency         string `json:"billing_currency"`
	BillingExpiredAt        string `json:"billing_expired_at,omitempty"`
}

// Overview is the complete response for GET /api/v1/billing/overview.
type Overview struct {
	Year                       int                `json:"year"`
	Month                      int                `json:"month"` // 0 = full year, 1..12 = selected month
	DisplayCurrency            string             `json:"display_currency"`
	FX                         FXSnapshot         `json:"fx"`
	TotalPaidMicros            int64              `json:"total_paid_micros"`
	YearTotalMicros            int64              `json:"year_total_micros"`
	RecordCount                int                `json:"record_count"`
	AvgMonthlyMicros           int64              `json:"avg_monthly_micros"`
	AvgDailyMicros             int64              `json:"avg_daily_micros"`
	OriginalCurrencyTotals     map[string]int64   `json:"original_currency_totals"`
	YoYPercent                 *float64           `json:"yoy_percent,omitempty"`
	RemainingPrepaidMicros     int64              `json:"remaining_prepaid_micros"`
	ExpiringWithin30DaysCount  int                `json:"expiring_within_30_days_count"`
	PendingRenewalCount        int                `json:"pending_renewal_count"`
	PendingRenewalMicros       int64              `json:"pending_renewal_micros"`
	BreakdownByType            []TypeBreakdown    `json:"breakdown_by_type"`
	ServerRanking              []ServerSpendRank  `json:"server_ranking"`
	MonthView                  []MonthCalendarCell `json:"month_view"`
	DayView                    []DayCalendarCell   `json:"day_view"`
	ServerUnitPrices           []ServerUnitPrice   `json:"server_unit_prices"`
}

type billingServerRow struct {
	uuid         string
	name         string
	priceMicros  int64
	currency     string
	cycleDays    int
	expiredAtRaw sql.NullString
	autoRenewal  bool
	trafficLimit int64
	online       bool
}

func (s *Service) loadBillingServers(ctx context.Context) ([]billingServerRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT uuid, name, billing_price_micros, billing_currency, billing_cycle_days,
		       billing_expired_at, auto_renewal, traffic_limit_bytes, online
		FROM servers
		ORDER BY weight ASC, name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("load servers for billing: %w", err)
	}
	defer rows.Close()
	out := make([]billingServerRow, 0)
	for rows.Next() {
		var r billingServerRow
		var autoInt, onlineInt int
		if err := rows.Scan(
			&r.uuid, &r.name, &r.priceMicros, &r.currency, &r.cycleDays,
			&r.expiredAtRaw, &autoInt, &r.trafficLimit, &onlineInt,
		); err != nil {
			return nil, err
		}
		r.autoRenewal = autoInt == 1
		r.online = onlineInt == 1
		r.currency = NormalizeCurrency(r.currency)
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetOverview aggregates cash-basis billing records, calendars, YoY %, prepaid value, and PricePerTBCNY.
func (s *Service) GetOverview(ctx context.Context, year, month int, displayCurrency string) (*Overview, error) {
	nowUTC := s.now().UTC()
	nowCST := nowUTC.In(BeijingTZ)
	if year <= 0 {
		year = nowCST.Year()
	}
	if month < 0 || month > 12 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "month must be 0..12").WithField("month")
	}
	dayViewMonth := month
	if dayViewMonth == 0 {
		dayViewMonth = int(nowCST.Month())
	}

	displayCur := NormalizeCurrency(displayCurrency)
	if displayCurrency == "" {
		displayCur = "CNY"
	}

	fxSnap, err := s.GetLatestFX(ctx)
	if err != nil {
		return nil, err
	}

	yearRecords, err := s.ListRecords(ctx, RecordFilter{
		Year:            year,
		DisplayCurrency: displayCur,
	})
	if err != nil {
		return nil, err
	}
	prevYearRecords, err := s.ListRecords(ctx, RecordFilter{
		Year:            year - 1,
		DisplayCurrency: displayCur,
	})
	if err != nil {
		return nil, err
	}

	servers, err := s.loadBillingServers(ctx)
	if err != nil {
		return nil, err
	}

	// Build MonthView (12 months for year).
	monthCells := make([]MonthCalendarCell, 12)
	for m := 1; m <= 12; m++ {
		monthCells[m-1] = MonthCalendarCell{
			Month: fmt.Sprintf("%04d-%02d", year, m),
		}
	}

	// Build DayView for dayViewMonth.
	daysInSelMonth := daysInMonth(year, time.Month(dayViewMonth))
	dayCells := make([]DayCalendarCell, daysInSelMonth)
	for d := 1; d <= daysInSelMonth; d++ {
		dayCells[d-1] = DayCalendarCell{
			Date: fmt.Sprintf("%04d-%02d-%02d", year, dayViewMonth, d),
		}
	}

	// Accumulate period metrics (if month > 0, period = that month; else full year).
	var periodPaid int64
	var periodCount int
	var yearTotal int64
	origTotals := make(map[string]int64)
	typeStats := map[string]*TypeBreakdown{
		RecordTypeRenewal:      {Type: RecordTypeRenewal},
		RecordTypeIPChange:     {Type: RecordTypeIPChange},
		RecordTypeTrafficReset: {Type: RecordTypeTrafficReset},
		RecordTypeOneTime:      {Type: RecordTypeOneTime},
	}
	serverStats := make(map[string]*ServerSpendRank)

	for _, rec := range yearRecords {
		yearTotal += rec.DisplayAmountMicros
		t, parseErr := time.Parse("2006-01-02", rec.PaidDate)
		if parseErr != nil {
			continue
		}
		mIdx := int(t.Month()) - 1
		if mIdx >= 0 && mIdx < 12 {
			monthCells[mIdx].PaidMicros += rec.DisplayAmountMicros
			monthCells[mIdx].PaidCount++
		}
		if int(t.Month()) == dayViewMonth {
			dIdx := t.Day() - 1
			if dIdx >= 0 && dIdx < len(dayCells) {
				dayCells[dIdx].PaidMicros += rec.DisplayAmountMicros
				dayCells[dIdx].PaidCount++
			}
		}

		inPeriod := month == 0 || int(t.Month()) == month
		if !inPeriod {
			continue
		}
		periodPaid += rec.DisplayAmountMicros
		periodCount++
		origTotals[rec.Currency] += rec.AmountMicros
		if tb, ok := typeStats[rec.Type]; ok {
			tb.Count++
			tb.AmountMicros += rec.DisplayAmountMicros
		}

		key := rec.ServerName
		if rec.ServerUUID != nil && *rec.ServerUUID != "" {
			key = "uuid:" + *rec.ServerUUID
		} else if key == "" {
			key = "(unassigned)"
		}
		sr, exists := serverStats[key]
		if !exists {
			name := rec.ServerName
			if name == "" {
				name = "(unassigned)"
			}
			sr = &ServerSpendRank{
				ServerUUID: rec.ServerUUID,
				ServerName: name,
			}
			serverStats[key] = sr
		}
		sr.Count++
		sr.AmountMicros += rec.DisplayAmountMicros
	}

	var maxMonthPaid int64
	for _, mc := range monthCells {
		if mc.PaidMicros > maxMonthPaid {
			maxMonthPaid = mc.PaidMicros
		}
	}
	if maxMonthPaid > 0 {
		for i := range monthCells {
			monthCells[i].Ratio = float64(monthCells[i].PaidMicros) / float64(maxMonthPaid)
		}
	}

	// Pending renewals, remaining prepaid value, 30d expiring count, PricePerTBCNY.
	var remainingPrepaidDisplay int64
	var expiring30d int
	var pendingPeriodCount int
	var pendingPeriodMicros int64
	unitPrices := make([]ServerUnitPrice, 0, len(servers))

	thirtyDaysLater := nowUTC.Add(30 * 24 * time.Hour)
	for _, srv := range servers {
		var expTime time.Time
		var hasExp bool
		if srv.expiredAtRaw.Valid && srv.expiredAtRaw.String != "" {
			if parsed, err := db.ParseUTC(srv.expiredAtRaw.String); err == nil {
				expTime = parsed
				hasExp = true
			}
		}

		remNative := int64(0)
		if hasExp {
			remNative = RemainingPrepaidValueMicros(srv.priceMicros, srv.cycleDays, expTime, nowUTC)
			if remDisplay, err := ConvertMicros(remNative, srv.currency, displayCur, fxSnap.Rates); err == nil {
				remainingPrepaidDisplay += remDisplay
			}
			if !expTime.Before(nowUTC) && !expTime.After(thirtyDaysLater) {
				expiring30d++
			}
		}

		pptb, _ := PricePerTBCNY(srv.priceMicros, srv.cycleDays, srv.trafficLimit, srv.currency, fxSnap.Rates)
		sup := ServerUnitPrice{
			ServerUUID:             srv.uuid,
			ServerName:             srv.name,
			PricePerTBCNYMicros:    pptb,
			RemainingPrepaidMicros: remNative,
			BillingCurrency:        srv.currency,
		}
		if hasExp {
			sup.BillingExpiredAt = db.FormatUTC(expTime)
		}
		unitPrices = append(unitPrices, sup)

		if hasExp && srv.cycleDays > 0 {
			expCST := expTime.In(BeijingTZ)
			if expCST.Year() == year {
				mIdx := int(expCST.Month()) - 1
				dispPrice, convErr := ConvertMicros(srv.priceMicros, srv.currency, displayCur, fxSnap.Rates)
				if convErr != nil {
					dispPrice = srv.priceMicros
				}
				monthCells[mIdx].PendingRenewalCount++
				monthCells[mIdx].PendingRenewalMicros += dispPrice
				if int(expCST.Month()) == dayViewMonth {
					dIdx := expCST.Day() - 1
					if dIdx >= 0 && dIdx < len(dayCells) {
						dayCells[dIdx].PendingRenewalCount++
						dayCells[dIdx].PendingRenewalMicros += dispPrice
					}
				}
				if month == 0 || int(expCST.Month()) == month {
					pendingPeriodCount++
					pendingPeriodMicros += dispPrice
				}
			}
		}
	}

	// Breakdown slice.
	breakdown := make([]TypeBreakdown, 0, len(ValidRecordTypes()))
	for _, tName := range ValidRecordTypes() {
		tb := *typeStats[tName]
		if periodPaid > 0 {
			tb.Percent = float64(tb.AmountMicros) * 100.0 / float64(periodPaid)
		}
		breakdown = append(breakdown, tb)
	}

	// Ranking slice sorted descending.
	ranking := make([]ServerSpendRank, 0, len(serverStats))
	for _, sr := range serverStats {
		item := *sr
		if periodPaid > 0 {
			item.Percent = float64(item.AmountMicros) * 100.0 / float64(periodPaid)
		}
		ranking = append(ranking, item)
	}
	sort.Slice(ranking, func(i, j int) bool {
		if ranking[i].AmountMicros != ranking[j].AmountMicros {
			return ranking[i].AmountMicros > ranking[j].AmountMicros
		}
		return ranking[i].ServerName < ranking[j].ServerName
	})

	// YoY computation.
	var prevYearTotal int64
	for _, rec := range prevYearRecords {
		prevYearTotal += rec.DisplayAmountMicros
	}
	var yoyPtr *float64
	if prevYearTotal > 0 {
		diff := new(big.Rat).SetInt64(yearTotal - prevYearTotal)
		yoyRat := new(big.Rat).Quo(diff, new(big.Rat).SetInt64(prevYearTotal))
		yoyRat.Mul(yoyRat, big.NewRat(100, 1))
		f, _ := yoyRat.Float64()
		yoyPtr = &f
	}

	avgMonthly := RoundRatHalfUp(big.NewRat(periodPaid, 12))
	avgDaily := RoundRatHalfUp(big.NewRat(periodPaid, int64(daysInSelMonth)))
	if month > 0 {
		avgMonthly = periodPaid
	} else {
		avgDaily = RoundRatHalfUp(big.NewRat(periodPaid, 365))
	}

	return &Overview{
		Year:                      year,
		Month:                     month,
		DisplayCurrency:           displayCur,
		FX:                        *fxSnap,
		TotalPaidMicros:           periodPaid,
		YearTotalMicros:           yearTotal,
		RecordCount:               periodCount,
		AvgMonthlyMicros:          avgMonthly,
		AvgDailyMicros:            avgDaily,
		OriginalCurrencyTotals:    origTotals,
		YoYPercent:                yoyPtr,
		RemainingPrepaidMicros:    remainingPrepaidDisplay,
		ExpiringWithin30DaysCount: expiring30d,
		PendingRenewalCount:       pendingPeriodCount,
		PendingRenewalMicros:      pendingPeriodMicros,
		BreakdownByType:           breakdown,
		ServerRanking:             ranking,
		MonthView:                 monthCells,
		DayView:                   dayCells,
		ServerUnitPrices:          unitPrices,
	}, nil
}

// ManualRenewRequest renews a specific server for monthly/quarterly/yearly period with optional discount.
type ManualRenewRequest struct {
	Period          string   `json:"period"`                     // monthly | quarterly | yearly
	DiscountPercent *float64 `json:"discount_percent,omitempty"` // 0..100; defaults: monthly=0, quarterly=10, yearly=20
	PaidDate        string   `json:"paid_date,omitempty"`        // YYYY-MM-DD (Beijing date; default today)
	AmountMicros    *int64   `json:"amount_micros,omitempty"`    // optional override; otherwise computed from server price * period * (1 - discount/100)
	Currency        string   `json:"currency,omitempty"`         // defaults to server billing_currency
	Note            string   `json:"note,omitempty"`
}

// ManualRenewResult reports the updated expiry and newly created renewal billing record.
type ManualRenewResult struct {
	ServerUUID      string        `json:"server_uuid"`
	ServerName      string        `json:"server_name"`
	Period          string        `json:"period"`
	Months          int           `json:"months"`
	DiscountPercent float64       `json:"discount_percent"`
	OldExpiredAt    string        `json:"old_expired_at,omitempty"`
	NewExpiredAt    string        `json:"new_expired_at"`
	Record          BillingRecord `json:"record"`
}

// ManualRenewServer atomically advances a server's billing_expired_at and inserts a cash-basis renewal record.
func (s *Service) ManualRenewServer(ctx context.Context, serverUUID string, req ManualRenewRequest) (*ManualRenewResult, error) {
	uuid := strings.TrimSpace(serverUUID)
	if uuid == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "server_uuid is required").WithField("server_uuid")
	}

	period := strings.ToLower(strings.TrimSpace(req.Period))
	if period == "" {
		period = "monthly"
	}
	var months int
	var defaultDiscount float64
	var periodLabel string
	switch period {
	case "monthly":
		months = 1
		defaultDiscount = 0
		periodLabel = "月付"
	case "quarterly":
		months = 3
		defaultDiscount = 10
		periodLabel = "季付"
	case "yearly":
		months = 12
		defaultDiscount = 20
		periodLabel = "年付"
	default:
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid renewal period").
			WithField("period").WithAllowedValues("monthly", "quarterly", "yearly")
	}

	discount := defaultDiscount
	if req.DiscountPercent != nil {
		discount = *req.DiscountPercent
	}
	if discount < 0 || discount > 100 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "discount_percent must be between 0 and 100").
			WithField("discount_percent")
	}

	nowUTC := s.now().UTC()
	nowCST := nowUTC.In(BeijingTZ)
	paidDate := strings.TrimSpace(req.PaidDate)
	if paidDate == "" {
		paidDate = nowCST.Format("2006-01-02")
	}
	if _, err := time.Parse("2006-01-02", paidDate); err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "paid_date must be YYYY-MM-DD").WithField("paid_date")
	}

	var (
		srvName    string
		srvPrice   int64
		srvCur     string
		srvCycle   int
		srvExpRaw  sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT name, billing_price_micros, billing_currency, billing_cycle_days, billing_expired_at
		FROM servers WHERE uuid = ?
	`, uuid).Scan(&srvName, &srvPrice, &srvCur, &srvCycle, &srvExpRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, apierr.NotFound(apierr.CodeNotFound, "server not found").WithField("server_uuid")
	}
	if err != nil {
		return nil, fmt.Errorf("load server for renewal: %w", err)
	}

	currency := NormalizeCurrency(req.Currency)
	if strings.TrimSpace(req.Currency) == "" {
		currency = NormalizeCurrency(srvCur)
	}

	var amountMicros int64
	if req.AmountMicros != nil {
		amountMicros = *req.AmountMicros
		if amountMicros < 0 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "amount_micros must be >= 0").WithField("amount_micros")
		}
	} else {
		var baseMicros int64
		if srvPrice > 0 {
			if cycleMonths := renewalCycleBucketMonths(srvCycle); cycleMonths > 0 {
				baseMicros = RoundRatHalfUp(big.NewRat(srvPrice*int64(months), int64(cycleMonths)))
			} else if srvCycle > 0 {
				baseMicros = RoundRatHalfUp(big.NewRat(srvPrice*int64(months*30), int64(srvCycle)))
			} else {
				baseMicros = srvPrice * int64(months)
			}
		}
		if baseMicros > 0 {
			factor := (100.0 - discount) / 100.0
			amountMicros = int64(float64(baseMicros)*factor + 0.5)
		}
	}

	// Calculate new expiry date using month-end clamping.
	// If existing expiry is set and not overdue by more than 30 days, extend from existing expiry;
	// otherwise anchor from today (preserving end-of-day CST).
	var oldExpStr string
	anchorCST := time.Date(nowCST.Year(), nowCST.Month(), nowCST.Day(), 23, 59, 59, 0, BeijingTZ)
	if srvExpRaw.Valid && strings.TrimSpace(srvExpRaw.String) != "" {
		oldExpStr = strings.TrimSpace(srvExpRaw.String)
		if expUTC, perr := db.ParseUTC(oldExpStr); perr == nil {
			if nowUTC.Sub(expUTC) <= 30*24*time.Hour {
				anchorCST = expUTC.In(BeijingTZ)
			}
		}
	}
	// AdvanceBillingDate with cycleDays=30 uses 1-month bucket and exact month-end clamping.
	newExpCST := AdvanceBillingDate(anchorCST, 30, months)
	if !newExpCST.After(nowCST) {
		anchorCST = time.Date(nowCST.Year(), nowCST.Month(), nowCST.Day(), anchorCST.Hour(), anchorCST.Minute(), anchorCST.Second(), 0, BeijingTZ)
		newExpCST = AdvanceBillingDate(anchorCST, 30, months)
	}
	newExpStr := db.FormatUTC(newExpCST.UTC())

	fxSnap, err := s.GetLatestFX(ctx)
	if err != nil {
		return nil, err
	}
	fxRateUSD := "1"
	if currency != "USD" {
		if r, ok := fxSnap.Rates[currency]; ok && r != "" {
			fxRateUSD = r
		}
	}

	note := strings.TrimSpace(req.Note)
	autoTag := fmt.Sprintf("%s续费 (%d个月)", periodLabel, months)
	if discount > 0 {
		discStr := strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", discount), "0"), ".")
		autoTag = fmt.Sprintf("%s续费 (%d个月 · 优惠%s%%)", periodLabel, months, discStr)
	}
	if note == "" {
		note = autoTag
	} else {
		note = autoTag + " · " + note
	}

	recID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(nowUTC)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin renew tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE servers
		SET billing_expired_at = ?, updated_at = ?
		WHERE uuid = ?
	`, newExpStr, nowStr, uuid); err != nil {
		return nil, fmt.Errorf("update server billing_expired_at: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO billing_records (
			id, server_uuid, server_name, paid_date, type,
			amount_micros, currency, fx_rate_usd, note, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, recID, uuid, srvName, paidDate, RecordTypeRenewal,
		amountMicros, currency, fxRateUSD, note, nowStr, nowStr); err != nil {
		return nil, fmt.Errorf("insert renewal billing_record: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit renew tx: %w", err)
	}

	srvUUIDCopy := uuid
	return &ManualRenewResult{
		ServerUUID:      uuid,
		ServerName:      srvName,
		Period:          period,
		Months:          months,
		DiscountPercent: discount,
		OldExpiredAt:    oldExpStr,
		NewExpiredAt:    newExpStr,
		Record: BillingRecord{
			ID:                  recID,
			ServerUUID:          &srvUUIDCopy,
			ServerName:          srvName,
			PaidDate:            paidDate,
			Type:                RecordTypeRenewal,
			AmountMicros:        amountMicros,
			Currency:            currency,
			FXRateUSD:           fxRateUSD,
			DisplayCurrency:     currency,
			DisplayAmountMicros: amountMicros,
			Note:                note,
			CreatedAt:           nowStr,
			UpdatedAt:           nowStr,
		},
	}, nil
}
