package billing

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// renewalCycleBucketMonths maps billing_cycle_days to exact calendar-month buckets per Spec Section 5.3.
// Returns 0 when the cycle does not fall into a monthly bucket and should advance by exact days.
func renewalCycleBucketMonths(days int) int {
	switch {
	case days >= 27 && days <= 32:
		return 1
	case days >= 87 && days <= 95:
		return 3
	case days >= 175 && days <= 185:
		return 6
	case days >= 360 && days <= 370:
		return 12
	case days >= 720 && days <= 750:
		return 24
	case days >= 1080 && days <= 1150:
		return 36
	case days >= 1800 && days <= 1850:
		return 60
	default:
		return 0
	}
}

func daysInMonth(year int, month time.Month) int {
	// Day 0 of next month is the last day of month.
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// AdvanceBillingDate advances anchor by `step` billing cycles using the end-of-month clamping algorithm:
// For monthly buckets, always calculates from anchorDay so Dec 29 -> Jan 29 -> Feb 28 -> Mar 29 never drifts.
// Preserves the wall-clock time and location of anchor.
func AdvanceBillingDate(anchor time.Time, cycleDays int, step int) time.Time {
	if step == 0 || cycleDays <= 0 {
		return anchor
	}
	monthsPerCycle := renewalCycleBucketMonths(cycleDays)
	if monthsPerCycle > 0 {
		totalMonths := (anchor.Year()*12 + int(anchor.Month()) - 1) + monthsPerCycle*step
		targetYear := totalMonths / 12
		targetMonth := time.Month(totalMonths%12 + 1)
		maxDay := daysInMonth(targetYear, targetMonth)
		day := anchor.Day()
		if day > maxDay {
			day = maxDay
		}
		return time.Date(
			targetYear, targetMonth, day,
			anchor.Hour(), anchor.Minute(), anchor.Second(), anchor.Nanosecond(),
			anchor.Location(),
		)
	}
	// Non-monthly cycle: advance by exact calendar days preserving wall-clock time (DST safe).
	return anchor.AddDate(0, 0, cycleDays*step)
}

// RenewalPlanItem represents one server scheduled for renewal in the target month.
type RenewalPlanItem struct {
	ServerUUID          string   `json:"server_uuid"`
	ServerName          string   `json:"server_name"`
	Currency            string   `json:"currency"`
	UnitPriceMicros     int64    `json:"unit_price_micros"`
	RenewalCount        int      `json:"renewal_count"`
	TotalNativeMicros   int64    `json:"total_native_micros"`
	TotalDisplayMicros  int64    `json:"total_display_micros"`
	BillingCycleDays    int      `json:"billing_cycle_days"`
	ExpiredAt           string   `json:"expired_at"`
	RenewalDates        []string `json:"renewal_dates"`
	Overdue             bool     `json:"overdue"`
	Projected           bool     `json:"projected"`
	AutoRenewal         bool     `json:"auto_renewal"`
	Selected            bool     `json:"selected"`
	PricePerTBCNYMicros *int64   `json:"price_per_tb_cny_micros,omitempty"`
}

// RenewalPlanResponse is returned by GET /api/v1/billing/renewal-plan.
type RenewalPlanResponse struct {
	TargetMonth            string            `json:"target_month"` // YYYY-MM (Beijing natural month)
	DisplayCurrency        string            `json:"display_currency"`
	FX                     FXSnapshot        `json:"fx"`
	AvailableMonths        []string          `json:"available_months"`
	PayableTotalMicros     int64             `json:"payable_total_micros"`
	FullTotalMicros        int64             `json:"full_total_micros"`
	SavedTotalMicros       int64             `json:"saved_total_micros"`
	OriginalCurrencyTotals map[string]int64  `json:"original_currency_totals"`
	SelectedCount          int               `json:"selected_count"`
	TotalCount             int               `json:"total_count"`
	Items                  []RenewalPlanItem `json:"items"`
}

// RenewalSelectionUpdate sets server-persisted checkbox selection state for a target month.
type RenewalSelectionUpdate struct {
	TargetMonth string `json:"target_month"`
	Selections  []struct {
		ServerUUID string `json:"server_uuid"`
		Selected   bool   `json:"selected"`
	} `json:"selections"`
}

// GetRenewalPlan computes the renewal plan for targetMonth (defaults to next Beijing natural month).
func (s *Service) GetRenewalPlan(ctx context.Context, targetMonth string, displayCurrency string) (*RenewalPlanResponse, error) {
	nowUTC := s.now().UTC()
	nowCST := nowUTC.In(BeijingTZ)

	curMonthStart := time.Date(nowCST.Year(), nowCST.Month(), 1, 0, 0, 0, 0, BeijingTZ)
	available := make([]string, 0, 13)
	for i := 0; i <= 12; i++ {
		m := curMonthStart.AddDate(0, i, 0)
		available = append(available, m.Format("2006-01"))
	}

	target := strings.TrimSpace(targetMonth)
	if target == "" {
		// Spec 5.3: Default target month is the NEXT Beijing natural month.
		target = curMonthStart.AddDate(0, 1, 0).Format("2006-01")
	}
	parsedMonth, err := time.ParseInLocation("2006-01", target, BeijingTZ)
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "target_month must be YYYY-MM").WithField("target_month")
	}
	monthStart := time.Date(parsedMonth.Year(), parsedMonth.Month(), 1, 0, 0, 0, 0, BeijingTZ)
	monthEnd := monthStart.AddDate(0, 1, 0)
	maxAllowed := curMonthStart.AddDate(0, 12, 0)
	if monthStart.Before(curMonthStart) || monthStart.After(maxAllowed) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "target_month must be within the current month through the next 12 months").
			WithField("target_month").
			WithAllowedValues(available...)
	}

	displayCur := NormalizeCurrency(displayCurrency)
	if displayCurrency == "" {
		displayCur = "CNY"
	}
	fxSnap, err := s.GetLatestFX(ctx)
	if err != nil {
		return nil, err
	}

	selections, err := s.loadRenewalSelections(ctx, target)
	if err != nil {
		return nil, err
	}
	servers, err := s.loadBillingServers(ctx)
	if err != nil {
		return nil, err
	}

	items := make([]RenewalPlanItem, 0)
	var payableTotal, fullTotal int64
	origTotals := make(map[string]int64)
	var selectedCount int

	for _, srv := range servers {
		if srv.cycleDays <= 0 || !srv.expiredAtRaw.Valid || srv.expiredAtRaw.String == "" {
			continue
		}
		expUTC, parseErr := db.ParseUTC(srv.expiredAtRaw.String)
		if parseErr != nil {
			continue
		}
		anchorCST := expUTC.In(BeijingTZ)

		// Spec 5.3: servers already expired AND earlier than target month are automatically excluded.
		if anchorCST.Before(nowCST) && anchorCST.Before(monthStart) {
			continue
		}

		var dates []string
		var overdue, projected bool
		for step := 0; step < 64; step++ {
			occ := AdvanceBillingDate(anchorCST, srv.cycleDays, step)
			if !occ.Before(monthEnd) {
				break
			}
			if !occ.Before(monthStart) && occ.Before(monthEnd) {
				dates = append(dates, occ.Format("2006-01-02"))
				if step == 0 && occ.Before(nowCST) {
					overdue = true
				}
				if step > 0 {
					projected = true
				}
			}
		}
		if len(dates) == 0 {
			continue
		}

		renewalCount := len(dates)
		totalNative := srv.priceMicros * int64(renewalCount)
		totalDisplay, convErr := ConvertMicros(totalNative, srv.currency, displayCur, fxSnap.Rates)
		if convErr != nil {
			totalDisplay = totalNative
		}

		selected := true
		if val, ok := selections[srv.uuid]; ok {
			selected = val
		}

		pptb, _ := PricePerTBCNY(srv.priceMicros, srv.cycleDays, srv.trafficLimit, srv.currency, fxSnap.Rates)

		fullTotal += totalDisplay
		if selected {
			payableTotal += totalDisplay
			origTotals[srv.currency] += totalNative
			selectedCount++
		}

		items = append(items, RenewalPlanItem{
			ServerUUID:          srv.uuid,
			ServerName:          srv.name,
			Currency:            srv.currency,
			UnitPriceMicros:     srv.priceMicros,
			RenewalCount:        renewalCount,
			TotalNativeMicros:   totalNative,
			TotalDisplayMicros:  totalDisplay,
			BillingCycleDays:    srv.cycleDays,
			ExpiredAt:           db.FormatUTC(expUTC),
			RenewalDates:        dates,
			Overdue:             overdue,
			Projected:           projected,
			AutoRenewal:         srv.autoRenewal,
			Selected:            selected,
			PricePerTBCNYMicros: pptb,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].RenewalDates[0] != items[j].RenewalDates[0] {
			return items[i].RenewalDates[0] < items[j].RenewalDates[0]
		}
		return items[i].ServerName < items[j].ServerName
	})

	return &RenewalPlanResponse{
		TargetMonth:            target,
		DisplayCurrency:        displayCur,
		FX:                     *fxSnap,
		AvailableMonths:        available,
		PayableTotalMicros:     payableTotal,
		FullTotalMicros:        fullTotal,
		SavedTotalMicros:       fullTotal - payableTotal,
		OriginalCurrencyTotals: origTotals,
		SelectedCount:          selectedCount,
		TotalCount:             len(items),
		Items:                  items,
	}, nil
}

// UpdateRenewalSelections persists interactive renewal checkbox selections to renewal_plan_selections.
func (s *Service) UpdateRenewalSelections(ctx context.Context, req RenewalSelectionUpdate) error {
	target := strings.TrimSpace(req.TargetMonth)
	if _, err := time.ParseInLocation("2006-01", target, BeijingTZ); err != nil {
		return apierr.BadRequest(apierr.CodeValidationFailed, "target_month must be YYYY-MM").WithField("target_month")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	nowStr := db.FormatUTC(s.now().UTC())
	for _, sel := range req.Selections {
		u := strings.TrimSpace(sel.ServerUUID)
		if u == "" {
			continue
		}
		selInt := 0
		if sel.Selected {
			selInt = 1
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO renewal_plan_selections(target_month, server_uuid, selected, updated_at)
			VALUES(?, ?, ?, ?)
			ON CONFLICT(target_month, server_uuid) DO UPDATE SET
				selected = excluded.selected,
				updated_at = excluded.updated_at
		`, target, u, selInt, nowStr); err != nil {
			return fmt.Errorf("upsert renewal_plan_selections for %s: %w", u, err)
		}
	}
	return tx.Commit()
}

func (s *Service) loadRenewalSelections(ctx context.Context, targetMonth string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT server_uuid, selected
		FROM renewal_plan_selections
		WHERE target_month = ?
	`, targetMonth)
	if err != nil {
		return nil, fmt.Errorf("query renewal_plan_selections: %w", err)
	}
	defer rows.Close()

	res := make(map[string]bool)
	for rows.Next() {
		var u string
		var sel int
		if err := rows.Scan(&u, &sel); err != nil {
			return nil, err
		}
		res[u] = sel == 1
	}
	return res, rows.Err()
}
