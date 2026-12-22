package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// 5 Traffic Calculation Modes (Spec Section 4.3).
const (
	TrafficModeSum  = "sum"
	TrafficModeMax  = "max"
	TrafficModeMin  = "min"
	TrafficModeUp   = "up"
	TrafficModeDown = "down"

	glitchRecoveryWindow = 30 * time.Minute
	glitchCapBaseBytes   = int64(64 << 20) // 64 MiB
)

// ValidTrafficModes returns the 5 locked billing traffic calculation modes.
func ValidTrafficModes() []string {
	return []string{TrafficModeSum, TrafficModeMax, TrafficModeMin, TrafficModeUp, TrafficModeDown}
}

// IsValidTrafficMode reports whether m is one of the 5 supported modes.
func IsValidTrafficMode(m string) bool {
	switch m {
	case TrafficModeSum, TrafficModeMax, TrafficModeMin, TrafficModeUp, TrafficModeDown:
		return true
	default:
		return false
	}
}

// CalculateBilledTraffic computes billed traffic according to the 5 modes: sum/max/min/up/down.
func CalculateBilledTraffic(mode string, upBytes, downBytes int64) int64 {
	if upBytes < 0 {
		upBytes = 0
	}
	if downBytes < 0 {
		downBytes = 0
	}
	switch mode {
	case TrafficModeMax:
		if upBytes >= downBytes {
			return upBytes
		}
		return downBytes
	case TrafficModeMin:
		if upBytes <= downBytes {
			return upBytes
		}
		return downBytes
	case TrafficModeUp:
		return upBytes
	case TrafficModeDown:
		return downBytes
	default: // sum
		return upBytes + downBytes
	}
}

type trafficSampleState struct {
	initialized bool
	lastUp      uint64
	lastDown    uint64
	lastAt      time.Time

	// Single-direction dip tracking (30m recovery window)
	pendingDipUp        bool
	pendingDipUpBase    uint64
	pendingDipUpAt      time.Time
	pendingDipDown      bool
	pendingDipDownBase  uint64
	pendingDipDownAt    time.Time

	// Both-direction drop tracking (confirmed reboot if not recovered within 30m)
	pendingBothDrop     bool
	pendingBothDropAt   time.Time
	pendingBothUpBase   uint64
	pendingBothDownBase uint64
	pendingBothUpAcc    uint64
	pendingBothDownAcc  uint64
}

// ComputeSafeTrafficDelta implements Spec 4.3 glitch/reboot delta protection:
// - Both directions dropping simultaneously & not recovering within 30m => real reboot reset
// - Single-direction transient dip recovering within 30m => stitched seamlessly
// - Storage spike cap: delta capped at 4 * directDelta + 64 MiB when counter surges unexpectedly.
func ComputeSafeTrafficDelta(st *trafficSampleState, curUp, curDown uint64, ts time.Time) (deltaUp, deltaDown int64) {
	if !st.initialized {
		st.initialized = true
		st.lastUp = curUp
		st.lastDown = curDown
		st.lastAt = ts
		return 0, 0
	}

	// Check if a pending both-direction drop recovered or matured into a confirmed reboot.
	if st.pendingBothDrop {
		if curUp >= st.pendingBothUpBase && curDown >= st.pendingBothDownBase {
			// Recovered within window: stitch from original pre-drop base.
			du := int64(curUp - st.pendingBothUpBase)
			dd := int64(curDown - st.pendingBothDownBase)
			st.pendingBothDrop = false
			st.lastUp = curUp
			st.lastDown = curDown
			st.lastAt = ts
			return capTrafficDelta(du, du), capTrafficDelta(dd, dd)
		}
		if ts.Sub(st.pendingBothDropAt) >= glitchRecoveryWindow {
			// Confirmed real reboot! Commit accumulated post-reboot traffic + current delta.
			var stepUp, stepDown uint64
			if curUp >= st.lastUp {
				stepUp = curUp - st.lastUp
			} else {
				stepUp = curUp
			}
			if curDown >= st.lastDown {
				stepDown = curDown - st.lastDown
			} else {
				stepDown = curDown
			}
			totalUp := int64(st.pendingBothUpAcc + stepUp)
			totalDown := int64(st.pendingBothDownAcc + stepDown)
			st.pendingBothDrop = false
			st.lastUp = curUp
			st.lastDown = curDown
			st.lastAt = ts
			return capTrafficDelta(totalUp, int64(stepUp)), capTrafficDelta(totalDown, int64(stepDown))
		}
		// Still within 30m observation window: accumulate post-drop deltas without double-committing yet.
		if curUp >= st.lastUp {
			st.pendingBothUpAcc += curUp - st.lastUp
		}
		if curDown >= st.lastDown {
			st.pendingBothDownAcc += curDown - st.lastDown
		}
		st.lastUp = curUp
		st.lastDown = curDown
		st.lastAt = ts
		return 0, 0
	}

	upDropped := curUp < st.lastUp
	downDropped := curDown < st.lastDown

	if upDropped && downDropped {
		// Enter 30m observation window to distinguish real reboot from transient counter glitch.
		st.pendingBothDrop = true
		st.pendingBothDropAt = ts
		st.pendingBothUpBase = st.lastUp
		st.pendingBothDownBase = st.lastDown
		st.pendingBothUpAcc = curUp
		st.pendingBothDownAcc = curDown
		st.lastUp = curUp
		st.lastDown = curDown
		st.lastAt = ts
		return 0, 0
	}

	// Upload axis with single-direction dip stitching.
	deltaUp = processSingleAxis(curUp, &st.lastUp, &st.pendingDipUp, &st.pendingDipUpBase, &st.pendingDipUpAt, ts)
	// Download axis with single-direction dip stitching.
	deltaDown = processSingleAxis(curDown, &st.lastDown, &st.pendingDipDown, &st.pendingDipDownBase, &st.pendingDipDownAt, ts)

	st.lastAt = ts
	return deltaUp, deltaDown
}

func processSingleAxis(cur uint64, last *uint64, dipping *bool, dipBase *uint64, dipAt *time.Time, ts time.Time) int64 {
	if *dipping {
		if cur >= *dipBase && ts.Sub(*dipAt) <= glitchRecoveryWindow {
			// Recovered within 30m: stitch seamlessly from original pre-dip base!
			d := int64(cur - *dipBase)
			*dipping = false
			*last = cur
			return capTrafficDelta(d, d)
		}
		if ts.Sub(*dipAt) > glitchRecoveryWindow {
			// Did not recover within 30m: treat current value as new baseline.
			var d int64
			if cur >= *last {
				d = int64(cur - *last)
			}
			*dipping = false
			*last = cur
			return capTrafficDelta(d, d)
		}
		// Still dipped inside 30m window; do not emit phantom traffic.
		*last = cur
		return 0
	}

	if cur < *last {
		// Single-direction drop: enter dip state and hold previous high-water mark.
		*dipping = true
		*dipBase = *last
		*dipAt = ts
		*last = cur
		return 0
	}

	rawDelta := int64(cur - *last)
	*last = cur
	return capTrafficDelta(rawDelta, rawDelta)
}

// CapGlitchDelta caps a stored delta against 4 * directDelta + 64 MiB (Spec 4.3).
func CapGlitchDelta(storedDelta, directDelta int64) int64 {
	return capTrafficDelta(storedDelta, directDelta)
}

func capTrafficDelta(storedDelta, directDelta int64) int64 {
	if storedDelta < 0 {
		return 0
	}
	if directDelta < 0 {
		directDelta = 0
	}
	limit := directDelta*4 + glitchCapBaseBytes
	if storedDelta > limit {
		return limit
	}
	return storedDelta
}

// CurrentCycleWindow returns the Beijing cycle key (YYYY-MM-DD of cycle start), cycle start date,
// and whether the reset time is non-midnight.
func CurrentCycleWindow(nowUTC time.Time, resetDay int, resetTime string) (cycleKey string, startDate string, nonMidnight bool) {
	nowCST := nowUTC.In(BeijingTZ)
	if resetDay <= 0 {
		// No monthly reset: anchor to current Beijing calendar month 1st.
		start := time.Date(nowCST.Year(), nowCST.Month(), 1, 0, 0, 0, 0, BeijingTZ)
		return start.Format("2006-01-02"), start.Format("2006-01-02"), false
	}
	h, m, sec := parseResetHMS(resetTime)
	nonMidnight = h != 0 || m != 0 || sec != 0

	curMaxDay := daysInMonth(nowCST.Year(), nowCST.Month())
	clampedDay := resetDay
	if clampedDay > curMaxDay {
		clampedDay = curMaxDay
	}
	candidate := time.Date(nowCST.Year(), nowCST.Month(), clampedDay, h, m, sec, 0, BeijingTZ)
	if nowCST.Before(candidate) {
		prev := time.Date(nowCST.Year(), nowCST.Month(), 1, 0, 0, 0, 0, BeijingTZ).AddDate(0, -1, 0)
		prevMax := daysInMonth(prev.Year(), prev.Month())
		prevDay := resetDay
		if prevDay > prevMax {
			prevDay = prevMax
		}
		candidate = time.Date(prev.Year(), prev.Month(), prevDay, h, m, sec, 0, BeijingTZ)
	}
	k := candidate.Format("2006-01-02")
	return k, k, nonMidnight
}

func parseResetHMS(raw string) (int, int, int) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "00:00:00" || trimmed == "00:00" {
		return 0, 0, 0
	}
	if t, err := time.Parse("15:04:05", trimmed); err == nil {
		return t.Hour(), t.Minute(), t.Second()
	}
	if t, err := time.Parse("15:04", trimmed); err == nil {
		return t.Hour(), t.Minute(), 0
	}
	return 0, 0, 0
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// RecordTrafficDelta updates traffic_daily_ledgers and (when non-midnight reset) traffic_cycle_first_days.
func (s *Service) RecordTrafficDelta(ctx context.Context, serverUUID string, upDelta, downDelta int64, ts time.Time) error {
	if upDelta <= 0 && downDelta <= 0 {
		return nil
	}
	if upDelta < 0 {
		upDelta = 0
	}
	if downDelta < 0 {
		downDelta = 0
	}

	tsCST := ts.In(BeijingTZ)
	bizDate := tsCST.Format("2006-01-02")
	nowStr := db.FormatUTC(ts.UTC())

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO traffic_daily_ledgers(server_uuid, biz_date, upload_bytes, download_bytes, updated_at)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(server_uuid, biz_date) DO UPDATE SET
			upload_bytes = upload_bytes + excluded.upload_bytes,
			download_bytes = download_bytes + excluded.download_bytes,
			updated_at = excluded.updated_at
	`, serverUUID, bizDate, upDelta, downDelta, nowStr); err != nil {
		return fmt.Errorf("upsert traffic_daily_ledgers: %w", err)
	}

	// Non-midnight first-day partial tracking & sealing across midnight.
	resetDay, resetTime := s.getServerResetSchedule(ctx, serverUUID)
	cycleKey, startDate, nonMidnight := CurrentCycleWindow(ts.UTC(), resetDay, resetTime)
	if nonMidnight {
		if bizDate == startDate {
			_, _ = s.db.ExecContext(ctx, `
				INSERT INTO traffic_cycle_first_days(server_uuid, cycle_key, biz_date, upload_bytes, download_bytes, sealed, updated_at)
				VALUES(?, ?, ?, ?, ?, 0, ?)
				ON CONFLICT(server_uuid, cycle_key) DO UPDATE SET
					upload_bytes = CASE WHEN sealed = 0 THEN upload_bytes + excluded.upload_bytes ELSE upload_bytes END,
					download_bytes = CASE WHEN sealed = 0 THEN download_bytes + excluded.download_bytes ELSE download_bytes END,
					updated_at = excluded.updated_at
			`, serverUUID, cycleKey, bizDate, upDelta, downDelta, nowStr)
		} else {
			// Crossed midnight past first day => seal the first day row.
			_, _ = s.db.ExecContext(ctx, `
				UPDATE traffic_cycle_first_days
				SET sealed = 1, updated_at = ?
				WHERE server_uuid = ? AND cycle_key = ? AND sealed = 0
			`, nowStr, serverUUID, cycleKey)
		}
	}

	// Prune ledgers older than 35 days at most once per hour per server to avoid WAL churn.
	shouldPrune := false
	s.mu.Lock()
	if lastP, ok := s.lastPruneAt[serverUUID]; !ok || ts.Sub(lastP) >= time.Hour {
		s.lastPruneAt[serverUUID] = ts
		shouldPrune = true
	}
	s.mu.Unlock()
	if shouldPrune {
		cutoff := tsCST.AddDate(0, 0, -35).Format("2006-01-02")
		_, _ = s.db.ExecContext(ctx, `DELETE FROM traffic_daily_ledgers WHERE server_uuid = ? AND biz_date < ?`, serverUUID, cutoff)
	}
	return nil
}

// DailyTrafficPoint represents one Beijing day's raw & calibrated billed traffic.
type DailyTrafficPoint struct {
	BizDate         string `json:"biz_date"`
	UploadBytes     int64  `json:"upload_bytes"`
	DownloadBytes   int64  `json:"download_bytes"`
	RawBilledBytes  int64  `json:"raw_billed_bytes"`
	AdjustmentBytes int64  `json:"adjustment_bytes"`
	NetBilledBytes  int64  `json:"net_billed_bytes"`
}

// ServerTrafficSummary is returned by GET /api/v1/servers/{uuid}/traffic.
type ServerTrafficSummary struct {
	ServerUUID          string              `json:"server_uuid"`
	CycleKey            string              `json:"cycle_key"`
	TrafficLimitType    string              `json:"traffic_limit_type"`
	TrafficLimitBytes   int64               `json:"traffic_limit_bytes"`
	TrafficResetDay     int                 `json:"traffic_reset_day"`
	RawUploadBytes      int64               `json:"raw_upload_bytes"`
	RawDownloadBytes    int64               `json:"raw_download_bytes"`
	RawBilledBytes      int64               `json:"raw_billed_bytes"`
	CalibrationDelta    int64               `json:"calibration_delta_bytes"`
	EffectiveBytes      int64               `json:"effective_bytes"`
	UsagePercent        float64             `json:"usage_percent"`
	Daily               []DailyTrafficPoint `json:"daily"`
}

// CalibrateTrafficRequest records a non-destructive traffic calibration adjustment.
type CalibrateTrafficRequest struct {
	TargetBytes int64  `json:"target_bytes"`
	Note        string `json:"note,omitempty"`
	ResetToRaw  bool   `json:"reset_to_raw,omitempty"`
	DryRun      bool   `json:"dry_run,omitempty"`
}

// CalibrateTrafficResponse reports the recorded signed delta and new effective cycle traffic.
type CalibrateTrafficResponse struct {
	ServerUUID       string `json:"server_uuid"`
	CycleKey         string `json:"cycle_key"`
	DeltaBytes       int64  `json:"delta_bytes"`
	EffectiveBytes   int64  `json:"effective_bytes"`
	DryRun           bool   `json:"dry_run,omitempty"`
}

// GetServerTraffic computes exact cycle & daily traffic with non-midnight first-day tracking
// and non-destructive calibration (positive->today, negative->backward deduction keeping daily net >= 0).
func (s *Service) GetServerTraffic(ctx context.Context, serverUUID string) (*ServerTrafficSummary, error) {
	srv, err := s.GetServer(ctx, serverUUID)
	if err != nil {
		return nil, err
	}
	nowUTC := s.now().UTC()
	nowCST := nowUTC.In(BeijingTZ)
	today := nowCST.Format("2006-01-02")

	resetDay, resetTime := s.getServerResetSchedule(ctx, serverUUID)
	cycleKey, startDate, nonMidnight := CurrentCycleWindow(nowUTC, resetDay, resetTime)

	// Load daily ledgers in current cycle [startDate, today].
	rows, err := s.db.QueryContext(ctx, `
		SELECT biz_date, upload_bytes, download_bytes
		FROM traffic_daily_ledgers
		WHERE server_uuid = ? AND biz_date >= ? AND biz_date <= ?
		ORDER BY biz_date ASC
	`, serverUUID, startDate, today)
	if err != nil {
		return nil, fmt.Errorf("query traffic_daily_ledgers: %w", err)
	}
	defer rows.Close()

	dayMap := make(map[string]*DailyTrafficPoint)
	for rows.Next() {
		var d string
		var up, down int64
		if err := rows.Scan(&d, &up, &down); err != nil {
			return nil, err
		}
		dayMap[d] = &DailyTrafficPoint{
			BizDate:       d,
			UploadBytes:   up,
			DownloadBytes: down,
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// If non-midnight reset, replace startDate raw traffic with traffic_cycle_first_days exact partial totals.
	if nonMidnight {
		var fUp, fDown int64
		err := s.db.QueryRowContext(ctx, `
			SELECT upload_bytes, download_bytes
			FROM traffic_cycle_first_days
			WHERE server_uuid = ? AND cycle_key = ?
		`, serverUUID, cycleKey).Scan(&fUp, &fDown)
		if err == nil {
			dayMap[startDate] = &DailyTrafficPoint{
				BizDate:       startDate,
				UploadBytes:   fUp,
				DownloadBytes: fDown,
			}
		}
	}

	// Ensure today is always present and include any unflushed in-memory deltas.
	if _, ok := dayMap[today]; !ok {
		dayMap[today] = &DailyTrafficPoint{BizDate: today}
	}
	s.mu.RLock()
	if nt, ok := s.telemetry[serverUUID]; ok {
		if nt.pendingUp > 0 {
			dayMap[today].UploadBytes += nt.pendingUp
		}
		if nt.pendingDown > 0 {
			dayMap[today].DownloadBytes += nt.pendingDown
		}
	}
	s.mu.RUnlock()

	// Sort dates ascending from cycle start to today.
	dates := make([]string, 0, len(dayMap))
	for d := range dayMap {
		dates = append(dates, d)
	}
	sort.Strings(dates)

	daily := make([]DailyTrafficPoint, 0, len(dates))
	var rawUp, rawDown, rawBilled int64
	for _, d := range dates {
		pt := *dayMap[d]
		pt.RawBilledBytes = CalculateBilledTraffic(srv.TrafficLimitType, pt.UploadBytes, pt.DownloadBytes)
		pt.NetBilledBytes = pt.RawBilledBytes
		rawUp += pt.UploadBytes
		rawDown += pt.DownloadBytes
		rawBilled += pt.RawBilledBytes
		daily = append(daily, pt)
	}

	// Load all calibration adjustments for this cycle in creation order.
	adjRows, err := s.db.QueryContext(ctx, `
		SELECT biz_date, delta_bytes
		FROM traffic_calibration_adjustments
		WHERE server_uuid = ? AND cycle_key = ?
		ORDER BY id ASC
	`, serverUUID, cycleKey)
	if err != nil {
		return nil, fmt.Errorf("query traffic_calibration_adjustments: %w", err)
	}
	defer adjRows.Close()

	var totalAdj int64
	for adjRows.Next() {
		var adjDate string
		var delta int64
		if err := adjRows.Scan(&adjDate, &delta); err != nil {
			return nil, err
		}
		totalAdj += delta
		applyCalibrationToDaily(daily, adjDate, delta)
	}
	if err := adjRows.Err(); err != nil {
		return nil, err
	}

	var effective int64
	for _, pt := range daily {
		effective += pt.NetBilledBytes
	}

	usagePct := 0.0
	if srv.TrafficLimitBytes > 0 {
		usagePct = float64(effective) * 100.0 / float64(srv.TrafficLimitBytes)
	}

	return &ServerTrafficSummary{
		ServerUUID:        serverUUID,
		CycleKey:          cycleKey,
		TrafficLimitType:  srv.TrafficLimitType,
		TrafficLimitBytes: srv.TrafficLimitBytes,
		TrafficResetDay:   srv.TrafficResetDay,
		RawUploadBytes:    rawUp,
		RawDownloadBytes:  rawDown,
		RawBilledBytes:    rawBilled,
		CalibrationDelta:  totalAdj,
		EffectiveBytes:    effective,
		UsagePercent:      usagePct,
		Daily:             daily,
	}, nil
}

// applyCalibrationToDaily applies a signed calibration adjustment non-destructively (Spec 4.3):
// - delta > 0: attributed fully to today (or latest day <= adjDate)
// - delta < 0: deducted backwards from today toward cycle start day, keeping every daily net >= 0.
func applyCalibrationToDaily(daily []DailyTrafficPoint, adjDate string, delta int64) {
	if len(daily) == 0 || delta == 0 {
		return
	}
	targetIdx := len(daily) - 1
	for i := len(daily) - 1; i >= 0; i-- {
		if daily[i].BizDate <= adjDate {
			targetIdx = i
			break
		}
	}
	if delta > 0 {
		daily[targetIdx].AdjustmentBytes += delta
		daily[targetIdx].NetBilledBytes += delta
		return
	}
	// Negative delta: walk backward from targetIdx to 0 keeping NetBilledBytes >= 0.
	remaining := -delta
	for i := targetIdx; i >= 0 && remaining > 0; i-- {
		if daily[i].NetBilledBytes <= 0 {
			continue
		}
		deduct := remaining
		if deduct > daily[i].NetBilledBytes {
			deduct = daily[i].NetBilledBytes
		}
		daily[i].AdjustmentBytes -= deduct
		daily[i].NetBilledBytes -= deduct
		remaining -= deduct
	}
}

// CalibrateTraffic writes a non-destructive signed adjustment row: delta = targetBytes - currentEffectiveBytes.
// When ResetToRaw is true, removes current-cycle calibration adjustments to restore raw metered traffic.
// Never mutates raw metrics or traffic_daily_ledgers.
func (s *Service) CalibrateTraffic(ctx context.Context, serverUUID string, req CalibrateTrafficRequest) (*CalibrateTrafficResponse, error) {
	if req.ResetToRaw {
		return s.ResetTrafficCalibration(ctx, serverUUID, req.DryRun)
	}
	if req.TargetBytes < 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "target_bytes must be >= 0").WithField("target_bytes")
	}
	cur, err := s.GetServerTraffic(ctx, serverUUID)
	if err != nil {
		return nil, err
	}
	delta := req.TargetBytes - cur.EffectiveBytes
	if req.DryRun {
		return &CalibrateTrafficResponse{
			ServerUUID:     serverUUID,
			CycleKey:       cur.CycleKey,
			DeltaBytes:     delta,
			EffectiveBytes: req.TargetBytes,
			DryRun:         true,
		}, nil
	}
	nowUTC := s.now().UTC()
	today := nowUTC.In(BeijingTZ).Format("2006-01-02")
	if delta != 0 {
		if _, err := s.db.ExecContext(ctx, `
			INSERT INTO traffic_calibration_adjustments(server_uuid, cycle_key, biz_date, delta_bytes, note, created_at)
			VALUES(?, ?, ?, ?, ?, ?)
		`, serverUUID, cur.CycleKey, today, delta, strings.TrimSpace(req.Note), db.FormatUTC(nowUTC)); err != nil {
			return nil, fmt.Errorf("insert traffic_calibration_adjustments: %w", err)
		}
	}
	updated, err := s.GetServerTraffic(ctx, serverUUID)
	if err != nil {
		return nil, err
	}
	return &CalibrateTrafficResponse{
		ServerUUID:     serverUUID,
		CycleKey:       updated.CycleKey,
		DeltaBytes:     delta,
		EffectiveBytes: updated.EffectiveBytes,
	}, nil
}

// ResetTrafficCalibration removes all calibration adjustments for the current billing cycle,
// restoring raw metered traffic without altering traffic_daily_ledgers.
func (s *Service) ResetTrafficCalibration(ctx context.Context, serverUUID string, dryRun bool) (*CalibrateTrafficResponse, error) {
	cur, err := s.GetServerTraffic(ctx, serverUUID)
	if err != nil {
		return nil, err
	}
	if dryRun {
		return &CalibrateTrafficResponse{
			ServerUUID:     serverUUID,
			CycleKey:       cur.CycleKey,
			DeltaBytes:     cur.RawBilledBytes - cur.EffectiveBytes,
			EffectiveBytes: cur.RawBilledBytes,
			DryRun:         true,
		}, nil
	}
	if _, err := s.db.ExecContext(ctx, `
		DELETE FROM traffic_calibration_adjustments
		WHERE server_uuid = ? AND cycle_key = ?
	`, serverUUID, cur.CycleKey); err != nil {
		return nil, fmt.Errorf("reset traffic_calibration_adjustments: %w", err)
	}
	updated, err := s.GetServerTraffic(ctx, serverUUID)
	if err != nil {
		return nil, err
	}
	return &CalibrateTrafficResponse{
		ServerUUID:     serverUUID,
		CycleKey:       updated.CycleKey,
		DeltaBytes:     updated.EffectiveBytes - cur.EffectiveBytes,
		EffectiveBytes: updated.EffectiveBytes,
	}, nil
}

func (s *Service) getServerResetSchedule(ctx context.Context, serverUUID string) (int, string) {
	day, tm, _ := s.getServerResetScheduleFull(ctx, serverUUID)
	return day, tm
}

func (s *Service) getServerResetScheduleFull(ctx context.Context, serverUUID string) (int, string, string) {
	var resetDay int
	if err := s.db.QueryRowContext(ctx, `SELECT traffic_reset_day FROM servers WHERE uuid = ?`, serverUUID).Scan(&resetDay); err != nil {
		resetDay = DefaultResetDay
	}
	var cfgJSON string
	resetTime := "00:00"
	resetTZ := "Asia/Shanghai"
	if err := s.db.QueryRowContext(ctx, `SELECT config_json FROM server_deployment_profiles WHERE server_uuid = ?`, serverUUID).Scan(&cfgJSON); err == nil && cfgJSON != "" {
		var cfg DeploymentConfig
		if json.Unmarshal([]byte(cfgJSON), &cfg) == nil {
			if strings.TrimSpace(cfg.TrafficResetTime) != "" {
				resetTime = strings.TrimSpace(cfg.TrafficResetTime)
			}
			if strings.TrimSpace(cfg.TrafficResetTZ) != "" {
				resetTZ = strings.TrimSpace(cfg.TrafficResetTZ)
			}
		}
	}
	return resetDay, resetTime, resetTZ
}

// GetAggregateDailyBilledTraffic returns aggregated calibrated billed traffic across all servers for the last N days.
func (s *Service) GetAggregateDailyBilledTraffic(ctx context.Context, days int) ([]DailyTrafficPoint, error) {
	if days <= 0 {
		days = 30
	}
	nowCST := s.now().In(BeijingTZ)
	today := time.Date(nowCST.Year(), nowCST.Month(), nowCST.Day(), 0, 0, 0, 0, BeijingTZ)
	start := today.AddDate(0, 0, -(days - 1))

	agg := make(map[string]*DailyTrafficPoint, days)
	dates := make([]string, 0, days)
	for i := 0; i < days; i++ {
		d := start.AddDate(0, 0, i).Format("2006-01-02")
		dates = append(dates, d)
		agg[d] = &DailyTrafficPoint{BizDate: d}
	}

	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	startStr := dates[0]
	todayStr := dates[len(dates)-1]

	for _, srv := range servers {
		// Load raw daily ledgers for the 30-day window.
		rows, err := s.db.QueryContext(ctx, `
			SELECT biz_date, upload_bytes, download_bytes
			FROM traffic_daily_ledgers
			WHERE server_uuid = ? AND biz_date >= ? AND biz_date <= ?
			ORDER BY biz_date ASC
		`, srv.UUID, startStr, todayStr)
		if err != nil {
			return nil, err
		}
		perServer := make([]DailyTrafficPoint, 0, days)
		dayIdx := make(map[string]int, days)
		for _, d := range dates {
			dayIdx[d] = len(perServer)
			perServer = append(perServer, DailyTrafficPoint{BizDate: d})
		}
		for rows.Next() {
			var d string
			var up, down int64
			if err := rows.Scan(&d, &up, &down); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if idx, ok := dayIdx[d]; ok {
				billed := CalculateBilledTraffic(srv.TrafficLimitType, up, down)
				perServer[idx].UploadBytes = up
				perServer[idx].DownloadBytes = down
				perServer[idx].RawBilledBytes = billed
				perServer[idx].NetBilledBytes = billed
			}
		}
		_ = rows.Close()

		// Apply calibration adjustments overlapping this window.
		adjRows, err := s.db.QueryContext(ctx, `
			SELECT biz_date, delta_bytes
			FROM traffic_calibration_adjustments
			WHERE server_uuid = ? AND biz_date >= ? AND biz_date <= ?
			ORDER BY id ASC
		`, srv.UUID, startStr, todayStr)
		if err == nil {
			for adjRows.Next() {
				var ad string
				var delta int64
				if adjRows.Scan(&ad, &delta) == nil {
					applyCalibrationToDaily(perServer, ad, delta)
				}
			}
			_ = adjRows.Close()
		}

		for _, pt := range perServer {
			target := agg[pt.BizDate]
			target.UploadBytes += pt.UploadBytes
			target.DownloadBytes += pt.DownloadBytes
			target.RawBilledBytes += pt.RawBilledBytes
			target.AdjustmentBytes += pt.AdjustmentBytes
			target.NetBilledBytes += pt.NetBilledBytes
		}
	}

	out := make([]DailyTrafficPoint, 0, days)
	for _, d := range dates {
		out = append(out, *agg[d])
	}
	return out, nil
}

// --- HTTP Handlers for Traffic ---

func (s *Service) handleGetServerTraffic(w http.ResponseWriter, r *http.Request) {
	sum, err := s.GetServerTraffic(r.Context(), r.PathValue("uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, sum)
}

func (s *Service) handleCalibrateTraffic(w http.ResponseWriter, r *http.Request) {
	raw, idemKey, reqHash, handled := s.readBodyAndCheckIdempotency(w, r, "servers.traffic.calibrate")
	if handled {
		return
	}
	var req CalibrateTrafficRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	if strings.EqualFold(r.URL.Query().Get("dry_run"), "true") {
		req.DryRun = true
	}
	uuid := r.PathValue("uuid")
	res, err := s.CalibrateTraffic(r.Context(), uuid, req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if req.DryRun {
		apierr.WriteJSON(w, http.StatusOK, res)
		return
	}
	s.recordAudit(r, "servers.traffic.calibrate", "server", uuid, audit.StatusOK, map[string]any{
		"delta_bytes":     res.DeltaBytes,
		"effective_bytes": res.EffectiveBytes,
	})
	s.writeIdempotentJSON(r.Context(), w, "servers.traffic.calibrate", idemKey, reqHash, http.StatusOK, res)
}

func (s *Service) handleResetTrafficCalibration(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	dryRun := strings.EqualFold(r.URL.Query().Get("dry_run"), "true")
	res, err := s.ResetTrafficCalibration(r.Context(), uuid, dryRun)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if !dryRun {
		s.recordAudit(r, "servers.traffic.calibrate.reset", "server", uuid, audit.StatusOK, map[string]any{
			"delta_bytes":     res.DeltaBytes,
			"effective_bytes": res.EffectiveBytes,
		})
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

// Verify sql.ErrNoRows import is used.
var _ = errors.Is
