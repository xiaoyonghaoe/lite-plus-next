package ops

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// ============================================================================
// 1. Alert Rules CRUD, Events & 5-Tier Silence (never blocks recovery)
// ============================================================================

type AlertRule struct {
	ID           string         `json:"id"`
	Kind         string         `json:"kind"` // offline | load | latency | return_route | traffic
	Name         string         `json:"name"`
	Enabled      bool           `json:"enabled"`
	Config       map[string]any `json:"config"`
	SilenceMode  string         `json:"silence_mode"`
	SilenceUntil *string        `json:"silence_until,omitempty"`
	CreatedAt    string         `json:"created_at"`
	UpdatedAt    string         `json:"updated_at"`
}

type UpsertAlertRuleRequest struct {
	Kind        string         `json:"kind"`
	Name        string         `json:"name"`
	Enabled     bool           `json:"enabled"`
	Config      map[string]any `json:"config"`
	SilenceMode string         `json:"silence_mode,omitempty"`
}

type AlertEvent struct {
	ID        int64   `json:"id"`
	Kind      string  `json:"kind"`
	NodeUUID  *string `json:"node_uuid,omitempty"`
	Severity  string  `json:"severity"`
	Title     string  `json:"title"`
	Body      string  `json:"body"`
	CreatedAt string  `json:"created_at"`
}

func validAlertRuleKind(k string) bool {
	switch k {
	case "offline", "load", "latency", "return_route", "traffic":
		return true
	default:
		return false
	}
}

func (s *Service) CreateAlertRule(ctx context.Context, req UpsertAlertRuleRequest) (*AlertRule, error) {
	if !validAlertRuleKind(req.Kind) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid alert rule kind").
			WithField("kind").
			WithAllowedValues("offline", "load", "latency", "return_route", "traffic")
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "alert rule name is required").WithField("name")
	}
	silenceMode := strings.TrimSpace(req.SilenceMode)
	if silenceMode == "" {
		silenceMode = notify.SilenceOff
	}
	if !notify.IsValidSilenceMode(silenceMode) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid silence_mode").
			WithField("silence_mode").
			WithAllowedValues(notify.ValidSilenceModes()...)
	}
	cfg := req.Config
	if cfg == nil {
		cfg = map[string]any{}
	}
	cfgBytes, _ := json.Marshal(cfg)
	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	nowStr := db.FormatUTC(now)
	var silUntilSQL sql.NullString
	var silUntilPtr *string
	if until := alertSilenceUntil(silenceMode, now); until != nil {
		u := db.FormatUTC(*until)
		silUntilSQL = sql.NullString{String: u, Valid: true}
		silUntilPtr = &u
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_rules(id, kind, name, enabled, config_json, silence_mode, silence_until, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, req.Kind, name, boolToInt(req.Enabled), string(cfgBytes), silenceMode, silUntilSQL, nowStr, nowStr); err != nil {
		return nil, fmt.Errorf("insert alert_rule: %w", err)
	}
	return &AlertRule{
		ID:           id,
		Kind:         req.Kind,
		Name:         name,
		Enabled:      req.Enabled,
		Config:       cfg,
		SilenceMode:  silenceMode,
		SilenceUntil: silUntilPtr,
		CreatedAt:    nowStr,
		UpdatedAt:    nowStr,
	}, nil
}

// UpdateAlertRule updates a rule and resets in-memory alert fingerprint & silence when core fields change (Spec 4.4).
func (s *Service) UpdateAlertRule(ctx context.Context, id string, req UpsertAlertRuleRequest) (*AlertRule, error) {
	var createdAt string
	if err := s.db.QueryRowContext(ctx, `SELECT created_at FROM alert_rules WHERE id = ?`, id).Scan(&createdAt); errors.Is(err, sql.ErrNoRows) {
		return nil, apierr.NotFound(apierr.CodeNotFound, "alert rule not found")
	} else if err != nil {
		return nil, err
	}
	if !validAlertRuleKind(req.Kind) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid alert rule kind").WithField("kind")
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "name is required").WithField("name")
	}
	cfg := req.Config
	if cfg == nil {
		cfg = map[string]any{}
	}
	cfgBytes, _ := json.Marshal(cfg)
	nowStr := db.FormatUTC(s.now().UTC())

	// Modifying core rule fields resets silence_mode to off and clears cached fingerprint state.
	if _, err := s.db.ExecContext(ctx, `
		UPDATE alert_rules
		SET kind = ?, name = ?, enabled = ?, config_json = ?, silence_mode = 'off', silence_until = NULL, updated_at = ?
		WHERE id = ?
	`, req.Kind, name, boolToInt(req.Enabled), string(cfgBytes), nowStr, id); err != nil {
		return nil, err
	}

	s.mu.Lock()
	for k := range s.loadAlerts {
		if strings.HasSuffix(k, ":"+id) {
			delete(s.loadAlerts, k)
		}
	}
	s.mu.Unlock()

	return &AlertRule{
		ID:          id,
		Kind:        req.Kind,
		Name:        name,
		Enabled:     req.Enabled,
		Config:      cfg,
		SilenceMode: notify.SilenceOff,
		CreatedAt:   createdAt,
		UpdatedAt:   nowStr,
	}, nil
}

func (s *Service) SetAlertRuleSilence(ctx context.Context, id, silenceMode string) error {
	if !notify.IsValidSilenceMode(silenceMode) {
		return apierr.BadRequest(apierr.CodeValidationFailed, "invalid silence_mode").
			WithField("silence_mode").
			WithAllowedValues(notify.ValidSilenceModes()...)
	}
	now := s.now().UTC()
	var silSQL sql.NullString
	if until := alertSilenceUntil(silenceMode, now); until != nil {
		silSQL = sql.NullString{String: db.FormatUTC(*until), Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE alert_rules SET silence_mode = ?, silence_until = ?, updated_at = ? WHERE id = ?
	`, silenceMode, silSQL, db.FormatUTC(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "alert rule not found")
	}
	return nil
}

func (s *Service) DeleteAlertRule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alert_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "alert rule not found")
	}
	return nil
}

func (s *Service) ListAlertRules(ctx context.Context, kind string) ([]AlertRule, error) {
	q := `SELECT id, kind, name, enabled, config_json, silence_mode, silence_until, created_at, updated_at FROM alert_rules`
	var args []any
	if kind != "" {
		q += " WHERE kind = ?"
		args = append(args, kind)
	}
	q += " ORDER BY created_at ASC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AlertRule, 0)
	for rows.Next() {
		var r AlertRule
		var enabled int
		var cfgStr string
		var silUntil sql.NullString
		if err := rows.Scan(&r.ID, &r.Kind, &r.Name, &enabled, &cfgStr, &r.SilenceMode, &silUntil, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled == 1
		r.Config = map[string]any{}
		_ = json.Unmarshal([]byte(cfgStr), &r.Config)
		if silUntil.Valid && silUntil.String != "" {
			v := silUntil.String
			r.SilenceUntil = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Service) ListAlertEvents(ctx context.Context, kind string, limit int) ([]AlertEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `SELECT id, kind, node_uuid, severity, title, body, created_at FROM alert_events`
	var args []any
	if kind != "" {
		q += " WHERE kind = ?"
		args = append(args, kind)
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AlertEvent, 0)
	for rows.Next() {
		var e AlertEvent
		var nu sql.NullString
		if err := rows.Scan(&e.ID, &e.Kind, &nu, &e.Severity, &e.Title, &e.Body, &e.CreatedAt); err != nil {
			return nil, err
		}
		if nu.Valid && nu.String != "" {
			v := nu.String
			e.NodeUUID = &v
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func isRuleSilenced(rule AlertRule, isRecovery bool, now time.Time) bool {
	// Hard rule: recovery is NEVER silenced!
	if isRecovery {
		return false
	}
	switch rule.SilenceMode {
	case "", notify.SilenceOff:
		return false
	case notify.SilenceForever:
		return true
	case notify.Silence24h, notify.Silence3d, notify.Silence7d:
		if rule.SilenceUntil == nil || *rule.SilenceUntil == "" {
			return false
		}
		u, err := db.ParseUTC(*rule.SilenceUntil)
		if err != nil {
			return false
		}
		return u.After(now.UTC())
	default:
		return false
	}
}

func alertSilenceUntil(mode string, now time.Time) *time.Time {
	switch mode {
	case notify.Silence24h:
		t := now.Add(24 * time.Hour)
		return &t
	case notify.Silence3d:
		t := now.Add(72 * time.Hour)
		return &t
	case notify.Silence7d:
		t := now.Add(7 * 24 * time.Hour)
		return &t
	default:
		return nil
	}
}

// ============================================================================
// 2. Offline / Online Grace State Machine (grace_period=180s)
// ============================================================================

const DefaultOfflineGrace = 180 * time.Second

type offlineNodeState struct {
	seenInitialOnline bool
	disconnectedAt    time.Time
	confirmedOffline  bool
	offlineSince      time.Time
}

// HandleOfflineOnlineTransition handles connect/disconnect events:
// - Suppresses initial online alert
// - Reconnect within grace_period (180s) cancels pending offline without sending online alert
// - Suppresses offline during panel shutdown
// - Emits 🔴 offline after grace_period (evaluated via CheckOfflineGrace) and 🟢 recovery with exact offline duration.
func (s *Service) HandleOfflineOnlineTransition(ctx context.Context, nodeUUID string, online bool, ts time.Time) {
	s.mu.Lock()
	if s.panelShutdown && !online {
		s.mu.Unlock()
		return
	}
	st, ok := s.offlineAlerts[nodeUUID]
	if !ok {
		st = &offlineNodeState{}
		s.offlineAlerts[nodeUUID] = st
	}

	if online {
		if !st.seenInitialOnline {
			// Suppress first-ever connect online alert.
			st.seenInitialOnline = true
			st.disconnectedAt = time.Time{}
			st.confirmedOffline = false
			s.mu.Unlock()
			return
		}
		if st.confirmedOffline {
			dur := ts.Sub(st.offlineSince).Round(time.Second)
			st.confirmedOffline = false
			st.disconnectedAt = time.Time{}
			s.mu.Unlock()

			srvName := s.lookupServerName(ctx, nodeUUID)
			if s.notifier != nil {
				_ = s.notifier.Send(ctx, notify.Event{
					Type:       notify.EventNodeOnlineOffline,
					Severity:   notify.SeverityRecovery,
					IsRecovery: true,
					NodeUUID:   nodeUUID,
					NodeName:   srvName,
					Title:      "服务器恢复上线",
					Body:       fmt.Sprintf("节点已恢复连接，离线时长: %s", dur.String()),
					OccurredAt: ts,
				})
			}
			return
		}
		// Reconnected inside grace window: cancel pending offline silently.
		st.disconnectedAt = time.Time{}
		s.mu.Unlock()
		return
	}

	// Transition to disconnected.
	if st.disconnectedAt.IsZero() && !st.confirmedOffline {
		st.disconnectedAt = ts
	}
	s.mu.Unlock()
}

// SeedOfflineStates restores offline/online tracking from SQLite on panel startup so:
// - Nodes already offline before restart still emit a 🟢 recovery alert with accurate duration upon reconnect.
// - Nodes marked online in DB that fail to reconnect after panel restart transition to offline and emit 🔴 after grace.
func (s *Service) SeedOfflineStates(ctx context.Context) {
	rows, err := s.db.QueryContext(ctx, `SELECT uuid, online, last_seen_at FROM servers`)
	if err != nil {
		return
	}
	defer rows.Close()

	connected := make(map[string]struct{})
	if s.hub != nil {
		for _, id := range s.hub.OnlineNodes() {
			connected[id] = struct{}{}
		}
	}

	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for rows.Next() {
		var uuid string
		var online int
		var lastSeen sql.NullString
		if err := rows.Scan(&uuid, &online, &lastSeen); err != nil || uuid == "" {
			continue
		}
		if _, exists := s.offlineAlerts[uuid]; exists {
			continue
		}
		if _, isConn := connected[uuid]; isConn {
			s.offlineAlerts[uuid] = &offlineNodeState{seenInitialOnline: true}
			continue
		}
		if online == 0 && lastSeen.Valid && strings.TrimSpace(lastSeen.String) != "" {
			since := now
			if parsed, perr := db.ParseUTC(lastSeen.String); perr == nil {
				since = parsed
			}
			s.offlineAlerts[uuid] = &offlineNodeState{
				seenInitialOnline: true,
				confirmedOffline:  true,
				offlineSince:      since,
			}
		} else if online == 1 {
			s.offlineAlerts[uuid] = &offlineNodeState{
				seenInitialOnline: true,
				disconnectedAt:    now,
			}
		}
	}
}

// CheckOfflineGrace checks disconnected nodes against gracePeriod (default 180s) and fires 🔴 offline alerts.
func (s *Service) CheckOfflineGrace(ctx context.Context, now time.Time, gracePeriod time.Duration) []string {
	if gracePeriod <= 0 {
		gracePeriod = DefaultOfflineGrace
	}
	var fired []string
	s.mu.Lock()
	if s.panelShutdown {
		s.mu.Unlock()
		return nil
	}
	for uuid, st := range s.offlineAlerts {
		if st.confirmedOffline || st.disconnectedAt.IsZero() {
			continue
		}
		if now.Sub(st.disconnectedAt) >= gracePeriod {
			st.confirmedOffline = true
			st.offlineSince = st.disconnectedAt
			fired = append(fired, uuid)
		}
	}
	s.mu.Unlock()

	nowStr := db.FormatUTC(now.UTC())
	for _, uuid := range fired {
		_, _ = s.db.ExecContext(ctx, `UPDATE servers SET online = 0, updated_at = ? WHERE uuid = ? AND online = 1`, nowStr, uuid)
		srvName := s.lookupServerName(ctx, uuid)
		if s.notifier != nil {
			_ = s.notifier.Send(ctx, notify.Event{
				Type:       notify.EventNodeOnlineOffline,
				Severity:   notify.SeverityCritical,
				NodeUUID:   uuid,
				NodeName:   srvName,
				Title:      "服务器离线告警",
				Body:       fmt.Sprintf("超过 %ds 宽限期未重连，已确认离线", int(gracePeriod.Seconds())),
				OccurredAt: now,
			})
		}
	}
	return fired
}

// ============================================================================
// 3. Load Alert Evaluator (ratio window)
// ============================================================================

type LoadSample struct {
	TS    time.Time
	Value float64
}

type loadAlertState struct {
	samples     []LoadSample
	alerting    bool
	lastAlertAt time.Time
}

// EvaluateLoadWindow checks whether samples in [now-interval, now] satisfy exceedCount >= max(1, ceil(n * ratio)).
func EvaluateLoadWindow(samples []LoadSample, now time.Time, interval time.Duration, threshold, ratio float64) (triggered bool, exceedCount, totalCount int) {
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	if ratio <= 0 || ratio > 1 {
		ratio = 0.8
	}
	cutoff := now.Add(-interval)
	for _, sm := range samples {
		if sm.TS.Before(cutoff) || sm.TS.After(now) {
			continue
		}
		totalCount++
		if sm.Value >= threshold {
			exceedCount++
		}
	}
	if totalCount == 0 {
		return false, 0, 0
	}
	required := int(math.Ceil(float64(totalCount) * ratio))
	if required < 1 {
		required = 1
	}
	return exceedCount >= required, exceedCount, totalCount
}

// EvaluateLoadAlertsForNode evaluates all enabled load alert_rules targeting nodeUUID.
func (s *Service) EvaluateLoadAlertsForNode(ctx context.Context, nodeUUID string, m wsproto.SystemMetricsPayload, now time.Time) {
	rules, err := s.ListAlertRules(ctx, "load")
	if err != nil {
		return
	}
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		nodes := extractStringSlice(rule.Config["node_uuids"])
		if len(nodes) > 0 && !containsString(nodes, nodeUUID) {
			continue
		}
		metricName, _ := rule.Config["metric"].(string)
		if metricName == "" {
			metricName = "cpu"
		}
		threshold := floatConfig(rule.Config, "threshold", 80)
		ratio := floatConfig(rule.Config, "ratio", 0.8)
		intervalSec := int(floatConfig(rule.Config, "interval_sec", 900))
		interval := time.Duration(intervalSec) * time.Second

		val := extractLoadMetricValue(metricName, m)
		key := nodeUUID + ":" + rule.ID

		s.mu.Lock()
		st, ok := s.loadAlerts[key]
		if !ok {
			st = &loadAlertState{}
			s.loadAlerts[key] = st
		}
		st.samples = append(st.samples, LoadSample{TS: now, Value: val})
		cutoff := now.Add(-interval)
		trimIdx := 0
		for trimIdx < len(st.samples) && st.samples[trimIdx].TS.Before(cutoff) {
			trimIdx++
		}
		if trimIdx > 0 {
			st.samples = append([]LoadSample(nil), st.samples[trimIdx:]...)
		}
		triggered, exceed, total := EvaluateLoadWindow(st.samples, now, interval, threshold, ratio)
		wasAlerting := st.alerting
		shouldFire := triggered && (!wasAlerting || now.Sub(st.lastAlertAt) >= interval)
		shouldRecover := !triggered && wasAlerting
		if shouldFire {
			st.alerting = true
			st.lastAlertAt = now
		} else if shouldRecover {
			st.alerting = false
		}
		s.mu.Unlock()

		if shouldFire && !isRuleSilenced(rule, false, now) {
			s.insertAlertEvent(ctx, "load", nodeUUID, notify.SeverityWarning,
				fmt.Sprintf("负载告警: %s (%s)", rule.Name, metricName),
				fmt.Sprintf("当前值 %.2f >= 阈值 %.2f (%d/%d 样本超标)", val, threshold, exceed, total), now)
		} else if shouldRecover {
			s.insertAlertEvent(ctx, "load", nodeUUID, notify.SeverityRecovery,
				fmt.Sprintf("负载恢复: %s (%s)", rule.Name, metricName),
				fmt.Sprintf("当前值 %.2f 已恢复至阈值 %.2f 以下", val, threshold), now)
		}
	}
}

func extractLoadMetricValue(metric string, m wsproto.SystemMetricsPayload) float64 {
	switch strings.ToLower(metric) {
	case "cpu":
		return m.CPUUsage
	case "gpu":
		if len(m.GPUs) == 0 {
			return 0
		}
		var sum float64
		for _, g := range m.GPUs {
			sum += g.UtilPercent
		}
		return sum / float64(len(m.GPUs))
	case "load":
		return m.Load1
	case "temp":
		var maxT float64
		for _, g := range m.GPUs {
			if g.TempC > maxT {
				maxT = g.TempC
			}
		}
		return maxT
	case "ram":
		if m.MemTotal == 0 {
			return 0
		}
		return float64(m.MemUsed) * 100.0 / float64(m.MemTotal)
	case "swap":
		if m.SwapTotal == 0 {
			return 0
		}
		return float64(m.SwapUsed) * 100.0 / float64(m.SwapTotal)
	case "disk":
		if m.DiskTotal == 0 {
			return 0
		}
		return float64(m.DiskUsed) * 100.0 / float64(m.DiskTotal)
	case "net_in":
		return float64(m.NetInRate*8) / 1_000_000.0 // Mbps
	case "net_out":
		return float64(m.NetOutRate*8) / 1_000_000.0 // Mbps
	default:
		return m.CPUUsage
	}
}

// ============================================================================
// 4. Stepped Traffic Alert (80% + 5% steps, 100% full, auto-reset on new cycle)
// ============================================================================

type steppedTrafficState struct {
	cycleKey     string
	lastTierPct  int
}

// ComputeSteppedTrafficTier calculates the reached alert tier (0, 80, 85, 90, 95, 100).
func ComputeSteppedTrafficTier(usagePct float64, startPct, stepPct int) int {
	if startPct <= 0 {
		startPct = 80
	}
	if stepPct <= 0 {
		stepPct = 5
	}
	if usagePct < float64(startPct) {
		return 0
	}
	if usagePct >= 100 {
		return 100
	}
	steps := int(math.Floor((usagePct - float64(startPct)) / float64(stepPct)))
	tier := startPct + steps*stepPct
	if tier > 100 {
		tier = 100
	}
	return tier
}

// EvaluateSteppedTrafficAlert evaluates stepped traffic usage for nodeUUID and emits an alert event on tier crossings.
func (s *Service) EvaluateSteppedTrafficAlert(ctx context.Context, nodeUUID string, now time.Time) int {
	sum, err := s.GetServerTraffic(ctx, nodeUUID)
	if err != nil || sum.TrafficLimitBytes <= 0 {
		return 0
	}
	tier := ComputeSteppedTrafficTier(sum.UsagePercent, 80, 5)

	s.mu.Lock()
	st, ok := s.trafficAlerts[nodeUUID]
	if !ok {
		st = &steppedTrafficState{cycleKey: sum.CycleKey}
		s.trafficAlerts[nodeUUID] = st
	}
	// Reset cached tier when cycle changes or calibration drops usage below previous tier.
	if st.cycleKey != sum.CycleKey || tier < st.lastTierPct {
		st.cycleKey = sum.CycleKey
		st.lastTierPct = 0
	}
	firedTier := 0
	if tier > st.lastTierPct && tier >= 80 {
		st.lastTierPct = tier
		firedTier = tier
	}
	s.mu.Unlock()

	if firedTier > 0 {
		sev := notify.SeverityWarning
		title := fmt.Sprintf("阶梯流量提醒: 已达 %d%%", firedTier)
		if firedTier >= 100 {
			sev = notify.SeverityCritical
			title = "流量满额告警: 已达 100%"
		}
		s.insertAlertEvent(ctx, "traffic", nodeUUID, sev, title,
			fmt.Sprintf("当前周期 (%s) 已用 %.2f%% (%d / %d bytes)", sum.CycleKey, sum.UsagePercent, sum.EffectiveBytes, sum.TrafficLimitBytes), now)
	}
	return firedTier
}

// BuildTrafficReport generates a consolidated daily/weekly/monthly/today traffic summary report (Spec 4.4).
func (s *Service) BuildTrafficReport(ctx context.Context, period string, nowUTC time.Time) (string, error) {
	nowCST := nowUTC.In(BeijingTZ)
	today := time.Date(nowCST.Year(), nowCST.Month(), nowCST.Day(), 0, 0, 0, 0, BeijingTZ)

	var fromDate, toDate, label string
	switch period {
	case "daily":
		y := today.AddDate(0, 0, -1)
		fromDate, toDate, label = y.Format("2006-01-02"), y.Format("2006-01-02"), "昨日流量日报"
	case "weekly":
		// Previous week Mon..Sun
		wd := int(today.Weekday())
		if wd == 0 {
			wd = 7
		}
		thisMon := today.AddDate(0, 0, -(wd - 1))
		prevMon := thisMon.AddDate(0, 0, -7)
		prevSun := thisMon.AddDate(0, 0, -1)
		fromDate, toDate, label = prevMon.Format("2006-01-02"), prevSun.Format("2006-01-02"), "上周流量周报"
	case "monthly":
		firstThis := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, BeijingTZ)
		firstPrev := firstThis.AddDate(0, -1, 0)
		lastPrev := firstThis.AddDate(0, 0, -1)
		fromDate, toDate, label = firstPrev.Format("2006-01-02"), lastPrev.Format("2006-01-02"), "上月流量月报"
	default: // today live
		fromDate, toDate, label = today.Format("2006-01-02"), today.Format("2006-01-02"), "今日实时流量报表"
	}

	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		return "", err
	}
	var lines []string
	lines = append(lines, fmt.Sprintf("📊 %s (%s ~ %s)", label, fromDate, toDate))
	var grandTotal int64
	for _, srv := range servers {
		var up, down int64
		_ = s.db.QueryRowContext(ctx, `
			SELECT COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0)
			FROM traffic_daily_ledgers
			WHERE server_uuid = ? AND biz_date >= ? AND biz_date <= ?
		`, srv.UUID, fromDate, toDate).Scan(&up, &down)
		billed := CalculateBilledTraffic(srv.TrafficLimitType, up, down)
		var adj int64
		_ = s.db.QueryRowContext(ctx, `
			SELECT COALESCE(SUM(delta_bytes), 0)
			FROM traffic_calibration_adjustments
			WHERE server_uuid = ? AND biz_date >= ? AND biz_date <= ?
		`, srv.UUID, fromDate, toDate).Scan(&adj)
		netBilled := billed + adj
		if netBilled < 0 {
			netBilled = 0
		}
		grandTotal += netBilled
		lines = append(lines, fmt.Sprintf("- %s: %.2f GiB (%s)", srv.Name, float64(netBilled)/(1<<30), srv.TrafficLimitType))
	}
	lines = append(lines, fmt.Sprintf("总计: %.2f GiB", float64(grandTotal)/(1<<30)))
	return strings.Join(lines, "\n"), nil
}

// SendTrafficReport builds and dispatches a consolidated traffic summary report via notifier and alert_events.
func (s *Service) SendTrafficReport(ctx context.Context, period string, nowUTC time.Time) (string, error) {
	p := strings.ToLower(strings.TrimSpace(period))
	if p == "" {
		p = "daily"
	}
	report, err := s.BuildTrafficReport(ctx, p, nowUTC)
	if err != nil {
		return "", err
	}
	title := "流量统计报表 (" + p + ")"
	s.insertAlertEvent(ctx, "traffic", "", notify.SeverityInfo, title, report, nowUTC)
	if s.notifier != nil {
		_ = s.notifier.Send(ctx, notify.Event{
			Type:       notify.EventRenewalExpiry,
			Severity:   notify.SeverityInfo,
			Title:      title,
			Body:       report,
			OccurredAt: nowUTC,
			Meta:       map[string]any{"subtype": "traffic_report", "period": p},
		})
	}
	return report, nil
}

// StartTrafficReportScheduler runs a background loop that dispatches the daily traffic report at 00:00 CST.
func (s *Service) StartTrafficReportScheduler(ctx context.Context) {
	go func() {
		lastSentCSTDate := s.now().In(BeijingTZ).Format("2006-01-02")
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := s.now().UTC()
				curDate := now.In(BeijingTZ).Format("2006-01-02")
				if curDate != lastSentCSTDate {
					lastSentCSTDate = curDate
					_, _ = s.SendTrafficReport(ctx, "daily", now)
				}
			}
		}
	}()
}

// ============================================================================
// 5. Ping Loss Alert Evaluator
// ============================================================================

type pingLossState struct {
	samples     []pingMetricPoint
	alerting    bool
	lastAlertAt time.Time
}

// EvaluatePingLoss checks loss rate over windowSeconds; returns ("alert" | "recovery" | "").
func (s *Service) EvaluatePingLoss(ctx context.Context, nodeUUID, targetID string, lossPct, rttMs float64, now time.Time, windowSec int, lossThreshold float64, minSamples int, cooldownSec int) string {
	if windowSec <= 0 {
		windowSec = 60
	}
	if lossThreshold <= 0 {
		lossThreshold = 5.0
	}
	if minSamples <= 0 {
		minSamples = 1
	}
	if cooldownSec <= 0 {
		cooldownSec = 300
	}
	key := nodeUUID + ":" + targetID

	s.mu.Lock()
	// Also record sample into nodeTelemetry for dashboard latency overview & reachability.
	nt, ok := s.telemetry[nodeUUID]
	if !ok {
		nt = &nodeTelemetry{pingSamples: make(map[string][]pingMetricPoint)}
		s.telemetry[nodeUUID] = nt
	}
	nt.pingSamples[targetID] = append(nt.pingSamples[targetID], pingMetricPoint{ts: now, rttMs: rttMs, lossPct: lossPct})
	if len(nt.pingSamples[targetID]) > 120 {
		nt.pingSamples[targetID] = nt.pingSamples[targetID][len(nt.pingSamples[targetID])-120:]
	}

	st, ok := s.pingLossAlerts[key]
	if !ok {
		st = &pingLossState{}
		s.pingLossAlerts[key] = st
	}
	st.samples = append(st.samples, pingMetricPoint{ts: now, rttMs: rttMs, lossPct: lossPct})
	cutoff := now.Add(-time.Duration(windowSec) * time.Second)
	trim := 0
	for trim < len(st.samples) && st.samples[trim].TS().Before(cutoff) {
		trim++
	}
	if trim > 0 {
		st.samples = append([]pingMetricPoint(nil), st.samples[trim:]...)
	}

	if len(st.samples) < minSamples {
		s.mu.Unlock()
		return ""
	}
	var sumLoss float64
	for _, pt := range st.samples {
		sumLoss += pt.lossPct
	}
	avgLoss := sumLoss / float64(len(st.samples))

	action := ""
	if avgLoss > lossThreshold {
		if !st.alerting || now.Sub(st.lastAlertAt) >= time.Duration(cooldownSec)*time.Second {
			st.alerting = true
			st.lastAlertAt = now
			action = "alert"
		}
	} else if st.alerting {
		st.alerting = false
		action = "recovery"
	}
	s.mu.Unlock()

	if action != "" {
		targetLabel, _ := s.lookupMonitorTargetDisplay(ctx, targetID)
		if action == "alert" {
			s.insertAlertEvent(ctx, "latency", nodeUUID, notify.SeverityWarning, "Ping 丢包告警",
				fmt.Sprintf("目标 %s 丢包率 %.1f%% > %.1f%%", targetLabel, avgLoss, lossThreshold), now)
		} else if action == "recovery" {
			s.insertAlertEvent(ctx, "latency", nodeUUID, notify.SeverityRecovery, "Ping 丢包恢复",
				fmt.Sprintf("目标 %s 丢包率已恢复至 %.1f%%", targetLabel, avgLoss), now)
		}
	}
	return action
}

func (p pingMetricPoint) TS() time.Time { return p.ts }

// ============================================================================
// 6. Ping Latency 4-State Adaptive EWMA Machine (Spec 4.4)
//    warming -> ready -> frozen -> recovery_hold -> ready
// ============================================================================

const (
	EWMAStateWarming      = "warming"
	EWMAStateReady        = "ready"
	EWMAStateFrozen       = "frozen"
	EWMAStateRecoveryHold = "recovery_hold"
)

// EWMAConfig holds adaptive latency anomaly detection thresholds.
type EWMAConfig struct {
	WindowSec          int     // default 300s
	MinSamples         int     // default 5
	CooldownSec        int     // default 1800s
	DeviationRatio     float64 // default 0.25 (±25% alert band)
	RecoveryRatio      float64 // default 0.15 (±15% hysteresis recovery band, strictly tighter than DeviationRatio)
	MinDeltaMs         float64 // default 30ms minimum absolute deviation to prevent small-jitter flapping
	BaselineMinSamples int     // default 5
	MinCoverageRatio   float64 // default 0.80
}

// DefaultEWMAConfig returns calibrated Spec 4.4 defaults compatible with 15s..60s probe intervals in a 300s window.
func DefaultEWMAConfig() EWMAConfig {
	return EWMAConfig{
		WindowSec:          300,
		MinSamples:         5,
		CooldownSec:        1800,
		DeviationRatio:     0.25,
		RecoveryRatio:      0.15,
		MinDeltaMs:         30.0,
		BaselineMinSamples: 5,
		MinCoverageRatio:   0.80,
	}
}

// EWMAWindowStats summarizes one evaluation window of latency samples.
type EWMAWindowStats struct {
	AvgMs         float64
	MinMs         float64
	MaxMs         float64
	SampleCount   int
	CoverageRatio float64 // fraction of window covered (0..1)
}

// EWMATransition describes the state machine output for one evaluation step.
type EWMATransition struct {
	State       string
	BaselineMs  float64
	Event       string // "" | "alert_high" | "alert_low" | "direction_flip_high" | "direction_flip_low" | "recovery"
}

// EWMAStateMachine implements the 4-state adaptive baseline machine with hysteresis & anti-flapping.
type EWMAStateMachine struct {
	Cfg               EWMAConfig
	State             string
	BaselineMs        float64
	WarmupSamples     []float64
	AlertDirection    string // "high" | "low"
	AlertSent         bool   // true once an alert has been emitted for the active episode (prevents duplicate recovery)
	LastAlertAt       time.Time
	RecoveryHoldStart time.Time
}

// NewEWMAStateMachine creates a new EWMAStateMachine starting in "warming".
func NewEWMAStateMachine(cfg EWMAConfig) *EWMAStateMachine {
	if cfg.WindowSec <= 0 {
		cfg.WindowSec = 300
	}
	if cfg.MinSamples <= 0 {
		cfg.MinSamples = 5
	}
	if cfg.CooldownSec <= 0 {
		cfg.CooldownSec = 1800
	}
	if cfg.DeviationRatio <= 0 {
		cfg.DeviationRatio = 0.25
	}
	if cfg.RecoveryRatio <= 0 || cfg.RecoveryRatio >= cfg.DeviationRatio {
		cfg.RecoveryRatio = cfg.DeviationRatio * 0.6
	}
	if cfg.MinDeltaMs < 0 {
		cfg.MinDeltaMs = 0
	}
	if cfg.BaselineMinSamples <= 0 {
		cfg.BaselineMinSamples = 5
	}
	if cfg.MinCoverageRatio <= 0 {
		cfg.MinCoverageRatio = 0.80
	}
	return &EWMAStateMachine{
		Cfg:   cfg,
		State: EWMAStateWarming,
	}
}

// AddWarmupSample appends a baseline warmup sample; once BaselineMinSamples are collected,
// computes median baseline and transitions warming -> ready.
func (m *EWMAStateMachine) AddWarmupSample(rttMs float64) bool {
	if m.State != EWMAStateWarming || rttMs <= 0 {
		return false
	}
	m.WarmupSamples = append(m.WarmupSamples, rttMs)
	if len(m.WarmupSamples) >= m.Cfg.BaselineMinSamples {
		sorted := append([]float64(nil), m.WarmupSamples...)
		sort.Float64s(sorted)
		mid := len(sorted) / 2
		if len(sorted)%2 == 0 {
			m.BaselineMs = (sorted[mid-1] + sorted[mid]) / 2.0
		} else {
			m.BaselineMs = sorted[mid]
		}
		m.State = EWMAStateReady
		m.WarmupSamples = nil
		return true
	}
	return false
}

// Evaluate advances the 4-state EWMA machine with one completed window.
func (m *EWMAStateMachine) Evaluate(win EWMAWindowStats, now time.Time) EWMATransition {
	if m.State == EWMAStateWarming {
		return EWMATransition{State: m.State, BaselineMs: m.BaselineMs}
	}
	if win.SampleCount < m.Cfg.MinSamples || win.AvgMs <= 0 {
		return EWMATransition{State: m.State, BaselineMs: m.BaselineMs}
	}

	alertDelta := m.BaselineMs * m.Cfg.DeviationRatio
	if m.Cfg.MinDeltaMs > alertDelta {
		alertDelta = m.Cfg.MinDeltaMs
	}
	high := m.BaselineMs + alertDelta
	low := m.BaselineMs - alertDelta
	if low < 0 {
		low = 0
	}

	recoveryRatio := m.Cfg.RecoveryRatio
	if recoveryRatio <= 0 || recoveryRatio >= m.Cfg.DeviationRatio {
		recoveryRatio = m.Cfg.DeviationRatio * 0.6
	}
	recoveryDelta := m.BaselineMs * recoveryRatio
	if m.Cfg.MinDeltaMs > 0 {
		minRecDelta := m.Cfg.MinDeltaMs * 0.6
		if minRecDelta > recoveryDelta {
			recoveryDelta = minRecDelta
		}
	}
	if recoveryDelta >= alertDelta {
		recoveryDelta = alertDelta * 0.6
	}
	recHigh := m.BaselineMs + recoveryDelta
	recLow := m.BaselineMs - recoveryDelta
	if recLow < 0 {
		recLow = 0
	}

	isHigh := win.AvgMs >= high
	isLow := low > 0 && win.AvgMs > 0 && win.AvgMs <= low
	isAnomaly := isHigh || isLow
	isWithinRecoveryBand := win.AvgMs < recHigh && (recLow <= 0 || win.AvgMs > recLow)

	dir := ""
	if isHigh {
		dir = "high"
	} else if isLow {
		dir = "low"
	}

	switch m.State {
	case EWMAStateReady:
		if isAnomaly {
			m.State = EWMAStateFrozen
			m.AlertDirection = dir
			m.AlertSent = true
			m.LastAlertAt = now
			ev := "alert_high"
			if dir == "low" {
				ev = "alert_low"
			}
			return EWMATransition{State: m.State, BaselineMs: m.BaselineMs, Event: ev}
		}
		// Smoothly update EWMA: 0.9 * old + 0.1 * avg ONLY when window coverage >= 80% AND min/avg/max all in band.
		if win.CoverageRatio >= m.Cfg.MinCoverageRatio &&
			win.MinMs > low && win.MaxMs < high &&
			win.AvgMs > low && win.AvgMs < high {
			m.BaselineMs = 0.9*m.BaselineMs + 0.1*win.AvgMs
		}
		return EWMATransition{State: m.State, BaselineMs: m.BaselineMs}

	case EWMAStateFrozen:
		if isAnomaly {
			// Direction reversal (high <-> low) triggers immediate notification!
			if dir != m.AlertDirection {
				m.AlertDirection = dir
				m.AlertSent = true
				m.LastAlertAt = now
				ev := "direction_flip_high"
				if dir == "low" {
					ev = "direction_flip_low"
				}
				return EWMATransition{State: m.State, BaselineMs: m.BaselineMs, Event: ev}
			}
			// Same direction: respect cooldown.
			if now.Sub(m.LastAlertAt) >= time.Duration(m.Cfg.CooldownSec)*time.Second {
				m.AlertSent = true
				m.LastAlertAt = now
				ev := "alert_high"
				if dir == "low" {
					ev = "alert_low"
				}
				return EWMATransition{State: m.State, BaselineMs: m.BaselineMs, Event: ev}
			}
			return EWMATransition{State: m.State, BaselineMs: m.BaselineMs}
		}
		// Only begin recovery hold once average returns inside the tighter hysteresis recovery band;
		// do NOT emit "recovery" immediately — wait for 1 full clean window to prevent boundary flapping.
		if isWithinRecoveryBand {
			m.State = EWMAStateRecoveryHold
			m.RecoveryHoldStart = now
			m.AlertDirection = ""
		}
		return EWMATransition{State: m.State, BaselineMs: m.BaselineMs}

	case EWMAStateRecoveryHold:
		if isAnomaly {
			// Relapsed during hold -> freeze again, respecting CooldownSec so borderline jitter doesn't spam alerts.
			m.State = EWMAStateFrozen
			m.AlertDirection = dir
			if m.LastAlertAt.IsZero() || now.Sub(m.LastAlertAt) >= time.Duration(m.Cfg.CooldownSec)*time.Second {
				m.AlertSent = true
				m.LastAlertAt = now
				ev := "alert_high"
				if dir == "low" {
					ev = "alert_low"
				}
				return EWMATransition{State: m.State, BaselineMs: m.BaselineMs, Event: ev}
			}
			return EWMATransition{State: m.State, BaselineMs: m.BaselineMs}
		}
		if !isWithinRecoveryBand {
			// Still hovering in the hysteresis dead-zone: reset hold timer until latency settles cleanly.
			m.RecoveryHoldStart = now
			return EWMATransition{State: m.State, BaselineMs: m.BaselineMs}
		}
		// Clean inside recovery band for 1 full window -> return to ready and emit recovery ONCE.
		if now.Sub(m.RecoveryHoldStart) >= time.Duration(m.Cfg.WindowSec)*time.Second {
			m.State = EWMAStateReady
			if m.AlertSent {
				m.AlertSent = false
				return EWMATransition{State: m.State, BaselineMs: m.BaselineMs, Event: "recovery"}
			}
		}
		return EWMATransition{State: m.State, BaselineMs: m.BaselineMs}
	}

	return EWMATransition{State: m.State, BaselineMs: m.BaselineMs}
}

// ============================================================================
// 7. Return-Route 4-Tier ASN/RDAP Classifier + Edge-Triggered State Machine (Spec 4.4)
//    Strictly 1 notification per identical anomaly until recovered!
// ============================================================================

// ASNLookupFunc is the pluggable Tier-3 fallback (Team Cymru DNS TXT).
type ASNLookupFunc func(ip string) string

// BGPPrefixRule is a Tier-2 cached BGP prefix -> ASN mapping.
type BGPPrefixRule struct {
	Prefix netip.Prefix
	ASN    string
}

type unannouncedOrgRule struct {
	Prefix netip.Prefix
	Org    string
}

// ReturnRouteClassifier implements the 4-tier ASN/RDAP & China 3-carrier classifier.
type ReturnRouteClassifier struct {
	BGPPrefixes     []BGPPrefixRule
	ASNMMDBLookup   func(ip string) (georule.ASNRecord, bool)
	Tier3Lookup     ASNLookupFunc
	ASNameLookup    func(asn string) string
	PTRLookup       func(ip string) string
	Tier4RDAPLookup func(ip string) string
	tier3LookupCtx  func(ctx context.Context, ip string) string
	asNameLookupCtx func(ctx context.Context, asn string) string
	ptrLookupCtx    func(ctx context.Context, ip string) string
	tier4LookupCtx  func(ctx context.Context, ip string) string
}

// ReturnRouteResult carries the classified route, honesty confidence, reason, enriched hops copy, and transit path.
type ReturnRouteResult struct {
	Route       string
	Confidence  string // "high" | "partial" | "none"
	Reason      string
	Hops        []wsproto.TracerouteHop
	TransitPath []string
}

const (
	returnRouteCacheMaxEntries  = 2048
	returnRouteMaxLookupWorkers = 8
	returnRouteCymruTimeout     = 1500 * time.Millisecond
	returnRouteCymruPosTTL      = 30 * time.Minute
	returnRouteCymruNegTTL      = 45 * time.Second
	returnRouteASNameTimeout    = 1200 * time.Millisecond
	returnRouteASNamePosTTL     = 7 * 24 * time.Hour
	returnRouteASNameNegTTL     = 1 * time.Hour
	returnRoutePTRTimeout       = 800 * time.Millisecond
	returnRoutePTRPosTTL        = 6 * time.Hour
	returnRoutePTRNegTTL        = 5 * time.Minute
	returnRouteRDAPTimeout      = 2000 * time.Millisecond
	returnRouteRDAPPosTTL       = 7 * 24 * time.Hour
	returnRouteRDAPNegTTL       = 60 * time.Second
	returnRouteRDAPMinBudget    = 1 * time.Second
	returnRouteRDAPMaxBytes     = 256 * 1024
	returnRouteMaxOrgRunes      = 80
)

type ttlCacheEntry[V any] struct {
	val V
	exp time.Time
}

type boundedTTLCache[V any] struct {
	mu         sync.RWMutex
	maxEntries int
	entries    map[string]ttlCacheEntry[V]
}

func newBoundedTTLCache[V any](maxEntries int) *boundedTTLCache[V] {
	if maxEntries <= 0 {
		maxEntries = returnRouteCacheMaxEntries
	}
	return &boundedTTLCache[V]{
		maxEntries: maxEntries,
		entries:    make(map[string]ttlCacheEntry[V]),
	}
}

func (c *boundedTTLCache[V]) get(key string, now time.Time) (V, bool) {
	c.mu.RLock()
	ent, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(ent.exp) {
		var zero V
		return zero, false
	}
	return ent.val, true
}

func (c *boundedTTLCache[V]) set(key string, val V, ttl time.Duration, now time.Time) {
	if c.maxEntries <= 0 || ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		// Evict all expired entries first.
		for k, ent := range c.entries {
			if !now.Before(ent.exp) {
				delete(c.entries, k)
			}
		}
		// If still at capacity, evict the entry with the earliest expiry (no full-table wipe).
		if len(c.entries) >= c.maxEntries {
			var oldestKey string
			var oldestExp time.Time
			first := true
			for k, ent := range c.entries {
				if first || ent.exp.Before(oldestExp) {
					oldestKey = k
					oldestExp = ent.exp
					first = false
				}
			}
			if !first {
				delete(c.entries, oldestKey)
			}
		}
	}
	c.entries[key] = ttlCacheEntry[V]{val: val, exp: now.Add(ttl)}
}

type flightCall struct {
	done chan struct{}
	val  string
}

type ipFlightGroup struct {
	mu    sync.Mutex
	calls map[string]*flightCall
}

func newIPFlightGroup() *ipFlightGroup {
	return &ipFlightGroup{calls: make(map[string]*flightCall)}
}

func (g *ipFlightGroup) do(ctx context.Context, key string, fn func() string) string {
	g.mu.Lock()
	if c, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-c.done:
			return c.val
		case <-ctx.Done():
			return ""
		}
	}
	c := &flightCall{done: make(chan struct{})}
	g.calls[key] = c
	g.mu.Unlock()

	go func() {
		defer func() {
			_ = recover()
			g.mu.Lock()
			delete(g.calls, key)
			close(c.done)
			g.mu.Unlock()
		}()
		c.val = fn()
	}()

	select {
	case <-c.done:
		return c.val
	case <-ctx.Done():
		return ""
	}
}

var specialNonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT RFC 6598
	netip.MustParsePrefix("192.0.2.0/24"),   // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"), // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("2001:db8::/32"),  // RFC 3849 IPv6 doc
}

func isPublicRoutableIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() {
		return false
	}
	for _, p := range specialNonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func reverseIPv6CymruQuery(addr netip.Addr) string {
	b := addr.As16()
	const hexDigits = "0123456789abcdef"
	var sb strings.Builder
	sb.Grow(32*2 + len("origin6.asn.cymru.com"))
	for i := len(b) - 1; i >= 0; i-- {
		sb.WriteByte(hexDigits[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hexDigits[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("origin6.asn.cymru.com")
	return sb.String()
}

func cymruQueryForAddr(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	}
	if addr.Is6() {
		return reverseIPv6CymruQuery(addr)
	}
	return ""
}

func cleanRDAPOrg(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) > returnRouteMaxOrgRunes {
		s = strings.TrimSpace(string(runes[:returnRouteMaxOrgRunes]))
	}
	return s
}

func parseCymruASNameTXT(txt string) string {
	parts := strings.Split(txt, "|")
	if len(parts) < 5 {
		return ""
	}
	return cleanRDAPOrg(strings.Join(parts[4:], "|"))
}

func asNameNegCacheTTL(ctxErr error) (time.Duration, bool) {
	if errors.Is(ctxErr, context.Canceled) {
		return 0, false
	}
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return returnRouteCymruNegTTL, true
	}
	return returnRouteASNameNegTTL, true
}

func pickNormalizedPTR(names []string) string {
	for _, n := range names {
		if norm := normalizePTRForMatch(n); norm != "" {
			return norm
		}
	}
	return ""
}

func extractRDAPOrg(body []byte) string {
	var doc struct {
		Name     string `json:"name"`
		Entities []struct {
			Handle     string `json:"handle"`
			VCardArray []any  `json:"vcardArray"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return ""
	}
	if name := cleanRDAPOrg(doc.Name); name != "" {
		return name
	}
	for _, ent := range doc.Entities {
		if h := cleanRDAPOrg(ent.Handle); h != "" {
			return h
		}
	}
	for _, ent := range doc.Entities {
		if len(ent.VCardArray) < 2 {
			continue
		}
		props, ok := ent.VCardArray[1].([]any)
		if !ok {
			continue
		}
		var orgFallback string
		for _, item := range props {
			prop, ok := item.([]any)
			if !ok || len(prop) < 4 {
				continue
			}
			key, ok := prop[0].(string)
			if !ok {
				continue
			}
			key = strings.ToLower(strings.TrimSpace(key))
			if key != "fn" && key != "org" {
				continue
			}
			val := extractVCardValue(prop[3])
			if val == "" {
				continue
			}
			if key == "fn" {
				return val
			}
			if orgFallback == "" {
				orgFallback = val
			}
		}
		if orgFallback != "" {
			return orgFallback
		}
	}
	return ""
}

func extractVCardValue(v any) string {
	switch t := v.(type) {
	case string:
		return cleanRDAPOrg(t)
	case []any:
		for _, elem := range t {
			if s, ok := elem.(string); ok {
				if cleaned := cleanRDAPOrg(s); cleaned != "" {
					return cleaned
				}
			}
		}
	}
	return ""
}

// ClassifyReturnRoute classifies a traceroute hop sequence and returns the route string.
func ClassifyReturnRoute(isp string, hops []wsproto.TracerouteHop, extra *ReturnRouteClassifier) string {
	return ClassifyReturnRouteDetailed(isp, hops, extra).Route
}

// ClassifyReturnRouteDetailed classifies hops with context.Background().
func ClassifyReturnRouteDetailed(isp string, hops []wsproto.TracerouteHop, extra *ReturnRouteClassifier) ReturnRouteResult {
	return ClassifyReturnRouteDetailedContext(context.Background(), isp, hops, extra)
}

// ClassifyReturnRouteDetailedContext enriches a copy of hops using the ASN/MMDB/Cymru/RDAP pipeline
// plus parallel rDNS/PTR lookups across all public routable hops, and computes honest route,
// confidence ("high" | "partial" | "none"), reason, backbone labels, and transit path.
func ClassifyReturnRouteDetailedContext(ctx context.Context, isp string, hops []wsproto.TracerouteHop, extra *ReturnRouteClassifier) ReturnRouteResult {
	if ctx == nil {
		ctx = context.Background()
	}
	out := make([]wsproto.TracerouteHop, len(hops))
	copy(out, hops)

	hasASNMMDB := extra != nil && extra.ASNMMDBLookup != nil
	hasTier3 := extra != nil && (extra.tier3LookupCtx != nil || extra.Tier3Lookup != nil)
	hasASName := extra != nil && (extra.asNameLookupCtx != nil || extra.ASNameLookup != nil)
	hasPTR := extra != nil && (extra.ptrLookupCtx != nil || extra.PTRLookup != nil)
	hasTier4 := extra != nil && (extra.tier4LookupCtx != nil || extra.Tier4RDAPLookup != nil)

	needLookup := make([]string, 0)
	seenLookup := make(map[string]struct{})
	needASName := make(map[string]bool)
	hopKeys := make([]string, len(out))

	needPTR := make([]string, 0)
	seenPTR := make(map[string]struct{})
	hopPTRKeys := make([]string, len(out))
	hopPTRForMatch := make([]string, len(out))

	for i := range out {
		h := &out[i]
		if h.PTR != "" {
			norm := normalizePTRForMatch(h.PTR)
			hopPTRForMatch[i] = norm
			h.PTR = cleanPTR(norm)
		}
		ipStr := strings.TrimSpace(h.IP)
		var addr netip.Addr
		var addrValid bool
		var key string
		if ipStr != "" && ipStr != "*" {
			if parsed, err := netip.ParseAddr(ipStr); err == nil {
				addr = parsed
				addrValid = true
				key = parsed.Unmap().String()
				if hasPTR && h.PTR == "" {
					hopPTRKeys[i] = key
					if _, ok := seenPTR[key]; !ok {
						seenPTR[key] = struct{}{}
						needPTR = append(needPTR, key)
					}
				}
			}
		}

		if asn := normalizeASN(h.ASN); asn != "" {
			h.ASN = asn
			h.ASNSource = "hop"
			continue
		}
		if !addrValid {
			continue
		}
		if asn := lookupPrefixASN(builtinASNPrefixes, addr); asn != "" {
			h.ASN = asn
			h.ASNSource = "tier1"
			continue
		}
		if extra != nil {
			if asn := lookupPrefixASN(extra.BGPPrefixes, addr); asn != "" {
				h.ASN = normalizeASN(asn)
				h.ASNSource = "tier2"
				continue
			}
		}
		if hasASNMMDB {
			if rec, ok := extra.ASNMMDBLookup(key); ok {
				if rec.Number > 0 {
					h.ASN = "AS" + strconv.FormatUint(uint64(rec.Number), 10)
					h.ASNSource = "asn_mmdb"
				}
				if strings.TrimSpace(h.Org) == "" {
					if org := cleanRDAPOrg(rec.Org); org != "" {
						h.Org = org
						if h.ASNSource == "" {
							h.ASNSource = "asn_mmdb"
						}
					}
				}
				if h.ASN != "" {
					continue
				}
			}
		}
		if hasTier3 || hasTier4 {
			hopKeys[i] = key
			if strings.TrimSpace(h.Org) == "" {
				needASName[key] = true
			}
			if _, ok := seenLookup[key]; !ok {
				seenLookup[key] = struct{}{}
				needLookup = append(needLookup, key)
			}
		}
	}

	type lookupOutcome struct {
		asn    string
		org    string
		source string
	}
	outcomes := make(map[string]lookupOutcome, len(needLookup))
	ptrOutcomes := make(map[string]string, len(needPTR))

	var wg sync.WaitGroup
	if len(needLookup) > 0 && ctx.Err() == nil {
		workers := len(needLookup)
		if workers > returnRouteMaxLookupWorkers {
			workers = returnRouteMaxLookupWorkers
		}
		jobs := make(chan string, len(needLookup))
		for _, ip := range needLookup {
			jobs <- ip
		}
		close(jobs)

		var outMu sync.Mutex
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for ip := range jobs {
					if ctx.Err() != nil {
						return
					}
					var res lookupOutcome
					if hasTier3 {
						var rawASN string
						if extra.tier3LookupCtx != nil {
							rawASN = extra.tier3LookupCtx(ctx, ip)
						} else if extra.Tier3Lookup != nil {
							rawASN = extra.Tier3Lookup(ip)
						}
						if asn := normalizeASN(rawASN); asn != "" {
							res = lookupOutcome{asn: asn, source: "tier3"}
							if hasASName && needASName[ip] && ctx.Err() == nil {
								var rawName string
								if extra.asNameLookupCtx != nil {
									rawName = extra.asNameLookupCtx(ctx, asn)
								} else if extra.ASNameLookup != nil {
									rawName = extra.ASNameLookup(asn)
								}
								if name := cleanRDAPOrg(rawName); name != "" {
									res.org = name
								}
							}
						}
					}
					if res.asn == "" && hasTier4 && ctx.Err() == nil {
						canRunRDAP := true
						if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= returnRouteRDAPMinBudget {
							canRunRDAP = false
						}
						if canRunRDAP {
							var rawOrg string
							if extra.tier4LookupCtx != nil {
								rawOrg = extra.tier4LookupCtx(ctx, ip)
							} else if extra.Tier4RDAPLookup != nil {
								rawOrg = extra.Tier4RDAPLookup(ip)
							}
							if org := cleanRDAPOrg(rawOrg); org != "" {
								res = lookupOutcome{org: org, source: "rdap"}
							}
						}
					}
					if res.asn != "" || res.org != "" {
						outMu.Lock()
						outcomes[ip] = res
						outMu.Unlock()
					}
				}
			}()
		}
	}

	if len(needPTR) > 0 && ctx.Err() == nil {
		workers := len(needPTR)
		if workers > returnRouteMaxLookupWorkers {
			workers = returnRouteMaxLookupWorkers
		}
		ptrJobs := make(chan string, len(needPTR))
		for _, ip := range needPTR {
			ptrJobs <- ip
		}
		close(ptrJobs)

		var ptrMu sync.Mutex
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for ip := range ptrJobs {
					if ctx.Err() != nil {
						return
					}
					var rawPTR string
					if extra.ptrLookupCtx != nil {
						rawPTR = extra.ptrLookupCtx(ctx, ip)
					} else if extra.PTRLookup != nil {
						rawPTR = extra.PTRLookup(ip)
					}
					if ptr := normalizePTRForMatch(rawPTR); ptr != "" {
						ptrMu.Lock()
						ptrOutcomes[ip] = ptr
						ptrMu.Unlock()
					}
				}
			}()
		}
	}

	wg.Wait()

	for i := range out {
		h := &out[i]
		if key := hopKeys[i]; key != "" {
			if res, ok := outcomes[key]; ok {
				if res.asn != "" {
					h.ASN = res.asn
					h.ASNSource = res.source
					if res.org != "" && strings.TrimSpace(h.Org) == "" {
						h.Org = res.org
					}
				} else if res.org != "" && strings.TrimSpace(h.Org) == "" {
					h.Org = res.org
					h.ASNSource = res.source
				}
			}
		}
		if pKey := hopPTRKeys[i]; pKey != "" && h.PTR == "" {
			if ptr, ok := ptrOutcomes[pKey]; ok {
				hopPTRForMatch[i] = ptr
				h.PTR = cleanPTR(ptr)
			}
		}
		// Offline Org fallback (only when both ASN and Org are still empty). Never writes hop.ASN.
		if h.ASN == "" && strings.TrimSpace(h.Org) == "" {
			if addr, err := netip.ParseAddr(strings.TrimSpace(h.IP)); err == nil {
				if org := lookupBuiltinUnannouncedOrg(addr); org != "" {
					h.Org = org
					h.ASNSource = "builtin_org"
				}
			}
		}
		label, role := IdentifyBackbone(h.ASN, h.Org, hopPTRForMatch[i])
		h.Backbone = label
		if label != "" {
			h.NetworkRole = role
		} else {
			h.NetworkRole = ""
		}
	}

	result := classifyRouteFromHops(isp, out)
	result.Hops = out
	result.TransitPath = ExtractTransitPath(out)
	return result
}

func normalizeISP(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "telecom", "ct":
		return "telecom"
	case "unicom", "cu":
		return "unicom"
	case "mobile", "cm":
		return "mobile"
	default:
		return ""
	}
}

func hasStandaloneToken(upper, token string) bool {
	if token == "" {
		return false
	}
	for _, part := range strings.FieldsFunc(upper, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if part == token {
			return true
		}
	}
	return false
}

type hopSignal struct {
	carrier    string
	isProvOnly bool
	provASN    string

	cn2, ct163, ctProv                                   bool
	cu9929, cu10099, cu4837, cuIntlOrg, cuCNOrg, cuProv bool
	cmCmin2, cmCmi, cmCmnet, cmProv                      bool
}

type handoverCarrierSignals struct {
	present bool
	sig     hopSignal
}

type handoverSignals struct {
	telecom handoverCarrierSignals
	unicom  handoverCarrierSignals
	mobile  handoverCarrierSignals
}

func parseHopSignal(h wsproto.TracerouteHop) hopSignal {
	ip := strings.TrimSpace(h.IP)
	asn := normalizeASN(h.ASN)
	upperOrg := strings.ToUpper(strings.TrimSpace(h.Org))

	var s hopSignal

	// 1. Backbone ASN and Tier-1 IP prefixes (ASN > IP prefix on cross-carrier conflict;
	//    same-carrier signals overlay so e.g. 59.43.x.x + AS4134 retains CN2 GT).
	switch asn {
	case "AS4809":
		s.carrier = "telecom"
		s.cn2 = true
	case "AS4134":
		s.carrier = "telecom"
		s.ct163 = true
	case "AS9929":
		s.carrier = "unicom"
		s.cu9929 = true
	case "AS10099":
		s.carrier = "unicom"
		s.cu10099 = true
	case "AS4837":
		s.carrier = "unicom"
		s.cu4837 = true
	case "AS58807":
		s.carrier = "mobile"
		s.cmCmin2 = true
	case "AS58453":
		s.carrier = "mobile"
		s.cmCmi = true
	case "AS9808":
		s.carrier = "mobile"
		s.cmCmnet = true
	}

	ipCarrier := ""
	var ipCN2, ipCT163, ipCU9929, ipCU4837, ipCMCMI bool
	switch {
	case strings.HasPrefix(ip, "59.43."):
		ipCarrier = "telecom"
		ipCN2 = true
	case strings.HasPrefix(ip, "202.97."):
		ipCarrier = "telecom"
		ipCT163 = true
	case strings.HasPrefix(ip, "218.105.") || strings.HasPrefix(ip, "210.51."):
		ipCarrier = "unicom"
		ipCU9929 = true
	case strings.HasPrefix(ip, "219.158."):
		ipCarrier = "unicom"
		ipCU4837 = true
	case strings.HasPrefix(ip, "223.120.") || strings.HasPrefix(ip, "221.183."):
		ipCarrier = "mobile"
		ipCMCMI = true
	}
	if ipCarrier != "" && (s.carrier == "" || s.carrier == ipCarrier) {
		if s.carrier == "" {
			s.carrier = ipCarrier
		}
		s.cn2 = s.cn2 || ipCN2
		s.ct163 = s.ct163 || ipCT163
		s.cu9929 = s.cu9929 || ipCU9929
		s.cu4837 = s.cu4837 || ipCU4837
		s.cmCmi = s.cmCmi || ipCMCMI
	}

	// 2. Provincial ASNs.
	provCarrier := ""
	switch asn {
	case "AS4847", "AS4812":
		provCarrier = "telecom"
	case "AS4808":
		provCarrier = "unicom"
	case "AS56048":
		provCarrier = "mobile"
	}
	if provCarrier != "" && (s.carrier == "" || s.carrier == provCarrier) {
		if s.carrier == "" {
			s.carrier = provCarrier
		}
		switch provCarrier {
		case "telecom":
			s.ctProv = true
		case "unicom":
			s.cuProv = true
		case "mobile":
			s.cmProv = true
		}
		if s.provASN == "" {
			s.provASN = asn
		}
	}

	// 3. Org text (only applied when not conflicting with locked carrier).
	if upperOrg != "" {
		if (strings.Contains(upperOrg, "CHINATELECOM-BJ") || strings.Contains(upperOrg, "CHINANET-BJ")) &&
			(s.carrier == "" || s.carrier == "telecom") {
			if s.carrier == "" {
				s.carrier = "telecom"
			}
			s.ctProv = true
		}
		if (strings.Contains(upperOrg, "UNICOM-BJ") || strings.Contains(upperOrg, "CNCGROUP-BJ")) &&
			(s.carrier == "" || s.carrier == "unicom") {
			if s.carrier == "" {
				s.carrier = "unicom"
			}
			s.cuProv = true
		}
		if (strings.Contains(upperOrg, "UNICOM-HK") ||
			strings.Contains(upperOrg, "CHINA UNICOM GLOBAL") ||
			strings.Contains(upperOrg, "UNICOM GLOBAL") ||
			hasStandaloneToken(upperOrg, "CUG")) &&
			(s.carrier == "" || s.carrier == "unicom") {
			if s.carrier == "" {
				s.carrier = "unicom"
			}
			s.cuIntlOrg = true
		}
		if (strings.Contains(upperOrg, "UNICOM-CN") ||
			strings.Contains(upperOrg, "CNC-BACKBONE") ||
			(strings.Contains(upperOrg, "CNCGROUP") && !strings.Contains(upperOrg, "CNCGROUP-BJ")) ||
			(strings.Contains(upperOrg, "CHINA UNICOM") &&
				!strings.Contains(upperOrg, "HK") &&
				!strings.Contains(upperOrg, "HONG KONG") &&
				!strings.Contains(upperOrg, "GLOBAL") &&
				!strings.Contains(upperOrg, "UNICOM-BJ"))) &&
			(s.carrier == "" || s.carrier == "unicom") {
			if s.carrier == "" {
				s.carrier = "unicom"
			}
			s.cuCNOrg = true
		}
	}

	// 4. Exact isProvOnly classification.
	switch s.carrier {
	case "telecom":
		s.isProvOnly = s.ctProv && !s.cn2 && !s.ct163
	case "unicom":
		s.isProvOnly = s.cuProv && !s.cu9929 && !s.cu10099 && !s.cu4837 && !s.cuIntlOrg && !s.cuCNOrg
	case "mobile":
		s.isProvOnly = s.cmProv && !s.cmCmin2 && !s.cmCmi && !s.cmCmnet
	}

	return s
}

func mergeHopSignal(dst *hopSignal, src hopSignal) {
	dst.cn2 = dst.cn2 || src.cn2
	dst.ct163 = dst.ct163 || src.ct163
	dst.ctProv = dst.ctProv || src.ctProv
	dst.cu9929 = dst.cu9929 || src.cu9929
	dst.cu10099 = dst.cu10099 || src.cu10099
	dst.cu4837 = dst.cu4837 || src.cu4837
	dst.cuIntlOrg = dst.cuIntlOrg || src.cuIntlOrg
	dst.cuCNOrg = dst.cuCNOrg || src.cuCNOrg
	dst.cuProv = dst.cuProv || src.cuProv
	dst.cmCmin2 = dst.cmCmin2 || src.cmCmin2
	dst.cmCmi = dst.cmCmi || src.cmCmi
	dst.cmCmnet = dst.cmCmnet || src.cmCmnet
	dst.cmProv = dst.cmProv || src.cmProv
	if dst.provASN == "" && src.provASN != "" {
		dst.provASN = src.provASN
	}
}

func mergeIntoHandover(h *handoverSignals, sig hopSignal) {
	switch sig.carrier {
	case "telecom":
		h.telecom.present = true
		mergeHopSignal(&h.telecom.sig, sig)
	case "unicom":
		h.unicom.present = true
		mergeHopSignal(&h.unicom.sig, sig)
	case "mobile":
		h.mobile.present = true
		mergeHopSignal(&h.mobile.sig, sig)
	}
}

func formatHandoverSummary(h handoverSignals) string {
	var parts []string
	if h.telecom.present {
		var tags []string
		if h.telecom.sig.cn2 {
			tags = append(tags, "CN2")
		}
		if h.telecom.sig.ct163 {
			tags = append(tags, "163")
		}
		if h.telecom.sig.provASN != "" {
			tags = append(tags, h.telecom.sig.provASN)
		}
		if len(tags) > 0 {
			parts = append(parts, "电信 ("+strings.Join(tags, "/")+")")
		} else {
			parts = append(parts, "电信")
		}
	}
	if h.unicom.present {
		var tags []string
		if h.unicom.sig.cu9929 {
			tags = append(tags, "9929")
		}
		if h.unicom.sig.cu10099 {
			tags = append(tags, "10099")
		}
		if h.unicom.sig.cu4837 {
			tags = append(tags, "4837")
		}
		if len(tags) == 0 {
			if h.unicom.sig.provASN != "" {
				tags = append(tags, h.unicom.sig.provASN)
			} else {
				tags = append(tags, "互联")
			}
		}
		parts = append(parts, "联通 ("+strings.Join(tags, "/")+")")
	}
	if h.mobile.present {
		var tags []string
		if h.mobile.sig.cmCmin2 {
			tags = append(tags, "CMIN2")
		}
		if h.mobile.sig.cmCmi {
			tags = append(tags, "CMI")
		}
		if h.mobile.sig.cmCmnet {
			tags = append(tags, "CMNET")
		}
		if h.mobile.sig.provASN != "" {
			tags = append(tags, h.mobile.sig.provASN)
		}
		if len(tags) > 0 {
			parts = append(parts, "移动 ("+strings.Join(tags, "/")+")")
		} else {
			parts = append(parts, "移动")
		}
	}
	return strings.Join(parts, "、")
}

func fallbackRouteLabel(val, def string) string {
	if val != "" {
		return val
	}
	return def
}

func classifyRouteFromHops(isp string, hops []wsproto.TracerouteHop) ReturnRouteResult {
	ordered := make([]wsproto.TracerouteHop, len(hops))
	copy(ordered, hops)
	slices.SortStableFunc(ordered, func(a, b wsproto.TracerouteHop) int {
		aPos := a.TTL > 0
		bPos := b.TTL > 0
		if aPos != bPos {
			if aPos {
				return -1
			}
			return 1
		}
		if aPos {
			return cmp.Compare(a.TTL, b.TTL)
		}
		return 0
	})

	hasValidIP := false
	validSignals := make([]hopSignal, 0, len(ordered))
	for _, h := range ordered {
		ip := strings.TrimSpace(h.IP)
		if ip == "" || ip == "*" {
			continue
		}
		hasValidIP = true
		validSignals = append(validSignals, parseHopSignal(h))
	}

	if !hasValidIP {
		return ReturnRouteResult{
			Route:      "UNKNOWN",
			Confidence: "none",
			Reason:     "无有效跳点或全部跳点未识别到 ASN/归属",
		}
	}

	startIdx := -1
	primaryCarrier := ""
	// Pass 1: first non-provincial-only carrier hop.
	for i, sig := range validSignals {
		if sig.carrier != "" && !sig.isProvOnly {
			startIdx = i
			primaryCarrier = sig.carrier
			break
		}
	}
	// Pass 2: fallback to first carrier hop (including provincial-only).
	if startIdx < 0 {
		for i, sig := range validSignals {
			if sig.carrier != "" {
				startIdx = i
				primaryCarrier = sig.carrier
				break
			}
		}
	}
	if startIdx < 0 {
		return ReturnRouteResult{
			Route:      "UNKNOWN",
			Confidence: "none",
			Reason:     "无有效跳点或全部跳点未识别到 ASN/归属",
		}
	}

	primary := hopSignal{carrier: primaryCarrier}
	var handover handoverSignals
	handedOver := false
	for i := startIdx; i < len(validSignals); i++ {
		sig := validSignals[i]
		if !handedOver {
			if sig.carrier == primaryCarrier {
				mergeHopSignal(&primary, sig)
			} else if sig.carrier != "" {
				handedOver = true
				mergeIntoHandover(&handover, sig)
			}
		} else if sig.carrier != "" && sig.carrier != primaryCarrier {
			mergeIntoHandover(&handover, sig)
		}
	}

	ispNorm := normalizeISP(isp)
	var res ReturnRouteResult
	switch primaryCarrier {
	case "telecom":
		switch {
		case primary.cn2 && !primary.ct163:
			res = ReturnRouteResult{Route: "CN2 GIA", Confidence: "high"}
		case primary.cn2 && primary.ct163:
			res = ReturnRouteResult{Route: "CN2 GT", Confidence: "high"}
		case primary.ct163:
			res = ReturnRouteResult{Route: "163", Confidence: "high"}
		case primary.ctProv:
			res = ReturnRouteResult{
				Route:      fmt.Sprintf("电信 (仅见 %s)", fallbackRouteLabel(primary.provASN, "AS4847")),
				Confidence: "partial",
				Reason:     "仅捕获电信省网/城域跳，未捕获 CN2/163 骨干跳",
			}
		}
	case "unicom":
		switch {
		case primary.cu9929 && primary.cu10099:
			res = ReturnRouteResult{Route: "CUG VIP", Confidence: "high"}
		case primary.cu9929:
			res = ReturnRouteResult{Route: "9929", Confidence: "high"}
		case primary.cu10099 && primary.cu4837:
			res = ReturnRouteResult{Route: "CUG 优化", Confidence: "high"}
		case primary.cu4837:
			res = ReturnRouteResult{Route: "4837", Confidence: "high"}
		case primary.cuProv && !primary.cu10099 && !primary.cuIntlOrg && !primary.cuCNOrg:
			res = ReturnRouteResult{
				Route:      fmt.Sprintf("联通 (仅见 %s)", fallbackRouteLabel(primary.provASN, "AS4808")),
				Confidence: "partial",
				Reason:     "仅捕获联通省网/城域跳，未捕获 9929/4837 骨干跳",
			}
		default:
			isDetour := handover.telecom.present || handover.mobile.present || ispNorm == "telecom" || ispNorm == "mobile"
			if isDetour {
				res = ReturnRouteResult{
					Route:      "联通借道 (未区分9929/4837)",
					Confidence: "partial",
					Reason:     "捕获联通国际/国内互联线索，未捕获 AS9929 或 AS4837 骨干跳",
				}
			} else {
				res = ReturnRouteResult{
					Route:      "联通 (未区分9929/4837)",
					Confidence: "partial",
					Reason:     "捕获联通互联/省网跳，但未捕获 AS9929 或 AS4837 骨干跳",
				}
			}
		}
	case "mobile":
		switch {
		case primary.cmCmin2:
			res = ReturnRouteResult{Route: "CMIN2", Confidence: "high"}
		case primary.cmCmi:
			res = ReturnRouteResult{Route: "CMI", Confidence: "high"}
		case primary.cmCmnet:
			res = ReturnRouteResult{Route: "CMNET", Confidence: "high"}
		case primary.cmProv:
			res = ReturnRouteResult{
				Route:      fmt.Sprintf("移动 (仅见 %s)", fallbackRouteLabel(primary.provASN, "AS56048")),
				Confidence: "partial",
				Reason:     "仅捕获移动省网/城域跳，未捕获 CMIN2/CMI/CMNET 骨干跳",
			}
		}
	}

	if ispNorm != "" && ispNorm != primaryCarrier && res.Confidence == "high" {
		res.Reason = "跨境段跨网命中实际骨干线路"
	}
	if handedOver {
		if summary := formatHandoverSummary(handover); summary != "" {
			if res.Reason != "" {
				res.Reason += "；后段交接" + summary + "落地"
			} else {
				res.Reason = "后段交接" + summary + "落地"
			}
		}
	}

	return res
}

func normalizeASN(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "AS")
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return ""
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 {
		return ""
	}
	return "AS" + strconv.FormatUint(n, 10)
}

func lookupPrefixASN(rules []BGPPrefixRule, addr netip.Addr) string {
	addr = addr.Unmap()
	for _, r := range rules {
		if r.Prefix.Contains(addr) {
			return r.ASN
		}
	}
	return ""
}

func lookupBuiltinUnannouncedOrg(addr netip.Addr) string {
	addr = addr.Unmap()
	for _, r := range builtinUnannouncedOrgs {
		if r.Prefix.Contains(addr) {
			return r.Org
		}
	}
	return ""
}

var builtinASNPrefixes = []BGPPrefixRule{
	{Prefix: netip.MustParsePrefix("59.43.0.0/16"), ASN: "AS4809"},
	{Prefix: netip.MustParsePrefix("202.97.0.0/16"), ASN: "AS4134"},
	{Prefix: netip.MustParsePrefix("218.105.0.0/16"), ASN: "AS9929"},
	{Prefix: netip.MustParsePrefix("210.51.0.0/16"), ASN: "AS9929"},
	{Prefix: netip.MustParsePrefix("203.160.0.0/16"), ASN: "AS10099"},
	{Prefix: netip.MustParsePrefix("202.111.160.0/20"), ASN: "AS10099"},
	{Prefix: netip.MustParsePrefix("210.14.128.0/19"), ASN: "AS10099"},
	{Prefix: netip.MustParsePrefix("219.158.0.0/16"), ASN: "AS4837"},
	{Prefix: netip.MustParsePrefix("223.118.0.0/16"), ASN: "AS58807"},
	{Prefix: netip.MustParsePrefix("223.119.0.0/16"), ASN: "AS58807"},
	{Prefix: netip.MustParsePrefix("223.120.0.0/16"), ASN: "AS58453"},
	{Prefix: netip.MustParsePrefix("221.183.0.0/16"), ASN: "AS58453"},
	{Prefix: netip.MustParsePrefix("221.176.0.0/16"), ASN: "AS9808"},
}

var builtinUnannouncedOrgs = []unannouncedOrgRule{
	{Prefix: netip.MustParsePrefix("162.255.48.0/24"), Org: "UNICOM-HK"},
	{Prefix: netip.MustParsePrefix("210.78.0.0/19"), Org: "UNICOM-CN"},
}

func rdapCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > 3 {
		return errors.New("rdap redirect limit exceeded")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return errors.New("rdap redirect must use https")
	}
	return nil
}

// DefaultReturnRouteClassifier returns the production 4-tier return-route classifier:
// Tier-1 builtin prefixes + Tier-2 extended carrier BGP prefixes +
// Tier-3 cached Team Cymru DNS TXT ASN lookup (IPv4 + IPv6) +
// Tier-4 cached RDAP org lookup (HTTPS only, max 3 redirects, 256KiB cap).
func DefaultReturnRouteClassifier() *ReturnRouteClassifier {
	asnCache := newBoundedTTLCache[string](returnRouteCacheMaxEntries)
	asNameCache := newBoundedTTLCache[string](returnRouteCacheMaxEntries)
	ptrCache := newBoundedTTLCache[string](returnRouteCacheMaxEntries)
	rdapCache := newBoundedTTLCache[string](returnRouteCacheMaxEntries)
	asnFlight := newIPFlightGroup()
	asNameFlight := newIPFlightGroup()
	ptrFlight := newIPFlightGroup()
	rdapFlight := newIPFlightGroup()

	rdapClient := &http.Client{
		Timeout:       returnRouteRDAPTimeout,
		CheckRedirect: rdapCheckRedirect,
	}

	tier3Ctx := func(ctx context.Context, ipStr string) string {
		addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
		if err != nil || !isPublicRoutableIP(addr) {
			return ""
		}
		addr = addr.Unmap()
		key := addr.String()
		if v, ok := asnCache.get(key, time.Now()); ok {
			return v
		}
		query := cymruQueryForAddr(addr)
		if query == "" {
			return ""
		}
		return asnFlight.do(ctx, key, func() string {
			if v, ok := asnCache.get(key, time.Now()); ok {
				return v
			}
			lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), returnRouteCymruTimeout)
			defer cancel()
			txts, err := net.DefaultResolver.LookupTXT(lookupCtx, query)
			asn := ""
			if err == nil && len(txts) > 0 {
				parts := strings.Split(txts[0], "|")
				if len(parts) > 0 {
					fields := strings.Fields(parts[0])
					if len(fields) > 0 {
						asn = normalizeASN(fields[0])
					}
				}
			}
			if asn != "" {
				asnCache.set(key, asn, returnRouteCymruPosTTL, time.Now())
			} else if lookupCtx.Err() != context.Canceled {
				asnCache.set(key, "", returnRouteCymruNegTTL, time.Now())
			}
			return asn
		})
	}

	asNameCtx := func(ctx context.Context, rawASN string) string {
		key := normalizeASN(rawASN)
		if key == "" {
			return ""
		}
		if v, ok := asNameCache.get(key, time.Now()); ok {
			return v
		}
		query := key + ".asn.cymru.com"
		return asNameFlight.do(ctx, key, func() string {
			if v, ok := asNameCache.get(key, time.Now()); ok {
				return v
			}
			lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), returnRouteASNameTimeout)
			defer cancel()
			txts, err := net.DefaultResolver.LookupTXT(lookupCtx, query)
			name := ""
			if err == nil && len(txts) > 0 {
				name = parseCymruASNameTXT(txts[0])
			}
			if name != "" {
				asNameCache.set(key, name, returnRouteASNamePosTTL, time.Now())
			} else if ttl, ok := asNameNegCacheTTL(lookupCtx.Err()); ok {
				asNameCache.set(key, "", ttl, time.Now())
			}
			return name
		})
	}

	ptrCtx := func(ctx context.Context, ipStr string) string {
		addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
		if err != nil || !isPublicRoutableIP(addr) {
			return ""
		}
		addr = addr.Unmap()
		key := addr.String()
		if v, ok := ptrCache.get(key, time.Now()); ok {
			return v
		}
		return ptrFlight.do(ctx, key, func() string {
			if v, ok := ptrCache.get(key, time.Now()); ok {
				return v
			}
			lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), returnRoutePTRTimeout)
			defer cancel()
			names, err := net.DefaultResolver.LookupAddr(lookupCtx, key)
			ptr := ""
			if err == nil {
				ptr = pickNormalizedPTR(names)
			}
			if ptr != "" {
				ptrCache.set(key, ptr, returnRoutePTRPosTTL, time.Now())
			} else if lookupCtx.Err() != context.Canceled {
				ptrCache.set(key, "", returnRoutePTRNegTTL, time.Now())
			}
			return ptr
		})
	}

	tier4Ctx := func(ctx context.Context, ipStr string) string {
		addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
		if err != nil || !isPublicRoutableIP(addr) {
			return ""
		}
		addr = addr.Unmap()
		key := addr.String()
		if v, ok := rdapCache.get(key, time.Now()); ok {
			return v
		}
		return rdapFlight.do(ctx, key, func() string {
			if v, ok := rdapCache.get(key, time.Now()); ok {
				return v
			}
			reqCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), returnRouteRDAPTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://rdap.org/ip/"+key, nil)
			if err != nil {
				return ""
			}
			resp, err := rdapClient.Do(req)
			org := ""
			if err == nil {
				if resp.StatusCode == http.StatusOK {
					body, readErr := io.ReadAll(io.LimitReader(resp.Body, returnRouteRDAPMaxBytes))
					if readErr == nil {
						org = extractRDAPOrg(body)
					}
				}
				_ = resp.Body.Close()
			}
			if org != "" {
				rdapCache.set(key, org, returnRouteRDAPPosTTL, time.Now())
			} else if reqCtx.Err() != context.Canceled {
				rdapCache.set(key, "", returnRouteRDAPNegTTL, time.Now())
			}
			return org
		})
	}

	return &ReturnRouteClassifier{
		BGPPrefixes: []BGPPrefixRule{
			{Prefix: netip.MustParsePrefix("240e::/20"), ASN: "AS4134"},
			{Prefix: netip.MustParsePrefix("2408::/20"), ASN: "AS4837"},
			{Prefix: netip.MustParsePrefix("2409::/20"), ASN: "AS9808"},
			{Prefix: netip.MustParsePrefix("103.22.144.0/22"), ASN: "AS10099"},
		},
		Tier3Lookup: func(ip string) string {
			return tier3Ctx(context.Background(), ip)
		},
		ASNameLookup: func(asn string) string {
			return asNameCtx(context.Background(), asn)
		},
		PTRLookup: func(ip string) string {
			return ptrCtx(context.Background(), ip)
		},
		Tier4RDAPLookup: func(ip string) string {
			return tier4Ctx(context.Background(), ip)
		},
		tier3LookupCtx:  tier3Ctx,
		asNameLookupCtx: asNameCtx,
		ptrLookupCtx:    ptrCtx,
		tier4LookupCtx:  tier4Ctx,
	}
}

// ReturnRouteStateRow represents a row in return_route_states.
type ReturnRouteStateRow struct {
	NodeUUID            string `json:"node_uuid"`
	TargetID            string `json:"target_id"`
	CurrentRoute        string `json:"current_route"`
	ExpectedRoute       string `json:"expected_route"`
	State               string `json:"state"` // normal | switched | observing | suspected_blocked
	ConsecutiveMismatch int    `json:"consecutive_mismatch"`
	ConsecutiveRecovery int    `json:"consecutive_recovery"`
	NotifiedAnomaly     bool   `json:"notified_anomaly"`
	LastCheckedAt       string `json:"last_checked_at"`
	UpdatedAt           string `json:"updated_at"`
}

// ProcessReturnRouteCheck executes the edge-triggered return-route state machine (Spec 4.4 & 6.2):
// - switch_confirm (default 2) consecutive mismatches => state="switched", notified_anomaly=1, sends STRICTLY 1 alert
// - Subsequent identical mismatches while notified_anomaly=1 => SILENT (zero spam!)
// - recovery_confirm (default 3) consecutive matches => state="normal", notified_anomaly=0, sends STRICTLY 1 recovery alert.
// Returns notificationKind: "" | "switched" | "recovered".
func (s *Service) ProcessReturnRouteCheck(ctx context.Context, nodeUUID, targetID, detectedRoute, expectedRoute string, switchConfirm, recoveryConfirm int, now time.Time) (string, *ReturnRouteStateRow, error) {
	return s.ProcessReturnRouteCheckWithConfidence(ctx, nodeUUID, targetID, detectedRoute, "high", expectedRoute, switchConfirm, recoveryConfirm, now)
}

func isLowConfidenceRouteLabel(route string) bool {
	r := strings.TrimSpace(route)
	if r == "" || strings.EqualFold(r, "UNKNOWN") {
		return true
	}
	return strings.HasPrefix(r, "联通") || strings.HasPrefix(r, "电信 (") || strings.HasPrefix(r, "移动 (")
}

// ProcessReturnRouteCheckWithConfidence gates state transitions by classification confidence ("high" | "partial" | "none").
func (s *Service) ProcessReturnRouteCheckWithConfidence(ctx context.Context, nodeUUID, targetID, detectedRoute, confidence, expectedRoute string, switchConfirm, recoveryConfirm int, now time.Time) (string, *ReturnRouteStateRow, error) {
	if switchConfirm <= 0 {
		switchConfirm = 2
	}
	if recoveryConfirm <= 0 {
		recoveryConfirm = 3
	}
	nowStr := db.FormatUTC(now.UTC())

	var st ReturnRouteStateRow
	var notifiedInt int
	var lastChecked sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT node_uuid, target_id, current_route, expected_route, state,
		       consecutive_mismatch, consecutive_recovery, notified_anomaly, last_checked_at, updated_at
		FROM return_route_states
		WHERE node_uuid = ? AND target_id = ?
	`, nodeUUID, targetID).Scan(
		&st.NodeUUID, &st.TargetID, &st.CurrentRoute, &st.ExpectedRoute, &st.State,
		&st.ConsecutiveMismatch, &st.ConsecutiveRecovery, &notifiedInt, &lastChecked, &st.UpdatedAt,
	)
	hasValidExisting := !errors.Is(err, sql.ErrNoRows) &&
		strings.TrimSpace(st.CurrentRoute) != "" &&
		!strings.EqualFold(st.CurrentRoute, "UNKNOWN")

	if errors.Is(err, sql.ErrNoRows) {
		st = ReturnRouteStateRow{
			NodeUUID:      nodeUUID,
			TargetID:      targetID,
			ExpectedRoute: expectedRoute,
			State:         "normal",
		}
	} else if err != nil {
		return "", nil, err
	} else {
		st.NotifiedAnomaly = notifiedInt == 1
	}

	if expectedRoute != "" {
		st.ExpectedRoute = expectedRoute
	}
	st.LastCheckedAt = nowStr
	st.UpdatedAt = nowStr

	notifyAction := ""
	if confidence == "high" {
		st.CurrentRoute = detectedRoute
		isMatch := st.ExpectedRoute == "" || strings.EqualFold(detectedRoute, st.ExpectedRoute)
		if !isMatch {
			st.ConsecutiveMismatch++
			st.ConsecutiveRecovery = 0
			if st.ConsecutiveMismatch >= switchConfirm {
				st.State = "switched"
				if !st.NotifiedAnomaly {
					// Edge-triggered: notify STRICTLY ONCE per anomaly until recovered!
					st.NotifiedAnomaly = true
					notifyAction = "switched"
				}
			}
		} else {
			st.ConsecutiveMismatch = 0
			if st.NotifiedAnomaly || st.State == "switched" {
				st.ConsecutiveRecovery++
				if st.ConsecutiveRecovery >= recoveryConfirm {
					st.State = "normal"
					st.ConsecutiveRecovery = 0
					if st.NotifiedAnomaly {
						st.NotifiedAnomaly = false
						notifyAction = "recovered"
					}
				}
			} else {
				st.State = "normal"
				st.ConsecutiveRecovery = 0
			}
		}
	} else {
		// Low confidence ("partial" or "none"): never advance mismatch, trigger alerts, or change NotifiedAnomaly.
		if !hasValidExisting {
			st.CurrentRoute = detectedRoute
			st.State = "observing"
			st.ConsecutiveMismatch = 0
			st.ConsecutiveRecovery = 0
			st.NotifiedAnomaly = false
		} else if confidence == "partial" && st.State != "normal" && isLowConfidenceRouteLabel(st.CurrentRoute) {
			st.CurrentRoute = detectedRoute
		}
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO return_route_states (
			node_uuid, target_id, current_route, expected_route, state,
			consecutive_mismatch, consecutive_recovery, notified_anomaly, last_checked_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_uuid, target_id) DO UPDATE SET
			current_route = excluded.current_route,
			expected_route = excluded.expected_route,
			state = excluded.state,
			consecutive_mismatch = excluded.consecutive_mismatch,
			consecutive_recovery = excluded.consecutive_recovery,
			notified_anomaly = excluded.notified_anomaly,
			last_checked_at = excluded.last_checked_at,
			updated_at = excluded.updated_at
	`, st.NodeUUID, st.TargetID, st.CurrentRoute, st.ExpectedRoute, st.State,
		st.ConsecutiveMismatch, st.ConsecutiveRecovery, boolToInt(st.NotifiedAnomaly), st.LastCheckedAt, st.UpdatedAt); err != nil {
		return "", nil, fmt.Errorf("upsert return_route_states: %w", err)
	}

	if notifyAction != "" {
		if s.notifier != nil {
			srvName := s.lookupServerName(ctx, nodeUUID)
			targetLabel, _ := s.lookupMonitorTargetDisplay(ctx, targetID)
			if notifyAction == "switched" {
				_ = s.notifier.Send(ctx, notify.Event{
					Type:       notify.EventReturnRoute,
					Severity:   notify.SeverityWarning,
					NodeUUID:   nodeUUID,
					NodeName:   srvName,
					Title:      "回程线路切换告警",
					Body:       fmt.Sprintf("目标 %s 预期 %s → 当前 %s (连续 %d 次确认，相同异常仅通知 1 次)", targetLabel, st.ExpectedRoute, st.CurrentRoute, switchConfirm),
					OccurredAt: now,
				})
			} else if notifyAction == "recovered" {
				_ = s.notifier.Send(ctx, notify.Event{
					Type:       notify.EventReturnRoute,
					Severity:   notify.SeverityRecovery,
					IsRecovery: true,
					NodeUUID:   nodeUUID,
					NodeName:   srvName,
					Title:      "回程线路恢复正常",
					Body:       fmt.Sprintf("目标 %s 已连续 %d 次恢复至预期线路 %s", targetLabel, recoveryConfirm, st.ExpectedRoute),
					OccurredAt: now,
				})
			}
		}
		// Immediately trigger debounced CF public probe sync on return-route state flip/recovery.
		_, _ = s.SyncPublicProbeToKV(ctx, true)
	}
	return notifyAction, &st, nil
}

// ============================================================================
// 8. Mainland Reachability Suspected-Blocked Joint Detector (Spec 4.4)
// ============================================================================

// ReachabilityCarrierSample captures one carrier's traceroute + linked ping sample.
type ReachabilityCarrierSample struct {
	ISP                string // mobile | telecom | unicom
	Reached            bool
	LastAnchorHop      string // IP/ASN of last reachable hop
	LastReachableTTL   int
	TrailingTimeouts   int
	PingLossPct        float64 // 0..100 from linked ping task
	PingSampleCount    int
}

type carrierBaselineState struct {
	recentAnchors  []string
	baselineAnchor string
	baselineTTL    int
	traceTruncated []bool
	pingHighLoss   []bool
	recoveryStreak int
}

type reachabilityGroupState struct {
	State          string // normal | observing | suspected_blocked
	HighConfidence bool
	Carriers       map[string]*carrierBaselineState
}

// ReachabilityVerdict describes the outcome of evaluating mainland reachability for (nodeUUID, ipVersion).
type ReachabilityVerdict struct {
	State            string `json:"state"`
	HighConfidence   bool   `json:"high_confidence"`
	AnomalousISPs    int    `json:"anomalous_isps"`
	Event            string `json:"event"` // "" | "observing" | "suspected_blocked" | "recovered"
}

// EvaluateMainlandReachability executes Spec 4.4 suspected-blocked joint detection:
// - Baseline election: target reachable or same terminal anchor >= 2 of last 3 samples
// - Single-carrier anomaly requires BOTH:
//     >= 90% truncated traceroute (>=2 samples, stopped before baseline end with >=3 trailing timeouts)
//     AND >= 90% Ping loss (>=2 samples)
// - Node verdict: agentOnline && >=2 carriers anomalous -> observing -> suspected_blocked (3 carriers => high_confidence)
// - Recovery: >=2 carriers recover consecutively recoveryConfirm times -> normal.
func (s *Service) EvaluateMainlandReachability(nodeUUID string, ipVersion int, agentOnline bool, samples []ReachabilityCarrierSample, recoveryConfirm int) ReachabilityVerdict {
	if recoveryConfirm <= 0 {
		recoveryConfirm = 3
	}
	key := fmt.Sprintf("%s:v%d", nodeUUID, ipVersion)

	s.mu.Lock()
	defer s.mu.Unlock()

	grp, ok := s.reachability[key]
	if !ok {
		grp = &reachabilityGroupState{
			State:    "normal",
			Carriers: make(map[string]*carrierBaselineState),
		}
		s.reachability[key] = grp
	}

	for _, sm := range samples {
		isp := strings.ToLower(strings.TrimSpace(sm.ISP))
		if isp == "" {
			continue
		}
		cs, exists := grp.Carriers[isp]
		if !exists {
			cs = &carrierBaselineState{}
			grp.Carriers[isp] = cs
		}

		// Baseline election: reached or same terminal anchor >= 2 of last 3 samples.
		if sm.Reached || sm.LastAnchorHop != "" {
			anchor := sm.LastAnchorHop
			if sm.Reached && anchor == "" {
				anchor = "TARGET_REACHED"
			}
			cs.recentAnchors = append(cs.recentAnchors, anchor)
			if len(cs.recentAnchors) > 3 {
				cs.recentAnchors = cs.recentAnchors[len(cs.recentAnchors)-3:]
			}
			if cs.baselineAnchor == "" {
				if sm.Reached {
					cs.baselineAnchor = anchor
					if sm.LastReachableTTL > 0 {
						cs.baselineTTL = sm.LastReachableTTL
					} else {
						cs.baselineTTL = 10
					}
				} else {
					counts := make(map[string]int)
					for _, a := range cs.recentAnchors {
						counts[a]++
						if counts[a] >= 2 {
							cs.baselineAnchor = a
							cs.baselineTTL = sm.LastReachableTTL
							if cs.baselineTTL <= 0 {
								cs.baselineTTL = 10
							}
							break
						}
					}
				}
			}
		}

		// Truncated traceroute detection: not reached, stopped before baseline end, >= 3 trailing timeouts.
		truncated := !sm.Reached && sm.TrailingTimeouts >= 3 && (cs.baselineTTL == 0 || sm.LastReachableTTL < cs.baselineTTL)
		cs.traceTruncated = append(cs.traceTruncated, truncated)
		if len(cs.traceTruncated) > 5 {
			cs.traceTruncated = cs.traceTruncated[len(cs.traceTruncated)-5:]
		}

		highLoss := sm.PingSampleCount >= 2 && sm.PingLossPct >= 90.0
		cs.pingHighLoss = append(cs.pingHighLoss, highLoss)
		if len(cs.pingHighLoss) > 5 {
			cs.pingHighLoss = cs.pingHighLoss[len(cs.pingHighLoss)-5:]
		}

		if !truncated && !highLoss {
			cs.recoveryStreak++
		} else {
			cs.recoveryStreak = 0
		}
	}

	anomalousCount := 0
	recoveredCount := 0
	for _, cs := range grp.Carriers {
		if cs.baselineAnchor == "" {
			continue
		}
		if len(cs.traceTruncated) >= 2 && len(cs.pingHighLoss) >= 2 {
			truncRatio := boolTrueRatio(cs.traceTruncated)
			lossRatio := boolTrueRatio(cs.pingHighLoss)
			if truncRatio >= 0.90 && lossRatio >= 0.90 {
				anomalousCount++
			}
		}
		if cs.recoveryStreak >= recoveryConfirm {
			recoveredCount++
		}
	}

	verdict := ReachabilityVerdict{
		State:          grp.State,
		HighConfidence: grp.HighConfidence,
		AnomalousISPs:  anomalousCount,
	}

	if agentOnline && anomalousCount >= 2 {
		grp.HighConfidence = anomalousCount >= 3
		verdict.HighConfidence = grp.HighConfidence
		switch grp.State {
		case "normal":
			grp.State = "observing"
			verdict.State = "observing"
			verdict.Event = "observing"
		case "observing":
			grp.State = "suspected_blocked"
			verdict.State = "suspected_blocked"
			verdict.Event = "suspected_blocked"
		default:
			verdict.State = grp.State
		}
		return verdict
	}

	if (grp.State == "suspected_blocked" || grp.State == "observing") && recoveredCount >= 2 {
		prev := grp.State
		grp.State = "normal"
		grp.HighConfidence = false
		verdict.State = "normal"
		verdict.HighConfidence = false
		if prev == "suspected_blocked" {
			verdict.Event = "recovered"
		}
	}
	return verdict
}

func boolTrueRatio(vals []bool) float64 {
	if len(vals) == 0 {
		return 0
	}
	n := 0
	for _, v := range vals {
		if v {
			n++
		}
	}
	return float64(n) / float64(len(vals))
}

func (s *Service) ListReturnRouteStates(ctx context.Context, nodeUUID string) ([]ReturnRouteStateRow, error) {
	q := `
		SELECT node_uuid, target_id, current_route, expected_route, state,
		       consecutive_mismatch, consecutive_recovery, notified_anomaly, last_checked_at, updated_at
		FROM return_route_states
	`
	var args []any
	if nodeUUID != "" {
		q += " WHERE node_uuid = ?"
		args = append(args, nodeUUID)
	}
	q += " ORDER BY updated_at DESC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ReturnRouteStateRow, 0)
	for rows.Next() {
		var r ReturnRouteStateRow
		var notif int
		var lastChecked sql.NullString
		if err := rows.Scan(
			&r.NodeUUID, &r.TargetID, &r.CurrentRoute, &r.ExpectedRoute, &r.State,
			&r.ConsecutiveMismatch, &r.ConsecutiveRecovery, &notif, &lastChecked, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		r.NotifiedAnomaly = notif == 1
		if lastChecked.Valid {
			r.LastCheckedAt = lastChecked.String
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- HTTP Handlers for Alert Rules, Events & Return Route States ---

// CarrierReturnRouteSummary represents the aggregated best/alert-preserving return-route verdict
// across multiple city targets sharing the same (node_uuid, isp, ip_version).
type CarrierReturnRouteSummary struct {
	NodeUUID         string `json:"node_uuid"`
	ISP              string `json:"isp"`
	IPVersion        int    `json:"ip_version"`
	Route            string `json:"route"`
	State            string `json:"state"`
	OK               bool   `json:"ok"`
	SourceTargetID   string `json:"source_target_id"`
	SourceTargetName string `json:"source_target_name,omitempty"`
	FallbackUsed     bool   `json:"fallback_used,omitempty"`
	TotalTargets     int    `json:"total_targets"`
	HighConfTargets  int    `json:"high_conf_targets"`
	LastCheckedAt    string `json:"last_checked_at,omitempty"`
}

func carrierISPSortRank(isp string) int {
	switch normalizeISP(isp) {
	case "telecom":
		return 0
	case "unicom":
		return 1
	case "mobile":
		return 2
	default:
		return 3
	}
}

func returnRouteAggregatePriority(rs ReturnRouteStateRow) int {
	route := strings.TrimSpace(rs.CurrentRoute)
	isUnknown := route == "" || strings.EqualFold(route, "UNKNOWN")
	lowConf := isLowConfidenceRouteLabel(route)

	if strings.EqualFold(rs.State, "suspected_blocked") || (!lowConf && strings.EqualFold(rs.State, "switched")) {
		return 1
	}
	if !lowConf && (strings.EqualFold(rs.State, "normal") || strings.EqualFold(rs.State, "ok")) {
		return 2
	}
	if !isUnknown && (lowConf || strings.EqualFold(rs.State, "observing")) {
		return 3
	}
	return 4
}

// AggregateCarrierReturnRoutes selects the best/alert-preserving return-route verdict
// per (node_uuid, isp, ip_version), keeping orphan or non-ISP rows standalone.
func AggregateCarrierReturnRoutes(states []ReturnRouteStateRow, targets map[string]MonitorTarget) []CarrierReturnRouteSummary {
	type groupKey struct {
		nodeUUID string
		isp      string
		ipVer    int
		orphan   bool
		targetID string
	}
	type groupEntry struct {
		key         groupKey
		displayISP  string
		rows        []ReturnRouteStateRow
	}

	groups := make(map[groupKey]*groupEntry, len(states))
	for _, rs := range states {
		t, ok := targets[rs.TargetID]
		normISP := ""
		if ok {
			normISP = normalizeISP(t.ISP)
		}

		var k groupKey
		var dispISP string
		if !ok || normISP == "" {
			ipVer := 4
			if ok && t.IPVersion == 6 {
				ipVer = 6
			}
			dispISP = rs.TargetID
			if ok && strings.TrimSpace(t.Name) != "" {
				dispISP = strings.TrimSpace(t.Name)
			}
			k = groupKey{
				nodeUUID: rs.NodeUUID,
				isp:      dispISP,
				ipVer:    ipVer,
				orphan:   true,
				targetID: rs.TargetID,
			}
		} else {
			ipVer := t.IPVersion
			if ipVer != 6 {
				ipVer = 4
			}
			dispISP = normISP
			k = groupKey{
				nodeUUID: rs.NodeUUID,
				isp:      normISP,
				ipVer:    ipVer,
			}
		}

		g, exists := groups[k]
		if !exists {
			g = &groupEntry{key: k, displayISP: dispISP}
			groups[k] = g
		}
		g.rows = append(g.rows, rs)
	}

	out := make([]CarrierReturnRouteSummary, 0, len(groups))
	for _, g := range groups {
		highConf := 0
		best := g.rows[0]
		bestPrio := returnRouteAggregatePriority(best)
		for _, rs := range g.rows {
			if !isLowConfidenceRouteLabel(rs.CurrentRoute) {
				highConf++
			}
			p := returnRouteAggregatePriority(rs)
			if p < bestPrio ||
				(p == bestPrio && rs.LastCheckedAt > best.LastCheckedAt) ||
				(p == bestPrio && rs.LastCheckedAt == best.LastCheckedAt && rs.TargetID < best.TargetID) {
				best = rs
				bestPrio = p
			}
		}
		total := len(g.rows)
		isUnknown := strings.TrimSpace(best.CurrentRoute) == "" || strings.EqualFold(best.CurrentRoute, "UNKNOWN")
		okState := !isUnknown && (strings.EqualFold(best.State, "normal") || strings.EqualFold(best.State, "ok"))
		srcName := ""
		if t, ok := targets[best.TargetID]; ok {
			srcName = t.Name
		}
		out = append(out, CarrierReturnRouteSummary{
			NodeUUID:         g.key.nodeUUID,
			ISP:              g.displayISP,
			IPVersion:        g.key.ipVer,
			Route:            best.CurrentRoute,
			State:            best.State,
			OK:               okState,
			SourceTargetID:   best.TargetID,
			SourceTargetName: srcName,
			FallbackUsed:     total > 1 && highConf > 0 && highConf < total,
			TotalTargets:     total,
			HighConfTargets:  highConf,
			LastCheckedAt:    best.LastCheckedAt,
		})
	}

	slices.SortFunc(out, func(a, b CarrierReturnRouteSummary) int {
		if c := cmp.Compare(a.NodeUUID, b.NodeUUID); c != 0 {
			return c
		}
		if c := cmp.Compare(carrierISPSortRank(a.ISP), carrierISPSortRank(b.ISP)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ISP, b.ISP); c != 0 {
			return c
		}
		if c := cmp.Compare(a.IPVersion, b.IPVersion); c != 0 {
			return c
		}
		return cmp.Compare(a.SourceTargetID, b.SourceTargetID)
	})
	return out
}

func (s *Service) handleListReturnRouteStates(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListReturnRouteStates(r.Context(), r.URL.Query().Get("node_uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	targetMap := make(map[string]MonitorTarget)
	if targets, err := s.ListMonitorTargets(r.Context(), ""); err == nil {
		for _, t := range targets {
			targetMap[t.ID] = t
		}
	}
	aggregated := AggregateCarrierReturnRoutes(items, targetMap)
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"items":      items,
		"aggregated": aggregated,
	})
}

func (s *Service) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListAlertRules(r.Context(), r.URL.Query().Get("kind"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateAlertRule(w http.ResponseWriter, r *http.Request) {
	var req UpsertAlertRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	rule, err := s.CreateAlertRule(r.Context(), req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "monitor.alerts.create", "alert_rule", rule.ID, audit.StatusOK, map[string]any{"kind": rule.Kind})
	apierr.WriteJSON(w, http.StatusCreated, rule)
}

func (s *Service) handleUpdateAlertRule(w http.ResponseWriter, r *http.Request) {
	var req UpsertAlertRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	id := r.PathValue("id")
	rule, err := s.UpdateAlertRule(r.Context(), id, req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "monitor.alerts.update", "alert_rule", id, audit.StatusOK, map[string]any{"kind": rule.Kind})
	apierr.WriteJSON(w, http.StatusOK, rule)
}

func (s *Service) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.DeleteAlertRule(r.Context(), id); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "monitor.alerts.delete", "alert_rule", id, audit.StatusOK, nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleSetAlertRuleSilence(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SilenceMode string `json:"silence_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	id := r.PathValue("id")
	if err := s.SetAlertRuleSilence(r.Context(), id, req.SilenceMode); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "monitor.alerts.silence", "alert_rule", id, audit.StatusOK, map[string]any{"silence_mode": req.SilenceMode})
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleListAlertEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.ListAlertEvents(r.Context(), r.URL.Query().Get("kind"), limit)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleSendTrafficReport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Period string `json:"period"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	period := strings.ToLower(strings.TrimSpace(req.Period))
	if period == "" {
		period = "today"
	}
	switch period {
	case "today", "daily", "weekly", "monthly":
	default:
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "period must be today, daily, weekly, or monthly").
			WithField("period").WithAllowedValues("today", "daily", "weekly", "monthly"))
		return
	}
	report, err := s.SendTrafficReport(r.Context(), period, s.now().UTC())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "monitor.traffic_report.send", "traffic_report", period, audit.StatusOK, map[string]any{"period": period})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"sent":   true,
		"period": period,
		"report": report,
	})
}

// --- Helpers ---

func (s *Service) insertAlertEvent(ctx context.Context, kind, nodeUUID, severity, title, body string, ts time.Time) {
	var nodeSQL sql.NullString
	if nodeUUID != "" {
		nodeSQL = sql.NullString{String: nodeUUID, Valid: true}
	}
	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO alert_events(kind, node_uuid, severity, title, body, created_at)
		VALUES(?, ?, ?, ?, ?, ?)
	`, kind, nodeSQL, severity, title, body, db.FormatUTC(ts.UTC()))
}

func (s *Service) lookupServerName(ctx context.Context, uuid string) string {
	var name string
	if err := s.db.QueryRowContext(ctx, `SELECT name FROM servers WHERE uuid = ?`, uuid).Scan(&name); err == nil && name != "" {
		return name
	}
	return uuid
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func floatConfig(cfg map[string]any, key string, def float64) float64 {
	if cfg == nil {
		return def
	}
	if v, ok := cfg[key]; ok {
		switch n := v.(type) {
		case float64:
			return n
		case int:
			return float64(n)
		}
	}
	return def
}
