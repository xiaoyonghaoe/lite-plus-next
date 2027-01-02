package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/billing"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	rawRingRetention    = 15 * time.Minute
	rollup1mKeep        = 48 * time.Hour
	rollup5mKeep        = 14 * 24 * time.Hour
	rollup1hKeep        = 14 * 24 * time.Hour
	dbLastSeenSyncEvery = 60 * time.Second
	dbTrafficFlushEvery = 60 * time.Second
	dbTrafficFlushBytes = int64(1 << 20) // 1 MiB immediate flush threshold
)

// MetricSample is a timestamped raw system metric point.
type MetricSample struct {
	Timestamp   time.Time                    `json:"timestamp"`
	Metrics     wsproto.SystemMetricsPayload `json:"metrics"`
}

// RollupBucket holds aggregated stats for 1m / 5m / 1h rollups.
type RollupBucket struct {
	BucketStart time.Time `json:"bucket_start"`
	Count       int       `json:"count"`
	CPUSum      float64   `json:"cpu_sum"`
	CPUMin      float64   `json:"cpu_min"`
	CPUMax      float64   `json:"cpu_max"`
	MemPctSum   float64   `json:"mem_pct_sum"`
	NetInSum    uint64    `json:"net_in_sum"`
	NetOutSum   uint64    `json:"net_out_sum"`
}

// HourlyTrafficPoint represents cumulative upload/download traffic for one Beijing hour (00..23).
type HourlyTrafficPoint struct {
	Hour          int   `json:"hour"`
	UploadBytes   int64 `json:"upload_bytes"`
	DownloadBytes int64 `json:"download_bytes"`
}

type nodeTelemetry struct {
	latest             *MetricSample
	raw                []MetricSample
	rollup1m           []RollupBucket
	rollup5m           []RollupBucket
	rollup1h           []RollupBucket
	hourlyDate         string
	hourlyUp           [24]int64
	hourlyDown         [24]int64
	pingSamples        map[string][]pingMetricPoint // targetID -> recent points
	lastDBSyncAt       time.Time
	lastTrafficFlushAt time.Time
	pendingUp          int64
	pendingDown        int64
	lastIPv4           string
	lastIPv6           string
	lastRegion         string
	lastCapsJSON       string
	lastAgentVersion   string
	lastUpgradeStatus  string
	lastStagedVersion  string
	lastUpgradeError   string
	lastHasBackup      bool
	lastOnline         bool
}

type pingMetricPoint struct {
	ts      time.Time
	rttMs   float64
	lossPct float64
}

// HandleMetricsSystem ingests metrics.system frames from Agent via WSS Hub.
func (s *Service) HandleMetricsSystem(ctx context.Context, nodeUUID string, frame wsproto.Frame) (*wsproto.Frame, error) {
	s.mu.RLock()
	_, deleted := s.deletedNodes[nodeUUID]
	s.mu.RUnlock()
	if deleted {
		return nil, nil
	}

	var payload wsproto.SystemMetricsPayload
	if err := frame.DecodePayload(&payload); err != nil {
		return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid metrics.system payload")
	}
	payload.PublicIPv4 = sanitizeReportedIP(payload.PublicIPv4, true)
	payload.PublicIPv6 = sanitizeReportedIP(payload.PublicIPv6, false)
	now := s.now().UTC()
	if frame.TS > 0 {
		ts := time.Unix(frame.TS, 0).UTC()
		// Accept agent timestamp when within 10 minutes of panel clock; otherwise use panel clock.
		if d := now.Sub(ts); d > -10*time.Minute && d < 10*time.Minute {
			now = ts
		}
	}

	// 1. Check whether server metadata (IP, region, capabilities, online) needs a DB write.
	// High-frequency metrics & last_seen_at live in memory; DB sync is throttled to 60s
	// unless metadata changed so SQLite WAL stays small.
	capsBytes := "{}"
	if payload.Capabilities != nil {
		if b, err := json.Marshal(payload.Capabilities); err == nil {
			capsBytes = string(b)
		}
	}

	s.mu.RLock()
	prevNT := s.telemetry[nodeUUID]
	needInitialMeta := prevNT == nil || prevNT.lastDBSyncAt.IsZero()
	needPeriodicSync := !needInitialMeta && now.Sub(prevNT.lastDBSyncAt) >= dbLastSeenSyncEvery
	metaChanged := false
	if !needInitialMeta {
		if (payload.PublicIPv4 != "" && payload.PublicIPv4 != prevNT.lastIPv4) ||
			(payload.PublicIPv6 != "" && payload.PublicIPv6 != prevNT.lastIPv6) ||
			(payload.Region != "" && payload.Region != prevNT.lastRegion) ||
			(capsBytes != "{}" && capsBytes != prevNT.lastCapsJSON) ||
			(payload.AgentVersion != "" && payload.AgentVersion != prevNT.lastAgentVersion) ||
			(payload.UpgradeState != "" && payload.UpgradeState != prevNT.lastUpgradeStatus) ||
			(payload.StagedVersion != prevNT.lastStagedVersion) ||
			(payload.UpgradeError != prevNT.lastUpgradeError) ||
			(payload.UpgradeState != "" && payload.HasUpgradeBackup != prevNT.lastHasBackup) ||
			!prevNT.lastOnline {
			metaChanged = true
		}
	}
	s.mu.RUnlock()

	ipChanged := false
	if needInitialMeta || metaChanged || needPeriodicSync {
		var oldIP4, oldIP6, oldRegion string
		_ = s.db.QueryRowContext(ctx, `SELECT ipv4, ipv6, region FROM servers WHERE uuid = ?`, nodeUUID).Scan(&oldIP4, &oldIP6, &oldRegion)
		ipChanged = (payload.PublicIPv4 != "" && payload.PublicIPv4 != oldIP4) ||
			(payload.PublicIPv6 != "" && payload.PublicIPv6 != oldIP6)

		detectedRegion := strings.TrimSpace(payload.Region)
		if detectedRegion == "" && (oldRegion == "" || ipChanged) {
			effectiveIP := payload.PublicIPv4
			if effectiveIP == "" {
				effectiveIP = oldIP4
			}
			if effectiveIP == "" {
				effectiveIP = payload.PublicIPv6
			}
			if effectiveIP == "" {
				effectiveIP = oldIP6
			}
			if effectiveIP != "" {
				s.mu.RLock()
				lookupFn := s.geoIPLookup
				s.mu.RUnlock()
				if lookupFn != nil {
					if iso := lookupFn(ctx, effectiveIP); len(iso) == 2 {
						detectedRegion = iso
					}
				}
			}
		}

		nowStr := db.FormatUTC(now)
		_, _ = s.db.ExecContext(ctx, `
			UPDATE servers SET
				ipv4 = CASE WHEN ? != '' THEN ? ELSE ipv4 END,
				ipv6 = CASE WHEN ? != '' THEN ? ELSE ipv6 END,
				region = CASE WHEN ? != '' THEN ? ELSE region END,
				capabilities_json = CASE WHEN ? != '{}' THEN ? ELSE capabilities_json END,
				agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END,
				upgrade_status = CASE
					WHEN ? != '' AND NOT (upgrade_status IN ('rolled_back', 'failed') AND ? = 'idle') THEN ?
					ELSE upgrade_status
				END,
				upgrade_staged_version = CASE
					WHEN ? != '' AND NOT (upgrade_status IN ('rolled_back', 'failed') AND ? = 'idle') THEN ?
					ELSE upgrade_staged_version
				END,
				upgrade_error = CASE
					WHEN ? != '' THEN ?
					WHEN ? = 'idle' AND upgrade_status NOT IN ('rolled_back', 'failed') THEN ''
					ELSE upgrade_error
				END,
				has_upgrade_backup = CASE WHEN ? != '' THEN ? ELSE has_upgrade_backup END,
				online = 1,
				last_seen_at = ?,
				updated_at = ?
			WHERE uuid = ?
		`, payload.PublicIPv4, payload.PublicIPv4, payload.PublicIPv6, payload.PublicIPv6,
			detectedRegion, detectedRegion, capsBytes, capsBytes,
			payload.AgentVersion, payload.AgentVersion,
			payload.UpgradeState, payload.UpgradeState, payload.UpgradeState,
			payload.UpgradeState, payload.UpgradeState, payload.StagedVersion,
			payload.UpgradeError, payload.UpgradeError, payload.UpgradeState,
			payload.UpgradeState, boolToInt(payload.HasUpgradeBackup),
			nowStr, nowStr, nodeUUID)
	}
	if ipChanged {
		s.mu.RLock()
		cb := s.onIPChanged
		s.mu.RUnlock()
		if cb != nil {
			cb(ctx, nodeUUID)
		}
	}

	// 2. Compute safe traffic delta with glitch/reboot protection.
	// On a brand-new server with no persisted traffic ledger history yet,
	// seed the initial NIC counters directly as initial used traffic.
	s.mu.RLock()
	existingTS := s.trafficTrack[nodeUUID]
	needTrafficInit := existingTS == nil || !existingTS.initialized
	s.mu.RUnlock()

	hasLedgerHistory := false
	if needTrafficInit {
		var exists int
		err := s.db.QueryRowContext(ctx, `
			SELECT 1 FROM traffic_daily_ledgers WHERE server_uuid = ? LIMIT 1
		`, nodeUUID).Scan(&exists)
		if err == nil && exists == 1 {
			hasLedgerHistory = true
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			hasLedgerHistory = true
		} else {
			err = s.db.QueryRowContext(ctx, `
				SELECT 1 FROM traffic_cycle_first_days WHERE server_uuid = ? LIMIT 1
			`, nodeUUID).Scan(&exists)
			if err == nil && exists == 1 {
				hasLedgerHistory = true
			} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
				hasLedgerHistory = true
			}
		}
	}

	s.mu.Lock()
	tsState, ok := s.trafficTrack[nodeUUID]
	if !ok {
		tsState = &trafficSampleState{}
		s.trafficTrack[nodeUUID] = tsState
	}
	var deltaUp, deltaDown int64
	seededInitial := false
	if !tsState.initialized && !hasLedgerHistory {
		tsState.initialized = true
		tsState.lastUp = payload.NetOutTotal
		tsState.lastDown = payload.NetInTotal
		tsState.lastAt = now
		deltaUp = clampUint64ToInt64(payload.NetOutTotal)
		deltaDown = clampUint64ToInt64(payload.NetInTotal)
		seededInitial = deltaUp > 0 || deltaDown > 0
	} else {
		deltaUp, deltaDown = ComputeSafeTrafficDelta(tsState, payload.NetOutTotal, payload.NetInTotal, now)
	}

	// 3. Record into raw ring + 3-level rollup + today's hourly traffic.
	nt, ok := s.telemetry[nodeUUID]
	if !ok {
		nt = &nodeTelemetry{pingSamples: make(map[string][]pingMetricPoint)}
		s.telemetry[nodeUUID] = nt
	}
	if needInitialMeta || metaChanged || needPeriodicSync {
		nt.lastDBSyncAt = now
		nt.lastOnline = true
		if payload.PublicIPv4 != "" {
			nt.lastIPv4 = payload.PublicIPv4
		}
		if payload.PublicIPv6 != "" {
			nt.lastIPv6 = payload.PublicIPv6
		}
		if payload.Region != "" {
			nt.lastRegion = payload.Region
		}
		if capsBytes != "{}" {
			nt.lastCapsJSON = capsBytes
		}
		if payload.AgentVersion != "" {
			nt.lastAgentVersion = payload.AgentVersion
		}
		if payload.UpgradeState != "" {
			nt.lastUpgradeStatus = payload.UpgradeState
			nt.lastStagedVersion = payload.StagedVersion
			nt.lastUpgradeError = payload.UpgradeError
			nt.lastHasBackup = payload.HasUpgradeBackup
		}
	}
	sample := MetricSample{Timestamp: now, Metrics: payload}
	nt.latest = &sample
	nt.raw = append(nt.raw, sample)
	trimRawSamples(&nt.raw, now.Add(-rawRingRetention))

	memPct := 0.0
	if payload.MemTotal > 0 {
		memPct = float64(payload.MemUsed) * 100.0 / float64(payload.MemTotal)
	}
	addRollupSample(&nt.rollup1m, now.Truncate(time.Minute), payload.CPUUsage, memPct, payload.NetInRate, payload.NetOutRate, now.Add(-rollup1mKeep))
	addRollupSample(&nt.rollup5m, now.Truncate(5*time.Minute), payload.CPUUsage, memPct, payload.NetInRate, payload.NetOutRate, now.Add(-rollup5mKeep))
	addRollupSample(&nt.rollup1h, now.Truncate(time.Hour), payload.CPUUsage, memPct, payload.NetInRate, payload.NetOutRate, now.Add(-rollup1hKeep))

	nowCST := now.In(BeijingTZ)
	today := nowCST.Format("2006-01-02")
	if nt.hourlyDate != today {
		nt.hourlyDate = today
		nt.hourlyUp = [24]int64{}
		nt.hourlyDown = [24]int64{}
	}
	hr := nowCST.Hour()
	if deltaUp > 0 {
		nt.hourlyUp[hr] += deltaUp
		nt.pendingUp += deltaUp
	}
	if deltaDown > 0 {
		nt.hourlyDown[hr] += deltaDown
		nt.pendingDown += deltaDown
	}

	var flushUp, flushDown int64
	if (nt.pendingUp > 0 || nt.pendingDown > 0) &&
		(seededInitial || nt.lastTrafficFlushAt.IsZero() || now.Sub(nt.lastTrafficFlushAt) >= dbTrafficFlushEvery || (nt.pendingUp+nt.pendingDown) >= dbTrafficFlushBytes) {
		flushUp = nt.pendingUp
		flushDown = nt.pendingDown
		nt.pendingUp = 0
		nt.pendingDown = 0
		nt.lastTrafficFlushAt = now
	}
	s.mu.Unlock()

	// 4. Persist batched traffic daily ledger + evaluate load & stepped traffic alerts.
	if flushUp > 0 || flushDown > 0 {
		_ = s.RecordTrafficDelta(ctx, nodeUUID, flushUp, flushDown, now)
	}
	s.EvaluateLoadAlertsForNode(ctx, nodeUUID, payload, now)
	if flushUp > 0 || flushDown > 0 {
		s.EvaluateSteppedTrafficAlert(ctx, nodeUUID, now)
	}

	return nil, nil
}

// FlushPendingTraffic flushes any buffered in-memory traffic deltas for all nodes (or one node) to SQLite.
func (s *Service) FlushPendingTraffic(ctx context.Context, nodeUUID string) {
	type pendingItem struct {
		uuid string
		up   int64
		down int64
	}
	now := s.now().UTC()
	var items []pendingItem

	s.mu.Lock()
	for uid, nt := range s.telemetry {
		if nodeUUID != "" && uid != nodeUUID {
			continue
		}
		if nt.pendingUp > 0 || nt.pendingDown > 0 {
			items = append(items, pendingItem{uuid: uid, up: nt.pendingUp, down: nt.pendingDown})
			nt.pendingUp = 0
			nt.pendingDown = 0
			nt.lastTrafficFlushAt = now
		}
	}
	s.mu.Unlock()

	for _, it := range items {
		_ = s.RecordTrafficDelta(ctx, it.uuid, it.up, it.down, now)
	}
}

// HandleEventNotify ingests immediate Agent events (public_ip_changed, firewall_tampered, cert_reloaded, protection_hit).
func (s *Service) HandleEventNotify(ctx context.Context, nodeUUID string, frame wsproto.Frame) (*wsproto.Frame, error) {
	var ev wsproto.EventNotifyPayload
	if err := frame.DecodePayload(&ev); err != nil {
		return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid event.notify payload")
	}
	nowStr := db.FormatUTC(s.now().UTC())

	switch ev.Kind {
	case wsproto.EventPublicIPChanged:
		pubIP4 := sanitizeReportedIP(ev.PublicIP4, true)
		pubIP6 := sanitizeReportedIP(ev.PublicIP6, false)
		ev.PublicIP4 = pubIP4
		ev.PublicIP6 = pubIP6
		if pubIP4 != "" || pubIP6 != "" {
			_, _ = s.db.ExecContext(ctx, `
				UPDATE servers SET
					ipv4 = CASE WHEN ? != '' THEN ? ELSE ipv4 END,
					ipv6 = CASE WHEN ? != '' THEN ? ELSE ipv6 END,
					updated_at = ?
				WHERE uuid = ?
			`, pubIP4, pubIP4, pubIP6, pubIP6, nowStr, nodeUUID)
			s.mu.RLock()
			cb := s.onIPChanged
			s.mu.RUnlock()
			if cb != nil {
				cb(ctx, nodeUUID)
			}
		}
	case wsproto.EventProtectionHit:
		if ev.Meta != nil {
			ip, _ := ev.Meta["ip"].(string)
			groupID, _ := ev.Meta["group_id"].(string)
			durSec := 600
			if d, ok := ev.Meta["duration_sec"].(float64); ok && d != 0 {
				durSec = int(d)
			}
			if ip != "" && groupID != "" {
				_, _ = s.BroadcastGroupBan(ctx, groupID, nodeUUID, ip, durSec, ev.Message)
			}
		}
	case wsproto.EventAgentUpgradeResult:
		s.handleAgentUpgradeResultEvent(ctx, nodeUUID, ev)
	}

	s.recordAudit(nil, "agent.event."+ev.Kind, "server", nodeUUID, audit.StatusOK, map[string]any{
		"message": truncateString(ev.Message, 512),
		"ipv4":    ev.PublicIP4,
		"ipv6":    ev.PublicIP6,
		"meta":    sanitizeEventMeta(ev.Meta),
	})
	return nil, nil
}

func truncateString(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "..."
}

func isSensitiveMetaKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	for _, needle := range []string{"token", "secret", "password", "authorization", "private_key", "apikey", "api_key"} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

func sanitizeEventMeta(meta map[string]any) map[string]any {
	if len(meta) == 0 {
		return nil
	}
	out := make(map[string]any, min(len(meta), 16))
	count := 0
	for k, v := range meta {
		if count >= 16 {
			break
		}
		key := truncateString(strings.TrimSpace(k), 64)
		if key == "" {
			continue
		}
		if isSensitiveMetaKey(key) {
			out[key] = "[REDACTED]"
			count++
			continue
		}
		switch val := v.(type) {
		case string:
			out[key] = truncateString(val, 512)
		case float64, bool, int, int64:
			out[key] = val
		default:
			out[key] = truncateString(strings.TrimSpace(string(mustJSONBytes(val))), 256)
		}
		count++
	}
	return out
}

func mustJSONBytes(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// HandleNodeStateChange hooks into ws.Hub.OnNodeState for offline/online grace alerts, auto-renewal on connect, and CF probe sync.
func (s *Service) HandleNodeStateChange(ctx context.Context, nodeUUID string, online bool) {
	if !online {
		s.FlushPendingTraffic(ctx, nodeUUID)
	}
	s.mu.Lock()
	if nt, ok := s.telemetry[nodeUUID]; ok {
		nt.lastOnline = online
	}
	s.mu.Unlock()

	s.HandleOfflineOnlineTransition(ctx, nodeUUID, online, s.now().UTC())
	if online {
		if s.billing != nil {
			_, _ = s.billing.RunAutoRenewal(ctx, nodeUUID)
		}
		s.ReconcileNodeOnConnect(ctx, nodeUUID)
	}
}

// GetServerMetricsResponse returns latest metrics + requested rollup granularity.
type GetServerMetricsResponse struct {
	ServerUUID string         `json:"server_uuid"`
	Latest     *MetricSample  `json:"latest,omitempty"`
	Raw        []MetricSample `json:"raw,omitempty"`
	Rollup1m   []RollupBucket `json:"rollup_1m,omitempty"`
	Rollup5m   []RollupBucket `json:"rollup_5m,omitempty"`
	Rollup1h   []RollupBucket `json:"rollup_1h,omitempty"`
}

// GetServerMetrics returns telemetry snapshots for a server.
func (s *Service) GetServerMetrics(ctx context.Context, uuid string) (*GetServerMetricsResponse, error) {
	if _, err := s.GetServer(ctx, uuid); err != nil {
		return nil, err
	}
	s.mu.RLock()
	nt, ok := s.telemetry[uuid]
	if !ok {
		s.mu.RUnlock()
		return &GetServerMetricsResponse{ServerUUID: uuid}, nil
	}
	resp := &GetServerMetricsResponse{
		ServerUUID: uuid,
		Latest:     nt.latest,
		Raw:        append([]MetricSample(nil), nt.raw...),
		Rollup1m:   append([]RollupBucket(nil), nt.rollup1m...),
		Rollup5m:   append([]RollupBucket(nil), nt.rollup5m...),
		Rollup1h:   append([]RollupBucket(nil), nt.rollup1h...),
	}
	s.mu.RUnlock()
	return resp, nil
}

// DashboardSummary is returned by GET /api/v1/dashboard/summary (Spec Section 6.3).
// Explicitly omits any 3-carrier return-route card by default.
type DashboardSummary struct {
	ServerStatus        DashboardServerStatus     `json:"server_status"`
	TodayTraffic        DashboardTodayTraffic     `json:"today_traffic"`
	DatabaseBytes       int64                     `json:"database_bytes"`
	DatabaseFileBytes   int64                     `json:"database_file_bytes"`
	DatabaseWalShmBytes int64                     `json:"database_wal_shm_bytes"`
	MonthBilling        DashboardMonthBilling     `json:"month_billing"`
	LatencyOverview     DashboardLatencyOverview  `json:"latency_overview"`
	AlertOverview       DashboardAlertOverview    `json:"alert_overview"`
	HourlyToday         []HourlyTrafficPoint      `json:"hourly_today"`
	DailyBilled30d      []DailyTrafficPoint       `json:"daily_billed_30d"`
	RenewalCalendar     []billing.DayCalendarCell `json:"renewal_calendar"`
}

type DashboardServerStatus struct {
	Total   int `json:"total"`
	Online  int `json:"online"`
	Offline int `json:"offline"`
}

type DashboardTodayTraffic struct {
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
	TotalBytes    int64  `json:"total_bytes"`
	InRateBPS     uint64 `json:"in_rate_bps"`
	OutRateBPS    uint64 `json:"out_rate_bps"`
}

type DashboardMonthBilling struct {
	Year                   int    `json:"year"`
	Month                  int    `json:"month"`
	Currency               string `json:"currency"`
	PaidMicros             int64  `json:"paid_micros"`
	YearPaidMicros         int64  `json:"year_paid_micros"`
	RemainingPrepaidMicros int64  `json:"remaining_prepaid_micros"`
	PendingMicros          int64  `json:"pending_micros"`
	ExpiringSoon           int    `json:"expiring_soon"`
}

type DashboardLatencyOverview struct {
	AvgRTTMs       float64   `json:"avg_rtt_ms"`
	TargetCount    int       `json:"target_count"`
	LossAlertCount int       `json:"loss_alert_count"`
	LatencyTrend6h []float64 `json:"latency_trend_6h"`
}

type DashboardAlertOverview struct {
	OfflineCount  int `json:"offline_count"`
	LoadCount     int `json:"load_count"`
	LatencyCount  int `json:"latency_count"`
	ExpiringCount int `json:"expiring_count"`
}

// GetDashboardSummary aggregates all Dashboard KPIs, charts, and renewal calendar.
func (s *Service) GetDashboardSummary(ctx context.Context, calYear, calMonth int, currency string) (*DashboardSummary, error) {
	nowUTC := s.now().UTC()
	nowCST := nowUTC.In(BeijingTZ)
	if calYear <= 0 {
		calYear = nowCST.Year()
	}
	if calMonth <= 0 || calMonth > 12 {
		calMonth = int(nowCST.Month())
	}
	if currency == "" {
		currency = "CNY"
	}

	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	status := DashboardServerStatus{Total: len(servers)}
	for _, srv := range servers {
		if srv.Online {
			status.Online++
		} else {
			status.Offline++
		}
	}

	// Today's hourly traffic & live rates across all nodes.
	todayStr := nowCST.Format("2006-01-02")
	var hourlyUp [24]int64
	var hourlyDown [24]int64
	var inRate, outRate uint64
	var rttSum float64
	var rttCount int
	var trendSums [6]float64
	var trendCounts [6]int
	var recentRTTs []float64
	cutoff6h := nowUTC.Add(-6 * time.Hour)

	s.mu.RLock()
	for _, nt := range s.telemetry {
		if nt.latest != nil {
			inRate += nt.latest.Metrics.NetInRate
			outRate += nt.latest.Metrics.NetOutRate
		}
		if nt.hourlyDate == todayStr {
			for h := 0; h < 24; h++ {
				hourlyUp[h] += nt.hourlyUp[h]
				hourlyDown[h] += nt.hourlyDown[h]
			}
		}
		for _, pts := range nt.pingSamples {
			if len(pts) > 0 {
				last := pts[len(pts)-1]
				if last.rttMs > 0 {
					rttSum += last.rttMs
					rttCount++
				}
			}
			for _, pt := range pts {
				if pt.rttMs <= 0 || pt.ts.Before(cutoff6h) {
					continue
				}
				age := nowUTC.Sub(pt.ts)
				if age < 0 {
					age = 0
				}
				bucket := 5 - int(age/time.Hour)
				if bucket < 0 {
					bucket = 0
				}
				if bucket > 5 {
					bucket = 5
				}
				trendSums[bucket] += pt.rttMs
				trendCounts[bucket]++
				recentRTTs = append(recentRTTs, math.Round(pt.rttMs*100)/100)
			}
		}
	}
	s.mu.RUnlock()

	latencyTrend6h := make([]float64, 0, 6)
	nonZeroBuckets := 0
	for i := 0; i < 6; i++ {
		if trendCounts[i] > 0 {
			nonZeroBuckets++
		}
	}
	if nonZeroBuckets >= 2 {
		for i := 0; i < 6; i++ {
			if trendCounts[i] > 0 {
				latencyTrend6h = append(latencyTrend6h, math.Round((trendSums[i]/float64(trendCounts[i]))*100)/100)
			} else {
				latencyTrend6h = append(latencyTrend6h, 0)
			}
		}
	} else if len(recentRTTs) > 0 {
		// Newly started panel (< 1h of probe history): plot the most recent up to 6 probe readings so the chart renders immediately.
		start := 0
		if len(recentRTTs) > 6 {
			start = len(recentRTTs) - 6
		}
		latencyTrend6h = append(latencyTrend6h, recentRTTs[start:]...)
	}

	// Build cumulative hourly traffic curve up to the current CST hour (never emitting future 0-filled hours).
	curHour := nowCST.Hour()
	if curHour < 0 {
		curHour = 0
	}
	if curHour > 23 {
		curHour = 23
	}
	var memUpTotal, memDownTotal int64
	for h := 0; h <= curHour; h++ {
		memUpTotal += hourlyUp[h]
		memDownTotal += hourlyDown[h]
	}

	// Supplement today total from daily ledger if panel restarted mid-day so cumulative curve never resets to 0.
	var ledgerUp, ledgerDown int64
	_ = s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0)
		FROM traffic_daily_ledgers
		WHERE biz_date = ?
	`, todayStr).Scan(&ledgerUp, &ledgerDown)
	baseUp := int64(0)
	if ledgerUp > memUpTotal {
		baseUp = ledgerUp - memUpTotal
	}
	baseDown := int64(0)
	if ledgerDown > memDownTotal {
		baseDown = ledgerDown - memDownTotal
	}

	hourly := make([]HourlyTrafficPoint, 0, curHour+1)
	cumUp := baseUp
	cumDown := baseDown
	for h := 0; h <= curHour; h++ {
		cumUp += hourlyUp[h]
		cumDown += hourlyDown[h]
		hourly = append(hourly, HourlyTrafficPoint{
			Hour:          h,
			UploadBytes:   cumUp,
			DownloadBytes: cumDown,
		})
	}
	todayUp := cumUp
	todayDown := cumDown

	// Database size in bytes split cleanly into main DB file vs WAL + SHM (Prototype L336-339).
	var dbFileBytes, dbWalShmBytes int64
	if s.dbPath != "" {
		if info, statErr := os.Stat(s.dbPath); statErr == nil {
			dbFileBytes = info.Size()
		}
		if walInfo, walErr := os.Stat(s.dbPath + "-wal"); walErr == nil {
			dbWalShmBytes += walInfo.Size()
		}
		if shmInfo, shmErr := os.Stat(s.dbPath + "-shm"); shmErr == nil {
			dbWalShmBytes += shmInfo.Size()
		}
	}
	if dbFileBytes == 0 && dbWalShmBytes == 0 {
		var pageCount, pageSize int64
		_ = s.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pageCount)
		_ = s.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&pageSize)
		dbFileBytes = pageCount * pageSize
	}
	dbBytes := dbFileBytes + dbWalShmBytes

	// Billing overview & renewal calendar.
	monthBill := DashboardMonthBilling{
		Year:     calYear,
		Month:    calMonth,
		Currency: billing.NormalizeCurrency(currency),
	}
	var calCells []billing.DayCalendarCell
	if s.billing != nil {
		if ov, ovErr := s.billing.GetOverview(ctx, calYear, calMonth, currency); ovErr == nil {
			monthBill.PaidMicros = ov.TotalPaidMicros
			monthBill.YearPaidMicros = ov.YearTotalMicros
			monthBill.RemainingPrepaidMicros = ov.RemainingPrepaidMicros
			monthBill.PendingMicros = ov.PendingRenewalMicros
			monthBill.ExpiringSoon = ov.ExpiringWithin30DaysCount
			calCells = ov.DayView
		}
	}

	// Monitor latency target count & recent 24h alert overview (no 3-carrier return-route card).
	var latencyTargets int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM monitor_targets WHERE kind = 'latency'`).Scan(&latencyTargets)
	avgRTT := 0.0
	if rttCount > 0 {
		avgRTT = rttSum / float64(rttCount)
	}

	since24h := db.FormatUTC(nowUTC.Add(-24 * time.Hour))
	var loadAlerts, latencyAlerts int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM alert_events WHERE kind = 'load' AND severity != 'recovery' AND created_at >= ?`, since24h).Scan(&loadAlerts)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM alert_events WHERE kind = 'latency' AND severity != 'recovery' AND created_at >= ?`, since24h).Scan(&latencyAlerts)

	daily30d, err := s.GetAggregateDailyBilledTraffic(ctx, 30)
	if err != nil {
		return nil, err
	}

	return &DashboardSummary{
		ServerStatus: status,
		TodayTraffic: DashboardTodayTraffic{
			UploadBytes:   todayUp,
			DownloadBytes: todayDown,
			TotalBytes:    todayUp + todayDown,
			InRateBPS:     inRate,
			OutRateBPS:    outRate,
		},
		DatabaseBytes:       dbBytes,
		DatabaseFileBytes:   dbFileBytes,
		DatabaseWalShmBytes: dbWalShmBytes,
		MonthBilling:        monthBill,
		LatencyOverview: DashboardLatencyOverview{
			AvgRTTMs:       math.Round(avgRTT*100) / 100,
			TargetCount:    latencyTargets,
			LossAlertCount: latencyAlerts,
			LatencyTrend6h: latencyTrend6h,
		},
		AlertOverview: DashboardAlertOverview{
			OfflineCount:  status.Offline,
			LoadCount:     loadAlerts,
			LatencyCount:  latencyAlerts,
			ExpiringCount: monthBill.ExpiringSoon,
		},
		HourlyToday:     hourly,
		DailyBilled30d:  daily30d,
		RenewalCalendar: calCells,
	}, nil
}

func (s *Service) handleGetServerMetrics(w http.ResponseWriter, r *http.Request) {
	res, err := s.GetServerMetrics(r.Context(), r.PathValue("uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleDashboardSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	year, _ := strconv.Atoi(q.Get("year"))
	month, _ := strconv.Atoi(q.Get("month"))
	sum, err := s.GetDashboardSummary(r.Context(), year, month, q.Get("currency"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, sum)
}

func trimRawSamples(samples *[]MetricSample, cutoff time.Time) {
	idx := 0
	for idx < len(*samples) && (*samples)[idx].Timestamp.Before(cutoff) {
		idx++
	}
	if idx > 0 {
		*samples = append([]MetricSample(nil), (*samples)[idx:]...)
	}
}

func addRollupSample(buckets *[]RollupBucket, start time.Time, cpu, memPct float64, netIn, netOut uint64, cutoff time.Time) {
	n := len(*buckets)
	if n > 0 && (*buckets)[n-1].BucketStart.Equal(start) {
		b := &(*buckets)[n-1]
		b.Count++
		b.CPUSum += cpu
		if cpu < b.CPUMin {
			b.CPUMin = cpu
		}
		if cpu > b.CPUMax {
			b.CPUMax = cpu
		}
		b.MemPctSum += memPct
		b.NetInSum += netIn
		b.NetOutSum += netOut
	} else {
		*buckets = append(*buckets, RollupBucket{
			BucketStart: start,
			Count:       1,
			CPUSum:      cpu,
			CPUMin:      cpu,
			CPUMax:      cpu,
			MemPctSum:   memPct,
			NetInSum:    netIn,
			NetOutSum:   netOut,
		})
	}
	idx := 0
	for idx < len(*buckets) && (*buckets)[idx].BucketStart.Before(cutoff) {
		idx++
	}
	if idx > 0 {
		*buckets = append([]RollupBucket(nil), (*buckets)[idx:]...)
	}
}

func clampUint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}
