package ops

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/billing"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	rawRingRetention = 15 * time.Minute
	rollup1mKeep     = 48 * time.Hour
	rollup5mKeep     = 14 * 24 * time.Hour
	rollup1hKeep     = 14 * 24 * time.Hour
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
	latest      *MetricSample
	raw         []MetricSample
	rollup1m    []RollupBucket
	rollup5m    []RollupBucket
	rollup1h    []RollupBucket
	hourlyDate  string
	hourlyUp    [24]int64
	hourlyDown  [24]int64
	pingSamples map[string][]pingMetricPoint // targetID -> recent points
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
	now := s.now().UTC()
	if frame.TS > 0 {
		ts := time.Unix(frame.TS, 0).UTC()
		// Accept agent timestamp when within 10 minutes of panel clock; otherwise use panel clock.
		if d := now.Sub(ts); d > -10*time.Minute && d < 10*time.Minute {
			now = ts
		}
	}

	// 1. Update server metadata (IP, region, capabilities, last_seen_at).
	var oldIP4, oldIP6 string
	_ = s.db.QueryRowContext(ctx, `SELECT ipv4, ipv6 FROM servers WHERE uuid = ?`, nodeUUID).Scan(&oldIP4, &oldIP6)
	ipChanged := (payload.PublicIPv4 != "" && payload.PublicIPv4 != oldIP4) ||
		(payload.PublicIPv6 != "" && payload.PublicIPv6 != oldIP6)

	nowStr := db.FormatUTC(now)
	capsBytes := "{}"
	if payload.Capabilities != nil {
		if b, err := json.Marshal(payload.Capabilities); err == nil {
			capsBytes = string(b)
		}
	}
	_, _ = s.db.ExecContext(ctx, `
		UPDATE servers SET
			ipv4 = CASE WHEN ? != '' THEN ? ELSE ipv4 END,
			ipv6 = CASE WHEN ? != '' THEN ? ELSE ipv6 END,
			region = CASE WHEN ? != '' THEN ? ELSE region END,
			capabilities_json = CASE WHEN ? != '{}' THEN ? ELSE capabilities_json END,
			online = 1,
			last_seen_at = ?,
			updated_at = ?
		WHERE uuid = ?
	`, payload.PublicIPv4, payload.PublicIPv4, payload.PublicIPv6, payload.PublicIPv6,
		payload.Region, payload.Region, capsBytes, capsBytes, nowStr, nowStr, nodeUUID)
	if ipChanged {
		s.mu.RLock()
		cb := s.onIPChanged
		s.mu.RUnlock()
		if cb != nil {
			cb(ctx, nodeUUID)
		}
	}

	// 2. Compute safe traffic delta with glitch/reboot protection.
	s.mu.Lock()
	tsState, ok := s.trafficTrack[nodeUUID]
	if !ok {
		tsState = &trafficSampleState{}
		s.trafficTrack[nodeUUID] = tsState
	}
	deltaUp, deltaDown := ComputeSafeTrafficDelta(tsState, payload.NetOutTotal, payload.NetInTotal, now)

	// 3. Record into raw ring + 3-level rollup + today's hourly traffic.
	nt, ok := s.telemetry[nodeUUID]
	if !ok {
		nt = &nodeTelemetry{pingSamples: make(map[string][]pingMetricPoint)}
		s.telemetry[nodeUUID] = nt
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
	}
	if deltaDown > 0 {
		nt.hourlyDown[hr] += deltaDown
	}
	s.mu.Unlock()

	// 4. Persist traffic daily ledger + evaluate load & stepped traffic alerts.
	if deltaUp > 0 || deltaDown > 0 {
		_ = s.RecordTrafficDelta(ctx, nodeUUID, deltaUp, deltaDown, now)
	}
	s.EvaluateLoadAlertsForNode(ctx, nodeUUID, payload, now)
	s.EvaluateSteppedTrafficAlert(ctx, nodeUUID, now)

	return nil, nil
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
		_, _ = s.db.ExecContext(ctx, `
			UPDATE servers SET
				ipv4 = CASE WHEN ? != '' THEN ? ELSE ipv4 END,
				ipv6 = CASE WHEN ? != '' THEN ? ELSE ipv6 END,
				updated_at = ?
			WHERE uuid = ?
		`, ev.PublicIP4, ev.PublicIP4, ev.PublicIP6, ev.PublicIP6, nowStr, nodeUUID)
		s.mu.RLock()
		cb := s.onIPChanged
		s.mu.RUnlock()
		if cb != nil {
			cb(ctx, nodeUUID)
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
	}

	s.recordAudit(nil, "agent.event."+ev.Kind, "server", nodeUUID, audit.StatusOK, map[string]any{
		"message": ev.Message,
		"ipv4":    ev.PublicIP4,
		"ipv6":    ev.PublicIP6,
		"meta":    ev.Meta,
	})
	return nil, nil
}

// HandleNodeStateChange hooks into ws.Hub.OnNodeState for offline/online grace alerts, auto-renewal on connect, and CF probe sync.
func (s *Service) HandleNodeStateChange(ctx context.Context, nodeUUID string, online bool) {
	s.HandleOfflineOnlineTransition(ctx, nodeUUID, online, s.now().UTC())
	if online && s.billing != nil {
		_, _ = s.billing.RunAutoRenewal(ctx, nodeUUID)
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
	ServerStatus    DashboardServerStatus      `json:"server_status"`
	TodayTraffic    DashboardTodayTraffic      `json:"today_traffic"`
	DatabaseBytes   int64                      `json:"database_bytes"`
	MonthBilling    DashboardMonthBilling      `json:"month_billing"`
	LatencyOverview DashboardLatencyOverview   `json:"latency_overview"`
	AlertOverview   DashboardAlertOverview     `json:"alert_overview"`
	HourlyToday     []HourlyTrafficPoint       `json:"hourly_today"`
	DailyBilled30d  []DailyTrafficPoint        `json:"daily_billed_30d"`
	RenewalCalendar []billing.DayCalendarCell  `json:"renewal_calendar"`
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
	Year            int    `json:"year"`
	Month           int    `json:"month"`
	Currency        string `json:"currency"`
	PaidMicros      int64  `json:"paid_micros"`
	PendingMicros   int64  `json:"pending_micros"`
	ExpiringSoon    int    `json:"expiring_soon"`
}

type DashboardLatencyOverview struct {
	AvgRTTMs        float64 `json:"avg_rtt_ms"`
	TargetCount     int     `json:"target_count"`
	LossAlertCount  int     `json:"loss_alert_count"`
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
		}
	}
	s.mu.RUnlock()

	hourly := make([]HourlyTrafficPoint, 24)
	var todayUp, todayDown int64
	for h := 0; h < 24; h++ {
		todayUp += hourlyUp[h]
		todayDown += hourlyDown[h]
		hourly[h] = HourlyTrafficPoint{
			Hour:          h,
			UploadBytes:   hourlyUp[h],
			DownloadBytes: hourlyDown[h],
		}
	}
	// Supplement today total from daily ledger if panel restarted mid-day.
	var ledgerUp, ledgerDown int64
	_ = s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0)
		FROM traffic_daily_ledgers
		WHERE biz_date = ?
	`, todayStr).Scan(&ledgerUp, &ledgerDown)
	if ledgerUp > todayUp {
		todayUp = ledgerUp
	}
	if ledgerDown > todayDown {
		todayDown = ledgerDown
	}

	// Database size in bytes.
	var dbBytes int64
	if s.dbPath != "" {
		if info, statErr := os.Stat(s.dbPath); statErr == nil {
			dbBytes = info.Size()
		}
	}
	if dbBytes == 0 {
		var pageCount, pageSize int64
		_ = s.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pageCount)
		_ = s.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&pageSize)
		dbBytes = pageCount * pageSize
	}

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
		DatabaseBytes: dbBytes,
		MonthBilling:  monthBill,
		LatencyOverview: DashboardLatencyOverview{
			AvgRTTMs:       avgRTT,
			TargetCount:    latencyTargets,
			LossAlertCount: latencyAlerts,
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
