package ops

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	monitorSchedulerTick    = 10 * time.Second
	monitorInitialDelay     = 3 * time.Second
	monitorMinIntervalSec   = 15
	monitorMaxConcurrency   = 8
	monitorPingRPCTimeout   = 12 * time.Second
	monitorTraceRPCTimeout  = 40 * time.Second
)

// StartMonitorProbeLoop launches the background scheduler that periodically dispatches
// net.ping (tcping/icmp/httping) and net.traceroute RPCs over ws.Hub to online agents
// for all bound monitor_targets, feeding results into DashboardSummary & alert state machines.
func (s *Service) StartMonitorProbeLoop(ctx context.Context) {
	go func() {
		initTimer := time.NewTimer(monitorInitialDelay)
		select {
		case <-ctx.Done():
			initTimer.Stop()
			return
		case <-initTimer.C:
			s.RunDueMonitorProbes(ctx, s.now().UTC())
		}

		ticker := time.NewTicker(monitorSchedulerTick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.RunDueMonitorProbes(ctx, s.now().UTC())
			}
		}
	}()
}

// RunDueMonitorProbes dispatches all monitor_target × bound-online-node probes whose interval_sec
// has elapsed since the previous run. Returns the number of probes dispatched.
func (s *Service) RunDueMonitorProbes(ctx context.Context, now time.Time) int {
	if s.hub == nil {
		return 0
	}
	onlineList := s.hub.OnlineNodes()
	if len(onlineList) == 0 {
		return 0
	}
	onlineSet := make(map[string]struct{}, len(onlineList))
	for _, u := range onlineList {
		onlineSet[u] = struct{}{}
	}

	targets, err := s.ListMonitorTargets(ctx, "")
	if err != nil || len(targets) == 0 {
		return 0
	}
	targetMap := make(map[string]MonitorTarget, len(targets))
	for _, t := range targets {
		targetMap[t.ID] = t
	}

	rows, err := s.db.QueryContext(ctx, `SELECT target_id, node_uuid FROM monitor_bindings`)
	if err != nil {
		return 0
	}
	type probeJob struct {
		nodeUUID string
		target   MonitorTarget
	}
	var due []probeJob
	for rows.Next() {
		var tid, nuuid string
		if err := rows.Scan(&tid, &nuuid); err != nil {
			continue
		}
		if _, isOnline := onlineSet[nuuid]; !isOnline {
			continue
		}
		t, ok := targetMap[tid]
		if !ok {
			continue
		}
		intervalSec := t.IntervalSec
		if intervalSec < monitorMinIntervalSec {
			intervalSec = monitorMinIntervalSec
		}
		interval := time.Duration(intervalSec) * time.Second
		key := nuuid + ":" + tid

		s.mu.Lock()
		last, exists := s.lastProbeAt[key]
		isDue := !exists || now.Sub(last) >= interval
		if isDue {
			s.lastProbeAt[key] = now
		}
		s.mu.Unlock()

		if isDue {
			due = append(due, probeJob{nodeUUID: nuuid, target: t})
		}
	}
	_ = rows.Close()

	if len(due) == 0 {
		return 0
	}

	sem := make(chan struct{}, monitorMaxConcurrency)
	var wg sync.WaitGroup
	for _, job := range due {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(j probeJob) {
			defer wg.Done()
			defer func() { <-sem }()
			s.executeScheduledProbe(ctx, j.nodeUUID, j.target, now)
		}(job)
	}
	wg.Wait()
	return len(due)
}

func (s *Service) executeScheduledProbe(ctx context.Context, nodeUUID string, t MonitorTarget, now time.Time) {
	if s.hub == nil {
		return
	}
	if t.Kind == "return_route" || t.Mode == "traceroute" {
		resolved, err := validateExternalProbeTarget(ctx, t.Target, t.IPVersion, s.getProbeResolver())
		if err != nil {
			slog.Warn("skipping scheduled traceroute probe with invalid or restricted target",
				"node_uuid", nodeUUID,
				"target_id", t.ID,
				"ip_version", t.IPVersion,
				"err_code", apiErrCode(err),
			)
			return
		}
		port := resolved.Port
		if port <= 0 {
			port = 80
		}
		rpcCtx, cancel := context.WithTimeout(ctx, monitorTraceRPCTimeout)
		defer cancel()
		frame, err := s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeNetTraceroute, wsproto.NetTracerouteRequest{
			Target:    resolved.ResolvedIP,
			IPVersion: resolved.IPVersion,
			MaxHops:   30,
			TimeoutMs: 900,
			Protocol:  "auto",
			Port:      port,
		})
		if err != nil {
			return
		}
		var resp wsproto.NetTracerouteResponse
		if err := frame.DecodePayload(&resp); err != nil {
			return
		}
		if resp.Error != "" && len(resp.Hops) == 0 {
			return
		}
		classifyCtx, ccancel := context.WithTimeout(ctx, 8*time.Second)
		res := ClassifyReturnRouteDetailedContext(classifyCtx, t.ISP, resp.Hops, s.getReturnRouteClassifier())
		ccancel()
		_, _, _ = s.ProcessReturnRouteCheckWithConfidence(ctx, nodeUUID, t.ID, res.Route, res.Confidence, t.ExpectedRoute, 2, 3, now)
		s.evaluateBoundMainlandReachability(ctx, nodeUUID, t, resp, now)
		return
	}

	mode := strings.ToLower(strings.TrimSpace(t.Mode))
	if mode == "" {
		mode = "tcping"
	}
	var (
		resolved resolvedProbeTarget
		err      error
	)
	if mode == "httping" || mode == "http" {
		resolved, err = validateHTTPingTarget(ctx, t.Target, t.IPVersion, s.getProbeResolver())
	} else {
		resolved, err = validateExternalProbeTarget(ctx, t.Target, t.IPVersion, s.getProbeResolver())
	}
	if err != nil {
		slog.Warn("skipping scheduled ping probe with invalid or restricted target",
			"node_uuid", nodeUUID,
			"target_id", t.ID,
			"mode", mode,
			"ip_version", t.IPVersion,
			"err_code", apiErrCode(err),
		)
		return
	}

	rpcCtx, cancel := context.WithTimeout(ctx, monitorPingRPCTimeout)
	defer cancel()
	frame, err := s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeNetPing, wsproto.NetPingRequest{
		Target:     formatPingTargetForAgent(mode, resolved),
		Mode:       t.Mode,
		TimeoutSec: 3,
		Count:      3,
	})
	if err != nil {
		return
	}
	var resp wsproto.NetPingResponse
	if err := frame.DecodePayload(&resp); err != nil {
		return
	}
	s.RecordPingResult(ctx, nodeUUID, t.ID, resp, now)
}

// RecordPingResult ingests a net.ping probe result into telemetry, ping-loss evaluation,
// and adaptive EWMA latency state tracking.
func (s *Service) RecordPingResult(ctx context.Context, nodeUUID, targetID string, resp wsproto.NetPingResponse, now time.Time) {
	if nodeUUID == "" || targetID == "" {
		return
	}
	lossPct := resp.LossPct
	if !resp.OK && lossPct == 0 {
		lossPct = 100
	}
	avgRTT := resp.AvgRTTMs
	if avgRTT < 0 {
		avgRTT = 0
	}
	// EvaluatePingLoss also appends the sample into s.telemetry[nodeUUID].pingSamples[targetID].
	_ = s.EvaluatePingLoss(ctx, nodeUUID, targetID, lossPct, avgRTT, now, 60, 5.0, 2, 300)

	// Advance per-(node,target) EWMA warmup/evaluation machine when a positive RTT is measured.
	if resp.OK && avgRTT > 0 {
		key := nodeUUID + ":" + targetID
		var transition EWMATransition
		var windowAvg float64
		s.mu.Lock()
		mach, ok := s.ewmaMachines[key]
		if !ok {
			mach = NewEWMAStateMachine(DefaultEWMAConfig())
			s.ewmaMachines[key] = mach
		}
		if mach.State == EWMAStateWarming {
			mach.AddWarmupSample(avgRTT)
		} else {
			// Compute window stats from recent telemetry pingSamples in [now-WindowSec, now].
			var sum, minV, maxV float64
			minV = math.MaxFloat64
			count := 0
			cutoff := now.Add(-time.Duration(mach.Cfg.WindowSec) * time.Second)
			if nt, exists := s.telemetry[nodeUUID]; exists {
				for _, pt := range nt.pingSamples[targetID] {
					if pt.ts.Before(cutoff) || pt.rttMs <= 0 {
						continue
					}
					sum += pt.rttMs
					if pt.rttMs < minV {
						minV = pt.rttMs
					}
					if pt.rttMs > maxV {
						maxV = pt.rttMs
					}
					count++
				}
			}
			if count >= mach.Cfg.MinSamples {
				windowAvg = sum / float64(count)
				transition = mach.Evaluate(EWMAWindowStats{
					AvgMs:         windowAvg,
					MinMs:         minV,
					MaxMs:         maxV,
					SampleCount:   count,
					CoverageRatio: 1.0,
				}, now)
			}
		}
		s.mu.Unlock()

		if transition.Event != "" {
			s.handleEWMATransition(ctx, nodeUUID, targetID, windowAvg, transition, now)
		}
	}
}

func (s *Service) lookupMonitorTargetDisplay(ctx context.Context, targetID string) (label, resolvedIP string) {
	var name, rawTarget string
	err := s.db.QueryRowContext(ctx, `SELECT name, target FROM monitor_targets WHERE id = ?`, targetID).Scan(&name, &rawTarget)
	if err != nil {
		return targetID, ""
	}
	name = strings.TrimSpace(name)
	rawTarget = strings.TrimSpace(rawTarget)
	if rawTarget == "" {
		if name != "" {
			return name, ""
		}
		return targetID, ""
	}

	host := rawTarget
	if h, _, splitErr := net.SplitHostPort(rawTarget); splitErr == nil && h != "" {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if ip := net.ParseIP(host); ip != nil {
		resolvedIP = ip.String()
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		if ips, lerr := net.DefaultResolver.LookupIPAddr(lookupCtx, host); lerr == nil && len(ips) > 0 {
			resolvedIP = ips[0].IP.String()
		}
	}

	addrText := rawTarget
	if resolvedIP != "" {
		addrText = resolvedIP
	}
	if name != "" && name != addrText {
		return fmt.Sprintf("%s (%s)", name, addrText), resolvedIP
	}
	return addrText, resolvedIP
}

func (s *Service) handleEWMATransition(ctx context.Context, nodeUUID, targetID string, avgMs float64, tr EWMATransition, now time.Time) {
	sev := notify.SeverityWarning
	isRecovery := false
	title := "延迟异常告警"
	switch tr.Event {
	case "alert_high":
		title = "延迟异常升高告警"
	case "alert_low":
		title = "延迟异常骤降告警"
	case "direction_flip_high":
		title = "延迟异常方向反转 (升高)"
	case "direction_flip_low":
		title = "延迟异常方向反转 (骤降)"
	case "recovery":
		sev = notify.SeverityRecovery
		isRecovery = true
		title = "延迟恢复正常"
	}
	targetLabel, targetIP := s.lookupMonitorTargetDisplay(ctx, targetID)
	cfg := DefaultEWMAConfig()
	s.mu.RLock()
	if m, ok := s.ewmaMachines[nodeUUID+":"+targetID]; ok && m != nil {
		cfg = m.Cfg
	}
	s.mu.RUnlock()
	alertDelta := tr.BaselineMs * cfg.DeviationRatio
	if cfg.MinDeltaMs > alertDelta {
		alertDelta = cfg.MinDeltaMs
	}
	highThresh := tr.BaselineMs + alertDelta
	lowThresh := tr.BaselineMs - alertDelta
	if lowThresh < 0 {
		lowThresh = 0
	}
	recRatio := cfg.RecoveryRatio
	if recRatio <= 0 || recRatio >= cfg.DeviationRatio {
		recRatio = cfg.DeviationRatio * 0.6
	}
	body := fmt.Sprintf("目标 %s 当前 %ds 窗口均延迟 %.1fms (EWMA 基线 %.1fms, 告警阈值 %.1f~%.1fms [±%.0f%%/≥%.0fms], 恢复带 ±%.0f%%, 状态 %s)",
		targetLabel, cfg.WindowSec, avgMs, tr.BaselineMs, lowThresh, highThresh, cfg.DeviationRatio*100, cfg.MinDeltaMs, recRatio*100, tr.State)
	s.insertAlertEvent(ctx, "latency", nodeUUID, sev, title, body, now)

	if s.notifier != nil {
		srvName := s.lookupServerName(ctx, nodeUUID)
		_ = s.notifier.Send(ctx, notify.Event{
			Type:       notify.EventReturnRoute,
			Severity:   sev,
			IsRecovery: isRecovery,
			NodeUUID:   nodeUUID,
			NodeName:   srvName,
			Title:      title,
			Body:       body,
			OccurredAt: now,
			Meta: map[string]any{
				"subtype":     "ewma_latency",
				"target_id":   targetID,
				"target_ip":   targetIP,
				"target":      targetLabel,
				"event":       tr.Event,
				"avg_ms":      avgMs,
				"baseline_ms": tr.BaselineMs,
			},
		})
	}
}

func (s *Service) evaluateBoundMainlandReachability(ctx context.Context, nodeUUID string, t MonitorTarget, resp wsproto.NetTracerouteResponse, now time.Time) {
	if strings.TrimSpace(t.ISP) == "" {
		return
	}
	var checkCN int
	if err := s.db.QueryRowContext(ctx, `SELECT check_cn_reachability FROM monitor_bindings WHERE target_id = ? AND node_uuid = ?`, t.ID, nodeUUID).Scan(&checkCN); err != nil || checkCN != 1 {
		return
	}

	var lastAnchor string
	lastReachableTTL := 0
	trailingTimeouts := 0
	reached := resp.Reached
	targetHost := strings.TrimSpace(t.Target)
	for _, h := range resp.Hops {
		ip := strings.TrimSpace(h.IP)
		if ip == "" || ip == "*" {
			trailingTimeouts++
			continue
		}
		trailingTimeouts = 0
		lastReachableTTL = h.TTL
		lastAnchor = ip
		if h.ASN != "" {
			lastAnchor = lastAnchor + "/" + strings.TrimSpace(h.ASN)
		}
		if targetHost != "" && strings.EqualFold(ip, targetHost) {
			reached = true
		}
	}

	// Estimate recent ping loss for this node/ISP from any ping samples recorded within the last 5 minutes.
	pingLossPct := 0.0
	pingSampleCount := 0
	cutoff := now.Add(-5 * time.Minute)
	s.mu.RLock()
	if nt, ok := s.telemetry[nodeUUID]; ok {
		for _, pts := range nt.pingSamples {
			for _, pt := range pts {
				if pt.ts.Before(cutoff) {
					continue
				}
				pingLossPct += pt.lossPct
				pingSampleCount++
			}
		}
	}
	s.mu.RUnlock()
	if pingSampleCount > 0 {
		pingLossPct /= float64(pingSampleCount)
	}

	ipVer := t.IPVersion
	if ipVer != 6 {
		ipVer = 4
	}
	verdict := s.EvaluateMainlandReachability(nodeUUID, ipVer, s.isNodeConnected(nodeUUID), []ReachabilityCarrierSample{
		{
			ISP:              t.ISP,
			Reached:          reached,
			LastAnchorHop:    lastAnchor,
			LastReachableTTL: lastReachableTTL,
			TrailingTimeouts: trailingTimeouts,
			PingLossPct:      pingLossPct,
			PingSampleCount:  pingSampleCount,
		},
	}, 3)

	if verdict.Event == "suspected_blocked" || verdict.Event == "recovered" {
		sev := notify.SeverityCritical
		isRec := false
		title := fmt.Sprintf("大陆可达性疑似阻断 (IPv%d)", ipVer)
		body := fmt.Sprintf("异常运营商数: %d, 高置信度: %v", verdict.AnomalousISPs, verdict.HighConfidence)
		if verdict.Event == "recovered" {
			sev = notify.SeverityRecovery
			isRec = true
			title = fmt.Sprintf("大陆可达性恢复正常 (IPv%d)", ipVer)
			body = "多运营商回程与连通性已连续恢复"
		}
		s.insertAlertEvent(ctx, "return_route", nodeUUID, sev, title, body, now)
		if s.notifier != nil {
			_ = s.notifier.Send(ctx, notify.Event{
				Type:       notify.EventReturnRoute,
				Severity:   sev,
				IsRecovery: isRec,
				NodeUUID:   nodeUUID,
				NodeName:   s.lookupServerName(ctx, nodeUUID),
				Title:      title,
				Body:       body,
				OccurredAt: now,
				Meta: map[string]any{
					"subtype":         "mainland_reachability",
					"ip_version":      ipVer,
					"high_confidence": verdict.HighConfidence,
				},
			})
		}
	}
}
