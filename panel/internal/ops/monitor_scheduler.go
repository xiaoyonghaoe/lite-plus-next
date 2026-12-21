package ops

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	monitorSchedulerTick    = 10 * time.Second
	monitorInitialDelay     = 3 * time.Second
	monitorMinIntervalSec   = 15
	monitorMaxConcurrency   = 8
	monitorPingRPCTimeout   = 12 * time.Second
	monitorTraceRPCTimeout  = 25 * time.Second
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
		rpcCtx, cancel := context.WithTimeout(ctx, monitorTraceRPCTimeout)
		defer cancel()
		frame, err := s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeNetTraceroute, wsproto.NetTracerouteRequest{
			Target:    t.Target,
			IPVersion: t.IPVersion,
			MaxHops:   24,
			TimeoutMs: 800,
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
		detected := ClassifyReturnRoute(t.ISP, resp.Hops, nil)
		_, _, _ = s.ProcessReturnRouteCheck(ctx, nodeUUID, t.ID, detected, t.ExpectedRoute, 2, 3, now)
		return
	}

	rpcCtx, cancel := context.WithTimeout(ctx, monitorPingRPCTimeout)
	defer cancel()
	frame, err := s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeNetPing, wsproto.NetPingRequest{
		Target:     t.Target,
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
				mach.Evaluate(EWMAWindowStats{
					AvgMs:         sum / float64(count),
					MinMs:         minV,
					MaxMs:         maxV,
					SampleCount:   count,
					CoverageRatio: 1.0,
				}, now)
			}
		}
		s.mu.Unlock()
	}
}
