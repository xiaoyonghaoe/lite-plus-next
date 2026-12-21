package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
)

const (
	LedgerSampleInterval  = 2 * time.Second
	LedgerPersistInterval = 10 * time.Minute
	LedgerRetentionDays   = 31
)

// DailyTrafficRecord records exact per-day RX/TX totals in net_static.json.
type DailyTrafficRecord struct {
	Date    string `json:"date"` // YYYY-MM-DD in configured reset timezone
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

// NetStaticState is the atomic on-disk format of net_static.json (Spec Section 4.3).
type NetStaticState struct {
	CycleKey    string                        `json:"cycle_key"`
	CycleRx     uint64                        `json:"cycle_rx"`
	CycleTx     uint64                        `json:"cycle_tx"`
	LastRawRx   uint64                        `json:"last_raw_rx"`
	LastRawTx   uint64                        `json:"last_raw_tx"`
	Initialized bool                          `json:"initialized"`
	UpdatedAt   int64                         `json:"updated_at"`
	Daily       map[string]DailyTrafficRecord `json:"daily"`
}

// ResetSchedule configures the monthly traffic billing cycle reset moment.
type ResetSchedule struct {
	ResetDay  int    // 1..31 (0 = no auto reset)
	ResetTime string // "HH:MM:SS" or "HH:MM" (default "00:00:00")
	Timezone  string // IANA TZ (default "Asia/Shanghai")
}

// TrafficLedger samples host NIC counters every 2s, survives reboots without losing
// accumulated traffic, splits monthly reset cycles cleanly, retains 31 daily entries,
// and atomically persists net_static.json every 10 minutes and on graceful shutdown.
type TrafficLedger struct {
	path  string
	nowFn func() time.Time

	mu       sync.Mutex
	schedule ResetSchedule
	state    NetStaticState
}

// NewTrafficLedger loads existing net_static.json (if present) or initializes a fresh ledger.
func NewTrafficLedger(path string, sched ResetSchedule) (*TrafficLedger, error) {
	if sched.Timezone == "" {
		sched.Timezone = "Asia/Shanghai"
	}
	if sched.ResetTime == "" {
		sched.ResetTime = "00:00:00"
	}
	l := &TrafficLedger{
		path:     path,
		nowFn:    func() time.Time { return time.Now().UTC() },
		schedule: sched,
		state: NetStaticState{
			Daily: make(map[string]DailyTrafficRecord),
		},
	}
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
			if err := json.Unmarshal(raw, &l.state); err != nil {
				return nil, fmt.Errorf("parse net_static.json: %w", err)
			}
			if l.state.Daily == nil {
				l.state.Daily = make(map[string]DailyTrafficRecord)
			}
		}
	}
	return l, nil
}

// UpdateSchedule updates the monthly reset schedule dynamically (e.g. via agent.config.apply).
func (l *TrafficLedger) UpdateSchedule(sched ResetSchedule) {
	if sched.Timezone == "" {
		sched.Timezone = "Asia/Shanghai"
	}
	if sched.ResetTime == "" {
		sched.ResetTime = "00:00:00"
	}
	l.mu.Lock()
	l.schedule = sched
	// Anchor current cycle key immediately when reset schedule changes so active cycle isn't wiped.
	l.state.CycleKey = ComputeCycleKey(l.nowFn(), l.schedule)
	l.mu.Unlock()
}

// RecordSample records a raw host NIC cumulative counter observation (rx, tx).
// Detects reboots / counter resets when raw counter drops below last observed raw counter.
func (l *TrafficLedger) RecordSample(rawRx, rawTx uint64) (cycleRx, cycleTx uint64) {
	now := l.nowFn()
	l.mu.Lock()
	defer l.mu.Unlock()

	loc := loadLocation(l.schedule.Timezone)
	localNow := now.In(loc)
	cycleKey := ComputeCycleKey(now, l.schedule)
	dayKey := localNow.Format("2006-01-02")

	if !l.state.Initialized {
		l.state.Initialized = true
		l.state.CycleKey = cycleKey
		l.state.LastRawRx = rawRx
		l.state.LastRawTx = rawTx
		l.state.UpdatedAt = now.Unix()
		return l.state.CycleRx, l.state.CycleTx
	}

	// Monthly reset boundary check.
	if l.state.CycleKey != "" && cycleKey != l.state.CycleKey {
		l.state.CycleKey = cycleKey
		l.state.CycleRx = 0
		l.state.CycleTx = 0
	} else if l.state.CycleKey == "" {
		l.state.CycleKey = cycleKey
	}

	// Reboot / counter wrap safe delta computation.
	var deltaRx, deltaTx uint64
	if rawRx >= l.state.LastRawRx {
		deltaRx = rawRx - l.state.LastRawRx
	} else {
		// Host rebooted or NIC counter reset: treat current raw counter as post-reboot delta.
		deltaRx = rawRx
	}
	if rawTx >= l.state.LastRawTx {
		deltaTx = rawTx - l.state.LastRawTx
	} else {
		deltaTx = rawTx
	}

	l.state.LastRawRx = rawRx
	l.state.LastRawTx = rawTx
	l.state.CycleRx += deltaRx
	l.state.CycleTx += deltaTx
	l.state.UpdatedAt = now.Unix()

	rec := l.state.Daily[dayKey]
	rec.Date = dayKey
	rec.RxBytes += deltaRx
	rec.TxBytes += deltaTx
	l.state.Daily[dayKey] = rec

	l.pruneRetentionLocked(localNow)
	return l.state.CycleRx, l.state.CycleTx
}

// Snapshot returns a copy of the current NetStaticState.
func (l *TrafficLedger) Snapshot() NetStaticState {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := l.state
	cp.Daily = make(map[string]DailyTrafficRecord, len(l.state.Daily))
	for k, v := range l.state.Daily {
		cp.Daily[k] = v
	}
	return cp
}

// Persist atomically writes net_static.json to disk.
func (l *TrafficLedger) Persist() error {
	if l.path == "" {
		return nil
	}
	snap := l.Snapshot()
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return agentrt.AtomicWriteFile(l.path, data, 0o600)
}

// Start runs the 2s host traffic sampler and 10m atomic persistence loop, flushing on ctx cancel.
func (l *TrafficLedger) Start(ctx context.Context, readNetFn func() (uint64, uint64)) {
	sampleTicker := time.NewTicker(LedgerSampleInterval)
	persistTicker := time.NewTicker(LedgerPersistInterval)
	go func() {
		defer sampleTicker.Stop()
		defer persistTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = l.Persist()
				return
			case <-sampleTicker.C:
				rx, tx := readNetFn()
				l.RecordSample(rx, tx)
			case <-persistTicker.C:
				_ = l.Persist()
			}
		}
	}()
}

func (l *TrafficLedger) pruneRetentionLocked(localNow time.Time) {
	if len(l.state.Daily) <= LedgerRetentionDays {
		return
	}
	cutoff := localNow.AddDate(0, 0, -(LedgerRetentionDays - 1)).Format("2006-01-02")
	for d := range l.state.Daily {
		if d < cutoff {
			delete(l.state.Daily, d)
		}
	}
	// Extra safety cap if dates were non-contiguous.
	if len(l.state.Daily) > LedgerRetentionDays {
		keys := make([]string, 0, len(l.state.Daily))
		for k := range l.state.Daily {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i := 0; i < len(keys)-LedgerRetentionDays; i++ {
			delete(l.state.Daily, keys[i])
		}
	}
}

// ComputeCycleKey returns the billing cycle identifier (YYYY-MM) for now under sched,
// applying end-of-month clamping (e.g. reset_day=31 triggers on Feb 28/29).
func ComputeCycleKey(now time.Time, sched ResetSchedule) string {
	loc := loadLocation(sched.Timezone)
	t := now.In(loc)
	if sched.ResetDay <= 0 {
		return "no-reset"
	}
	resetDay := sched.ResetDay
	if resetDay > 31 {
		resetDay = 31
	}
	hour, min, sec := parseHMS(sched.ResetTime)

	lastDayThisMonth := daysInMonth(t.Year(), t.Month())
	effDay := resetDay
	if effDay > lastDayThisMonth {
		effDay = lastDayThisMonth
	}
	boundary := time.Date(t.Year(), t.Month(), effDay, hour, min, sec, 0, loc)
	if t.Before(boundary) {
		prev := t.AddDate(0, -1, 0)
		return fmt.Sprintf("%04d-%02d", prev.Year(), prev.Month())
	}
	return fmt.Sprintf("%04d-%02d", t.Year(), t.Month())
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

func parseHMS(raw string) (h, m, s int) {
	_, _ = fmt.Sscanf(raw, "%d:%d:%d", &h, &m, &s)
	return h, m, s
}

func loadLocation(tz string) *time.Location {
	if loc, err := time.LoadLocation(tz); err == nil {
		return loc
	}
	return time.FixedZone("CST", 8*3600)
}
