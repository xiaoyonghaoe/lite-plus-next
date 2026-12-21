package runtime

import (
	"context"
	"log/slog"
	"math"
	"runtime/debug"
	"time"
)

const (
	DefaultGOGC              = 50
	DefaultFreeOSMemInterval = 10 * time.Minute
	LowMemHostThresholdMB    = 512
)

// MemGuardConfig configures Go runtime GC, THP disablement, and dynamic GOMEMLIMIT.
type MemGuardConfig struct {
	GOGC              int
	FreeOSMemInterval time.Duration
	HostMemMB         uint64
	Logger            *slog.Logger
}

// MemGuardResult reports what runtime memory guards were applied.
type MemGuardResult struct {
	PrevGOGC    int
	AppliedGOGC int
	THPDisabled bool
	THPError    error
	MemLimit    int64
}

// ApplyMemoryGuard sets GOGC=50, disables Transparent Huge Pages on Linux,
// and sets an adaptive GOMEMLIMIT on low-memory hosts (<= 512 MiB).
func ApplyMemoryGuard(cfg MemGuardConfig) MemGuardResult {
	gogc := cfg.GOGC
	if gogc <= 0 {
		gogc = DefaultGOGC
	}
	prev := debug.SetGCPercent(gogc)
	thpDisabled, thpErr := DisableTHP()
	limit := AdjustMemLimit(cfg.HostMemMB, 0)
	if cfg.Logger != nil {
		cfg.Logger.Info("memory guard applied",
			"gogc", gogc,
			"thp_disabled", thpDisabled,
			"mem_limit_bytes", limit,
		)
	}
	return MemGuardResult{
		PrevGOGC:    prev,
		AppliedGOGC: gogc,
		THPDisabled: thpDisabled,
		THPError:    thpErr,
		MemLimit:    limit,
	}
}

// ComputeMemLimit computes the recommended GOMEMLIMIT for a host based on total RAM
// and whether proxy inbounds are actively serving traffic (Spec Appendix A.3).
// Returns math.MaxInt64 (unlimited) for hosts with > 512 MiB RAM.
func ComputeMemLimit(hostMemMB uint64, activeInbounds int) int64 {
	if hostMemMB == 0 || hostMemMB > LowMemHostThresholdMB {
		return math.MaxInt64
	}
	// On <= 512 MiB hosts, keep a tight budget when idle, and dynamically raise
	// the ceiling when proxy inbounds are active to avoid GC thrashing.
	const mib = int64(1024 * 1024)
	if activeInbounds > 0 {
		// Raise ceiling to 45% of host RAM (clamped between 96 MiB and 256 MiB).
		limit := int64(hostMemMB) * mib * 45 / 100
		if limit < 96*mib {
			limit = 96 * mib
		}
		if limit > 256*mib {
			limit = 256 * mib
		}
		return limit
	}
	// Idle probe-only mode: 25% of host RAM (clamped between 48 MiB and 128 MiB).
	limit := int64(hostMemMB) * mib * 25 / 100
	if limit < 48*mib {
		limit = 48 * mib
	}
	if limit > 128*mib {
		limit = 128 * mib
	}
	return limit
}

// AdjustMemLimit applies ComputeMemLimit via runtime/debug.SetMemoryLimit.
func AdjustMemLimit(hostMemMB uint64, activeInbounds int) int64 {
	limit := ComputeMemLimit(hostMemMB, activeInbounds)
	debug.SetMemoryLimit(limit)
	return limit
}

// StartFreeOSMemoryLoop periodically returns unused heap memory to the OS.
func StartFreeOSMemoryLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultFreeOSMemInterval
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				debug.FreeOSMemory()
			}
		}
	}()
}
