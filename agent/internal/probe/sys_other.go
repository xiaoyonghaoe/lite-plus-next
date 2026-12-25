//go:build !linux

package probe

import (
	"runtime"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

var processStart = time.Now()

func collectPlatformMetrics(_ *Collector, _ Config) wsproto.SystemMetricsPayload {
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	osName := runtime.GOOS
	switch osName {
	case "darwin":
		osName = "macOS"
	case "windows":
		osName = "Windows"
	}
	return wsproto.SystemMetricsPayload{
		OS:          osName,
		CPUModel:    runtime.GOOS + "-" + runtime.GOARCH,
		CPUPhysical: runtime.NumCPU(),
		MemUsed:     memStats.Alloc,
		MemTotal:    memStats.Sys,
		Processes:   runtime.NumGoroutine(),
		UptimeSec:   uint64(time.Since(processStart).Seconds()),
	}
}

// ReadHostNetBytes returns 0,0 fallback on non-Linux hosts when direct OS NIC counters are unavailable.
func ReadHostNetBytes(_, _ []string) (rxTotal, txTotal uint64) {
	return 0, 0
}
