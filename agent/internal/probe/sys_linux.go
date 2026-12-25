//go:build linux

package probe

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

var (
	linuxOSOnce sync.Once
	linuxOSName string
)

func readLinuxOSName() string {
	linuxOSOnce.Do(func() {
		for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
			if raw, err := os.ReadFile(p); err == nil {
				if parsed := ParseLinuxOSRelease(string(raw)); parsed != "" {
					linuxOSName = parsed
					return
				}
			}
		}
		linuxOSName = "linux"
	})
	return linuxOSName
}

func collectPlatformMetrics(c *Collector, cfg Config) wsproto.SystemMetricsPayload {
	var m wsproto.SystemMetricsPayload
	m.OS = readLinuxOSName()

	// 1. CPU usage + model + physical cores
	m.CPUUsage = sampleLinuxCPU(c)
	m.CPUModel, m.CPUPhysical = readLinuxCPUInfo()

	// 2. Memory & Swap (htop formula)
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		m.MemUsed, m.MemTotal, m.SwapUsed, m.SwapTotal = ParseProcMeminfo(string(raw), cfg.MemIncludeCache)
	}

	// 3. Load averages
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 3 {
			m.Load1, _ = strconv.ParseFloat(fields[0], 64)
			m.Load5, _ = strconv.ParseFloat(fields[1], 64)
			m.Load15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}

	// 4. Deduplicated disk mounts (ZFS / Btrfs dedup)
	m.DiskUsed, m.DiskTotal = readLinuxDisks(cfg.MountAllowlist)

	// 5. Network rate & totals (virtual NIC filtering)
	inTot, outTot := ReadLinuxNetBytes(cfg.NICAllowlist, cfg.NICDenylist)
	now := time.Now()
	c.mu.Lock()
	if !c.prevNetAt.IsZero() {
		dt := now.Sub(c.prevNetAt).Seconds()
		if dt > 0 {
			if inTot >= c.prevNetIn {
				m.NetInRate = uint64(float64(inTot-c.prevNetIn) / dt)
			}
			if outTot >= c.prevNetOut {
				m.NetOutRate = uint64(float64(outTot-c.prevNetOut) / dt)
			}
		}
	}
	c.prevNetIn = inTot
	c.prevNetOut = outTot
	c.prevNetAt = now
	c.mu.Unlock()
	m.NetInTotal = inTot
	m.NetOutTotal = outTot

	// 6. TCP/UDP connection counts directly from /proc/net/*
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if raw, err := os.ReadFile(p); err == nil {
			m.TCPConns += CountProcNetConns(string(raw))
		}
	}
	for _, p := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		if raw, err := os.ReadFile(p); err == nil {
			m.UDPConns += CountProcNetConns(string(raw))
		}
	}

	// 7. Process count & uptime
	if entries, err := os.ReadDir("/proc"); err == nil {
		for _, e := range entries {
			if e.IsDir() && len(e.Name()) > 0 && e.Name()[0] >= '0' && e.Name()[0] <= '9' {
				m.Processes++
			}
		}
	}
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			if up, err := strconv.ParseFloat(fields[0], 64); err == nil && up > 0 {
				m.UptimeSec = uint64(up)
			}
		}
	}

	return m
}

// ReadHostNetBytes returns cumulative non-virtual NIC rx/tx bytes on Linux.
func ReadHostNetBytes(allowlist, denylist []string) (rxTotal, txTotal uint64) {
	return ReadLinuxNetBytes(allowlist, denylist)
}

// ReadLinuxNetBytes parses /proc/net/dev and sums rx/tx bytes for physical NICs.
func ReadLinuxNetBytes(allowlist, denylist []string) (rxTotal, txTotal uint64) {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if lineNo <= 2 {
			continue
		}
		line := strings.TrimSpace(sc.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if !ShouldIncludeNIC(iface, allowlist, denylist) {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		rxTotal += rx
		txTotal += tx
	}
	return rxTotal, txTotal
}

func sampleLinuxCPU(c *Collector) float64 {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	if !sc.Scan() {
		return 0
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0
	}
	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		v, _ := strconv.ParseUint(fields[i], 10, 64)
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var usage float64
	if c.prevCPUTotal > 0 && total > c.prevCPUTotal {
		dt := float64(total - c.prevCPUTotal)
		di := float64(idle - c.prevCPUIdle)
		usage = (dt - di) / dt * 100.0
		if usage < 0 {
			usage = 0
		}
		if usage > 100 {
			usage = 100
		}
	}
	c.prevCPUTotal = total
	c.prevCPUIdle = idle
	return usage
}

func readLinuxCPUInfo() (model string, physical int) {
	raw, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return "", 0
	}
	cores := make(map[string]struct{})
	var curPhys, curCore string
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			if curPhys != "" || curCore != "" {
				cores[curPhys+":"+curCore] = struct{}{}
				curPhys, curCore = "", ""
			}
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		switch k {
		case "model name", "Hardware":
			if model == "" {
				model = v
			}
		case "physical id":
			curPhys = v
		case "core id":
			curCore = v
		}
	}
	if curPhys != "" || curCore != "" {
		cores[curPhys+":"+curCore] = struct{}{}
	}
	return model, len(cores)
}

func readLinuxDisks(allowlist []string) (uint64, uint64) {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return 0, 0
	}
	var entries []MountEntry
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		var st syscall.Statfs_t
		if err := syscall.Statfs(fields[1], &st); err != nil {
			continue
		}
		total := st.Blocks * uint64(st.Bsize)
		avail := st.Bfree * uint64(st.Bsize)
		used := uint64(0)
		if total > avail {
			used = total - avail
		}
		entries = append(entries, MountEntry{
			Device:     fields[0],
			Mountpoint: fields[1],
			FSType:     fields[2],
			TotalBytes: total,
			UsedBytes:  used,
		})
	}
	used, total := DeduplicateMounts(entries, allowlist)
	// Container fallback: when rootfs is overlay/tmpfs with no physical block mount,
	// stat "/" directly so containerized agents report real root filesystem usage.
	if total == 0 && len(allowlist) == 0 {
		var st syscall.Statfs_t
		if err := syscall.Statfs("/", &st); err == nil && st.Blocks > 0 && st.Bsize > 0 {
			total = st.Blocks * uint64(st.Bsize)
			avail := st.Bfree * uint64(st.Bsize)
			if total > avail {
				used = total - avail
			}
		}
	}
	return used, total
}
