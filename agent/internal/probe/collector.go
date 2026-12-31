package probe

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

var (
	defaultIPv4Endpoints = []string{
		"https://api4.ipify.org",
		"https://ipv4.icanhazip.com",
		"https://4.ident.me",
	}
	defaultIPv6Endpoints = []string{
		"https://api6.ipify.org",
		"https://ipv6.icanhazip.com",
		"https://6.ident.me",
	}
)

// MountEntry describes a mounted filesystem for deduplicated disk aggregation.
type MountEntry struct {
	Device     string
	Mountpoint string
	FSType     string
	TotalBytes uint64
	UsedBytes  uint64
}

// Config configures runtime probe collection parameters (updatable via agent.config.apply).
type Config struct {
	AgentVersion      string
	MemIncludeCache   bool
	EnableGPU         bool
	NICAllowlist      []string
	NICDenylist       []string
	MountAllowlist    []string
	ReportIntervalSec int
	IntervalMode      string
	XrayVersionFn     func() string
	SingVersionFn     func() string
	CapsFn            func(context.Context) *wsproto.AgentCaps
	UpgradeStatusFn   func() (activeConns, idleSec int, state, stagedVer, errMsg string)
	OnPublicIPChanged func(ipv4, ipv6 string)
	// Ledger optionally persists reboot-safe cumulative monthly host traffic (net_static.json).
	Ledger *TrafficLedger
}

// Collector gathers all 21 built-in system metrics with Linux htop memory, ZFS/Btrfs mount dedup,
// virtual NIC filtering, /proc/net conn counts, GPU metrics, and dual-stack public IP detection.
type Collector struct {
	mu  sync.RWMutex
	cfg Config

	prevCPUTotal uint64
	prevCPUIdle  uint64
	prevNetIn    uint64
	prevNetOut   uint64
	prevNetAt    time.Time

	lastIPv4      string
	lastIPv6      string
	lastIPCheckAt time.Time
	httpClient    *http.Client
}

// NewCollector creates a system metrics Collector.
func NewCollector(cfg Config) *Collector {
	if cfg.IntervalMode == "" {
		cfg.IntervalMode = wsproto.IntervalModeIdle
	}
	return &Collector{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 4 * time.Second},
	}
}

// ApplyAgentConfig updates runtime probe settings from agent.config.apply.
func (c *Collector) ApplyAgentConfig(p wsproto.AgentConfigApplyPayload) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.ReportIntervalSec > 0 && p.ReportIntervalSec <= 3600 {
		c.cfg.ReportIntervalSec = p.ReportIntervalSec
	}
	if p.IntervalMode == wsproto.IntervalModeFast || p.IntervalMode == wsproto.IntervalModeIdle {
		c.cfg.IntervalMode = p.IntervalMode
	}
	c.cfg.MemIncludeCache = p.MemIncludeCache
	c.cfg.EnableGPU = p.EnableGPU
	c.cfg.NICAllowlist = append([]string(nil), p.NICAllowlist...)
	c.cfg.NICDenylist = append([]string(nil), p.NICDenylist...)
	c.cfg.MountAllowlist = append([]string(nil), p.MountAllowlist...)
}

// SetIntervalMode switches between "fast" (1-3s) and "idle" (10-15s) reporting modes.
func (c *Collector) SetIntervalMode(mode string) {
	if mode != wsproto.IntervalModeFast && mode != wsproto.IntervalModeIdle {
		return
	}
	c.mu.Lock()
	c.cfg.IntervalMode = mode
	c.mu.Unlock()
}

// IntervalMode returns the active adaptive reporting mode ("fast" or "idle").
func (c *Collector) IntervalMode() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.IntervalMode
}

// CurrentInterval returns the effective metrics.system reporting cadence.
func (c *Collector) CurrentInterval() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cfg.IntervalMode == wsproto.IntervalModeFast {
		if c.cfg.ReportIntervalSec > 0 && c.cfg.ReportIntervalSec < 2 {
			return time.Duration(c.cfg.ReportIntervalSec) * time.Second
		}
		return 2 * time.Second
	}
	if c.cfg.ReportIntervalSec > 0 {
		return time.Duration(c.cfg.ReportIntervalSec) * time.Second
	}
	return 12 * time.Second
}

// NICFilters returns copies of the currently active NIC allowlist and denylist.
func (c *Collector) NICFilters() (allowlist, denylist []string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.cfg.NICAllowlist...), append([]string(nil), c.cfg.NICDenylist...)
}

// Collect gathers a complete SystemMetricsPayload snapshot.
func (c *Collector) Collect(ctx context.Context) wsproto.SystemMetricsPayload {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	snap := collectPlatformMetrics(c, cfg)
	// Wire reboot-safe TrafficLedger (net_static.json) into reported totals when attached,
	// so host reboots NEVER reset cumulative billing-cycle NetInTotal/NetOutTotal to 0.
	if cfg.Ledger != nil {
		cycleRx, cycleTx := cfg.Ledger.RecordSample(snap.NetInTotal, snap.NetOutTotal)
		snap.NetInTotal = cycleRx
		snap.NetOutTotal = cycleTx
	}
	snap.IntervalMode = cfg.IntervalMode
	snap.Arch = runtime.GOARCH
	if strings.TrimSpace(snap.OS) == "" {
		snap.OS = runtime.GOOS
	}
	snap.CPUCores = runtime.NumCPU()
	if snap.CPUPhysical <= 0 {
		snap.CPUPhysical = snap.CPUCores
	}
	snap.AgentVersion = cfg.AgentVersion
	if cfg.XrayVersionFn != nil {
		snap.XrayVersion = cfg.XrayVersionFn()
	}
	if cfg.SingVersionFn != nil {
		snap.SingVersion = cfg.SingVersionFn()
	}
	if cfg.CapsFn != nil {
		snap.Capabilities = cfg.CapsFn(ctx)
	}
	if cfg.UpgradeStatusFn != nil {
		snap.ActiveProxyConns, snap.IdleSeconds, snap.UpgradeState, snap.StagedVersion, snap.UpgradeError = cfg.UpgradeStatusFn()
	}
	if cfg.EnableGPU {
		snap.GPUs = CollectGPUs(ctx)
	}

	c.mu.RLock()
	snap.PublicIPv4 = c.lastIPv4
	snap.PublicIPv6 = c.lastIPv6
	c.mu.RUnlock()
	return snap
}

// ParseLinuxOSRelease extracts a human-readable distro name (e.g. "Debian GNU/Linux 13 (trixie)")
// from /etc/os-release content so dashboards & CFSM probe themes can match OS icons accurately.
func ParseLinuxOSRelease(raw string) string {
	var prettyName, name, versionID, id string
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		switch k {
		case "PRETTY_NAME":
			prettyName = v
		case "NAME":
			name = v
		case "VERSION_ID":
			versionID = v
		case "ID":
			id = v
		}
	}
	if prettyName != "" {
		return prettyName
	}
	if name != "" {
		if versionID != "" {
			return name + " " + versionID
		}
		return name
	}
	return id
}

// RefreshPublicIPs probes dual-stack public IPv4/IPv6 addresses and fires OnPublicIPChanged on change.
func (c *Collector) RefreshPublicIPs(ctx context.Context) (string, string, bool) {
	var wg sync.WaitGroup
	var ip4, ip6 string
	wg.Add(2)
	go func() {
		defer wg.Done()
		ip4 = c.probePublicIP(ctx, defaultIPv4Endpoints, false)
	}()
	go func() {
		defer wg.Done()
		ip6 = c.probePublicIP(ctx, defaultIPv6Endpoints, true)
	}()
	wg.Wait()

	c.mu.Lock()
	changed := (ip4 != "" && ip4 != c.lastIPv4) || (ip6 != "" && ip6 != c.lastIPv6)
	hadPrev := c.lastIPv4 != "" || c.lastIPv6 != ""
	if ip4 != "" {
		c.lastIPv4 = ip4
	}
	if ip6 != "" {
		c.lastIPv6 = ip6
	}
	c.lastIPCheckAt = time.Now().UTC()
	cb := c.cfg.OnPublicIPChanged
	cur4, cur6 := c.lastIPv4, c.lastIPv6
	c.mu.Unlock()

	if changed && hadPrev && cb != nil {
		cb(cur4, cur6)
	}
	return cur4, cur6, changed && hadPrev
}

func (c *Collector) probePublicIP(ctx context.Context, endpoints []string, wantV6 bool) string {
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(string(raw)))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if wantV6 && !addr.Is6() {
			continue
		}
		if !wantV6 && !addr.Is4() {
			continue
		}
		return addr.String()
	}
	return ""
}

// ParseProcMeminfo computes Linux memory and swap usage using the htop formula by default:
// Used = MemTotal - MemFree - Buffers - Cached - SReclaimable + Shmem
// When includeCache is true: Used = MemTotal - MemFree.
func ParseProcMeminfo(raw string, includeCache bool) (memUsed, memTotal, swapUsed, swapTotal uint64) {
	vals := make(map[string]uint64)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		vals[key] = kb * 1024
	}
	memTotal = vals["MemTotal"]
	memFree := vals["MemFree"]
	buffers := vals["Buffers"]
	cached := vals["Cached"]
	sReclaim := vals["SReclaimable"]
	shmem := vals["Shmem"]

	if includeCache {
		if memTotal > memFree {
			memUsed = memTotal - memFree
		}
	} else {
		// htop formula: non-cache used memory = MemTotal - MemFree - Buffers - Cached - SReclaimable + Shmem
		reclaimable := memFree + buffers + cached + sReclaim
		if memTotal+shmem > reclaimable {
			memUsed = memTotal + shmem - reclaimable
		}
	}
	swapTotal = vals["SwapTotal"]
	swapFree := vals["SwapFree"]
	if swapTotal > swapFree {
		swapUsed = swapTotal - swapFree
	}
	return memUsed, memTotal, swapUsed, swapTotal
}

var ignoredFSTypes = map[string]struct{}{
	"tmpfs": {}, "devtmpfs": {}, "proc": {}, "sysfs": {}, "cgroup": {}, "cgroup2": {},
	"overlay": {}, "squashfs": {}, "ramfs": {}, "debugfs": {}, "tracefs": {}, "securityfs": {},
	"pstore": {}, "autofs": {}, "mqueue": {}, "hugetlbfs": {}, "fusectl": {}, "configfs": {},
	"nsfs": {}, "rpc_pipefs": {}, "binfmt_misc": {}, "devpts": {}, "efivarfs": {}, "bpf": {},
}

// DeduplicateMounts filters out virtual/container filesystems, enforces optional MountAllowlist,
// and deduplicates ZFS pools (pool/dataset -> pool) and Btrfs subvolumes (same backing device)
// so total disk space is never double-counted (Spec Section 4.2).
func DeduplicateMounts(entries []MountEntry, mountAllowlist []string) (usedTotal, sizeTotal uint64) {
	allowSet := make(map[string]struct{}, len(mountAllowlist))
	for _, m := range mountAllowlist {
		if t := strings.TrimSpace(m); t != "" {
			allowSet[filepath.Clean(t)] = struct{}{}
		}
	}

	seenKey := make(map[string]struct{})
	for _, e := range entries {
		fs := strings.ToLower(strings.TrimSpace(e.FSType))
		if _, ignored := ignoredFSTypes[fs]; ignored {
			continue
		}
		if strings.HasPrefix(e.Mountpoint, "/proc") || strings.HasPrefix(e.Mountpoint, "/sys") ||
			strings.HasPrefix(e.Mountpoint, "/dev") || strings.HasPrefix(e.Mountpoint, "/run") ||
			strings.Contains(e.Mountpoint, "/docker/") || strings.Contains(e.Mountpoint, "/containerd/") {
			continue
		}
		if len(allowSet) > 0 {
			if _, ok := allowSet[filepath.Clean(e.Mountpoint)]; !ok {
				continue
			}
		}

		dedupKey := e.Device
		switch fs {
		case "zfs":
			// All ZFS datasets in the same zpool share the pool's capacity ("zroot/ROOT/default" -> "zfs:zroot").
			pool := strings.SplitN(e.Device, "/", 2)[0]
			dedupKey = "zfs:" + pool
		case "btrfs":
			// All Btrfs subvolumes mounted from the same block device share capacity.
			dedupKey = "btrfs:" + e.Device
		default:
			if dedupKey == "" {
				dedupKey = e.Mountpoint
			}
		}
		if _, dup := seenKey[dedupKey]; dup {
			continue
		}
		seenKey[dedupKey] = struct{}{}
		usedTotal += e.UsedBytes
		sizeTotal += e.TotalBytes
	}
	return usedTotal, sizeTotal
}

var virtualNICPrefixes = []string{
	"lo", "docker", "veth", "br-", "virbr", "cni", "flannel", "kube",
	"wg", "tun", "tap", "tailscale", "wt", "zt", "utun", "awdl", "llw", "bridge",
}

// ShouldIncludeNIC filters virtual NICs and applies optional allowlist/denylist.
func ShouldIncludeNIC(name string, allowlist, denylist []string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	for _, d := range denylist {
		if strings.EqualFold(strings.TrimSpace(d), n) {
			return false
		}
	}
	if len(allowlist) > 0 {
		for _, a := range allowlist {
			if strings.EqualFold(strings.TrimSpace(a), n) {
				return true
			}
		}
		return false
	}
	for _, pfx := range virtualNICPrefixes {
		if n == pfx || strings.HasPrefix(n, pfx) {
			return false
		}
	}
	return true
}

// CountProcNetConns counts non-header connection lines in Linux /proc/net/{tcp,tcp6,udp,udp6}.
func CountProcNetConns(raw string) int {
	sc := bufio.NewScanner(strings.NewReader(raw))
	count := 0
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			continue // skip header
		}
		count++
	}
	return count
}

// gpuCmdRunner executes external GPU CLI tools (overridable in unit tests).
var gpuCmdRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	if _, err := exec.LookPath(name); err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, name, args...).Output()
}

// CollectGPUs queries NVIDIA (nvidia-smi) and AMD (rocm-smi) GPUs when available.
func CollectGPUs(ctx context.Context) []wsproto.GPUMetric {
	var all []wsproto.GPUMetric
	if out, err := gpuCmdRunner(ctx, "nvidia-smi",
		"--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
		"--format=csv,noheader,nounits"); err == nil {
		all = append(all, ParseNvidiaSMICSV(string(out))...)
	}
	if out, err := gpuCmdRunner(ctx, "rocm-smi",
		"--showproductname", "--showuse", "--showmeminfo", "vram", "--showtemp", "--json"); err == nil {
		all = append(all, ParseRocmSMIJSON(string(out))...)
	}
	return all
}

// ParseRocmSMIJSON parses `rocm-smi --showproductname --showuse --showmeminfo vram --showtemp --json` output.
func ParseRocmSMIJSON(raw string) []wsproto.GPUMetric {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var cards map[string]map[string]any
	if err := json.Unmarshal([]byte(raw), &cards); err != nil {
		return nil
	}
	keys := make([]string, 0, len(cards))
	for k := range cards {
		if strings.HasPrefix(strings.ToLower(k), "card") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	var out []wsproto.GPUMetric
	for _, k := range keys {
		fields := cards[k]
		if len(fields) == 0 {
			continue
		}
		name := firstStringField(fields, "Card series", "Card Series", "Card model", "Card Model", "Marketing Name")
		if name == "" {
			name = "AMD " + k
		}
		util := firstFloatField(fields, "GPU use (%)", "GFX Activity")
		temp := firstFloatField(fields,
			"Temperature (Sensor edge) (C)",
			"Temperature (Sensor junction) (C)",
			"Temperature (Sensor memory) (C)",
		)
		memUsedBytes := firstFloatField(fields, "VRAM Total Used Memory (B)")
		memTotalBytes := firstFloatField(fields, "VRAM Total Memory (B)")
		out = append(out, wsproto.GPUMetric{
			Name:        name,
			UtilPercent: util,
			MemUsedMB:   uint64(memUsedBytes / (1024 * 1024)),
			MemTotalMB:  uint64(memTotalBytes / (1024 * 1024)),
			TempC:       temp,
		})
	}
	return out
}

func firstStringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s := strings.TrimSpace(stringifyAny(v)); s != "" {
				return s
			}
		}
	}
	return ""
}

func firstFloatField(m map[string]any, keys ...string) float64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch t := v.(type) {
			case float64:
				return t
			case string:
				clean := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(t), "%"))
				if f, err := strconv.ParseFloat(clean, 64); err == nil {
					return f
				}
			}
		}
	}
	return 0
}

func stringifyAny(v any) string {
	switch t := v.(type) {
	case string:
		return t
	default:
		return ""
	}
}

// ParseNvidiaSMICSV parses nvidia-smi CSV output into GPUMetric entries.
func ParseNvidiaSMICSV(raw string) []wsproto.GPUMetric {
	var out []wsproto.GPUMetric
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 5 {
			continue
		}
		util, _ := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		memUsed, _ := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
		memTotal, _ := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
		temp, _ := strconv.ParseFloat(strings.TrimSpace(parts[4]), 64)
		out = append(out, wsproto.GPUMetric{
			Name:        strings.TrimSpace(parts[0]),
			UtilPercent: util,
			MemUsedMB:   memUsed,
			MemTotalMB:  memTotal,
			TempC:       temp,
		})
	}
	return out
}
