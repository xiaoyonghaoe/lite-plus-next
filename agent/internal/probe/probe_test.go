package probe

import (
	"path/filepath"
	"testing"
	"time"
)

func TestHtopMemoryZFSBtrfsDedupNICFilterAndGPU(t *testing.T) {
	meminfo := `MemTotal:       1000000 kB
MemFree:         200000 kB
Buffers:          50000 kB
Cached:          250000 kB
SReclaimable:     50000 kB
Shmem:            30000 kB
SwapTotal:       500000 kB
SwapFree:        400000 kB
`
	// htop used = (1000000 - 200000 - 50000 - 250000 - 50000 + 30000) * 1024 = 480000 * 1024
	used, total, sUsed, sTotal := ParseProcMeminfo(meminfo, false)
	if used != 480000*1024 || total != 1000000*1024 || sUsed != 100000*1024 || sTotal != 500000*1024 {
		t.Fatalf("htop memory mismatch: used=%d total=%d sUsed=%d sTotal=%d", used, total, sUsed, sTotal)
	}
	// includeCache = true -> 1000000 - 200000 = 800000 kB
	usedWithCache, _, _, _ := ParseProcMeminfo(meminfo, true)
	if usedWithCache != 800000*1024 {
		t.Fatalf("expected includeCache used=800000KiB, got %d", usedWithCache)
	}

	// ZFS + Btrfs mount deduplication & virtual FS exclusion.
	mounts := []MountEntry{
		{Device: "tmpfs", Mountpoint: "/tmp", FSType: "tmpfs", TotalBytes: 500, UsedBytes: 100},
		{Device: "zroot/ROOT/default", Mountpoint: "/", FSType: "zfs", TotalBytes: 1000, UsedBytes: 400},
		{Device: "zroot/home", Mountpoint: "/home", FSType: "zfs", TotalBytes: 1000, UsedBytes: 400},
		{Device: "/dev/nvme0n1p2", Mountpoint: "/data", FSType: "btrfs", TotalBytes: 2000, UsedBytes: 500},
		{Device: "/dev/nvme0n1p2", Mountpoint: "/var/lib/sub", FSType: "btrfs", TotalBytes: 2000, UsedBytes: 500},
	}
	dUsed, dTot := DeduplicateMounts(mounts, nil)
	if dUsed != 900 || dTot != 3000 {
		t.Fatalf("expected deduplicated ZFS+Btrfs (used=900, total=3000), got (%d, %d)", dUsed, dTot)
	}

	// Virtual NIC filtering + allow/deny overrides.
	if ShouldIncludeNIC("docker0", nil, nil) || ShouldIncludeNIC("veth1234", nil, nil) || ShouldIncludeNIC("lo", nil, nil) {
		t.Fatal("expected virtual NICs to be excluded")
	}
	if !ShouldIncludeNIC("eth0", nil, nil) || ShouldIncludeNIC("eth0", nil, []string{"eth0"}) {
		t.Fatal("unexpected eth0 filtering")
	}
	if !ShouldIncludeNIC("wg0", []string{"wg0"}, nil) {
		t.Fatal("expected allowlist to explicitly include wg0")
	}

	// /proc/net conn count.
	procNet := "  sl  local_address\n   0: 0100007F:0035\n   1: 00000000:01BB\n"
	if n := CountProcNetConns(procNet); n != 2 {
		t.Fatalf("expected 2 conns, got %d", n)
	}

	// NVIDIA GPU CSV parsing.
	gpus := ParseNvidiaSMICSV("NVIDIA L4, 34, 4096, 24576, 52\n")
	if len(gpus) != 1 || gpus[0].Name != "NVIDIA L4" || gpus[0].UtilPercent != 34 || gpus[0].MemUsedMB != 4096 || gpus[0].TempC != 52 {
		t.Fatalf("unexpected GPU parse: %+v", gpus)
	}
}

func TestTrafficLedgerRebootMonthlyResetAnd31dRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "net_static.json")
	sched := ResetSchedule{ResetDay: 31, ResetTime: "00:00:00", Timezone: "Asia/Shanghai"}

	// End-of-month clamping test: Feb 28 2026 00:01 CST starts cycle 2026-02; Feb 27 23:59 CST is in 2026-01.
	cst := time.FixedZone("CST", 8*3600)
	if ck := ComputeCycleKey(time.Date(2026, 2, 27, 23, 59, 0, 0, cst), sched); ck != "2026-01" {
		t.Fatalf("expected cycle 2026-01 before Feb 28 reset, got %s", ck)
	}
	if ck := ComputeCycleKey(time.Date(2026, 2, 28, 0, 1, 0, 0, cst), sched); ck != "2026-02" {
		t.Fatalf("expected cycle 2026-02 on Feb 28 clamped reset, got %s", ck)
	}

	ledger, err := NewTrafficLedger(path, ResetSchedule{ResetDay: 1, ResetTime: "00:00:00", Timezone: "Asia/Shanghai"})
	if err != nil {
		t.Fatalf("new ledger: %v", err)
	}
	now := time.Date(2026, 3, 15, 10, 0, 0, 0, cst)
	ledger.nowFn = func() time.Time { return now }

	// Baseline sample
	ledger.RecordSample(1000, 2000)
	// Normal increment (+500 rx, +300 tx)
	rx, tx := ledger.RecordSample(1500, 2300)
	if rx != 500 || tx != 300 {
		t.Fatalf("expected cycle (500, 300), got (%d, %d)", rx, tx)
	}
	// Simulated reboot (raw counters reset to 200, 100)
	rx, tx = ledger.RecordSample(200, 100)
	if rx != 700 || tx != 400 {
		t.Fatalf("expected reboot-safe cycle (700, 400), got (%d, %d)", rx, tx)
	}
	if err := ledger.Persist(); err != nil {
		t.Fatalf("persist net_static.json: %v", err)
	}

	// Reload across restart and advance past monthly reset (April 1).
	reloaded, err := NewTrafficLedger(path, ResetSchedule{ResetDay: 1, ResetTime: "00:00:00", Timezone: "Asia/Shanghai"})
	if err != nil {
		t.Fatalf("reload ledger: %v", err)
	}
	reloaded.nowFn = func() time.Time { return time.Date(2026, 4, 1, 0, 5, 0, 0, cst) }
	rx, tx = reloaded.RecordSample(300, 250) // +100 rx, +150 tx in new cycle
	if rx != 100 || tx != 150 {
		t.Fatalf("expected fresh April cycle (100, 150), got (%d, %d)", rx, tx)
	}

	// Verify 31-day retention pruning.
	for d := 0; d < 40; d++ {
		day := time.Date(2026, 4, 1, 12, 0, 0, 0, cst).AddDate(0, 0, d)
		reloaded.nowFn = func() time.Time { return day }
		reloaded.RecordSample(uint64(400+d*10), uint64(300+d*10))
	}
	if gotDays := len(reloaded.Snapshot().Daily); gotDays > LedgerRetentionDays {
		t.Fatalf("expected <= %d daily records retained, got %d", LedgerRetentionDays, gotDays)
	}
}

func TestParseLinuxOSRelease(t *testing.T) {
	deb := "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nID=debian\n"
	if got := ParseLinuxOSRelease(deb); got != "Debian GNU/Linux 13 (trixie)" {
		t.Fatalf("expected Debian GNU/Linux 13 (trixie), got %q", got)
	}
	fallbackName := "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n"
	if got := ParseLinuxOSRelease(fallbackName); got != "Ubuntu 24.04" {
		t.Fatalf("expected Ubuntu 24.04, got %q", got)
	}
	fallbackID := "ID=alpine\n"
	if got := ParseLinuxOSRelease(fallbackID); got != "alpine" {
		t.Fatalf("expected alpine, got %q", got)
	}
}
