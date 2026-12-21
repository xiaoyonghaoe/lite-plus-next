package runtime

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
	"time"
)

func TestLayoutAndAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	l := NewLayout(dir)
	if err := l.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs failed: %v", err)
	}
	for _, p := range []string{l.Root, l.CertsDir(), l.GeodataDir(), l.DecoyDir()} {
		st, err := os.Stat(p)
		if err != nil || !st.IsDir() {
			t.Fatalf("expected dir %s to exist", p)
		}
	}

	target := l.PendingUsagePath()
	if err := AtomicWriteFile(target, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatalf("AtomicWriteFile failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read written file: %v", err)
	}
	if string(got) != `{"ok":true}` {
		t.Fatalf("unexpected content: %s", got)
	}
	if filepath.Base(l.FirewallBootPath()) != "firewall-boot.nft" {
		t.Fatalf("unexpected firewall boot path: %s", l.FirewallBootPath())
	}

	def := NewLayout("")
	if def.Root != DefaultDataDir {
		t.Fatalf("expected default %s, got %s", DefaultDataDir, def.Root)
	}
}

func TestMemoryGuardAndDynamicMemLimit(t *testing.T) {
	prevGC := debug.SetGCPercent(100)
	prevLim := debug.SetMemoryLimit(math.MaxInt64)
	defer func() {
		debug.SetGCPercent(prevGC)
		debug.SetMemoryLimit(prevLim)
	}()

	res := ApplyMemoryGuard(MemGuardConfig{HostMemMB: 256})
	if res.AppliedGOGC != DefaultGOGC {
		t.Fatalf("expected GOGC=%d, got %d", DefaultGOGC, res.AppliedGOGC)
	}
	if res.MemLimit <= 0 || res.MemLimit == math.MaxInt64 {
		t.Fatalf("expected bounded GOMEMLIMIT on 256MB host, got %d", res.MemLimit)
	}

	idleLim := ComputeMemLimit(512, 0)
	activeLim := ComputeMemLimit(512, 2)
	if activeLim <= idleLim {
		t.Fatalf("expected active proxy limit (%d) > idle limit (%d)", activeLim, idleLim)
	}
	if ComputeMemLimit(2048, 0) != math.MaxInt64 {
		t.Fatalf("expected unlimited GOMEMLIMIT for >512MB host")
	}

	ctx, cancel := context.WithCancel(context.Background())
	StartFreeOSMemoryLoop(ctx, 10*time.Millisecond)
	time.Sleep(25 * time.Millisecond)
	cancel()
}
