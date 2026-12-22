package probe

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestCollector_WiredTrafficLedgerAndDynamicNICFilters(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), "net_static.json")
	ledger, err := NewTrafficLedger(ledgerPath, ResetSchedule{
		ResetDay:  1,
		ResetTime: "00:00:00",
		Timezone:  "Asia/Shanghai",
	})
	if err != nil {
		t.Fatalf("NewTrafficLedger: %v", err)
	}

	// Simulate pre-reboot traffic accumulated in ledger (1000 rx, 2000 tx).
	ledger.RecordSample(5000, 8000)
	ledger.RecordSample(6000, 10000)
	if err := ledger.Persist(); err != nil {
		t.Fatalf("Persist: %v", err)
	}

	// Reload from disk (simulating agent + host restart!) and wire into Collector.
	reloaded, err := NewTrafficLedger(ledgerPath, ResetSchedule{
		ResetDay:  1,
		ResetTime: "00:00:00",
		Timezone:  "Asia/Shanghai",
	})
	if err != nil {
		t.Fatalf("reload ledger: %v", err)
	}
	c := NewCollector(Config{
		AgentVersion: "test",
		Ledger:       reloaded,
	})
	c.ApplyAgentConfig(wsproto.AgentConfigApplyPayload{
		NICAllowlist: []string{"eth0"},
		NICDenylist:  []string{"docker0"},
	})
	allow, deny := c.NICFilters()
	if len(allow) != 1 || allow[0] != "eth0" || len(deny) != 1 || deny[0] != "docker0" {
		t.Fatalf("expected NIC filters [eth0]/[docker0], got %v / %v", allow, deny)
	}

	snap := c.Collect(context.Background())
	// Even if raw platform counter after reboot is smaller or 0, CycleRx/CycleTx MUST stay >= 1000 / 2000!
	if snap.NetInTotal < 1000 || snap.NetOutTotal < 2000 {
		t.Fatalf("expected Collector.Collect to preserve reboot-safe ledger totals (>=1000,>=2000), got in=%d out=%d",
			snap.NetInTotal, snap.NetOutTotal)
	}
}

func TestCollectGPUs_AMDRocmSMIJSON(t *testing.T) {
	orig := gpuCmdRunner
	defer func() { gpuCmdRunner = orig }()

	gpuCmdRunner = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "rocm-smi" {
			return []byte(`{
  "card0": {
    "Card series": "AMD Instinct MI250",
    "GPU use (%)": "42",
    "Temperature (Sensor edge) (C)": "61.5",
    "VRAM Total Memory (B)": "68719476736",
    "VRAM Total Used Memory (B)": "17179869184"
  }
}`), nil
		}
		return nil, context.Canceled
	}

	gpus := CollectGPUs(context.Background())
	if len(gpus) != 1 {
		t.Fatalf("expected 1 AMD GPU, got %d (%+v)", len(gpus), gpus)
	}
	g := gpus[0]
	if g.Name != "AMD Instinct MI250" || g.UtilPercent != 42 || g.TempC != 61.5 || g.MemUsedMB != 16384 || g.MemTotalMB != 65536 {
		t.Fatalf("unexpected AMD GPU metric: %+v", g)
	}
}
