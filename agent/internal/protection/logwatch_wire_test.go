package protection

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type stubProtBackend struct{}

func (s *stubProtBackend) ApplyNFT(context.Context, string) error { return nil }
func (s *stubProtBackend) ExecNFT(context.Context, []string) error { return nil }
func (s *stubProtBackend) Available() bool { return true }

func TestLogWatcherTailAllAndRecordHitBansAndNotifies(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "nginx.log")
	if err := os.WriteFile(logFile, nil, 0o600); err != nil {
		t.Fatalf("create log file: %v", err)
	}

	var hitEvents []map[string]any
	mgr := NewManager(Config{
		Backend: &stubProtBackend{},
		OnHit: func(meta map[string]any) {
			hitEvents = append(hitEvents, meta)
		},
	})
	_, err := mgr.Apply(context.Background(), wsproto.ProtectionApplyPayload{
		Revision:       1,
		Enabled:        true,
		RuntimeEnabled: true,
		WhitelistCIDRs: []string{"192.0.2.1/32"},
	})
	if err != nil {
		t.Fatalf("mgr.Apply: %v", err)
	}

	lw := NewLogWatcher(filepath.Join(dir, "cursors.json"))
	if err := lw.Configure(
		[]LogSourceConfig{{ID: "src-nginx", Format: LogFormatNginxComb, Path: logFile, DeployMode: "direct"}},
		[]L7PolicyRule{{
			ID:               "pol-freq",
			SourceID:         "src-nginx",
			Mode:             "enforce",
			RequestThreshold: 3,
			RequestWindowSec: 60,
			BanDurationSec:   300,
			GroupID:          "grp-1",
		}},
	); err != nil {
		t.Fatalf("lw.Configure: %v", err)
	}

	lines := "" +
		`198.51.100.88 - - [21/Dec/2026:12:00:01 +0000] "GET /login HTTP/1.1" 404 123` + "\n" +
		`198.51.100.88 - - [21/Dec/2026:12:00:02 +0000] "GET /login HTTP/1.1" 404 123` + "\n" +
		`198.51.100.88 - - [21/Dec/2026:12:00:03 +0000] "GET /login HTTP/1.1" 404 123` + "\n"
	if err := os.WriteFile(logFile, []byte(lines), 0o600); err != nil {
		t.Fatalf("write log lines: %v", err)
	}

	hits := lw.TailAllOnce()
	if len(hits) != 1 || hits[0].IP != "198.51.100.88" {
		t.Fatalf("expected 1 L7 hit for 198.51.100.88, got %+v", hits)
	}
	for _, h := range hits {
		mgr.RecordHit(context.Background(), h)
	}

	bans := mgr.ActiveBans()
	if _, ok := bans["198.51.100.88"]; !ok {
		t.Fatalf("expected 198.51.100.88 banned in protection manager, got %+v", bans)
	}
	if len(hitEvents) != 1 || hitEvents[0]["ip"] != "198.51.100.88" || hitEvents[0]["group_id"] != "grp-1" {
		t.Fatalf("expected onHit event emitted with ip & group_id, got %+v", hitEvents)
	}
}
