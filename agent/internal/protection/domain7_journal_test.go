package protection

import (
	"context"
	"path/filepath"
	"testing"
)

func TestLogWatcher_JournalSSHDTailingAndCursorAdvance(t *testing.T) {
	cursorPath := filepath.Join(t.TempDir(), "log_cursor.json")
	w := NewLogWatcher(cursorPath)

	err := w.Configure(
		[]LogSourceConfig{
			{ID: "src-sshd", Format: LogFormatJournal, Path: "journal:sshd", DeployMode: "direct"},
		},
		[]L7PolicyRule{
			{
				ID:               "pol-ssh",
				SourceID:         "src-sshd",
				Mode:             "enforce",
				RequestThreshold: 2,
				RequestWindowSec: 60,
				BanDurationSec:   600,
			},
		},
	)
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}

	var seenCursors []string
	call := 0
	w.SetJournalRunner(func(_ context.Context, unit, afterCursor string) ([]byte, error) {
		if unit != "sshd" {
			t.Fatalf("expected unit sshd, got %q", unit)
		}
		seenCursors = append(seenCursors, afterCursor)
		call++
		if call == 1 {
			return []byte(
				`{"__CURSOR":"cur-1","MESSAGE":"Failed password for invalid user admin from 203.0.113.77 port 51234 ssh2"}` + "\n" +
					`{"__CURSOR":"cur-2","MESSAGE":"Failed password for root from 203.0.113.77 port 51235 ssh2"}` + "\n",
			), nil
		}
		return nil, nil
	})

	hits, err := w.TailFileOnce("src-sshd")
	if err != nil {
		t.Fatalf("TailFileOnce(1): %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("expected 1 ssh_bruteforce hit, got %d (%+v)", len(hits), hits)
	}
	if hits[0].IP != "203.0.113.77" || hits[0].Reason != "ssh_bruteforce" || hits[0].Mode != "enforce" {
		t.Fatalf("unexpected hit: %+v", hits[0])
	}

	// Second poll MUST pass the persisted cursor "cur-2".
	if _, err := w.TailFileOnce("src-sshd"); err != nil {
		t.Fatalf("TailFileOnce(2): %v", err)
	}
	if len(seenCursors) != 2 || seenCursors[0] != "" || seenCursors[1] != "cur-2" {
		t.Fatalf("expected journal cursor progression ['', 'cur-2'], got %v", seenCursors)
	}
}
