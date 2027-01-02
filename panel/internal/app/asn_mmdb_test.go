package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/config"
)

func TestRedactMMDBErr(t *testing.T) {
	winPath := `C:\Users\admin\secret\GeoLite2-ASN.mmdb`
	slashPath := `C:/Users/admin/secret/GeoLite2-ASN.mmdb`

	cases := []struct {
		name      string
		err       error
		path      string
		forbidden []string
		wantSub   string
	}{
		{
			name:      "windows backslash path",
			err:       errors.New("open " + winPath + ": permission denied"),
			path:      winPath,
			forbidden: []string{`Users\admin`, `secret`},
			wantSub:   "GeoLite2-ASN.mmdb",
		},
		{
			name:      "quoted path from %q",
			err:       fmt.Errorf("mmdb: %q is not a regular file", winPath),
			path:      winPath,
			forbidden: []string{`Users`, `secret`, strconv.Quote(winPath)},
			wantSub:   "GeoLite2-ASN.mmdb",
		},
		{
			name:      "forward slash normalized path",
			err:       errors.New("read " + slashPath + ": corrupted header"),
			path:      winPath,
			forbidden: []string{`Users/admin`, `secret`},
			wantSub:   "GeoLite2-ASN.mmdb",
		},
		{
			name:      "direct fs.PathError",
			err:       &fs.PathError{Op: "open", Path: winPath, Err: errors.New("access is denied")},
			path:      winPath,
			forbidden: []string{`Users`, `secret`},
			wantSub:   "open GeoLite2-ASN.mmdb: access is denied",
		},
		{
			name:      "wrapped fs.PathError",
			err:       fmt.Errorf("load asn db: %w", &fs.PathError{Op: "stat", Path: slashPath, Err: errors.New("permission denied")}),
			path:      winPath,
			forbidden: []string{`Users`, `secret`},
			wantSub:   "GeoLite2-ASN.mmdb",
		},
		{
			name:      "case-insensitive windows path",
			err:       errors.New(`open c:\users\admin\secret\geolite2-asn.mmdb: bad file`),
			path:      winPath,
			forbidden: []string{`users`, `secret`},
			wantSub:   "GeoLite2-ASN.mmdb",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactMMDBErr(tc.err, tc.path)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Errorf("redactMMDBErr leaked %q in %q", f, got)
				}
			}
			if !strings.Contains(got, tc.wantSub) {
				t.Errorf("redactMMDBErr = %q, want substring %q", got, tc.wantSub)
			}
		})
	}
}

func TestBuildServerOptionalASNMMDB(t *testing.T) {
	t.Run("missing file is silently skipped", func(t *testing.T) {
		dir := t.TempDir()
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		inst, err := BuildServer(context.Background(), Options{
			Config: config.Config{
				DataDir:       dir,
				DBPath:        filepath.Join(dir, "panel.db"),
				MasterKeyFile: filepath.Join(dir, "master.key"),
				ListenAddr:    "127.0.0.1:0",
			},
			Logger: logger,
		})
		if err != nil {
			t.Fatalf("BuildServer: %v", err)
		}
		defer inst.Shutdown()

		if inst.Ops.HasASNMMDB() {
			t.Fatalf("expected HasASNMMDB() == false when file does not exist")
		}
		if strings.Contains(logBuf.String(), "ASN MMDB") {
			t.Fatalf("expected silent skip on os.ErrNotExist, got log: %s", logBuf.String())
		}
	})

	t.Run("corrupt file logs redacted warning and continues", func(t *testing.T) {
		dir := t.TempDir()
		mmdbDir := filepath.Join(dir, "geodata")
		if err := os.MkdirAll(mmdbDir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		mmdbPath := filepath.Join(mmdbDir, "GeoLite2-ASN.mmdb")
		if err := os.WriteFile(mmdbPath, []byte("not-a-valid-mmdb"), 0o600); err != nil {
			t.Fatalf("write corrupt mmdb: %v", err)
		}
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		inst, err := BuildServer(context.Background(), Options{
			Config: config.Config{
				DataDir:       dir,
				DBPath:        filepath.Join(dir, "panel.db"),
				MasterKeyFile: filepath.Join(dir, "master.key"),
				ListenAddr:    "127.0.0.1:0",
			},
			Logger: logger,
		})
		if err != nil {
			t.Fatalf("BuildServer should continue on corrupt optional ASN MMDB: %v", err)
		}
		defer inst.Shutdown()

		if inst.Ops.HasASNMMDB() {
			t.Fatalf("expected HasASNMMDB() == false for corrupt file")
		}
		logs := logBuf.String()
		if !strings.Contains(logs, "failed to load optional ASN MMDB") {
			t.Fatalf("expected warning log, got: %s", logs)
		}
		if !strings.Contains(logs, "GeoLite2-ASN.mmdb") {
			t.Fatalf("expected basename in log, got: %s", logs)
		}
		if strings.Contains(logs, dir) || strings.Contains(logs, filepath.ToSlash(dir)) {
			t.Fatalf("log leaked absolute host dir %q: %s", dir, logs)
		}
	})

	t.Run("directory_path_logs_redacted_warning", func(t *testing.T) {
		dir := t.TempDir()
		fakeDir := filepath.Join(dir, "geodata", "GeoLite2-ASN.mmdb")
		if err := os.MkdirAll(fakeDir, 0o750); err != nil {
			t.Fatalf("mkdir fake mmdb dir: %v", err)
		}
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		inst, err := BuildServer(context.Background(), Options{
			Config: config.Config{
				DataDir:       dir,
				DBPath:        filepath.Join(dir, "panel.db"),
				MasterKeyFile: filepath.Join(dir, "master.key"),
				ListenAddr:    "127.0.0.1:0",
			},
			Logger: logger,
		})
		if err != nil {
			t.Fatalf("BuildServer should continue on directory ASN MMDB path: %v", err)
		}
		defer inst.Shutdown()

		if inst.Ops.HasASNMMDB() {
			t.Fatalf("expected HasASNMMDB() == false for directory path")
		}
		logs := logBuf.String()
		if !strings.Contains(logs, "failed to load optional ASN MMDB") {
			t.Fatalf("expected warning log, got: %s", logs)
		}
		if !strings.Contains(logs, "GeoLite2-ASN.mmdb") {
			t.Fatalf("expected directory basename in log, got: %s", logs)
		}
		if strings.Contains(logs, dir) || strings.Contains(logs, filepath.ToSlash(dir)) {
			t.Fatalf("log leaked absolute parent dir %q: %s", dir, logs)
		}
	})
}
