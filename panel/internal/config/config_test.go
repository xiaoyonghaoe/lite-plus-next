package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/config"
)

func TestPersistedRandomHighPortGenerationAndReload(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("LITE_DATA_DIR", dataDir)
	t.Setenv("LITE_LISTEN_ADDR", "")
	t.Setenv("LITE_RANDOM_PORT", "true")
	t.Setenv("LITE_TLS_ENABLED", "true")
	t.Setenv("LITE_TLS_DOMAIN", "node1.example.com")
	t.Setenv("LITE_TLS_PUBLIC_IP", "203.0.113.10")
	t.Setenv("LITE_RP_ID", "")

	cfg1 := config.LoadFromEnv()
	portStr1 := config.ExtractListenPort(cfg1.ListenAddr)
	port1, err := strconv.Atoi(portStr1)
	if err != nil {
		t.Fatalf("expected numeric random port, got ListenAddr=%q err=%v", cfg1.ListenAddr, err)
	}
	if port1 < config.RandomHighPortMin || port1 > config.RandomHighPortMax {
		t.Fatalf("expected random high port in %d..%d, got %d", config.RandomHighPortMin, config.RandomHighPortMax, port1)
	}

	// Verify persisted to <DATA_DIR>/panel.port with 0600 permissions.
	portFile := filepath.Join(dataDir, "panel.port")
	info, err := os.Stat(portFile)
	if err != nil {
		t.Fatalf("expected panel.port created: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected panel.port mode 0600, got %o", info.Mode().Perm())
	}
	rawPort, _ := os.ReadFile(portFile)
	if strings.TrimSpace(string(rawPort)) != portStr1 {
		t.Fatalf("panel.port contents mismatch: got %q want %q", strings.TrimSpace(string(rawPort)), portStr1)
	}

	// Verify resolved random high port is automatically added to RPOrigins & StartupURL.
	wantDomainOrigin := "https://node1.example.com:" + portStr1
	wantIPOrigin := "https://203.0.113.10:" + portStr1
	if !slices.Contains(cfg1.RPOrigins, wantDomainOrigin) || !slices.Contains(cfg1.RPOrigins, wantIPOrigin) {
		t.Fatalf("expected RPOrigins to include %q and %q, got %v", wantDomainOrigin, wantIPOrigin, cfg1.RPOrigins)
	}
	if cfg1.StartupURL() != wantDomainOrigin {
		t.Fatalf("expected StartupURL %q, got %q", wantDomainOrigin, cfg1.StartupURL())
	}

	// Second reload MUST reuse exact same persisted port!
	cfg2 := config.LoadFromEnv()
	if cfg2.ListenAddr != cfg1.ListenAddr {
		t.Fatalf("expected restart to reuse persisted port %q, got %q", cfg1.ListenAddr, cfg2.ListenAddr)
	}

	// Explicit non-zero LITE_LISTEN_ADDR with LITE_RANDOM_PORT=false is strictly respected.
	t.Setenv("LITE_RANDOM_PORT", "false")
	t.Setenv("LITE_LISTEN_ADDR", "127.0.0.1:18443")
	cfgExplicit := config.LoadFromEnv()
	if cfgExplicit.ListenAddr != "127.0.0.1:18443" {
		t.Fatalf("expected explicit LITE_LISTEN_ADDR respected, got %q", cfgExplicit.ListenAddr)
	}

	// Explicit :0 triggers persisted random port reuse as well.
	t.Setenv("LITE_LISTEN_ADDR", ":0")
	cfgZero := config.LoadFromEnv()
	if cfgZero.ListenAddr != ":"+portStr1 {
		t.Fatalf("expected :0 to reuse persisted port :%s, got %q", portStr1, cfgZero.ListenAddr)
	}
}
