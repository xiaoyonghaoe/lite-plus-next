package runtime

import (
	"fmt"
	"os"
	"path/filepath"
)

const DefaultDataDir = "/opt/lite-plus-agent"

// Layout defines the unified AGENT_DATA_DIR filesystem layout (Spec Section 2.4, 7.6, Milestone 2.1).
type Layout struct {
	Root string
}

// NewLayout returns a Layout rooted at dataDir (falling back to DefaultDataDir).
func NewLayout(dataDir string) *Layout {
	if dataDir == "" {
		dataDir = DefaultDataDir
	}
	return &Layout{Root: filepath.Clean(dataDir)}
}

func (l *Layout) CertsDir() string         { return filepath.Join(l.Root, "certs") }
func (l *Layout) GeodataDir() string       { return filepath.Join(l.Root, "geodata") }
func (l *Layout) DecoyDir() string         { return filepath.Join(l.Root, "decoy") }
func (l *Layout) BinDir() string           { return filepath.Join(l.Root, "bin") }
func (l *Layout) UpgradeDir() string       { return filepath.Join(l.Root, "upgrade") }
func (l *Layout) AgentBinaryPath() string  { return filepath.Join(l.BinDir(), "lite-agent") }
func (l *Layout) AgentNewBinaryPath() string {
	return filepath.Join(l.BinDir(), "lite-agent.new")
}
func (l *Layout) AgentBackupBinaryPath() string {
	return filepath.Join(l.BinDir(), "lite-agent.bak")
}
func (l *Layout) UpgradeStatePath() string { return filepath.Join(l.UpgradeDir(), "state.json") }
func (l *Layout) PreStartGuardPath() string {
	return filepath.Join(l.BinDir(), "prestart-guard.sh")
}
func (l *Layout) PendingUsagePath() string { return filepath.Join(l.Root, "pending-usage.json") }
func (l *Layout) NetStaticPath() string    { return filepath.Join(l.Root, "net_static.json") }
func (l *Layout) FirewallBootPath() string { return filepath.Join(l.Root, "firewall-boot.nft") }
func (l *Layout) FirewallSnapshotPath() string {
	return filepath.Join(l.Root, "firewall-snapshot.json")
}
func (l *Layout) ProxySnapshotPath() string   { return filepath.Join(l.Root, "proxy-snapshot.json") }
func (l *Layout) DeniedPath() string          { return filepath.Join(l.Root, "denied.json") }
func (l *Layout) ExpiredPath() string         { return filepath.Join(l.Root, "expired.json") }
func (l *Layout) QuotaDeniedPath() string     { return filepath.Join(l.Root, "quota-denied.json") }
func (l *Layout) LogCursorPath() string       { return filepath.Join(l.Root, "log-cursors.json") }
func (l *Layout) ProtectionStatePath() string { return filepath.Join(l.Root, "protection-state.json") }

// EnsureDirs creates the root directory and required subdirectories with non-root safe permissions.
func (l *Layout) EnsureDirs() error {
	dirs := []struct {
		path string
		perm os.FileMode
	}{
		{l.Root, 0o750},
		{l.CertsDir(), 0o750},
		{l.GeodataDir(), 0o750},
		{l.DecoyDir(), 0o750},
		{l.BinDir(), 0o750},
		{l.UpgradeDir(), 0o750},
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d.path, d.perm); err != nil {
			return fmt.Errorf("create dir %s: %w", d.path, err)
		}
	}
	return nil
}

// AtomicWriteFile writes data to a temporary file in the target directory, syncs it,
// sets permissions, and atomically renames it into place.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	cleanup = false
	return nil
}
