package migrate

import (
	"context"
	"fmt"

	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/sub"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

// Options configures one-shot read-only migration of legacy subscription tokens and sub_path.
type Options struct {
	LegacyDBPath  string
	LegacyKeyPath string
	TargetDBPath  string
	MasterKeyFile string
	MasterKeyHex  string
	SyncCFKV      bool
	DryRun        bool
}

// Result is an alias of sub.LegacyMigrateResult for CLI callers outside panel/internal.
type Result = sub.LegacyMigrateResult

// RunLegacySubs opens the legacy DB strictly read-only and imports users, original 32-hex
// subscription tokens (re-encrypted with the new MasterKey), and sub_path into TargetDBPath.
func RunLegacySubs(ctx context.Context, opts Options) (*Result, error) {
	masterKey, err := crypto.LoadOrGenerateMasterKey(opts.MasterKeyFile, opts.MasterKeyHex)
	if err != nil {
		return nil, fmt.Errorf("load master key: %w", err)
	}
	keyRing, err := crypto.NewKeyRing(masterKey)
	if err != nil {
		return nil, fmt.Errorf("create keyring: %w", err)
	}
	store, err := db.Open(ctx, opts.TargetDBPath)
	if err != nil {
		return nil, fmt.Errorf("open target db: %w", err)
	}
	defer func() { _ = store.Close() }()

	cfSvc := cf.NewService(store.DB, keyRing, nil)
	subSvc := sub.NewService(store.DB, keyRing, cfSvc)

	return subSvc.MigrateLegacySubs(ctx, sub.LegacyMigrateOptions{
		LegacyDBPath:  opts.LegacyDBPath,
		LegacyKeyPath: opts.LegacyKeyPath,
		SyncCFKV:      opts.SyncCFKV,
		DryRun:        opts.DryRun,
	})
}
