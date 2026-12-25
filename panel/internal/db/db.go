package db

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store wraps a pure-Go SQLite database connection configured with WAL and foreign keys.
type Store struct {
	DB *sql.DB
}

// Open opens (or creates) a pure-Go SQLite database at dbPath, applies required PRAGMAs,
// and executes all embedded SQL migrations transactionally.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
	}

	dsn := dbPath
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	// Ensure foreign_keys and busy_timeout apply on every connection opened by database/sql.
	dsn = dsn + sep + "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	if dbPath != ":memory:" {
		dsn += "&_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(200)&_pragma=journal_size_limit(2097152)"
	}

	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite performs best with a single writer pool in-process to avoid SQLITE_BUSY storms.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	// Explicitly verify foreign_keys = 1 on the active connection.
	var fk int
	if err := sqlDB.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("check foreign_keys pragma: %w", err)
	}
	if fk != 1 {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("sqlite foreign_keys pragma is %d, expected 1", fk)
	}

	store := &Store{DB: sqlDB}
	if err := store.Migrate(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return store, nil
}

// CheckpointWAL truncates the SQLite WAL file back into the main database file.
func (s *Store) CheckpointWAL(ctx context.Context) error {
	if s == nil || s.DB == nil {
		return nil
	}
	_, err := s.DB.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// Close closes the underlying database handle.
func (s *Store) Close() error {
	if s == nil || s.DB == nil {
		return nil
	}
	_, _ = s.DB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return s.DB.Close()
}

// Migrate runs any unapplied embedded SQL migrations in lexicographical order.
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.DB.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL
		)
	`); err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations dir: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		var exists int
		if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, name).Scan(&exists); err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if exists > 0 {
			continue
		}

		content, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		sqlText := string(content)
		disableFK := strings.HasPrefix(strings.TrimSpace(sqlText), "-- no_foreign_keys")
		if disableFK {
			if _, err := s.DB.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
				return fmt.Errorf("disable foreign_keys for migration %s: %w", name, err)
			}
		}

		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			if disableFK {
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
			}
			return fmt.Errorf("begin migration tx %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, sqlText); err != nil {
			_ = tx.Rollback()
			if disableFK {
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
			}
			return fmt.Errorf("exec migration %s: %w", name, err)
		}
		if disableFK {
			rows, fkErr := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
			if fkErr != nil {
				_ = tx.Rollback()
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
				return fmt.Errorf("foreign_key_check after migration %s: %w", name, fkErr)
			}
			hasViolation := rows.Next()
			_ = rows.Close()
			if hasViolation {
				_ = tx.Rollback()
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
				return fmt.Errorf("foreign_key_check failed after migration %s", name)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, name, FormatUTC(NowUTC())); err != nil {
			_ = tx.Rollback()
			if disableFK {
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
			}
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			if disableFK {
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
			}
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
		if disableFK {
			if _, err := s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
				return fmt.Errorf("re-enable foreign_keys after migration %s: %w", name, err)
			}
		}
	}
	return nil
}
