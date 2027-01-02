// Package migrate provides transactional, advisory-locked, SHA-256 verified
// PostgreSQL schema migrations driven by Go embed.FS / io/fs.FS filesystems.
package migrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"log/slog"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultLockTimeout bounds how long Run waits to acquire the PostgreSQL advisory lock
// when Config.LockTimeout is zero.
const DefaultLockTimeout = 30 * time.Second

var (
	// ErrChecksumMismatch indicates an already-applied migration file was modified on disk.
	ErrChecksumMismatch = errors.New("migrate: migration checksum mismatch")

	// ErrInvalidConfig indicates missing required Pool or FS configuration.
	ErrInvalidConfig = errors.New("migrate: invalid configuration")
)

// Config configures embedded SQL migration execution.
type Config struct {
	// Pool is an open PostgreSQL connection pool (required for Run).
	Pool *pgxpool.Pool

	// FS is the filesystem (typically embed.FS) containing .sql files.
	FS fs.FS

	// Dir is the directory inside FS containing migration scripts (default ".").
	Dir string

	// LockName identifies the advisory lock namespace (recommended: service name).
	// When LockID == 0, AdvisoryLockKey(LockName) derives a deterministic int64 key.
	LockName string

	// LockID optionally specifies a fixed PostgreSQL pg_advisory_lock key.
	LockID int64

	// LockTimeout bounds how long Run waits for pg_advisory_lock before failing.
	// Zero defaults to DefaultLockTimeout (30s). Negative disables the lock timeout.
	LockTimeout time.Duration

	// DryRun validates pending migrations and checksums without modifying schema or tracking rows.
	DryRun bool
}

// MigrationFile represents a discovered SQL migration file and its integrity digest.
type MigrationFile struct {
	Version string
	SQL     string
	SHA256  string
}

// Result summarizes what a migration run verified and applied.
type Result struct {
	Applied []string
	Skipped []string
	Pending []string
}

// AdvisoryLockKey returns a deterministic signed 64-bit PostgreSQL advisory lock key
// derived from lockName (using FNV-1a).
func AdvisoryLockKey(lockName string) int64 {
	if strings.TrimSpace(lockName) == "" {
		lockName = "solum:default"
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte("solum:migrate:" + lockName))
	// Mask high bit so lock key fits comfortably in signed int64 without wrap surprises.
	const signedMask = uint64(0x7fffffffffffffff)
	key := int64(h.Sum64() & signedMask)
	if key == 0 {
		return 1
	}
	return key
}

// SHA256Hex computes the lowercase hexadecimal SHA-256 digest of content.
func SHA256Hex(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// CollectMigrations reads, sorts, hashes, and strips top-level transaction control
// from all *.sql files in fsys/dir (non-recursive).
func CollectMigrations(fsys fs.FS, dir string) ([]MigrationFile, error) {
	if fsys == nil {
		return nil, fmt.Errorf("%w: nil filesystem", ErrInvalidConfig)
	}
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		cleanDir = "."
	}

	entries, err := fs.ReadDir(fsys, cleanDir)
	if err != nil {
		return nil, fmt.Errorf("migrate: read dir %q: %w", cleanDir, err)
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)

	migrations := make([]MigrationFile, 0, len(names))
	for _, name := range names {
		fullPath := name
		if cleanDir != "." {
			fullPath = path.Join(cleanDir, name)
		}
		raw, err := fs.ReadFile(fsys, fullPath)
		if err != nil {
			return nil, fmt.Errorf("migrate: read %q: %w", fullPath, err)
		}
		cleaned := StripTopLevelTransactionControl(string(raw))
		migrations = append(migrations, MigrationFile{
			Version: name,
			SQL:     cleaned,
			SHA256:  SHA256Hex(raw),
		})
	}
	return migrations, nil
}

// HasMigrateOnlyFlag checks whether "--migrate-only" is present in CLI args.
func HasMigrateOnlyFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--migrate-only" || arg == "-migrate-only" {
			return true
		}
	}
	return false
}

// Run executes pending migrations against PostgreSQL under pg_advisory_lock,
// validating SHA-256 checksums of all previously applied migrations.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.Pool == nil {
		return nil, fmt.Errorf("%w: nil pool", ErrInvalidConfig)
	}

	migrations, err := CollectMigrations(cfg.FS, cfg.Dir)
	if err != nil {
		return nil, err
	}

	lockID := cfg.LockID
	if lockID == 0 {
		lockID = AdvisoryLockKey(cfg.LockName)
	}

	conn, err := cfg.Pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("migrate: acquire connection: %w", err)
	}
	poisoned := false
	defer func() {
		if poisoned {
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			if closeErr := conn.Conn().Close(closeCtx); closeErr != nil {
				slog.WarnContext(closeCtx, "migrate: close poisoned connection failed", slog.Any("error", closeErr))
			}
			cancel()
		}
		conn.Release()
	}()

	lockTimeout := resolveLockTimeout(cfg.LockTimeout)
	if lockTimeout > 0 {
		ms := lockTimeout.Milliseconds()
		if ms <= 0 {
			ms = 1
		}
		if _, setErr := conn.Exec(ctx, "SELECT set_config('lock_timeout', $1, false)", fmt.Sprintf("%dms", ms)); setErr != nil {
			poisoned = true
			return nil, fmt.Errorf("migrate: set lock_timeout: %w", setErr)
		}
		defer func() {
			resetCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if _, resetErr := conn.Exec(resetCtx, "RESET lock_timeout"); resetErr != nil {
				poisoned = true
				slog.WarnContext(resetCtx, "migrate failed to reset lock_timeout; discarding pooled connection", "error", resetErr)
			}
		}()
	}

	lockCtx := ctx
	var cancelLock context.CancelFunc
	if lockTimeout > 0 {
		lockCtx, cancelLock = context.WithTimeout(ctx, lockTimeout)
		defer cancelLock()
	}

	if _, lockErr := conn.Exec(lockCtx, "SELECT pg_advisory_lock($1)", lockID); lockErr != nil {
		poisoned = true
		return nil, fmt.Errorf("migrate: acquire advisory lock %d: %w", lockID, lockErr)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, unlockErr := conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", lockID); unlockErr != nil {
			poisoned = true
			slog.WarnContext(unlockCtx, "migrate failed to release advisory lock; discarding pooled connection", "lock_id", lockID, "error", unlockErr)
		}
	}()

	if !cfg.DryRun {
		if tblErr := ensureTrackingTable(ctx, conn); tblErr != nil {
			return nil, tblErr
		}
	}

	recorded, tableExists, err := loadRecordedChecksums(ctx, conn)
	if err != nil {
		return nil, err
	}

	res := &Result{}
	for _, m := range migrations {
		existingDigest, applied := recorded[m.Version]
		if applied {
			if existingDigest != "" && existingDigest != m.SHA256 {
				return nil, fmt.Errorf("%w: file=%s recorded=%s current=%s",
					ErrChecksumMismatch, m.Version, existingDigest, m.SHA256)
			}
			// Backfill empty legacy checksum once on upgrade when not dry-run.
			if existingDigest == "" && !cfg.DryRun && tableExists {
				if _, err := conn.Exec(ctx,
					"UPDATE schema_migrations SET checksum = $1 WHERE version = $2 AND checksum = ''",
					m.SHA256, m.Version,
				); err != nil {
					return nil, fmt.Errorf("migrate: backfill checksum %s: %w", m.Version, err)
				}
			}
			res.Skipped = append(res.Skipped, m.Version)
			continue
		}

		res.Pending = append(res.Pending, m.Version)
		if cfg.DryRun {
			continue
		}

		if err := applySingleMigration(ctx, conn, m); err != nil {
			return nil, err
		}
		res.Applied = append(res.Applied, m.Version)
	}

	return res, nil
}

func ensureTrackingTable(ctx context.Context, conn *pgxpool.Conn) error {
	const ddl = `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    TEXT PRIMARY KEY,
			checksum   TEXT NOT NULL DEFAULT '',
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		DO $$
		BEGIN
			IF EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = CURRENT_SCHEMA()
				  AND table_name = 'schema_migrations'
				  AND column_name = 'filename'
			) AND NOT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = CURRENT_SCHEMA()
				  AND table_name = 'schema_migrations'
				  AND column_name = 'version'
			) THEN
				ALTER TABLE schema_migrations RENAME COLUMN filename TO version;
			END IF;
		END $$;
		ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum TEXT NOT NULL DEFAULT '';
	`
	if _, err := conn.Exec(ctx, ddl); err != nil {
		return fmt.Errorf("migrate: ensure schema_migrations: %w", err)
	}
	return nil
}

func loadRecordedChecksums(ctx context.Context, conn *pgxpool.Conn) (map[string]string, bool, error) {
	var exists bool
	err := conn.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM information_schema.tables
			WHERE table_schema = CURRENT_SCHEMA()
			  AND table_name = 'schema_migrations'
		)
	`).Scan(&exists)
	if err != nil {
		return nil, false, fmt.Errorf("migrate: inspect tracking table: %w", err)
	}
	out := make(map[string]string)
	if !exists {
		return out, false, nil
	}

	var hasVersion, hasChecksum bool
	err = conn.QueryRow(ctx, `
		SELECT
			EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = CURRENT_SCHEMA()
				  AND table_name = 'schema_migrations'
				  AND column_name = 'version'
			),
			EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = CURRENT_SCHEMA()
				  AND table_name = 'schema_migrations'
				  AND column_name = 'checksum'
			)
	`).Scan(&hasVersion, &hasChecksum)
	if err != nil {
		return nil, true, fmt.Errorf("migrate: inspect tracking columns: %w", err)
	}

	var rows pgx.Rows
	switch {
	case hasVersion && hasChecksum:
		rows, err = conn.Query(ctx, "SELECT version, checksum FROM schema_migrations")
	case hasVersion:
		rows, err = conn.Query(ctx, "SELECT version, ''::text FROM schema_migrations")
	case hasChecksum:
		rows, err = conn.Query(ctx, "SELECT filename, checksum FROM schema_migrations")
	default:
		rows, err = conn.Query(ctx, "SELECT filename, ''::text FROM schema_migrations")
	}
	if err != nil {
		return nil, true, fmt.Errorf("migrate: query applied migrations: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var version, checksum string
		if err := rows.Scan(&version, &checksum); err != nil {
			return nil, true, fmt.Errorf("migrate: scan applied migration: %w", err)
		}
		out[version] = checksum
	}
	if err := rows.Err(); err != nil {
		return nil, true, fmt.Errorf("migrate: iterate applied migrations: %w", err)
	}
	return out, true, nil
}

// ResolveLockTimeout resolves the effective PostgreSQL advisory lock wait timeout.
// Zero defaults to DefaultLockTimeout; negative disables the lock timeout (returns 0).
func ResolveLockTimeout(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	if d == 0 {
		return DefaultLockTimeout
	}
	return d
}

func resolveLockTimeout(d time.Duration) time.Duration {
	return ResolveLockTimeout(d)
}

func applySingleMigration(ctx context.Context, conn *pgxpool.Conn, m MigrationFile) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("migrate: begin tx %s: %w", m.Version, err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer rbCancel()
		if rbErr := tx.Rollback(rbCtx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			slog.Warn("migrate: rollback failed", "version", m.Version, "error", rbErr)
		}
	}()

	if strings.TrimSpace(m.SQL) != "" {
		if _, err := tx.Exec(ctx, m.SQL); err != nil {
			return fmt.Errorf("migrate: exec %s: %w", m.Version, err)
		}
	}

	if _, err := tx.Exec(ctx,
		"INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)",
		m.Version, m.SHA256,
	); err != nil {
		return fmt.Errorf("migrate: record %s: %w", m.Version, err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("migrate: commit %s: %w", m.Version, err)
	}
	committed = true
	return nil
}
