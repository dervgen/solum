package migrate_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/dervgen/solum/server/migrate"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCollectMigrations_SortedAndHashed(t *testing.T) {
	fsys := fstest.MapFS{
		"migrations/0002_idx.sql":    &fstest.MapFile{Data: []byte("BEGIN;\nCREATE INDEX IF NOT EXISTS i1 ON t(a);\nCOMMIT;\n")},
		"migrations/0001_init.sql":   &fstest.MapFile{Data: []byte("CREATE TABLE IF NOT EXISTS t (a int);")},
		"migrations/README.md":       &fstest.MapFile{Data: []byte("ignored")},
		"migrations/nested/0003.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
	}

	got, err := migrate.CollectMigrations(fsys, "migrations")
	if err != nil {
		t.Fatalf("CollectMigrations error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("len=%d want=2 (%+v)", len(got), got)
	}
	if got[0].Version != "0001_init.sql" || got[1].Version != "0002_idx.sql" {
		t.Fatalf("unexpected order: %q, %q", got[0].Version, got[1].Version)
	}
	if len(got[0].SHA256) != 64 || len(got[1].SHA256) != 64 {
		t.Fatalf("expected 64-char sha256 hex")
	}
	if strings.Contains(got[1].SQL, "BEGIN;") || strings.Contains(got[1].SQL, "COMMIT;") {
		t.Fatalf("expected top-level tx control stripped, got %q", got[1].SQL)
	}
	if !strings.Contains(got[1].SQL, "CREATE INDEX") {
		t.Fatalf("expected index DDL kept, got %q", got[1].SQL)
	}
}

func TestStripTopLevelTransactionControl_PreservesDollarBlocks(t *testing.T) {
	sql := `
BEGIN;
DO $$
BEGIN
  ALTER TABLE foo ADD COLUMN IF NOT EXISTS bar text DEFAULT 'BEGIN;COMMIT;';
END $$;
/* BEGIN; */
COMMIT;
`
	got := migrate.StripTopLevelTransactionControl(sql)
	if !strings.Contains(got, "DO $$\nBEGIN") {
		t.Fatalf("expected inner DO block preserved, got:\n%s", got)
	}
	trimmed := strings.TrimSpace(got)
	if strings.HasPrefix(trimmed, "BEGIN") || strings.HasSuffix(trimmed, "COMMIT;") {
		t.Fatalf("expected outer BEGIN/COMMIT stripped, got:\n%s", got)
	}
}

func TestAdvisoryLockKey_Determinism(t *testing.T) {
	a := migrate.AdvisoryLockKey("foundry")
	b := migrate.AdvisoryLockKey("foundry")
	c := migrate.AdvisoryLockKey("passport")
	if a <= 0 || b <= 0 || c <= 0 {
		t.Fatalf("keys must be positive int64: %d %d %d", a, b, c)
	}
	if a != b {
		t.Fatalf("non-deterministic key: %d vs %d", a, b)
	}
	if a == c {
		t.Fatalf("expected distinct keys for distinct services: %d", a)
	}
}

func TestHasMigrateOnlyFlag(t *testing.T) {
	if !migrate.HasMigrateOnlyFlag([]string{"--config", "a.yaml", "--migrate-only"}) {
		t.Fatal("expected true for --migrate-only")
	}
	if migrate.HasMigrateOnlyFlag([]string{"--port", "8080"}) {
		t.Fatal("expected false without flag")
	}
}

func TestRun_InvalidConfig(t *testing.T) {
	_, err := migrate.Run(context.Background(), migrate.Config{})
	if !errors.Is(err, migrate.ErrInvalidConfig) {
		t.Fatalf("err=%v want ErrInvalidConfig", err)
	}
}

func TestRun_IntegrationPG(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()

	v1 := fstest.MapFS{
		"migrations/0001_init.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE IF NOT EXISTS migrate_smoke_items (id int PRIMARY KEY);"),
		},
	}

	res, err := migrate.Run(ctx, migrate.Config{Pool: pool, FS: v1, Dir: "migrations", LockName: "smoke_test"})
	if err != nil {
		t.Fatalf("first Run failed: %v", err)
	}
	if len(res.Applied) != 1 || res.Applied[0] != "0001_init.sql" {
		t.Fatalf("unexpected first Applied: %+v", res.Applied)
	}

	// Second run is a clean idempotent no-op.
	res2, err := migrate.Run(ctx, migrate.Config{Pool: pool, FS: v1, Dir: "migrations", LockName: "smoke_test"})
	if err != nil {
		t.Fatalf("second Run failed: %v", err)
	}
	if len(res2.Applied) != 0 || len(res2.Skipped) != 1 {
		t.Fatalf("unexpected idempotent result: %+v", res2)
	}

	// Tampered migration file must fail with ErrChecksumMismatch (NEG-115-07).
	tampered := fstest.MapFS{
		"migrations/0001_init.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE IF NOT EXISTS migrate_smoke_items (id int PRIMARY KEY, x int);"),
		},
	}
	_, err = migrate.Run(ctx, migrate.Config{Pool: pool, FS: tampered, Dir: "migrations", LockName: "smoke_test"})
	if !errors.Is(err, migrate.ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch on tampered migration, got: %v", err)
	}
}

func TestRun_UpgradesLegacyFilenameTrackingTable(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()

	// Simulate a legacy database initialized by deprecated postgres.AutoMigrate
	// (which used column name "filename" instead of "version").
	if _, err := pool.Exec(ctx, `
		DROP TABLE IF EXISTS schema_migrations;
		CREATE TABLE schema_migrations (
			filename TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		INSERT INTO schema_migrations (filename) VALUES ('0001_legacy.sql');
	`); err != nil {
		t.Fatalf("seed legacy schema_migrations: %v", err)
	}

	fsys := fstest.MapFS{
		"migrations/0001_legacy.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
		"migrations/0002_new.sql":    &fstest.MapFile{Data: []byte("CREATE TABLE IF NOT EXISTS migrate_upgrade_ok (id int PRIMARY KEY);")},
	}
	// DryRun must succeed on legacy schema_migrations without failing on missing version column.
	dryRes, err := migrate.Run(ctx, migrate.Config{Pool: pool, FS: fsys, Dir: "migrations", LockName: "upgrade_test", DryRun: true})
	if err != nil {
		t.Fatalf("DryRun on legacy table failed: %v", err)
	}
	if len(dryRes.Skipped) != 1 || len(dryRes.Pending) != 1 || dryRes.Pending[0] != "0002_new.sql" {
		t.Fatalf("unexpected DryRun result: %+v", dryRes)
	}

	res, err := migrate.Run(ctx, migrate.Config{Pool: pool, FS: fsys, Dir: "migrations", LockName: "upgrade_test"})
	if err != nil {
		t.Fatalf("upgrade Run failed: %v", err)
	}
	if len(res.Skipped) != 1 || len(res.Applied) != 1 || res.Applied[0] != "0002_new.sql" {
		t.Fatalf("unexpected upgrade result: %+v", res)
	}
}

func TestStripTopLevelTransactionControl_MixedDollarQuotesAndNestedComments(t *testing.T) {
	cases := []struct {
		name        string
		input       string
		mustContain []string
		mustOmit    []string
	}{
		{
			name: "nested_dollar_tags_and_tx_variants",
			input: `
/* outer /* inner BEGIN; COMMIT; */ still outer comment */
START TRANSACTION;
CREATE OR REPLACE FUNCTION f_nested() RETURNS text LANGUAGE plpgsql AS $outer_tag$
BEGIN
  -- Inner unnamed $$ and distinct $inner$ must not close outer tag.
  PERFORM $$BEGIN; COMMIT;$$;
  RETURN $inner$END TRANSACTION;$inner$;
END;
$outer_tag$;
/* trailing comment */
END TRANSACTION;
`,
			mustContain: []string{
				"CREATE OR REPLACE FUNCTION f_nested()",
				"PERFORM $$BEGIN; COMMIT;$$;",
				"RETURN $inner$END TRANSACTION;$inner$;",
				"END;\n$outer_tag$;",
			},
			mustOmit: []string{
				"START TRANSACTION;",
				"/* trailing comment */",
			},
		},
		{
			name: "nested_comments_wrapping_begin_and_commit",
			input: `/* lvl1 /* lvl2 */ */ begin work;
CREATE TABLE t_nested (
  id int PRIMARY KEY,
  note text DEFAULT 'it''s BEGIN; ''COMMIT;''',
  "BEGIN;""COMMIT;" text
);
-- leading line comment before commit
/* a /* b */ c */ Commit /* d */ Transaction /* e */ ;
`,
			mustContain: []string{
				"CREATE TABLE t_nested",
				`'it''s BEGIN; ''COMMIT;'''`,
				`"BEGIN;""COMMIT;"`,
			},
			mustOmit: []string{
				"begin work;",
				"Commit",
			},
		},
		{
			name: "positional_dollar_params_do_not_start_dollar_quote",
			input: `BEGIN TRANSACTION;
PREPARE p1(int) AS SELECT $1 + $2;
COMMIT WORK;
`,
			mustContain: []string{
				"PREPARE p1(int) AS SELECT $1 + $2;",
			},
			mustOmit: []string{
				"BEGIN TRANSACTION;",
				"COMMIT WORK;",
			},
		},
		{
			name: "eof_commit_without_semicolon_and_non_tx_identifiers_preserved",
			input: `BEGIN;
CREATE TABLE commit_log (begin_at timestamptz, end_work text);
SELECT 'COMMIT', 'BEGIN';
COMMIT`,
			mustContain: []string{
				"CREATE TABLE commit_log (begin_at timestamptz, end_work text);",
				"SELECT 'COMMIT', 'BEGIN';",
			},
			mustOmit: []string{
				"BEGIN;",
				"\nCOMMIT",
			},
		},
		{
			name: "mixed_dollar_fn_plus_plain_ddl_and_bare_end",
			input: `begin;
CREATE FUNCTION g() RETURNS void AS $fn1$
BEGIN
  PERFORM 1;
END;
$fn1$ LANGUAGE plpgsql;
CREATE INDEX idx_g ON commit_log(begin_at);
/* outer_end_marker */ END;`,
			mustContain: []string{
				"$fn1$\nBEGIN\n  PERFORM 1;\nEND;\n$fn1$",
				"CREATE INDEX idx_g ON commit_log(begin_at);",
			},
			mustOmit: []string{
				"begin;",
				"/* outer_end_marker */",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := migrate.StripTopLevelTransactionControl(tc.input)
			for _, want := range tc.mustContain {
				if !strings.Contains(got, want) {
					t.Fatalf("missing expected substring %q in:\n%s", want, got)
				}
			}
			for _, forbidden := range tc.mustOmit {
				if strings.Contains(got, forbidden) {
					t.Fatalf("unexpected forbidden substring %q remained in:\n%s", forbidden, got)
				}
			}
		})
	}
}

func TestStripTopLevelTransactionControl_MalformedSQLNegativeCases(t *testing.T) {
	cases := []struct {
		name        string
		input       string
		wantExact   string
		mustContain string
	}{
		{
			name:        "unclosed_dollar_tag_preserves_malformed_body_verbatim",
			input:       "CREATE FUNCTION broken() RETURNS void AS $unclosed$\nBEGIN\n  PERFORM 1;\nCOMMIT;",
			wantExact:   "CREATE FUNCTION broken() RETURNS void AS $unclosed$\nBEGIN\n  PERFORM 1;\nCOMMIT;",
			mustContain: "$unclosed$",
		},
		{
			name:        "unclosed_nested_block_comment_terminates_cleanly",
			input:       "CREATE TABLE ok(id int);\n/* outer /* inner */ still unclosed BEGIN; COMMIT;",
			wantExact:   "CREATE TABLE ok(id int);\n/* outer /* inner */ still unclosed BEGIN; COMMIT;",
			mustContain: "still unclosed BEGIN; COMMIT;",
		},
		{
			name:        "unclosed_single_quote_does_not_strip_inner_commit",
			input:       "INSERT INTO t VALUES ('unterminated; COMMIT;",
			wantExact:   "INSERT INTO t VALUES ('unterminated; COMMIT;",
			mustContain: "'unterminated; COMMIT;",
		},
		{
			name:        "unclosed_double_quote_does_not_strip_inner_commit",
			input:       `SELECT "unterminated; COMMIT;`,
			wantExact:   `SELECT "unterminated; COMMIT;`,
			mustContain: `"unterminated; COMMIT;`,
		},
		{
			name:        "dangling_dollar_ident_without_closing_dollar_still_strips_outer_commit",
			input:       "SELECT $not_a_tag;\nCOMMIT;",
			wantExact:   "SELECT $not_a_tag;",
			mustContain: "SELECT $not_a_tag;",
		},
		{
			name:      "empty_input",
			input:     "",
			wantExact: "",
		},
		{
			name:      "only_tx_control_statements",
			input:     "BEGIN;\n/* comment */\nCOMMIT;\n",
			wantExact: "\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := migrate.StripTopLevelTransactionControl(tc.input)
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("got %q, want exact %q", got, tc.wantExact)
			}
			if tc.wantExact == "" && tc.input == "" && got != "" {
				t.Fatalf("expected empty output for empty input, got %q", got)
			}
			if tc.mustContain != "" && !strings.Contains(got, tc.mustContain) {
				t.Fatalf("expected output %q to contain %q", got, tc.mustContain)
			}
		})
	}
}

type errReadFS struct {
	base     fstest.MapFS
	failFile string
}

func (e errReadFS) Open(name string) (fs.File, error) {
	if name == e.failFile {
		return nil, errors.New("simulated read error")
	}
	return e.base.Open(name)
}

func (e errReadFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return e.base.ReadDir(name)
}

func TestCollectMigrations_NegativeGuardsAndConcurrentRace(t *testing.T) {
	// 1. Nil FS fails closed with ErrInvalidConfig.
	if _, err := migrate.CollectMigrations(nil, "."); !errors.Is(err, migrate.ErrInvalidConfig) {
		t.Fatalf("nil FS err=%v, want ErrInvalidConfig", err)
	}

	// 2. Non-existent directory fails closed with error.
	if _, err := migrate.CollectMigrations(fstest.MapFS{}, "missing_dir"); err == nil {
		t.Fatal("expected error for missing migrations directory")
	}

	// 3. Unreadable migration file fails closed with error.
	badFS := errReadFS{
		base: fstest.MapFS{
			"0001_bad.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
		},
		failFile: "0001_bad.sql",
	}
	if _, err := migrate.CollectMigrations(badFS, ""); err == nil {
		t.Fatal("expected error when opening migration file fails")
	}

	// 4. Raw checksum changes even if only outer BEGIN/COMMIT or comments change.
	fsA := fstest.MapFS{
		"0001_init.sql": &fstest.MapFile{Data: []byte("BEGIN;\nCREATE TABLE a(id int);\nCOMMIT;\n")},
	}
	fsB := fstest.MapFS{
		"0001_init.sql": &fstest.MapFile{Data: []byte("CREATE TABLE a(id int);\n")},
	}
	migA, err := migrate.CollectMigrations(fsA, "   ")
	if err != nil {
		t.Fatalf("CollectMigrations fsA: %v", err)
	}
	migB, err := migrate.CollectMigrations(fsB, ".")
	if err != nil {
		t.Fatalf("CollectMigrations fsB: %v", err)
	}
	if migA[0].SHA256 == migB[0].SHA256 {
		t.Fatal("expected raw file SHA256 digest to differ when outer transaction wrapper changes")
	}

	// 5. Concurrent CollectMigrations + AdvisoryLockKey + StripTopLevelTransactionControl under -race.
	sharedFS := fstest.MapFS{
		"migrations/0001_a.sql": &fstest.MapFile{Data: []byte("BEGIN;\nDO $tag$ BEGIN PERFORM 1; END $tag$;\nCOMMIT;")},
		"migrations/0002_b.sql": &fstest.MapFile{Data: []byte("/* /* nested */ */ START TRANSACTION;\nCREATE TABLE b(id int);\nEND WORK;")},
	}
	wantKey := migrate.AdvisoryLockKey("   ")
	if wantKey != migrate.AdvisoryLockKey("dervgen:default") {
		t.Fatalf("empty/whitespace lock name key %d != default key %d", wantKey, migrate.AdvisoryLockKey("dervgen:default"))
	}

	const workers = 24
	start := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			got, collectErr := migrate.CollectMigrations(sharedFS, "migrations")
			if collectErr != nil {
				errCh <- collectErr
				return
			}
			if len(got) != 2 || strings.Contains(got[0].SQL, "COMMIT;") || strings.Contains(got[1].SQL, "END WORK;") {
				errCh <- errors.New("unexpected stripped migration output under concurrency")
				return
			}
			if migrate.AdvisoryLockKey("   ") != wantKey {
				errCh <- errors.New("non-deterministic AdvisoryLockKey under concurrency")
			}
		}()
	}

	close(start)
	wg.Wait()
	close(errCh)

	for runErr := range errCh {
		t.Fatalf("concurrent migrate verification failed: %v", runErr)
	}
}
