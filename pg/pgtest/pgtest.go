// Package pgtest provides per-test ephemeral PostgreSQL database isolation
// helpers built on pgx/v5.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var safeIdentRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ValidateIdentifier ensures ident is a safe lowercase PostgreSQL identifier
// (preventing SQL injection in DDL statements).
func ValidateIdentifier(ident string) error {
	if !safeIdentRE.MatchString(ident) {
		return fmt.Errorf("pgtest: unsafe identifier %q", ident)
	}
	return nil
}

// ReplaceDSNDatabase returns a copy of rawDSN pointing at dbName.
func ReplaceDSNDatabase(rawDSN, dbName string) (string, error) {
	if err := ValidateIdentifier(dbName); err != nil {
		return "", err
	}
	u, err := url.Parse(strings.TrimSpace(rawDSN))
	if err != nil {
		return "", fmt.Errorf("pgtest: parse dsn: %w", err)
	}
	u.Path = "/" + dbName
	return u.String(), nil
}

// CreateEphemeralDB creates a freshly isolated database (`<prefix>_<rand>`)
// using adminDSN, registers automatic DROP DATABASE ... WITH (FORCE) cleanup
// via tb.Cleanup, and returns the new database name and DSN.
func CreateEphemeralDB(tb testing.TB, adminDSN, prefix string) (dbName, dsn string) {
	tb.Helper()
	if prefix == "" {
		prefix = "it_test"
	}
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		tb.Fatalf("pgtest.CreateEphemeralDB: random suffix: %v", err)
	}
	dbName = prefix + "_" + hex.EncodeToString(suffix[:])
	if err := ValidateIdentifier(dbName); err != nil {
		tb.Fatalf("pgtest.CreateEphemeralDB: %v", err)
	}
	dsn, err := ReplaceDSNDatabase(adminDSN, dbName)
	if err != nil {
		tb.Fatalf("pgtest.CreateEphemeralDB: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		tb.Fatalf("pgtest.CreateEphemeralDB: connect admin db: %v", err)
	}
	defer func() {
		if closeErr := conn.Close(ctx); closeErr != nil {
			tb.Logf("pgtest: close admin conn: %v", closeErr)
		}
	}()

	if _, err := conn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize()); err != nil {
		tb.Fatalf("pgtest.CreateEphemeralDB: create database %s: %v", dbName, err)
	}

	tb.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		c, cErr := pgx.Connect(cleanCtx, adminDSN)
		if cErr != nil {
			tb.Logf("pgtest cleanup: reconnect admin failed for %s: %v", dbName, cErr)
			return
		}
		defer func() {
			if closeErr := c.Close(cleanCtx); closeErr != nil {
				tb.Logf("pgtest cleanup: close admin conn: %v", closeErr)
			}
		}()
		if _, dErr := c.Exec(cleanCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize()+" WITH (FORCE)"); dErr != nil {
			tb.Logf("pgtest cleanup: drop database %s failed: %v", dbName, dErr)
		}
	})

	return dbName, dsn
}

// OpenPool opens a pgxpool.Pool for dsn and registers pool.Close on tb.Cleanup.
func OpenPool(tb testing.TB, dsn string) *pgxpool.Pool {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		tb.Fatalf("pgtest.OpenPool: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		tb.Fatalf("pgtest.OpenPool ping: %v", err)
	}
	tb.Cleanup(pool.Close)
	return pool
}
