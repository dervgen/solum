package revocation

import (
	"context"
	"errors"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

type fakeRevocationRedis struct {
	goredis.Cmdable
	blacklisted map[string]bool
	revokedAt   map[string]string
	existsErr   error
	getErr      error
}

func (f *fakeRevocationRedis) Exists(_ context.Context, keys ...string) *goredis.IntCmd {
	cmd := goredis.NewIntCmd(context.Background())
	if f.existsErr != nil {
		cmd.SetErr(f.existsErr)
		return cmd
	}
	var count int64
	for _, k := range keys {
		if f.blacklisted[k] {
			count++
		}
	}
	cmd.SetVal(count)
	return cmd
}

func (f *fakeRevocationRedis) Get(_ context.Context, key string) *goredis.StringCmd {
	cmd := goredis.NewStringCmd(context.Background())
	if f.getErr != nil {
		cmd.SetErr(f.getErr)
		return cmd
	}
	val, ok := f.revokedAt[key]
	if !ok {
		cmd.SetErr(goredis.Nil)
		return cmd
	}
	cmd.SetVal(val)
	return cmd
}

func TestNewRedisRevocationChecker_NilReturnsNil(t *testing.T) {
	if checker := NewRedisRevocationChecker(nil); checker != nil {
		t.Fatalf("expected nil checker for nil rdb, got %v", checker)
	}
}

func TestNewRedisRevocationChecker_BlacklistAndCutoff(t *testing.T) {
	ctx := context.Background()
	rdb := &fakeRevocationRedis{
		blacklisted: map[string]bool{
			"token_blacklist:deadbeef": true,
		},
		revokedAt: map[string]string{
			"user_revoked_after:user-1": "1700000000",
		},
	}
	checker := NewRedisRevocationChecker(rdb)

	// Direct blacklist hit.
	revoked, err := checker.IsRevoked(ctx, "deadbeef", "user-2", time.Unix(1800000000, 0))
	if err != nil || !revoked {
		t.Fatalf("blacklisted token = (%v, %v), want (true, nil)", revoked, err)
	}

	// Token issued at or before user_revoked_after is revoked.
	revoked, err = checker.IsRevoked(ctx, "clean", "user-1", time.Unix(1700000000, 0))
	if err != nil || !revoked {
		t.Fatalf("old token = (%v, %v), want (true, nil)", revoked, err)
	}

	// Token issued strictly after user_revoked_after is allowed.
	revoked, err = checker.IsRevoked(ctx, "clean", "user-1", time.Unix(1700000001, 0))
	if err != nil || revoked {
		t.Fatalf("fresh token = (%v, %v), want (false, nil)", revoked, err)
	}
}

func TestNewRedisRevocationChecker_NegFailClosedOnCorruptTimestampZeroIatAndErrors(t *testing.T) {
	ctx := context.Background()

	// NEG-221-04 (P0): corrupted user_revoked_after MUST fail closed (return error, never (false, nil)).
	corruptRDB := &fakeRevocationRedis{
		revokedAt: map[string]string{
			"user_revoked_after:user-corrupt": "not-a-unix-timestamp",
		},
	}
	checker := NewRedisRevocationChecker(corruptRDB)
	revoked, err := checker.IsRevoked(ctx, "clean", "user-corrupt", time.Unix(1800000000, 0))
	if err == nil {
		t.Fatalf("corrupt timestamp must fail closed with error, got (%v, nil)", revoked)
	}

	// NEG-221-04 (P0): zero issuedAt with active user_revoked_after MUST fail closed (revoked=true).
	cutoffRDB := &fakeRevocationRedis{
		revokedAt: map[string]string{
			"user_revoked_after:user-zero-iat": "1700000000",
		},
	}
	checker = NewRedisRevocationChecker(cutoffRDB)
	revoked, err = checker.IsRevoked(ctx, "clean", "user-zero-iat", time.Time{})
	if err != nil || !revoked {
		t.Fatalf("zero iat with user_revoked_after = (%v, %v), want (true, nil)", revoked, err)
	}

	// Wave R P1: empty string "" and negative/zero user_revoked_after MUST fail closed with error.
	for _, badVal := range []string{"", "0", "-1"} {
		badRDB := &fakeRevocationRedis{
			revokedAt: map[string]string{
				"user_revoked_after:user-bad": badVal,
			},
		}
		if rev, err := NewRedisRevocationChecker(badRDB).IsRevoked(ctx, "clean", "user-bad", time.Unix(1800000000, 0)); err == nil {
			t.Fatalf("user_revoked_after=%q must fail closed with error, got (%v, nil)", badVal, rev)
		}
	}

	// Wave R P2: empty tokenSHA256 skips unnecessary EXISTS RPC.
	emptyHashRDB := &fakeRevocationRedis{existsErr: errors.New("should not be called")}
	if rev, err := NewRedisRevocationChecker(emptyHashRDB).IsRevoked(ctx, "", "user-not-revoked", time.Unix(1800000000, 0)); err != nil || rev {
		t.Fatalf("empty tokenSHA256 = (%v, %v), want (false, nil)", rev, err)
	}

	// Transport errors on Exists or Get MUST fail closed with error.
	errRDB := &fakeRevocationRedis{existsErr: errors.New("connection refused")}
	if _, err := NewRedisRevocationChecker(errRDB).IsRevoked(ctx, "clean", "u", time.Now()); err == nil {
		t.Fatalf("expected error on Redis Exists failure")
	}
	errGetRDB := &fakeRevocationRedis{getErr: errors.New("timeout")}
	if _, err := NewRedisRevocationChecker(errGetRDB).IsRevoked(ctx, "clean", "u", time.Now()); err == nil {
		t.Fatalf("expected error on Redis Get failure")
	}
}
