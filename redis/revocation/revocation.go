// Package revocation provides a fail-closed Redis-backed JWT revocation checker
// implementing github.com/dervgen/solum/core/authcontract.RevocationChecker.
package revocation

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/solum/core/authcontract"
	goredis "github.com/redis/go-redis/v9"
)

const (
	tokenBlacklistKeyPrefix   = "token_blacklist:"
	userRevokedAfterKeyPrefix = "user_revoked_after:"
)

// NewRedisRevocationChecker constructs a fail-closed RevocationChecker backed by
// Redis checking both Passport's `token_blacklist:<sha256>` and
// `user_revoked_after:<subject>` keys.
//
// Fail-closed contract (PLAN-0221 G3 / NEG-221-04):
//   - Any Redis transport error returns (false, err) so callers reject the token.
//   - A malformed/unparseable `user_revoked_after:<subject>` timestamp returns (false, err).
//   - When `user_revoked_after:<subject>` is set and the token has a zero `issuedAt`,
//     the token is treated as revoked (true, nil).
//
// Returns nil when rdb is nil so callers can treat revocation as optional in
// single-node/in-memory development setups.
func NewRedisRevocationChecker(rdb goredis.Cmdable) authcontract.RevocationChecker {
	if rdb == nil {
		return nil
	}
	return authcontract.RevocationCheckFunc(func(ctx context.Context, tokenSHA256 string, subject string, issuedAt time.Time) (bool, error) {
		if tokenSHA256 != "" {
			exists, err := rdb.Exists(ctx, tokenBlacklistKeyPrefix+tokenSHA256).Result()
			if err != nil {
				return false, fmt.Errorf("check token blacklist: %w", err)
			}
			if exists > 0 {
				return true, nil
			}
		}
		if subject != "" {
			val, getErr := rdb.Get(ctx, userRevokedAfterKeyPrefix+subject).Result()
			if getErr != nil {
				if !errors.Is(getErr, goredis.Nil) {
					return false, fmt.Errorf("check user revocation: %w", getErr)
				}
			} else {
				revokedAfter, parseErr := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
				if parseErr != nil || revokedAfter <= 0 {
					return false, fmt.Errorf("parse user revocation timestamp: invalid value %q", val)
				}
				if issuedAt.IsZero() || issuedAt.Unix() <= revokedAfter {
					return true, nil
				}
			}
		}
		return false, nil
	})
}
