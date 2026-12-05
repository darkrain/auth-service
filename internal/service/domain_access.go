package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/darkrain/auth-service/internal/config"
)

// Check again at session issuance: a TOTP challenge created on another brand
// must not bypass this instance's login policy.
func checkLoginRole(ctx context.Context, pool *sql.DB, cfg *config.Config, userID int64) error {
	if len(cfg.AllowedLoginRoles) == 0 {
		return nil
	}
	if pool == nil {
		return fmt.Errorf("database unavailable")
	}
	var role string
	if err := pool.QueryRowContext(ctx, "SELECT role FROM users WHERE id=$1", userID).Scan(&role); err != nil {
		return err
	}
	for _, allowed := range cfg.AllowedLoginRoles {
		if role == allowed {
			return nil
		}
	}
	return fmt.Errorf("%w: account is not available on this domain", ErrForbidden)
}

// checkLoginRoleAfterPassword is checkLoginRole for a sign-in whose password
// was right: the refusal names the account's own site, so the page can lead
// there - with three brands a pair of domains no longer tells it
// (theGHub1/docs#253). Only someone holding the password reads it; a reset
// or any check before the password keeps the plain refusal.
func checkLoginRoleAfterPassword(ctx context.Context, pool *sql.DB, cfg *config.Config, userID int64) error {
	err := checkLoginRole(ctx, pool, cfg, userID)
	if err == nil || pool == nil || !errors.Is(err, ErrForbidden) {
		return err
	}
	var role string
	if pool.QueryRowContext(ctx, "SELECT role FROM users WHERE id=$1", userID).Scan(&role) != nil {
		return err
	}
	return fmt.Errorf("%w; brand: %s", err, brandOfRole(role))
}

// brandOfRole is the site an account of this role signs in on.
func brandOfRole(role string) string {
	switch role {
	case "client":
		return "topmember"
	case "affiliate":
		return "affiliate"
	default:
		return "iamfree"
	}
}
