package service

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"time"

	"github.com/darkrain/auth-service/internal/config"
)

// An account exists once its registration code is confirmed (theGHub1/docs#279).
// Until then the row kept for the code and the registration token is a pending
// registration: verify_status 'registered', no contact confirmed. It does not
// hold the email or the phone it was started with. Registering again with that
// contact starts anew with a new code, and a confirmed account may take the
// contact over; the pending row goes, with its registration session and codes
// (ON DELETE CASCADE).

// pendingRegistrationSQL holds for a users row that is a pending registration.
const pendingRegistrationSQL = `verify_status = 'registered' AND NOT email_verified AND NOT phone_verified`

type execContexter interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type queryRowContexter interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// contactColumn is the users column of a contact type.
func contactColumn(contactType string) (string, error) {
	switch contactType {
	case "email":
		return "email", nil
	case "phone":
		return "phone", nil
	default:
		return "", fmt.Errorf("%w: unsupported contact type", ErrValidation)
	}
}

// ReleasePendingRegistrations deletes the pending registrations holding a
// contact, except the one of exceptUserID (0 for none). Confirmed accounts are
// never touched.
func ReleasePendingRegistrations(ctx context.Context, db execContexter, contactType, recipient string, exceptUserID int64) (int64, error) {
	if db == nil {
		return 0, nil
	}
	column, err := contactColumn(contactType)
	if err != nil {
		return 0, err
	}
	result, err := db.ExecContext(ctx, `DELETE FROM users WHERE `+column+` = $1 AND id <> $2 AND `+pendingRegistrationSQL, recipient, exceptUserID)
	if err != nil {
		return 0, fmt.Errorf("release pending registration: %w", err)
	}
	released, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("release pending registration: %w", err)
	}
	return released, nil
}

// pendingRegistrationRetryAfter keeps registering again from sending codes to
// one contact faster than a resend would: a new registration replaces the
// pending one only once its last code could be asked for again.
func pendingRegistrationRetryAfter(ctx context.Context, db queryRowContexter, cfg *config.Config, contactType, recipient string) (int, error) {
	if db == nil || cfg.RateLimit.Code.ResendCooldownSec <= 0 {
		return 0, nil
	}
	column, err := contactColumn(contactType)
	if err != nil {
		return 0, err
	}
	var sentAt sql.NullTime
	if err := db.QueryRowContext(ctx, `
		SELECT MAX(cv.sent_ts)
		FROM contact_verifications cv
		JOIN users u ON u.id = cv.user_id
		WHERE u.`+column+` = $1 AND `+pendingRegistrationSQL+`
		  AND cv.recipient = $1 AND cv.status = 'pending'`, recipient).Scan(&sentAt); err != nil {
		return 0, fmt.Errorf("load pending registration cooldown: %w", err)
	}
	if !sentAt.Valid {
		return 0, nil
	}
	remaining := time.Until(sentAt.Time.Add(time.Duration(cfg.RateLimit.Code.ResendCooldownSec) * time.Second))
	if remaining <= 0 {
		return 0, nil
	}
	return int(math.Ceil(remaining.Seconds())), nil
}
