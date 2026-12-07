package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Access keys of the partner programme (theGHub1/docs#308). On an instance
// with RequireAccessKey a visitor registers only with a key the staff made in
// the admin panel («Арбитражники» → «Ключи доступа»): it is on, not past its
// date and below its limit. The key is checked and taken in the transaction
// that inserts the account, under the lock of the key's row, so a one-time key
// two people send at once lets one of them in. The account remembers its key
// (affiliate_key_registrations); an unconfirmed registration released later
// takes its row with it and frees the place.

// ErrAccessKeyRequired is returned when the instance asks for a key and the
// request has none.
var ErrAccessKeyRequired = errors.New("access key required")

// ErrAccessKeyInvalid is returned for a key that does not let anyone in: one
// that does not exist, is off, past its date or used up alike, so the answer
// does not tell whether such a key exists.
var ErrAccessKeyInvalid = errors.New("access key invalid")

// accessKeyMaxLength bounds what is looked up; the database allows 64.
const accessKeyMaxLength = 64

// NormalizeAccessKey reads a key the way the admin panel writes it: capital
// Latin letters, digits and dashes, spaces around and inside dropped. A key
// typed in lower case or copied with a space is the same key.
func NormalizeAccessKey(raw string) string {
	var out strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsSpace(r) {
			continue
		}
		out.WriteRune(unicode.ToUpper(r))
	}
	return out.String()
}

// accessKeyLooksValid keeps lookups to what can be a key at all.
func accessKeyLooksValid(code string) bool {
	if len(code) < 6 || len(code) > accessKeyMaxLength {
		return false
	}
	for _, r := range code {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// accessKeyTx is what taking a key needs of a transaction.
type accessKeyTx interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// lockAccessKey finds a key that lets one more partner in and holds its row
// until the transaction ends. It answers ErrAccessKeyInvalid for any key that
// does not.
func lockAccessKey(ctx context.Context, tx accessKeyTx, code string, now time.Time) (int64, error) {
	if !accessKeyLooksValid(code) {
		return 0, ErrAccessKeyInvalid
	}
	var id int64
	var enabled bool
	var limit sql.NullInt64
	var expires sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT id, enabled, max_registrations, expires_at FROM affiliate_access_keys WHERE code = $1 FOR UPDATE`, code).
		Scan(&id, &enabled, &limit, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrAccessKeyInvalid
	}
	if err != nil {
		return 0, fmt.Errorf("db: access key: %w", err)
	}
	if !enabled || expires.Valid && !now.Before(expires.Time) {
		return 0, ErrAccessKeyInvalid
	}
	if limit.Valid {
		var used int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM affiliate_key_registrations WHERE key_id = $1`, id).Scan(&used); err != nil {
			return 0, fmt.Errorf("db: access key registrations: %w", err)
		}
		if used >= limit.Int64 {
			return 0, ErrAccessKeyInvalid
		}
	}
	return id, nil
}

// recordAccessKey writes down which key the new account came with.
func recordAccessKey(ctx context.Context, tx *sql.Tx, userID, keyID int64) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO affiliate_key_registrations (user_id, key_id, source) VALUES ($1, $2, 'registration')`, userID, keyID); err != nil {
		return fmt.Errorf("db: record access key: %w", err)
	}
	return nil
}
