package signin

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
)

// These functions are for products that people sign in to. Products in other
// repositories, such as Canopy Filter, do the same with their own queries.

var (
	// ErrUnavailable means canopy-signin has never been started.
	ErrUnavailable = errors.New("canopy-signin has not been set up")
	// ErrInvalidCode means a code is unknown, used, expired or for another
	// service.
	ErrInvalidCode = errors.New("sign-in code is invalid or has expired")
)

// Register tells canopy-signin where to send people who sign in to a service.
func Register(ctx context.Context, db *sql.DB, service, completeURL string) error {
	if _, err := db.ExecContext(ctx, `
INSERT INTO signin.services (id, complete_url) VALUES ($1, $2)
ON CONFLICT (id) DO UPDATE SET complete_url = EXCLUDED.complete_url`, service, completeURL); err != nil {
		return fmt.Errorf("register with canopy-signin: %w", err)
	}
	return nil
}

// LoginURL returns the login page. Send browsers there with the parameters
// "service", and optionally "state" and "return"; they come back to the
// registered address with those two and a "code".
func LoginURL(ctx context.Context, db *sql.DB) (string, error) {
	var login string
	err := db.QueryRowContext(ctx, `SELECT login_url FROM signin.settings`).Scan(&login)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnavailable
	}
	return login, err
}

// Redeem returns who a code belongs to. Each code works once.
func Redeem(ctx context.Context, db *sql.DB, service, code string) (username string, err error) {
	err = db.QueryRowContext(ctx, `DELETE FROM signin.codes WHERE code_hash = $1 AND service = $2 AND expires_at > now() RETURNING username`,
		hashCode(code), service).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrInvalidCode
	}
	return username, err
}

func hashCode(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}
