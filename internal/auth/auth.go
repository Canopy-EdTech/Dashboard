// Package auth signs administrators in through canopy-signin and keeps their
// sessions in the database, so that access can be withdrawn at once.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/config"
	"github.com/Canopy-EdTech/Dashboard/internal/signin"
	"github.com/lib/pq"
)

const (
	sessionIdle     = time.Hour
	sessionMax      = 10 * time.Hour
	attemptLifetime = 10 * time.Minute
	attemptPrefix   = "canopy_login_"
	serviceID       = "dashboard" // at canopy-signin
)

// ErrNoAccess means someone proved who they are but is not an administrator.
var ErrNoAccess = errors.New("not an administrator")

// Admin is a signed-in administrator.
type Admin struct {
	Email       string
	Owner       bool // listed in the config file; may do everything
	permissions map[string]bool
}

// NewAdmin returns an administrator with the given permissions.
func NewAdmin(email string, owner bool, permissions ...string) *Admin {
	a := &Admin{Email: email, Owner: owner, permissions: make(map[string]bool)}
	for _, p := range permissions {
		a.permissions[p] = true
	}
	return a
}

// Can reports whether the administrator has a permission, written as
// "module.permission". "module.*" asks for any permission in that module.
func (a *Admin) Can(permission string) bool {
	if a == nil {
		return false
	}
	if a.Owner {
		return true
	}
	if module, any := strings.CutSuffix(permission, "*"); any {
		for p := range a.permissions {
			if strings.HasPrefix(p, module) {
				return true
			}
		}
		return false
	}
	return a.permissions[permission]
}

// Service handles sign-in and sessions.
type Service struct {
	cfg    config.Config
	db     *sql.DB
	secure bool
}

// New returns the service and registers the dashboard with canopy-signin.
func New(ctx context.Context, cfg config.Config, db *sql.DB) (*Service, error) {
	if err := signin.Register(ctx, db, serviceID, cfg.PublicURL+"/auth/callback"); err != nil {
		return nil, err
	}
	return &Service{cfg: cfg, db: db, secure: strings.HasPrefix(cfg.PublicURL, "https://")}, nil
}

// attempt is kept in a cookie, tying the callback to the browser that began.
type attempt struct{ State, Return string }

// Begin returns the address of the login page.
func (s *Service) Begin(w http.ResponseWriter, r *http.Request) (string, error) {
	login, err := signin.LoginURL(r.Context(), s.db)
	if err != nil {
		return "", err
	}
	to, err := url.Parse(login)
	if err != nil {
		return "", fmt.Errorf("login page: %w", err)
	}
	a := attempt{State: rand.Text(), Return: SafeReturn(r.URL.Query().Get("return"))}
	value, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	http.SetCookie(w, s.attemptCookie(a.State, base64.RawURLEncoding.EncodeToString(value), int(attemptLifetime.Seconds())))
	query := to.Query()
	query.Set("service", serviceID)
	query.Set("state", a.State)
	to.RawQuery = query.Encode()
	return to.String(), nil
}

// Finish completes a sign-in and starts a session. It returns who signed in,
// also alongside ErrNoAccess, and the page they wanted.
func (s *Service) Finish(w http.ResponseWriter, r *http.Request) (email, returnTo string, err error) {
	query := r.URL.Query()
	a, err := readAttempt(r, query.Get("state"))
	if err != nil {
		return "", "", err
	}
	http.SetCookie(w, s.attemptCookie(a.State, "", -1))
	ctx := r.Context()
	if email, err = signin.Redeem(ctx, s.db, serviceID, query.Get("code")); err != nil {
		return "", "", err
	}

	var listed bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM dashboard.admins WHERE email = $1)`, email).Scan(&listed); err != nil {
		return email, "", err
	}
	if !listed && !slices.Contains(s.cfg.Owners, email) {
		return email, "", ErrNoAccess
	}
	token := rand.Text() + rand.Text()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM dashboard.sessions WHERE created_at < now() - make_interval(secs => $1)`, sessionMax.Seconds()); err != nil {
		return email, "", err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO dashboard.sessions (token_hash, email) VALUES ($1, $2)`, hash(token), email); err != nil {
		return email, "", err
	}
	http.SetCookie(w, s.sessionCookie(token, 0))
	return email, a.Return, nil
}

func readAttempt(r *http.Request, state string) (attempt, error) {
	var a attempt
	expired := errors.New("sign-in attempt is unknown or has expired")
	if state == "" {
		return a, expired
	}
	cookie, err := r.Cookie(attemptPrefix + state)
	if err != nil {
		return a, expired
	}
	value, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || json.Unmarshal(value, &a) != nil || subtle.ConstantTimeCompare([]byte(a.State), []byte(state)) != 1 {
		return a, expired
	}
	return a, nil
}

// Current returns the administrator who sent r, or nil. Permissions are read
// every time, so changes apply immediately.
func (s *Service) Current(r *http.Request) (*Admin, error) {
	cookie, err := r.Cookie(s.sessionName())
	if err != nil {
		return nil, nil
	}
	var (
		email       string
		listed      bool
		stale       bool
		permissions []string
	)
	err = s.db.QueryRowContext(r.Context(), `
SELECT s.email, a.email IS NOT NULL, s.seen_at < now() - interval '1 minute',
       ARRAY(SELECT permission FROM dashboard.admin_permissions p WHERE p.email = s.email)
FROM dashboard.sessions s LEFT JOIN dashboard.admins a ON a.email = s.email
WHERE s.token_hash = $1 AND s.seen_at > now() - make_interval(secs => $2) AND s.created_at > now() - make_interval(secs => $3)`,
		hash(cookie.Value), sessionIdle.Seconds(), sessionMax.Seconds()).Scan(&email, &listed, &stale, pq.Array(&permissions))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load session: %w", err)
	}
	owner := slices.Contains(s.cfg.Owners, email)
	if !listed && !owner {
		return nil, nil
	}
	if stale {
		if _, err := s.db.ExecContext(r.Context(), `UPDATE dashboard.sessions SET seen_at = now() WHERE token_hash = $1`, hash(cookie.Value)); err != nil {
			return nil, fmt.Errorf("extend session: %w", err)
		}
	}
	return NewAdmin(email, owner, permissions...), nil
}

// End signs the browser out.
func (s *Service) End(w http.ResponseWriter, r *http.Request) error {
	cookie, err := r.Cookie(s.sessionName())
	if err != nil {
		return nil
	}
	http.SetCookie(w, s.sessionCookie("", -1))
	_, err = s.db.ExecContext(r.Context(), `DELETE FROM dashboard.sessions WHERE token_hash = $1`, hash(cookie.Value))
	return err
}

// SafeReturn returns path if it is a page of this site, or "/".
func SafeReturn(path string) string {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\\r\n\t") || strings.HasPrefix(path, "/auth/") {
		return "/"
	}
	return path
}

func hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func (s *Service) sessionName() string {
	if s.secure {
		return "__Host-canopy_session"
	}
	return "canopy_session"
}

func (s *Service) sessionCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: s.sessionName(), Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode}
}

func (s *Service) attemptCookie(state, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: attemptPrefix + state, Value: value, Path: "/auth/callback", MaxAge: maxAge, HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode}
}
