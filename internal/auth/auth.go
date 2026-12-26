// Package auth signs administrators in with OpenID Connect and keeps their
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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/config"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/lib/pq"
	"golang.org/x/oauth2"
)

const (
	sessionIdle     = time.Hour
	sessionMax      = 10 * time.Hour
	attemptLifetime = 10 * time.Minute
	requestTimeout  = 15 * time.Second
	attemptPrefix   = "canopy_login_"
	googleIssuer    = "https://accounts.google.com"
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

	mu       sync.Mutex
	provider *oidc.Provider
}

// New returns the service. The identity provider is first contacted when
// somebody signs in, so the dashboard starts even if the provider is down.
func New(cfg config.Config, db *sql.DB) *Service {
	return &Service{cfg: cfg, db: db, secure: strings.HasPrefix(cfg.PublicURL, "https://")}
}

func (s *Service) connect(ctx context.Context) (*oidc.Provider, *oauth2.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provider == nil {
		provider, err := oidc.NewProvider(ctx, s.cfg.OIDC.Issuer)
		if err != nil {
			return nil, nil, fmt.Errorf("contact identity provider: %w", err)
		}
		s.provider = provider
	}
	return s.provider, &oauth2.Config{
		ClientID:     s.cfg.OIDC.ClientID,
		ClientSecret: s.cfg.OIDC.ClientSecret,
		Endpoint:     s.provider.Endpoint(),
		RedirectURL:  s.cfg.PublicURL + "/auth/callback",
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}, nil
}

// attempt is kept in a cookie, tying the callback to the browser that began.
type attempt struct{ State, Nonce, Verifier, Return string }

// Begin returns the address of the provider's login page.
func (s *Service) Begin(w http.ResponseWriter, r *http.Request) (string, error) {
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	_, oauth, err := s.connect(ctx)
	if err != nil {
		return "", err
	}
	a := attempt{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier(), Return: SafeReturn(r.URL.Query().Get("return"))}
	value, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	http.SetCookie(w, s.attemptCookie(a.State, base64.RawURLEncoding.EncodeToString(value), int(attemptLifetime.Seconds())))
	return oauth.AuthCodeURL(a.State, oidc.Nonce(a.Nonce), oauth2.S256ChallengeOption(a.Verifier),
		oauth2.SetAuthURLParam("prompt", "select_account")), nil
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
	if reason := query.Get("error"); reason != "" {
		return "", "", fmt.Errorf("identity provider refused: %s", reason)
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	if email, err = s.identify(ctx, query.Get("code"), a); err != nil {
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

func (s *Service) identify(ctx context.Context, code string, a attempt) (string, error) {
	provider, oauth, err := s.connect(ctx)
	if err != nil {
		return "", err
	}
	token, err := oauth.Exchange(ctx, code, oauth2.VerifierOption(a.Verifier))
	if err != nil {
		return "", fmt.Errorf("exchange code: %w", err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return "", errors.New("identity provider returned no ID token")
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: s.cfg.OIDC.ClientID}).Verify(ctx, raw)
	if err != nil {
		return "", fmt.Errorf("verify ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(a.Nonce)) != 1 {
		return "", errors.New("ID token belongs to another sign-in")
	}
	claims := make(map[string]any)
	if err := idToken.Claims(&claims); err != nil {
		return "", fmt.Errorf("read claims: %w", err)
	}
	// Many providers only give details in the UserInfo response.
	if _, ok := claims[s.cfg.OIDC.UsernameClaim]; !ok {
		info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil {
			return "", fmt.Errorf("fetch user info: %w", err)
		}
		if info.Subject != idToken.Subject {
			return "", errors.New("user info belongs to another user")
		}
		extra := make(map[string]any)
		if err := info.Claims(&extra); err != nil {
			return "", fmt.Errorf("read user info: %w", err)
		}
		for name, value := range extra {
			if _, ok := claims[name]; !ok {
				claims[name] = value
			}
		}
	}
	return s.email(claims)
}

func (s *Service) email(claims map[string]any) (string, error) {
	email, _ := claims[s.cfg.OIDC.UsernameClaim].(string)
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndex(email, "@")
	if at <= 0 || strings.ContainsAny(email, "\x00\r\n") {
		return "", fmt.Errorf("claim %q is not an email address", s.cfg.OIDC.UsernameClaim)
	}
	if verified, present := claims["email_verified"]; present && verified != true && verified != "true" {
		return "", errors.New("email address is not verified")
	}
	// Anyone can make a personal Google account for an address they once had;
	// hd proves the organisation still manages it.
	if hd, _ := claims["hd"].(string); s.cfg.OIDC.Issuer == googleIssuer && !strings.EqualFold(hd, email[at+1:]) {
		return "", errors.New("not a Google Workspace account")
	}
	return email, nil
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
