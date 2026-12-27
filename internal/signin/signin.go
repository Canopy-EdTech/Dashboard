// Package signin is the login service that all Canopy products share. It signs
// people in with OpenID Connect, stores a one-time code in Postgres, and sends
// the browser back to the product, which looks the code up. Products never
// see passwords or talk to the identity provider, and each decides for itself
// what the person may do.
package signin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	attemptLifetime = 10 * time.Minute // time to type a password
	codeLifetime    = time.Minute
	cookiePrefix    = "canopy_signin_"
	googleIssuer    = "https://accounts.google.com"
	requestTimeout  = 15 * time.Second
)

// maxParameter bounds what is carried through a sign-in; browsers reject large
// cookies and long URLs.
const maxParameter = 2000

// Service handles /login and /callback.
type Service struct {
	cfg    Config
	db     *sql.DB
	logger *slog.Logger

	mu       sync.Mutex
	provider *oidc.Provider
}

// New publishes the login page's address to the products. The identity
// provider is first contacted when somebody signs in, so the service starts
// even if the provider is down.
func New(ctx context.Context, cfg Config, db *sql.DB, logger *slog.Logger) (*Service, error) {
	if _, err := db.ExecContext(ctx, `
INSERT INTO signin.settings (login_url) VALUES ($1) ON CONFLICT (singleton) DO UPDATE SET login_url = EXCLUDED.login_url`,
		cfg.PublicURL+"/login"); err != nil {
		return nil, fmt.Errorf("save login address: %w", err)
	}
	return &Service{cfg: cfg, db: db, logger: logger}, nil
}

func (s *Service) connect(ctx context.Context) (*oidc.Provider, *oauth2.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provider == nil {
		provider, err := oidc.NewProvider(ctx, s.cfg.Issuer)
		if err != nil {
			return nil, nil, fmt.Errorf("contact identity provider: %w", err)
		}
		s.provider = provider
	}
	return s.provider, &oauth2.Config{
		ClientID:     s.cfg.ClientID,
		ClientSecret: s.cfg.ClientSecret,
		Endpoint:     s.provider.Endpoint(),
		RedirectURL:  s.cfg.PublicURL + "/callback",
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}, nil
}

// Handler returns the service's routes.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", s.login)
	mux.HandleFunc("GET /callback", s.callback)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	return mux
}

// attempt is kept in a cookie, tying the callback to the browser that began.
type attempt struct {
	State, Nonce, Verifier string
	// What the product asked for.
	Service, ServiceState, Return string
}

// completeURL returns where a service wants people sent after signing in.
func (s *Service) completeURL(ctx context.Context, service string) (*url.URL, error) {
	var raw string
	if err := s.db.QueryRowContext(ctx, `SELECT complete_url FROM signin.services WHERE id = $1`, service).Scan(&raw); err != nil {
		return nil, err
	}
	return url.Parse(raw)
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	query := r.URL.Query()
	a := attempt{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier(), Service: query.Get("service"), ServiceState: query.Get("state")}
	if to, err := url.Parse(query.Get("return")); err == nil && to.Host != "" && (to.Scheme == "http" || to.Scheme == "https") {
		a.Return = to.String()
	}
	if len(a.ServiceState)+len(a.Return) > maxParameter {
		s.fail(w, http.StatusBadRequest, "This address is too long.")
		return
	}
	if _, err := s.completeURL(ctx, a.Service); errors.Is(err, sql.ErrNoRows) {
		s.fail(w, http.StatusBadRequest, "Open the site you want to use, and it will bring you back here to sign in.")
		return
	} else if err != nil {
		s.unavailable(w, err)
		return
	}
	_, oauth, err := s.connect(ctx)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	value, err := json.Marshal(a)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	// One cookie per attempt, so several tabs can sign in at once.
	cookie := s.cookie(a.State, base64.RawURLEncoding.EncodeToString(value), int(attemptLifetime.Seconds()))
	http.SetCookie(w, cookie)
	http.Redirect(w, r, oauth.AuthCodeURL(a.State,
		oidc.Nonce(a.Nonce),
		oauth2.S256ChallengeOption(a.Verifier),
		// On shared devices, never silently reuse the last person's account.
		oauth2.SetAuthURLParam("prompt", "select_account"),
	), http.StatusSeeOther)
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	query := r.URL.Query()

	a, ok := readAttempt(r, query.Get("state"))
	if !ok {
		s.fail(w, http.StatusBadRequest, "This sign-in has expired. Go back to the site you wanted to use and try again.")
		return
	}
	http.SetCookie(w, s.cookie(a.State, "", -1))
	if reason := query.Get("error"); reason != "" {
		s.logger.Warn("Identity provider refused a sign-in", "error", reason, "description", query.Get("error_description"))
		s.fail(w, http.StatusForbidden, "The sign-in was cancelled or refused.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	username, err := s.identify(ctx, query.Get("code"), a)
	if err != nil {
		s.logger.Warn("Sign-in rejected", "error", err)
		s.fail(w, http.StatusForbidden, "You could not be signed in. Make sure you are using your school account.")
		return
	}

	complete, err := s.completeURL(ctx, a.Service)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	code := rand.Text()
	if err := s.saveCode(ctx, code, a.Service, username); err != nil {
		s.unavailable(w, err)
		return
	}
	s.logger.Info("Signed in", "username", username, "service", a.Service)
	back := complete.Query()
	back.Set("code", code)
	if a.ServiceState != "" {
		back.Set("state", a.ServiceState)
	}
	if a.Return != "" {
		back.Set("return", a.Return)
	}
	complete.RawQuery = back.Encode()
	http.Redirect(w, r, complete.String(), http.StatusSeeOther)
}

// saveCode stores a code and clears out expired ones.
func (s *Service) saveCode(ctx context.Context, code, service, username string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM signin.codes WHERE expires_at < now()`); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO signin.codes (code_hash, service, username, expires_at) VALUES ($1, $2, $3, now() + make_interval(secs => $4))`,
		hashCode(code), service, username, codeLifetime.Seconds())
	return err
}

func readAttempt(r *http.Request, state string) (attempt, bool) {
	var a attempt
	if state == "" {
		return a, false
	}
	cookie, err := r.Cookie(cookiePrefix + state)
	if err != nil {
		return a, false
	}
	value, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || json.Unmarshal(value, &a) != nil {
		return a, false
	}
	return a, subtle.ConstantTimeCompare([]byte(a.State), []byte(state)) == 1
}

func (s *Service) cookie(state, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: cookiePrefix + state, Value: value, Path: "/callback", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(s.cfg.PublicURL, "https://"),
	}
}

// identify exchanges the provider's code and returns the verified username.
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
	idToken, err := provider.Verifier(&oidc.Config{ClientID: s.cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return "", fmt.Errorf("verify ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(a.Nonce)) != 1 {
		return "", errors.New("ID token belongs to another sign-in")
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return "", fmt.Errorf("read claims: %w", err)
	}

	// Many providers, Nextcloud among them, only put the user's details in
	// the UserInfo response.
	if _, ok := claims[s.cfg.UsernameClaim]; !ok {
		info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil {
			return "", fmt.Errorf("claim %q is not in the ID token, and fetching user info failed: %w", s.cfg.UsernameClaim, err)
		}
		if info.Subject != idToken.Subject {
			return "", errors.New("user info belongs to another user")
		}
		var extra map[string]any
		if err := info.Claims(&extra); err != nil {
			return "", fmt.Errorf("read user info: %w", err)
		}
		for name, value := range extra {
			if _, ok := claims[name]; !ok { // the signed token takes precedence
				claims[name] = value
			}
		}
	}
	return s.username(claims)
}

// username checks that the claims describe a school account.
func (s *Service) username(claims map[string]any) (string, error) {
	name, _ := claims[s.cfg.UsernameClaim].(string)
	name = strings.ToLower(strings.TrimSpace(name))
	at := strings.LastIndex(name, "@")
	if at <= 0 || strings.ContainsAny(name, "\x00\r\n") {
		return "", fmt.Errorf("claim %q is not an email address", s.cfg.UsernameClaim)
	}
	if !slices.Contains(s.cfg.AllowedDomains, name[at+1:]) {
		return "", fmt.Errorf("domain %q is not allowed", name[at+1:])
	}
	// Some providers send this as a string, and Microsoft omits it.
	if verified, present := claims["email_verified"]; present && verified != true && verified != "true" {
		return "", errors.New("email address is not verified")
	}
	if s.cfg.Issuer == googleIssuer {
		// Personal Google accounts can use any address; only hd proves that
		// the school manages this one.
		if hd, _ := claims["hd"].(string); !slices.Contains(s.cfg.AllowedDomains, strings.ToLower(hd)) {
			return "", errors.New("not a Google Workspace account of an allowed domain")
		}
	}
	return name, nil
}

var failPage = template.Must(template.New("").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Sign in – Canopy</title></head>
<body style="font-family:arial,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem">
<h1>You are not signed in</h1><p>{{.}}</p></body></html>
`))

func (s *Service) unavailable(w http.ResponseWriter, err error) {
	s.logger.Error("Sign-in is unavailable", "error", err)
	s.fail(w, http.StatusServiceUnavailable, "Sign-in is unavailable. Please try again in a moment.")
}

func (s *Service) fail(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_ = failPage.Execute(w, message)
}
