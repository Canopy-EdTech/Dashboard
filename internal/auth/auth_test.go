package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Canopy-EdTech/Dashboard/internal/config"
	"github.com/Canopy-EdTech/Dashboard/internal/pgtest"
)

func newService(t *testing.T, db *sql.DB) *Service {
	t.Helper()
	exec(t, db, `INSERT INTO signin.settings (login_url) VALUES ('https://signin.example/login') ON CONFLICT DO NOTHING`)
	s, err := New(context.Background(), config.Config{PublicURL: "https://dash.example", Owners: []string{"owner@school.example"}}, db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// signIn goes through a sign-in as email and returns the resulting cookies.
func signIn(t *testing.T, s *Service, email string, tamper func(callback *http.Request)) (cookies []*http.Cookie, who, to string, err error) {
	t.Helper()
	w := httptest.NewRecorder()
	login, err := s.Begin(w, httptest.NewRequest("GET", "/auth/start?return=/filter/rules", nil))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(login)
	if u.Host != "signin.example" || u.Path != "/login" || u.Query().Get("service") != "dashboard" {
		t.Fatalf("sent to %s", login)
	}
	code := rand.Text()
	sum := sha256.Sum256([]byte(code))
	exec(t, s.db, `INSERT INTO signin.codes VALUES ($1, 'dashboard', $2, now() + interval '1 minute')`, sum[:], email)
	callback := httptest.NewRequest("GET", "/auth/callback?"+url.Values{"code": {code}, "state": {u.Query().Get("state")}}.Encode(), nil)
	for _, c := range w.Result().Cookies() {
		callback.AddCookie(c)
	}
	if tamper != nil {
		tamper(callback)
	}
	w = httptest.NewRecorder()
	who, to, err = s.Finish(w, callback)
	return w.Result().Cookies(), who, to, err
}

func with(cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range cookies {
		if c.MaxAge >= 0 {
			r.AddCookie(c)
		}
	}
	return r
}

func current(t *testing.T, s *Service, r *http.Request) *Admin {
	t.Helper()
	a, err := s.Current(r)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func exec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestOwner(t *testing.T) {
	db := pgtest.NewDB(t)
	s := newService(t, db)
	var complete string
	if err := db.QueryRow(`SELECT complete_url FROM signin.services WHERE id = 'dashboard'`).Scan(&complete); err != nil || complete != "https://dash.example/auth/callback" {
		t.Fatalf("registered %q, %v", complete, err)
	}
	cookies, _, to, err := signIn(t, s, "owner@school.example", nil)
	if err != nil || to != "/filter/rules" {
		t.Fatalf("to %q, err %v", to, err)
	}
	r := with(cookies)
	if a := current(t, s, r); a == nil || !a.Owner || !a.Can("anything.at-all") {
		t.Fatalf("admin = %+v", a)
	}
	if err := s.End(httptest.NewRecorder(), r); err != nil {
		t.Fatal(err)
	}
	if current(t, s, r) != nil {
		t.Error("the session still works after signing out")
	}
}

func TestListedAdmin(t *testing.T) {
	db := pgtest.NewDB(t, `INSERT INTO dashboard.admins VALUES ('it@school.example', now(), 'x'); INSERT INTO dashboard.admin_permissions VALUES ('it@school.example', 'filter.rules')`)
	s := newService(t, db)
	cookies, _, _, err := signIn(t, s, "it@school.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := with(cookies)
	if a := current(t, s, r); a == nil || a.Owner || !a.Can("filter.rules") || !a.Can("filter.*") || a.Can("filter.logs") {
		t.Fatalf("admin = %+v", a)
	}
	exec(t, db, `DELETE FROM dashboard.admin_permissions`)
	if current(t, s, r).Can("filter.rules") {
		t.Error("a withdrawn permission still works")
	}
	exec(t, db, `UPDATE dashboard.sessions SET seen_at = now() - interval '61 minutes'`)
	if current(t, s, r) != nil {
		t.Error("an idle session still works")
	}
	exec(t, db, `UPDATE dashboard.sessions SET seen_at = now(), created_at = now() - interval '11 hours'`)
	if current(t, s, r) != nil {
		t.Error("an old session still works")
	}
	exec(t, db, `UPDATE dashboard.sessions SET created_at = now()`)
	exec(t, db, `DELETE FROM dashboard.admins`)
	if current(t, s, r) != nil {
		t.Error("a removed administrator is still signed in")
	}
}

func TestRefused(t *testing.T) {
	db := pgtest.NewDB(t)
	s := newService(t, db)
	if cookies, email, _, err := signIn(t, s, "pupil@school.example", nil); !errors.Is(err, ErrNoAccess) || email != "pupil@school.example" || current(t, s, with(cookies)) != nil {
		t.Errorf("someone else: email %q, err %v", email, err)
	}
	exec(t, db, `INSERT INTO signin.services VALUES ('filter', 'https://x.example/')`)
	for name, tamper := range map[string]func(*http.Request){
		"started in another browser": func(r *http.Request) { r.Header.Del("Cookie") },
		"unknown state":              func(r *http.Request) { r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "state=", "state=x", 1) },
		"unknown code":               func(r *http.Request) { r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "code=", "code=x", 1) },
		"expired code":               func(*http.Request) { exec(t, db, `UPDATE signin.codes SET expires_at = now() - interval '1 second'`) },
		"code for the filter":        func(*http.Request) { exec(t, db, `UPDATE signin.codes SET service = 'filter'`) },
	} {
		if cookies, _, _, err := signIn(t, s, "owner@school.example", tamper); err == nil || current(t, s, with(cookies)) != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	exec(t, db, `DELETE FROM signin.settings`)
	if _, err := s.Begin(httptest.NewRecorder(), httptest.NewRequest("GET", "/auth/start", nil)); err == nil {
		t.Error("began a sign-in without canopy-signin")
	}
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"/filter/logs?a=b": "/filter/logs?a=b", "": "/", "//evil.example": "/", "https://evil.example": "/", `/\evil.example`: "/",
		"/\t/evil.example": "/", "/auth/start": "/",
	} {
		if got := SafeReturn(in); got != want {
			t.Errorf("SafeReturn(%q) = %q", in, got)
		}
	}
	if strings.HasPrefix(SafeReturn("/%2f/evil.example"), "//") {
		t.Error("left the site")
	}
}
