// Package dashtest runs the dashboard in tests without an identity provider.
package dashtest

import (
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/auth"
	"github.com/Canopy-EdTech/Dashboard/internal/dash"
)

// Site is a dashboard on which everyone is Admin.
type Site struct {
	Admin   *auth.Admin // nil for not signed in
	handler http.Handler
}

func (s *Site) Begin(http.ResponseWriter, *http.Request) (string, error) {
	return "https://idp.example/", nil
}
func (s *Site) Finish(http.ResponseWriter, *http.Request) (string, string, error) {
	return "stranger@school.example", "/", auth.ErrNoAccess
}
func (s *Site) Current(*http.Request) (*auth.Admin, error)   { return s.Admin, nil }
func (s *Site) End(http.ResponseWriter, *http.Request) error { return nil }

// New returns a site with modules, signed in as an owner.
func New(t testing.TB, db *sql.DB, modules ...dash.Module) *Site {
	t.Helper()
	s := &Site{Admin: auth.NewAdmin("owner@school.example", true)}
	server, err := dash.New(db, s, time.UTC, slog.New(slog.NewTextHandler(t.Output(), nil)), modules...)
	if err != nil {
		t.Fatal(err)
	}
	s.handler = server
	return s
}

// Do sends a request; form is nil for GET.
func (s *Site) Do(path string, form url.Values) *httptest.ResponseRecorder {
	method, body := http.MethodGet, io.Reader(nil)
	if form != nil {
		method, body = http.MethodPost, strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, path, body)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.handler.ServeHTTP(w, r)
	return w
}

// Want sends a request and checks the status and that the page contains texts.
func (s *Site) Want(t testing.TB, path string, form url.Values, status int, texts ...string) string {
	t.Helper()
	w := s.Do(path, form)
	if w.Code != status {
		t.Fatalf("%s: status %d, want %d\n%s", path, w.Code, status, w.Body)
	}
	for _, text := range texts {
		if !strings.Contains(w.Body.String(), text) {
			t.Fatalf("%s: page lacks %q\n%s", path, text, w.Body)
		}
	}
	return w.Body.String()
}

// Form builds a form from name, value pairs; names may repeat.
func Form(pairs ...string) url.Values { return dash.NewForm(pairs...).Values }
