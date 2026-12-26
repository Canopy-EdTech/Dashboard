package dash_test

import (
	"context"
	"io/fs"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Canopy-EdTech/Dashboard/internal/auth"
	"github.com/Canopy-EdTech/Dashboard/internal/dash"
	"github.com/Canopy-EdTech/Dashboard/internal/dashtest"
)

type module struct{ routes func(*dash.Router) }

func (module) ID() string                  { return "toy" }
func (module) Name() string                { return "Toy" }
func (module) Description() string         { return "A toy" }
func (module) Check(context.Context) error { return nil }
func (module) Permissions() []dash.Permission {
	return []dash.Permission{{ID: "see"}, {ID: "change"}}
}
func (module) Nav() []dash.NavItem {
	return []dash.NavItem{{Path: "/secret", Label: "Secret", Permission: "change"}, {Path: "/", Label: "Start", Permission: dash.Any}}
}
func (module) Templates() fs.FS {
	return fstest.MapFS{"page.html": {Data: []byte(`{{define "content"}}hello {{.Data}}{{end}}`)}}
}
func (m module) Routes(r *dash.Router) { m.routes(r) }

func show(c *dash.Ctx) error { return c.Render("page", "Page", "<b>") }

func site(t *testing.T) *dashtest.Site {
	return dashtest.New(t, nil, module{func(r *dash.Router) {
		r.Handle("GET /", dash.Any, show)
		r.Handle("GET /secret", "change", show)
		r.Handle("POST /secret", "change", show)
	}})
}

func TestPermissions(t *testing.T) {
	s := site(t)
	s.Want(t, "/toy/", nil, 200, "hello &lt;b&gt;", "/toy/secret")
	s.Want(t, "/toy/nothing", nil, 404)

	s.Admin = auth.NewAdmin("a@school.example", false, "toy.see")
	if page := s.Want(t, "/toy/", nil, 200); strings.Contains(page, "/toy/secret") {
		t.Error("shows a link to a page that can't be opened")
	}
	s.Want(t, "/toy/secret", nil, 403)
	s.Want(t, "/toy/secret", dashtest.Form("a", "b"), 403)

	// A similar module name must not count.
	s.Admin = auth.NewAdmin("a@school.example", false, "toybox.see")
	s.Want(t, "/toy/", nil, 403)
	s.Want(t, "/", nil, 200, "not been given access")

	s.Admin = nil
	w := s.Do("/toy/secret?a=b", nil)
	if w.Code != 303 || w.Header().Get("Location") != "/auth/login?return=%2Ftoy%2Fsecret%3Fa%3Db" {
		t.Errorf("signed out: %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestUndeclaredPermissionPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a route with an unknown permission was accepted")
		}
	}()
	dashtest.New(t, nil, module{func(r *dash.Router) { r.Handle("GET /", "typo", show) }})
}

func TestHeadersAndCrossSiteForms(t *testing.T) {
	s := site(t)
	w := s.Do("/toy/", nil)
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", w.Header())
	}
	server, err := dash.New(nil, s, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/auth/logout", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	got := httptest.NewRecorder()
	server.ServeHTTP(got, r)
	if got.Code != 403 {
		t.Errorf("a form from another site got %d", got.Code)
	}
}
