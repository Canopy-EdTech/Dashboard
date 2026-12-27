package dash

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/auth"
)

//go:embed static
var static embed.FS

//go:embed templates
var shared embed.FS

var (
	// ErrNotFound becomes a "page not found" page.
	ErrNotFound = errors.New("not found")
	// ErrForbidden becomes a "you do not have access" page.
	ErrForbidden = errors.New("forbidden")
)

const (
	flashCookie  = "canopy_flash"
	maxFormBytes = 1 << 20
	// requestTimeout bounds database work for one page.
	requestTimeout = 20 * time.Second
)

// Authenticator signs administrators in; see package auth.
type Authenticator interface {
	Begin(http.ResponseWriter, *http.Request) (string, error)
	Finish(http.ResponseWriter, *http.Request) (email, returnTo string, err error)
	Current(*http.Request) (*auth.Admin, error)
	End(http.ResponseWriter, *http.Request) error
}

// Server is the whole dashboard.
type Server struct {
	db      *sql.DB
	auth    Authenticator
	logger  *slog.Logger
	loc     *time.Location
	modules []Module
	pages   map[string]*template.Template // "module/page"
	mux     *http.ServeMux
	handler http.Handler
}

// New assembles the dashboard from its modules.
func New(db *sql.DB, authenticator Authenticator, loc *time.Location, logger *slog.Logger, modules ...Module) (*Server, error) {
	s := &Server{db: db, auth: authenticator, logger: logger, loc: loc, modules: modules, pages: make(map[string]*template.Template), mux: http.NewServeMux()}

	templates, err := fs.Sub(shared, "templates")
	if err != nil {
		return nil, err
	}
	if err := s.parse("", templates, "home", "login", "message"); err != nil {
		return nil, err
	}
	for _, m := range modules {
		files, err := fs.Glob(m.Templates(), "*.html")
		if err != nil {
			return nil, err
		}
		for i := range files {
			files[i] = strings.TrimSuffix(files[i], ".html")
		}
		if err := s.parse(m.ID(), m.Templates(), files...); err != nil {
			return nil, err
		}
		for _, item := range m.Nav() {
			mustDeclare(m, item.Permission)
		}
		m.Routes(&Router{server: s, module: m})
	}

	s.mux.Handle("GET /static/", cache(http.FileServerFS(static)))
	s.mux.Handle("GET /{$}", s.page(nil, func(c *Ctx) error { return c.Render("home", "Home", nil) }))
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	s.mux.HandleFunc("GET /auth/login", s.login)
	s.mux.HandleFunc("GET /auth/start", s.start)
	s.mux.HandleFunc("GET /auth/callback", s.callback)
	s.mux.HandleFunc("POST /auth/logout", s.logout)
	s.mux.Handle("/", s.page(nil, func(*Ctx) error { return ErrNotFound }))

	// Rejects forms submitted from other sites.
	s.handler = headers(http.NewCrossOriginProtection().Handler(s.mux))
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store") // pages contain pupils' data
		next.ServeHTTP(w, r)
	})
}

func cache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) parse(module string, files fs.FS, pages ...string) error {
	funcs := template.FuncMap{
		"time": func(t time.Time) string { return t.In(s.loc).Format("2 Jan 2006, 15:04:05") },
		"date": func(t time.Time) string { return t.In(s.loc).Format("2 January 2006") },
		"field": func(v *view, kind, name, label, hint string) Field {
			return Field{Type: kind, Name: name, Label: label, Hint: hint, Form: v.Form}
		},
		"options": func(f Field, options []Option) Field { f.Options = options; return f },
		"dict": func(pairs ...any) map[string]any {
			m := make(map[string]any)
			for i := 0; i+1 < len(pairs); i += 2 {
				m[pairs[i].(string)] = pairs[i+1]
			}
			return m
		},
		"class": func(f Field, class string) Field { f.Class = class; return f },
	}
	for _, page := range pages {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(shared, "templates/layout.html", "templates/components.html")
		if err == nil {
			t, err = t.ParseFS(files, page+".html")
		}
		if err != nil {
			return fmt.Errorf("template %s/%s: %w", module, page, err)
		}
		s.pages[module+"/"+page] = t
	}
	return nil
}

// Ctx is one request being answered by a module.
type Ctx struct {
	W     http.ResponseWriter
	R     *http.Request
	Admin *auth.Admin
	Loc   *time.Location

	server *Server
	module Module
}

// Context is cancelled when the request is, or takes too long.
func (c *Ctx) Context() context.Context { return c.R.Context() }

type link struct {
	Href, Label, Text string
	Current           bool
}

type view struct {
	Title     string
	Admin     *auth.Admin
	Products  []link // links to each module
	Nav       []link // pages of the current module
	Flash     string
	Form      *Form
	Data      any
	LoginPath string
}

// page wraps a handler with sign-in and error pages.
func (s *Server) page(m Module, h Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)

		c := &Ctx{W: w, R: r, Loc: s.loc, server: s, module: m}
		admin, err := s.auth.Current(r)
		if err != nil {
			c.fail(err)
			return
		}
		if admin == nil {
			back := "/"
			if r.Method == http.MethodGet {
				back = r.URL.RequestURI()
			}
			http.Redirect(w, r, "/auth/login?return="+url.QueryEscape(back), http.StatusSeeOther)
			return
		}
		c.Admin = admin
		if err := h(c); err != nil {
			c.fail(err)
		}
	})
}

func (c *Ctx) fail(err error) {
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, sql.ErrNoRows):
		c.message(http.StatusNotFound, "Page not found", "If you typed the address, check it is correct. The item may also have been deleted.")
	case errors.Is(err, ErrForbidden):
		c.message(http.StatusForbidden, "You do not have access to this page", "Ask one of the dashboard's owners if you need it.")
	case errors.Is(err, context.DeadlineExceeded) || c.R.Context().Err() == context.DeadlineExceeded:
		c.message(http.StatusGatewayTimeout, "That took too long", "Try again with a narrower search, such as fewer days.")
	default:
		c.server.logger.Error("Request failed", "path", c.R.URL.Path, "error", err)
		c.message(http.StatusInternalServerError, "Sorry, there is a problem", "Try again later. The details are in the dashboard's log.")
	}
}

func (c *Ctx) message(status int, title, text string) {
	if err := c.write(status, "/message", title, nil, text); err != nil {
		c.server.logger.Error("Failed to show a message", "error", err)
		http.Error(c.W, title, status)
	}
}

// Render shows one of the module's pages.
func (c *Ctx) Render(page, title string, data any) error {
	return c.RenderForm(page, title, NewForm(), data)
}

// RenderForm shows a page containing a form, with any problems pointed out.
func (c *Ctx) RenderForm(page, title string, form *Form, data any) error {
	status := http.StatusOK
	if !form.Valid() {
		status = http.StatusUnprocessableEntity
		title = "Error: " + title
	}
	module := ""
	if c.module != nil {
		module = c.module.ID()
	}
	return c.write(status, module+"/"+page, title, form, data)
}

func (c *Ctx) write(status int, page, title string, form *Form, data any) error {
	v := &view{Title: title, Admin: c.Admin, Form: form, Data: data}
	if c.Admin != nil {
		for _, m := range c.server.modules {
			if href := home(m, c.Admin); href != "" {
				v.Products = append(v.Products, link{Href: href, Label: m.Name(), Text: m.Description(), Current: c.module != nil && c.module.ID() == m.ID()})
			}
		}
	}
	if c.module != nil && c.Admin != nil {
		for _, item := range c.module.Nav() {
			if !c.Admin.Can(c.module.ID() + "." + item.Permission) {
				continue
			}
			href := "/" + c.module.ID() + item.Path
			current := c.R.URL.Path == href || (item.Path != "/" && strings.HasPrefix(c.R.URL.Path, href+"/"))
			v.Nav = append(v.Nav, link{Href: href, Label: item.Label, Current: current})
		}
	}
	if cookie, err := c.R.Cookie(flashCookie); err == nil {
		if text, err := base64.RawURLEncoding.DecodeString(cookie.Value); err == nil {
			v.Flash = string(text)
		}
		http.SetCookie(c.W, &http.Cookie{Name: flashCookie, Path: "/", MaxAge: -1})
	}
	if page == "/login" {
		v.LoginPath, _ = data.(string)
	}

	t, ok := c.server.pages[page]
	if !ok {
		return fmt.Errorf("no template %q", page)
	}
	var body bytes.Buffer
	if err := t.Execute(&body, v); err != nil {
		return fmt.Errorf("render %s: %w", page, err)
	}
	c.W.Header().Set("Content-Type", "text/html; charset=utf-8")
	c.W.WriteHeader(status)
	_, err := body.WriteTo(c.W)
	return err
}

// Form returns the submitted form.
func (c *Ctx) Form() (*Form, error) {
	if err := c.R.ParseForm(); err != nil {
		return nil, fmt.Errorf("read form: %w", err)
	}
	return &Form{Values: c.R.PostForm}, nil
}

// Done finishes a change: it goes to a page of this module and shows a
// confirmation there.
func (c *Ctx) Done(path, message string) error {
	http.SetCookie(c.W, &http.Cookie{Name: flashCookie, Value: base64.RawURLEncoding.EncodeToString([]byte(message)), Path: "/", MaxAge: 60, HttpOnly: true, Secure: c.R.TLS != nil, SameSite: http.SameSiteLaxMode})
	http.Redirect(c.W, c.R, "/"+c.module.ID()+path, http.StatusSeeOther)
	return nil
}

// Redirect goes to another page of this module.
func (c *Ctx) Redirect(path string) error {
	http.Redirect(c.W, c.R, "/"+c.module.ID()+path, http.StatusSeeOther)
	return nil
}

// Change runs fn in a transaction and records it in the audit log. Either both
// happen or neither does.
func (c *Ctx) Change(action, target string, details map[string]any, fn func(tx *sql.Tx) error) error {
	tx, err := c.server.db.BeginTx(c.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	if err := audit(c.Context(), tx, c.Admin.Email, c.module.ID(), action, target, details); err != nil {
		return err
	}
	return tx.Commit()
}

// Audit records something that changes nothing, such as looking at logs.
func (c *Ctx) Audit(action, target string, details map[string]any) error {
	return audit(c.Context(), c.server.db, c.Admin.Email, c.module.ID(), action, target, details)
}

func audit(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, actor, module, action, target string, details map[string]any) error {
	if details == nil {
		details = map[string]any{}
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO dashboard.audit_log (actor, module, action, target, details) VALUES ($1, $2, $3, $4, $5)`,
		actor, module, action, target, string(encoded)); err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	return nil
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	c := &Ctx{W: w, R: r, Loc: s.loc, server: s}
	start := "/auth/start?return=" + url.QueryEscape(auth.SafeReturn(r.URL.Query().Get("return")))
	if err := c.write(http.StatusOK, "/login", "Sign in", nil, start); err != nil {
		c.fail(err)
	}
}

func (s *Server) start(w http.ResponseWriter, r *http.Request) {
	to, err := s.auth.Begin(w, r)
	if err != nil {
		s.logger.Error("Sign-in is unavailable", "error", err)
		(&Ctx{W: w, R: r, server: s}).message(http.StatusBadGateway, "Sign-in is unavailable", "The sign-in service could not be reached. Try again in a moment.")
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	c := &Ctx{W: w, R: r, server: s}
	email, to, err := s.auth.Finish(w, r)
	if errors.Is(err, auth.ErrNoAccess) {
		s.logger.Warn("Refused a sign-in", "email", email)
		if err := audit(r.Context(), s.db, email, "access", "sign-in refused", "", nil); err != nil {
			s.logger.Error("Failed to record a refused sign-in", "error", err)
		}
		c.message(http.StatusForbidden, "You do not have access to this dashboard", "You signed in as "+email+", which is not an administrator. Ask one of the dashboard's owners to add you.")
		return
	}
	if err != nil {
		s.logger.Warn("Sign-in failed", "error", err)
		c.message(http.StatusForbidden, "You could not be signed in", "Go back to the dashboard and try again.")
		return
	}
	if err := audit(r.Context(), s.db, email, "access", "signed in", "", nil); err != nil {
		s.logger.Error("Failed to record a sign-in", "error", err)
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if err := s.auth.End(w, r); err != nil {
		(&Ctx{W: w, R: r, server: s}).fail(err)
		return
	}
	http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
}
