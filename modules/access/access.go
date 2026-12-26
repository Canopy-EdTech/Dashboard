// Package access is the built-in module that manages administrators and shows
// the audit log.
package access

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/dash"
	"github.com/lib/pq"
)

//go:embed templates/*.html
var templates embed.FS

const auditPageSize = 50

// Module implements dash.Module.
type Module struct {
	db       *sql.DB
	owners   []string
	products []dash.Module
}

// New returns the module. products are the modules whose permissions can be
// given to administrators.
func New(db *sql.DB, owners []string, products ...dash.Module) *Module {
	m := &Module{db: db, owners: owners}
	m.products = append(slices.Clone(products), m)
	return m
}

func (m *Module) ID() string                  { return "access" }
func (m *Module) Name() string                { return "Access" }
func (m *Module) Description() string         { return "Who can use this dashboard, and what they have done." }
func (m *Module) Check(context.Context) error { return nil }

func (m *Module) Permissions() []dash.Permission {
	return []dash.Permission{
		{ID: "people", Label: "Manage administrators", Hint: "This person could give themselves any other permission."},
		{ID: "audit", Label: "View the audit log"},
	}
}

func (m *Module) Nav() []dash.NavItem {
	return []dash.NavItem{
		{Path: "/admins", Label: "Administrators", Permission: "people"},
		{Path: "/audit", Label: "Audit log", Permission: "audit"},
	}
}

func (m *Module) Templates() fs.FS {
	sub, err := fs.Sub(templates, "templates")
	if err != nil {
		panic(err)
	}
	return sub
}

func (m *Module) Routes(r *dash.Router) {
	r.Handle("GET /admins", "people", m.list)
	r.Handle("GET /admins/new", "people", m.newAdmin)
	r.Handle("POST /admins/new", "people", m.create)
	r.Handle("GET /admins/{email}", "people", m.edit)
	r.Handle("POST /admins/{email}", "people", m.save)
	r.Handle("POST /admins/{email}/remove", "people", m.remove)
	r.Handle("GET /audit", "audit", m.audit)
}

type admin struct {
	Email, AddedBy string
	AddedAt        time.Time
	Permissions    []string
}

func (m *Module) list(c *dash.Ctx) error {
	rows, err := m.db.QueryContext(c.Context(), `
SELECT email, added_by, added_at, ARRAY(SELECT permission FROM dashboard.admin_permissions p WHERE p.email = a.email ORDER BY permission)
FROM dashboard.admins a ORDER BY email`)
	if err != nil {
		return err
	}
	defer rows.Close()
	labels := make(map[string]string)
	for _, g := range m.groups() {
		for _, o := range g.Options {
			labels[o.Value] = g.Name + ": " + o.Label
		}
	}
	var admins []admin
	for rows.Next() {
		var a admin
		if err := rows.Scan(&a.Email, &a.AddedBy, &a.AddedAt, pq.Array(&a.Permissions)); err != nil {
			return err
		}
		for i, p := range a.Permissions {
			if label, ok := labels[p]; ok {
				a.Permissions[i] = label
			}
		}
		admins = append(admins, a)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return c.Render("admins", "Administrators", map[string]any{"Owners": m.owners, "Admins": admins})
}

// permissionGroup is the checkboxes for one module.
type permissionGroup struct {
	Name    string
	Options []dash.Option
}

func (m *Module) groups() []permissionGroup {
	var groups []permissionGroup
	for _, product := range m.products {
		g := permissionGroup{Name: product.Name()}
		for _, p := range product.Permissions() {
			g.Options = append(g.Options, dash.Option{Value: product.ID() + "." + p.ID, Label: p.Label, Hint: p.Hint})
		}
		groups = append(groups, g)
	}
	return groups
}

func (m *Module) form(c *dash.Ctx, form *dash.Form, email string) error {
	title := "Add an administrator"
	if email != "" {
		title = email
	}
	return c.RenderForm("admin", title, form, map[string]any{"Email": email, "Groups": m.groups()})
}

func (m *Module) newAdmin(c *dash.Ctx) error { return m.form(c, dash.NewForm(), "") }

func (m *Module) create(c *dash.Ctx) error {
	form, err := c.Form()
	if err != nil {
		return err
	}
	email := strings.ToLower(form.Get("email"))
	if parsed, err := mail.ParseAddress(email); err != nil || parsed.Address != email {
		form.Fail("email", "Enter an email address, like name@school.example")
	} else if slices.Contains(m.owners, email) {
		form.Fail("email", "This person is an owner and already has full access")
	}
	permissions := m.chosen(form)
	if !form.Valid() {
		return m.form(c, form, "")
	}
	added := false
	err = c.Change("added administrator", email, map[string]any{"permissions": permissions}, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(c.Context(), `INSERT INTO dashboard.admins (email, added_by) VALUES ($1, $2) ON CONFLICT DO NOTHING`, email, c.Admin.Email)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return errOr(err, errExists)
		}
		added = true
		return m.setPermissions(c.Context(), tx, email, permissions)
	})
	if err == errExists && !added {
		form.Fail("email", "This person is already an administrator")
		return m.form(c, form, "")
	}
	if err != nil {
		return err
	}
	return c.Done("/admins", email+" can now sign in")
}

var errExists = fmt.Errorf("already exists")

func errOr(err, other error) error {
	if err != nil {
		return err
	}
	return other
}

// chosen validates the submitted permissions.
func (m *Module) chosen(form *dash.Form) []string {
	var permissions []string
	for _, g := range m.groups() {
		for _, o := range g.Options {
			if form.Has("permissions", o.Value) {
				permissions = append(permissions, o.Value)
			}
		}
	}
	if len(permissions) == 0 {
		form.Fail("permissions", "Choose at least one thing this person can do")
	}
	return permissions
}

// setPermissions replaces permissions of the modules that are switched on.
func (m *Module) setPermissions(ctx context.Context, tx *sql.Tx, email string, permissions []string) error {
	var known []string
	for _, g := range m.groups() {
		for _, o := range g.Options {
			known = append(known, o.Value)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM dashboard.admin_permissions WHERE email = $1 AND permission = ANY($2)`, email, pq.Array(known)); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO dashboard.admin_permissions (email, permission) SELECT $1, unnest($2::text[])`, email, pq.Array(permissions))
	return err
}

func (m *Module) current(c *dash.Ctx, email string) ([]string, error) {
	var permissions []string
	err := m.db.QueryRowContext(c.Context(), `
SELECT ARRAY(SELECT permission FROM dashboard.admin_permissions p WHERE p.email = a.email) FROM dashboard.admins a WHERE email = $1`, email).Scan(pq.Array(&permissions))
	return permissions, err
}

func (m *Module) edit(c *dash.Ctx) error {
	email := c.R.PathValue("email")
	permissions, err := m.current(c, email)
	if err != nil {
		return err
	}
	form := dash.NewForm()
	form.Values["permissions"] = permissions
	return m.form(c, form, email)
}

func (m *Module) save(c *dash.Ctx) error {
	email := c.R.PathValue("email")
	before, err := m.current(c, email)
	if err != nil {
		return err
	}
	form, err := c.Form()
	if err != nil {
		return err
	}
	permissions := m.chosen(form)
	if !form.Valid() {
		return m.form(c, form, email)
	}
	err = c.Change("changed permissions", email, map[string]any{"before": before, "after": permissions}, func(tx *sql.Tx) error {
		return m.setPermissions(c.Context(), tx, email, permissions)
	})
	if err != nil {
		return err
	}
	return c.Done("/admins", "Permissions saved for "+email)
}

func (m *Module) remove(c *dash.Ctx) error {
	email := c.R.PathValue("email")
	err := c.Change("removed administrator", email, nil, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(c.Context(), `DELETE FROM dashboard.admins WHERE email = $1`, email)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return errOr(err, dash.ErrNotFound)
		}
		_, err = tx.ExecContext(c.Context(), `DELETE FROM dashboard.sessions WHERE email = $1`, email)
		return err
	})
	if err != nil {
		return err
	}
	return c.Done("/admins", email+" can no longer sign in")
}

type auditEntry struct {
	ID                                     int64
	At                                     time.Time
	Actor, Module, Action, Target, Details string
}

func (m *Module) audit(c *dash.Ctx) error {
	query := c.R.URL.Query()
	form := dash.NewForm("actor", strings.TrimSpace(query.Get("actor")))
	before, err := strconv.ParseInt(query.Get("before"), 10, 64)
	if err != nil {
		before = 1<<63 - 1
	}
	rows, err := m.db.QueryContext(c.Context(), `
SELECT id, at, actor, module, action, target, CASE WHEN details = '{}' THEN '' ELSE details::text END
FROM dashboard.audit_log
WHERE id < $1 AND ($2 = '' OR actor = lower($2))
ORDER BY id DESC LIMIT $3`, before, form.Get("actor"), auditPageSize+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	var entries []auditEntry
	for rows.Next() {
		var e auditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Module, &e.Action, &e.Target, &e.Details); err != nil {
			return err
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	next := ""
	if len(entries) > auditPageSize {
		entries = entries[:auditPageSize]
		query.Set("before", strconv.FormatInt(entries[auditPageSize-1].ID, 10))
		next = "/access/audit?" + query.Encode()
	}
	return c.RenderForm("audit", "Audit log", form, map[string]any{"Entries": entries, "Next": next})
}
