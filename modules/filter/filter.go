// Package filter manages Canopy Filter. It only reads and writes the filter's
// tables in Postgres; the two programs never talk to each other.
package filter

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/dash"
	"github.com/lib/pq"
)

//go:embed templates/*.html
var templates embed.FS

// defaultGroup applies to every client that no other group covers. The filter
// relies on it, so it can't be deleted.
const defaultGroup = 1

// applies is added to confirmations, as the filter polls the database.
const applies = " The filter applies changes within about 30 seconds."

// Module implements dash.Module.
type Module struct {
	db     *sql.DB
	finder youTubeFinder
}

// New returns the module.
func New(db *sql.DB) *Module {
	return &Module{db: db, finder: youTubeFinder{site: "https://www.youtube.com", client: http.DefaultClient}}
}

func (m *Module) ID() string          { return "filter" }
func (m *Module) Name() string        { return "Filter" }
func (m *Module) Description() string { return "Website rules, groups and browsing history." }

func (m *Module) Permissions() []dash.Permission {
	return []dash.Permission{
		{ID: "logs", Label: "Search browsing history", Hint: "Every search is recorded in the audit log."},
		{ID: "rules", Label: "Manage rules, YouTube and unblock requests"},
		{ID: "groups", Label: "Manage groups, networks and people"},
		{ID: "settings", Label: "Manage settings", Hint: "Includes how long browsing history is kept."},
	}
}

func (m *Module) Nav() []dash.NavItem {
	return []dash.NavItem{
		{Path: "/", Label: "Overview", Permission: dash.Any},
		{Path: "/logs", Label: "Browsing history", Permission: "logs"},
		{Path: "/rules", Label: "Rules", Permission: "rules"},
		{Path: "/youtube", Label: "YouTube", Permission: "rules"},
		{Path: "/unblock", Label: "Unblock requests", Permission: "rules"},
		{Path: "/check", Label: "Check a website", Permission: "rules"},
		{Path: "/groups", Label: "Groups", Permission: "groups"},
		{Path: "/people", Label: "People", Permission: "groups"},
		{Path: "/login-groups", Label: "Login groups", Permission: "groups"},
		{Path: "/settings", Label: "Settings", Permission: "settings"},
	}
}

func (m *Module) Templates() fs.FS {
	sub, err := fs.Sub(templates, "templates")
	if err != nil {
		panic(err)
	}
	return sub
}

// schemaVersion is the oldest version of the filter's tables these pages work
// with: the number of its newest migration they rely on.
const schemaVersion = 5

func (m *Module) Check(ctx context.Context) error {
	var exists bool
	if err := m.db.QueryRowContext(ctx, `SELECT to_regclass('filter.schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errors.New("Canopy Filter has not set up its tables in this database; start the filter once first")
	}
	var version int
	if err := m.db.QueryRowContext(ctx, `SELECT COALESCE(max(version), 0) FROM filter.schema_migrations`).Scan(&version); err != nil {
		return err
	}
	if version < schemaVersion {
		return fmt.Errorf("Canopy Filter's tables are at version %d, but version %d is needed; upgrade and start the filter first", version, schemaVersion)
	}
	return nil
}

func (m *Module) Routes(r *dash.Router) {
	r.Handle("GET /", dash.Any, m.overview)
	r.Handle("GET /logs", "logs", m.logs)

	r.Handle("GET /rules", "rules", m.rules)
	r.Handle("GET /rules/new", "rules", m.newRule)
	r.Handle("POST /rules/new", "rules", m.createRule)
	r.Handle("GET /rules/{id}", "rules", m.editRule)
	r.Handle("POST /rules/{id}", "rules", m.saveRule)
	r.Handle("GET /rules/{id}/delete", "rules", m.confirmDeleteRule)
	r.Handle("POST /rules/{id}/delete", "rules", m.deleteRule)
	r.Handle("POST /rules/{id}/times", "rules", m.addTime)
	r.Handle("POST /rules/{id}/times/delete", "rules", m.deleteTime)

	r.Handle("GET /youtube", "rules", m.youTube)
	r.Handle("POST /youtube", "rules", m.saveYouTube)
	r.Handle("POST /youtube/add", "rules", m.addYouTube)
	r.Handle("POST /youtube/categories", "rules", m.addYouTubeCategories)

	r.Handle("GET /check", "rules", m.check)

	r.Handle("GET /unblock", "rules", m.unblockRequests)
	r.Handle("GET /unblock/{id}", "rules", m.unblockRequest)
	r.Handle("POST /unblock/{id}/approve", "rules", m.approveRequest)
	r.Handle("POST /unblock/{id}/refuse", "rules", m.refuseRequest)

	r.Handle("GET /groups", "groups", m.groups)
	r.Handle("POST /groups", "groups", m.createGroup)
	r.Handle("GET /groups/{id}", "groups", m.editGroup)
	r.Handle("POST /groups/{id}", "groups", m.saveGroup)
	r.Handle("POST /groups/{id}/delete", "groups", m.deleteGroup)
	r.Handle("POST /groups/{id}/networks", "groups", m.addNetwork)
	r.Handle("POST /groups/{id}/networks/delete", "groups", m.deleteNetwork)

	r.Handle("GET /people", "groups", m.people)
	r.Handle("POST /people", "groups", m.addPerson)
	r.Handle("POST /people/delete", "groups", m.deletePerson)

	r.Handle("GET /login-groups", "groups", m.loginGroups)
	r.Handle("POST /login-groups", "groups", m.addLoginGroup)
	r.Handle("POST /login-groups/up", "groups", m.moveLoginGroup)
	r.Handle("POST /login-groups/delete", "groups", m.deleteLoginGroup)

	r.Handle("GET /settings", "settings", m.settings)
	r.Handle("POST /settings/history", "settings", m.saveHistory)
	r.Handle("POST /settings/sign-in", "settings", m.saveSignIn)
}

func (m *Module) overview(c *dash.Ctx) error {
	now := time.Now().In(c.Loc)
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, c.Loc)
	var data struct {
		Visits, Blocks, SignedIn, Dropped int64
		Waiting                           int64 // unblock requests, for those who answer them
		Top                               []struct {
			Host  string
			Count int64
		}
	}
	if err := m.db.QueryRowContext(c.Context(), `
SELECT count(*) FILTER (WHERE kind = 'visit'), count(*) FILTER (WHERE kind = 'block'),
       (SELECT count(DISTINCT username) FROM filter.client_sessions WHERE expires_at > now()),
       (SELECT COALESCE(sum(dropped), 0) FROM filter.access_log_gaps WHERE recorded_at > now() - interval '7 days')
FROM filter.access_log WHERE logged_at >= $1`, midnight).Scan(&data.Visits, &data.Blocks, &data.SignedIn, &data.Dropped); err != nil {
		return err
	}
	if c.Admin.Can("filter.rules") {
		if err := m.db.QueryRowContext(c.Context(), `SELECT count(*) FROM filter.unblock_requests WHERE status = 'pending'`).Scan(&data.Waiting); err != nil {
			return err
		}
	}
	rows, err := m.db.QueryContext(c.Context(), `
SELECT host, count(*) FROM filter.access_log WHERE logged_at >= $1 AND kind = 'block' GROUP BY host ORDER BY count(*) DESC, host LIMIT 10`, midnight)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		data.Top = append(data.Top, struct {
			Host  string
			Count int64
		}{})
		top := &data.Top[len(data.Top)-1]
		if err := rows.Scan(&top.Host, &top.Count); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return c.Render("overview", "Filter", data)
}

// pathID reads the {id} in the page's address.
func pathID(c *dash.Ctx) (int, error) {
	id, err := strconv.ParseInt(c.R.PathValue("id"), 10, 32)
	if err != nil {
		return 0, dash.ErrNotFound
	}
	return int(id), nil
}

// affected turns a change that matched nothing into "not found".
func affected(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return dash.ErrNotFound
	}
	return err
}

func isCode(err error, code string) bool {
	var pgErr *pq.Error
	return errors.As(err, &pgErr) && string(pgErr.Code) == code
}

const (
	uniqueViolation     = "23505"
	foreignKeyViolation = "23503"
)

// groupOptions lists groups for a form.
func (m *Module) groupOptions(ctx context.Context) ([]dash.Option, error) {
	rows, err := m.db.QueryContext(ctx, `SELECT id, name FROM filter.groups ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var options []dash.Option
	for rows.Next() {
		var id int
		var o dash.Option
		if err := rows.Scan(&id, &o.Label); err != nil {
			return nil, err
		}
		o.Value = strconv.Itoa(id)
		if id == defaultGroup {
			o.Hint = "Everyone who is not in another group"
		}
		options = append(options, o)
	}
	return options, rows.Err()
}
