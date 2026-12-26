package access

import (
	"strings"
	"testing"

	"github.com/Canopy-EdTech/Dashboard/internal/dashtest"
	"github.com/Canopy-EdTech/Dashboard/internal/pgtest"
	"github.com/Canopy-EdTech/Dashboard/modules/filter"
)

func TestAdministrators(t *testing.T) {
	db := pgtest.NewDB(t)
	f := filter.New(db)
	s := dashtest.New(t, db, f, New(db, []string{"owner@school.example"}, f))
	form := dashtest.Form

	s.Want(t, "/access/admins", nil, 200, "owner@school.example")
	s.Want(t, "/access/admins/new", form("email", "nope"), 422, "Enter an email address", "Choose at least one")
	s.Want(t, "/access/admins/new", form("email", "owner@school.example", "permissions", "filter.rules"), 422, "already has full access")
	s.Want(t, "/access/admins/new", form("email", "x@school.example", "permissions", "made.up"), 422, "Choose at least one")
	s.Want(t, "/access/admins/new", form("email", "IT+Help@School.example", "permissions", "filter.rules", "permissions", "access.audit"), 303)
	s.Want(t, "/access/admins/new", form("email", "it+help@school.example", "permissions", "filter.logs"), 422, "already an administrator")
	page := s.Want(t, "/access/admins", nil, 200, "Filter: Manage rules", "Access: View the audit log")
	if !strings.Contains(page, `href="/access/admins/it&#43;help@school.example"`) && !strings.Contains(page, `href="/access/admins/it+help@school.example"`) {
		t.Errorf("no link to the administrator:\n%s", page)
	}

	// Permissions of modules that are switched off survive.
	if _, err := db.Exec(`INSERT INTO dashboard.admin_permissions VALUES ('it+help@school.example', 'future.thing')`); err != nil {
		t.Fatal(err)
	}
	path := "/access/admins/it+help@school.example"
	s.Want(t, path, nil, 200, `value="filter.rules" checked`)
	s.Want(t, path, form("permissions", "filter.logs"), 303)
	var got string
	if err := db.QueryRow(`SELECT string_agg(permission, ' ' ORDER BY permission) FROM dashboard.admin_permissions`).Scan(&got); err != nil || got != "filter.logs future.thing" {
		t.Errorf("permissions = %q, err %v", got, err)
	}
	s.Want(t, path+"/remove", form(), 303)
	s.Want(t, path+"/remove", form(), 404)
	s.Want(t, path, nil, 404)

	s.Want(t, "/access/audit", nil, 200, "added administrator", "changed permissions", "removed administrator")
	s.Want(t, "/access/audit?actor=nobody@school.example", nil, 200, "Nothing recorded")
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM dashboard.audit_log`).Scan(&n); err != nil || n != 3 {
		t.Errorf("%d audit entries, want 3 (err %v): failed changes must not be recorded", n, err)
	}
	s.Want(t, "/auth/callback", nil, 403, "stranger@school.example")
	s.Want(t, "/access/audit", nil, 200, "sign-in refused")
}

func TestAuditPages(t *testing.T) {
	db := pgtest.NewDB(t, `INSERT INTO dashboard.audit_log (actor, module, action, target) SELECT 'a@b', 'filter', 'did', 'thing-' || n || '.' FROM generate_series(1, 60) n`)
	s := dashtest.New(t, db, New(db, nil))
	s.Want(t, "/access/audit", nil, 200, "thing-60.", "thing-11.", "/access/audit?before=11")
	if page := s.Want(t, "/access/audit?before=11", nil, 200, "thing-10.", "thing-1."); strings.Contains(page, "Next page") {
		t.Error("the last page links to another")
	}
}
