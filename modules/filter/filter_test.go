package filter

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/auth"
	"github.com/Canopy-EdTech/Dashboard/internal/dashtest"
	"github.com/Canopy-EdTech/Dashboard/internal/pgtest"
)

// These are copies of the files in db/migrations in the Filter repository.
var (
	//go:embed testdata/filter.sql
	baseline string
	//go:embed testdata/filter_002.sql
	acceptSignIn string
	//go:embed testdata/filter_003.sql
	loginGroups string
	//go:embed testdata/filter_004.sql
	unblockRequests string
)

// schema sets up the filter's tables as the filter does.
var schema = `BEGIN; CREATE SCHEMA filter; SET LOCAL search_path TO filter;
CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY); INSERT INTO schema_migrations VALUES (1), (2), (3), (4);` + baseline + acceptSignIn + loginGroups + unblockRequests + `COMMIT;`

var form = dashtest.Form

func newSite(t *testing.T) (*dashtest.Site, *sql.DB) {
	db := pgtest.NewDB(t, schema)
	m := New(db)
	if err := m.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	return dashtest.New(t, db, m), db
}

func one(t *testing.T, db *sql.DB, query string) string {
	t.Helper()
	var s sql.NullString
	if err := db.QueryRow(query).Scan(&s); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return s.String
}

func TestCheckWithoutFilter(t *testing.T) {
	if err := New(pgtest.NewDB(t)).Check(context.Background()); err == nil || !strings.Contains(err.Error(), "start the filter once") {
		t.Errorf("err = %v", err)
	}
}

func TestCheckOutdatedFilter(t *testing.T) {
	db := pgtest.NewDB(t, schema, `DELETE FROM filter.schema_migrations`)
	if err := New(db).Check(context.Background()); err == nil || !strings.Contains(err.Error(), "upgrade") {
		t.Errorf("err = %v", err)
	}
}

func TestEachPermission(t *testing.T) {
	s, _ := newSite(t)
	pages := map[string]string{"logs": "/filter/logs", "rules": "/filter/rules", "groups": "/filter/groups", "settings": "/filter/settings"}
	for permission := range pages {
		s.Admin = auth.NewAdmin("a@school.example", false, "filter."+permission)
		s.Want(t, "/filter/", nil, 200)
		for other, path := range pages {
			want := 403
			if other == permission {
				want = 200
			}
			s.Want(t, path, nil, want)
		}
	}
}

func TestRules(t *testing.T) {
	s, db := newSite(t)
	s.Want(t, "/filter/groups", form("name", "Staff"), 303)

	s.Want(t, "/filter/rules/new", form(), 422, "Choose a website", "Choose block", "Enter a website", "at least one group", "Choose when")
	s.Want(t, "/filter/rules/new", form("type", "keyword", "pattern", "some words", "action", "accept", "groups", "1", "when", "always"), 422, "can only be blocked")
	s.Want(t, "/filter/rules/new", form("type", "keyword", "pattern", "some words", "action", "accept_sign_in", "groups", "1", "when", "always"), 422, "can only be blocked")
	s.Want(t, "/filter/rules/new", form("type", "domain", "pattern", "a.example", "action", "block", "groups", "1", "when", "times", "start", "9"), 422, "at least one day", "start time", "end time")
	s.Want(t, "/filter/rules/new", form("type", "domain", "pattern", "https://Games.Example/play?x=1", "action", "block", "groups", "1", "groups", "2", "groups", "99", "when", "always"), 303)
	if got := one(t, db, `SELECT r.type||' '||pattern||' '||action||' '||start_time||' '||end_time||' '||days_mask FROM filter.rules r JOIN filter.rule_schedules ON rule_id = r.id`); got != "domain games.example block 00:00:00 23:59:59.999999 127" {
		t.Errorf("rule = %q", got)
	}
	s.Want(t, "/filter/rules", nil, 200, "games.example", "Default, Staff", "All the time")
	s.Want(t, "/filter/rules?search=nothing", nil, 200, "No rules found")
	s.Want(t, "/filter/rules?group=2&search=GAMES", nil, 200, "games.example")
	s.Want(t, "/filter/rules/1", nil, 200, "Delete this rule", "All the time")

	// Replace "all the time" with an overnight period.
	s.Want(t, "/filter/rules/1/times/delete", form("start", "00:00:00", "end", "23:59:59.999999", "days", "127"), 303)
	s.Want(t, "/filter/rules/1", nil, 200, "never applies")
	s.Want(t, "/filter/rules/1/times", form("days", "1", "start", "10:00", "end", "10:00"), 422, "must be different", `value="games.example"`)
	s.Want(t, "/filter/rules/1/times", form("days", "1", "days", "2", "days", "4", "start", "21:00", "end", "07:00"), 303)
	s.Want(t, "/filter/rules", nil, 200, "Monday to Wednesday, 21:00 to 07:00 the next day")

	s.Want(t, "/filter/rules/1", form("type", "domain", "pattern", "other.example", "action", "accept", "groups", "2"), 303)
	if got := one(t, db, `SELECT pattern||' '||action||' '||(SELECT string_agg(group_id::text, ',') FROM filter.rule_groups)||' '||(SELECT count(*) FROM filter.rule_schedules) FROM filter.rules`); got != "other.example accept 2 1" {
		t.Errorf("after saving: %q", got)
	}
	s.Want(t, "/filter/rules/1", form("type", "domain", "pattern", "other.example", "action", "accept_sign_in", "groups", "2"), 303)
	s.Want(t, "/filter/rules", nil, 200, "Accept with sign in")
	s.Want(t, "/filter/rules/1", nil, 200, `value="accept_sign_in" checked`)
	s.Want(t, "/filter/rules/1/delete", nil, 200, "other.example", "Staff")
	s.Want(t, "/filter/rules/1/delete", form(), 303)
	s.Want(t, "/filter/rules/1", nil, 404)
	s.Want(t, "/filter/rules/junk", nil, 404)
	if got := one(t, db, `SELECT string_agg(action, ', ' ORDER BY id) FROM dashboard.audit_log`); got != "added group, added rule, removed time from rule, added time to rule, changed rule, changed rule, deleted rule" {
		t.Errorf("audit log: %s", got)
	}
}

func TestGroupsAndPeople(t *testing.T) {
	s, db := newSite(t)
	s.Want(t, "/filter/groups", form("name", " "), 422, "Enter a name")
	s.Want(t, "/filter/groups", form("name", "Default"), 422, "already a group")
	s.Want(t, "/filter/groups", form("name", "Staff"), 303)
	id := one(t, db, `SELECT id FROM filter.groups WHERE name = 'Staff'`)
	staff := "/filter/groups/" + id

	s.Want(t, staff+"/networks", form("network", "10.20"), 422, "Enter a network", `value="Staff"`)
	s.Want(t, staff+"/networks", form("network", "::ffff:10.0.0.0/104"), 422, "as IPv4")
	s.Want(t, staff+"/networks", form("network", "10.20.5.1/16"), 303)
	s.Want(t, "/filter/groups/1/networks", form("network", "10.20.0.0/16"), 422, "already belongs to Staff")
	s.Want(t, staff, form("name", "All staff", "require_sign_in", "yes", "youtube_mode", "other"), 422, "Choose how YouTube")
	s.Want(t, staff, form("name", "All staff", "require_sign_in", "yes", "safe_search", "yes", "youtube_mode", "strict"), 303)
	if got := one(t, db, `SELECT safe_search||' '||youtube_mode FROM filter.groups WHERE id = `+id); got != "true strict" {
		t.Errorf("safety settings = %q", got)
	}
	s.Want(t, "/filter/groups", nil, 200, "Strict", "Unrestricted")
	s.Want(t, staff, nil, 200, "10.20.0.0/16", "All staff", "canopy-signin has not been started")
	if _, err := db.Exec(`INSERT INTO signin.settings (login_url) VALUES ('https://signin.example/login')`); err != nil {
		t.Fatal(err)
	}
	if page := s.Want(t, staff, nil, 200); strings.Contains(page, "canopy-signin has not been started") {
		t.Error("still warns about sign-in")
	}

	s.Want(t, "/filter/people", form("username", "Ann@School.example", "group", id), 303)
	s.Want(t, "/filter/people", form("username", "", "group", "77"), 422, "Enter a username", "Choose a group")
	s.Want(t, "/filter/people?search=ANN", nil, 200, "ann@school.example", "All staff")

	s.Want(t, "/filter/groups/1/delete", form(), 403)
	s.Want(t, staff+"/delete", form(), 422, "be deleted while")
	s.Want(t, staff+"/networks/delete", form("network", "10.20.0.0/16"), 303)
	s.Want(t, "/filter/people/delete", form("username", "ann@school.example"), 303)
	s.Want(t, staff+"/delete", form(), 303)
	s.Want(t, staff, nil, 404)
}

func TestLoginGroups(t *testing.T) {
	s, db := newSite(t)
	s.Want(t, "/filter/groups", form("name", "Staff"), 303)
	s.Want(t, "/filter/groups", form("name", "Sixth form"), 303)
	if _, err := db.Exec(`INSERT INTO filter.client_sessions VALUES ('10.0.0.1', 'ann', 'oidc', '', now(), now(), now(), '{teachers,chess}')`); err != nil {
		t.Fatal(err)
	}
	s.Want(t, "/filter/login-groups", nil, 200, "teachers", "chess", "No login groups are linked")
	s.Want(t, "/filter/login-groups", form("name", " ", "group", "77"), 422, "Enter the name", "Choose a group")
	s.Want(t, "/filter/login-groups", form("name", " Teachers ", "group", "2"), 303)
	s.Want(t, "/filter/login-groups", form("name", "Year 12", "group", "2"), 303)
	s.Want(t, "/filter/login-groups", form("name", "year 12", "group", "3"), 303) // moves it
	s.Want(t, "/filter/login-groups", nil, 200, "Move up", "Sixth form", "chess")
	order := `SELECT string_agg(name||'='||group_id, ',' ORDER BY position) FROM filter.login_groups`
	if got := one(t, db, order); got != "teachers=2,year 12=3" {
		t.Errorf("linked %q", got)
	}
	s.Want(t, "/filter/login-groups/up", form("name", "year 12"), 303)
	s.Want(t, "/filter/login-groups/up", form("name", "year 12"), 404) // already first
	if got := one(t, db, order); got != "year 12=3,teachers=2" {
		t.Errorf("after moving: %q", got)
	}
	s.Want(t, "/filter/groups/2/delete", form(), 422, "be deleted while")
	s.Want(t, "/filter/login-groups/delete", form("name", "teachers"), 303)
	s.Want(t, "/filter/login-groups/delete", form("name", "teachers"), 404)
	s.Want(t, "/filter/groups/2/delete", form(), 303)
}

func TestSettings(t *testing.T) {
	s, db := newSite(t)
	s.Want(t, "/filter/settings", nil, 200, `value="365"`)
	s.Want(t, "/filter/settings/history", form("retention_days", "0"), 422, "from 1 to 3650")
	page := s.Want(t, "/filter/settings/history", form("retention_days", "30"), 422, "permanently deleted")
	if !strings.Contains(page, `id="idle_minutes" name="idle_minutes" type="number" value="30"`) {
		t.Error("the other form lost its values")
	}
	// Agreeing to one number is not agreeing to another.
	s.Want(t, "/filter/settings/history", form("retention_days", "7", "confirm", "30"), 422)
	if got := one(t, db, `SELECT retention_days FROM filter.log_settings`); got != "365" {
		t.Fatalf("history shortened to %s without confirmation", got)
	}
	s.Want(t, "/filter/settings/history", form("retention_days", "30", "confirm", "30"), 303)
	s.Want(t, "/filter/settings/history", form("retention_days", "400"), 303)

	s.Want(t, "/filter/settings", nil, 200, "has not been started yet", `value="yes" checked`)
	if page := s.Want(t, "/filter/settings/sign-in", form("idle_minutes", "1", "max_hours", "0"), 422, "from 2 to 1440", "from 1 to 720"); strings.Contains(page, `value="yes" checked`) {
		t.Error("the unticked box was ticked again")
	}
	s.Want(t, "/filter/settings/sign-in", form("idle_minutes", "15", "max_hours", "8"), 303)
	if got := one(t, db, `SELECT browser_sign_in||' '||idle_minutes||' '||max_hours FROM filter.sign_in_settings`); got != "false 15 8" {
		t.Errorf("settings = %q", got)
	}
}

func TestLogs(t *testing.T) {
	s, db := newSite(t)
	today := time.Now().UTC().Format(time.DateOnly)
	if _, err := db.Exec(fmt.Sprintf(`
DO $$ BEGIN IF to_regclass('filter.access_log_dash') IS NULL THEN
  CREATE TABLE filter.access_log_dash PARTITION OF filter.access_log DEFAULT; END IF; END $$;
INSERT INTO filter.access_log (logged_at, client_ip, user_name, group_id, kind, method, host, url, reason) VALUES
 ('%[1]s 00:00:01Z', '10.0.0.1', 'ann@school.example', 1, 'visit', 'GET', 'www.video.example', 'https://www.video.example/<script>', NULL),
 ('%[1]s 00:00:02Z', '10.0.0.2', NULL, 9, 'block', 'GET', 'notvideo.example', NULL, 'domain rule matched'),
 ('%[1]s 00:00:03Z', '10.0.0.3', 'a_b', 1, 'tunnel', 'CONNECT', 'bank.example', NULL, NULL),
 ('2020-01-01 00:00:00Z', '10.0.0.1', 'ann@school.example', 1, 'visit', 'GET', 'old.example', NULL, NULL)`, today)); err != nil {
		t.Fatal(err)
	}
	hosts := map[string]string{"video": "www.video.example/", "not": "notvideo.example", "bank": "bank.example", "old": "old.example"}
	search := func(query string, want ...string) {
		t.Helper()
		page := s.Want(t, "/filter/logs?search=1&from="+today+"&to="+today+query, nil, 200)
		for name, host := range hosts {
			wanted := false
			for _, w := range want {
				wanted = wanted || w == name
			}
			if strings.Contains(page, host) != wanted {
				t.Errorf("%s: %s shown = %v", query, host, !wanted)
			}
		}
	}
	if page := s.Want(t, "/filter/logs", nil, 200, "Your searches are recorded"); strings.Contains(page, "bank.example") {
		t.Error("shows history before a search")
	}
	if got := one(t, db, `SELECT count(*) FROM dashboard.audit_log`); got != "0" {
		t.Error("recorded a search that was not made")
	}
	search("", "video", "not", "bank")
	search("&person=ANN", "video")
	search("&person=_", "bank")
	search("&person=10.0.0.2", "not")
	search("&site=https://video.example/", "video")
	search("&site=video", "video", "not")
	search("&kind=block", "not")
	if page := s.Want(t, "/filter/logs?search=1&from="+today+"&to="+today, nil, 200, "Deleted group", "Not signed in"); strings.Contains(page, "<script>") && strings.Contains(page, "example/<script>") {
		t.Error("a visited address was not escaped")
	}
	if got := one(t, db, `SELECT target||details::text FROM dashboard.audit_log WHERE target = 'ANN'`); !strings.Contains(got, `"person": "ANN"`) {
		t.Errorf("audit: %s", got)
	}
	s.Want(t, "/filter/logs?search=1&from=x&to="+today, nil, 422, "first day")
	s.Want(t, "/filter/logs?search=1&from="+today+"&to=2020-01-01", nil, 422, "same as or after")
	s.Want(t, "/filter/", nil, 200, "notvideo.example")

	// Without an audit entry there are no results.
	if _, err := db.Exec(`ALTER TABLE dashboard.audit_log RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if page := s.Want(t, "/filter/logs?search=1&from="+today+"&to="+today, nil, 500); strings.Contains(page, "bank.example") {
		t.Error("showed history that could not be audited")
	}
}

func TestLogPages(t *testing.T) {
	s, db := newSite(t)
	if _, err := db.Exec(`CREATE TABLE filter.access_log_dash PARTITION OF filter.access_log DEFAULT;
INSERT INTO filter.access_log (logged_at, client_ip, group_id, kind, method, host) SELECT '2024-05-01 12:00Z', '10.0.0.1', 1, 'visit', 'GET', 'h' || n || '.example' FROM generate_series(1, 120) n`); err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	path := "/filter/logs?search=1&from=2024-05-01&to=2024-05-01"
	for range 3 { // all at the same moment, so only the id orders them
		page := s.Want(t, path, nil, 200)
		for i := 1; i <= 120; i++ {
			if host := fmt.Sprintf("h%d.example", i); strings.Contains(page, " "+host) {
				if seen[host] {
					t.Errorf("%s shown twice", host)
				}
				seen[host] = true
			}
		}
		_, rest, _ := strings.Cut(page, `govuk-pagination__link" href="`)
		path, _, _ = strings.Cut(rest, `"`)
		path = strings.ReplaceAll(path, "&amp;", "&")
	}
	if len(seen) != 120 || path != "" {
		t.Errorf("saw %d of 120, then %q", len(seen), path)
	}
}

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		" Example.COM ": "example.com", "*.example.com": "example.com", "https://a.example.com:8443/x": "a.example.com",
		"example.com.": "example.com", "bücher.example": "xn--bcher-kva.example", "192.0.2.1": "192.0.2.1", "http://[2001:DB8::1]/": "2001:db8::1",
		"com": "", "two words.com": "", "": "", "https://": "",
	} {
		if got, err := normalizeDomain(in); got != want || (err == nil) != (want != "") {
			t.Errorf("normalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestDescribePeriod(t *testing.T) {
	for want, p := range map[string]period{
		"All the time": {"00:00:00", "23:59:59", 127}, "Saturday and Sunday, all day": {"00:00:00", "23:59:59.999999", 96},
		"Monday to Friday, 09:00 to 15:30": {"09:00:00", "15:30:00", 31}, "Monday, Wednesday and Friday, 09:00 to 10:00": {"09:00:00", "10:00:00", 21},
		"Never, 09:00 to 10:00": {"09:00:00", "10:00:00", 0},
	} {
		if got := p.String(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
