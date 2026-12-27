package filter

import (
	"strings"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/auth"
)

func at(s string) time.Time { // 2027-01-04 is a Monday
	t, err := time.Parse("2006-01-02 15:04:05", s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestPeriodActive(t *testing.T) {
	lessons := period{"09:00:00", "10:30:00", 1} // Monday
	night := period{"22:00:00", "06:00:00", 64}  // Sunday night
	for _, tt := range []struct {
		p    period
		when string
		want bool
	}{
		{lessons, "2027-01-04 08:59:59", false},
		{lessons, "2027-01-04 09:00:00", true},
		{lessons, "2027-01-04 10:30:00", true},
		{lessons, "2027-01-04 10:30:01", false},
		{lessons, "2027-01-05 09:30:00", false},
		{night, "2027-01-03 23:00:00", true},
		{night, "2027-01-04 06:00:00", true}, // still Sunday's
		{night, "2027-01-04 23:00:00", false},
		{night, "2027-01-03 05:00:00", false},
		{period{dayStart, dayEnd, everyDay}, "2027-01-04 23:59:59", true},
	} {
		if got := tt.p.activeAt(at(tt.when)); got != tt.want {
			t.Errorf("%v at %s: %v", tt.p, tt.when, got)
		}
	}
}

func TestDecide(t *testing.T) {
	always := []period{{dayStart, dayEnd, everyDay}}
	rules := []ruleRow{
		{ID: 1, Pattern: "example.com", Action: "block", Periods: always},
		{ID: 2, Pattern: "*.OK.example.com.", Action: "accept", Periods: always},
		{ID: 3, Pattern: "ok.example.com", Action: "accept_sign_in", Periods: always},
		{ID: 4, Pattern: "late.example.com", Action: "accept", Periods: []period{{"20:00:00", "21:00:00", everyDay}}},
		{ID: 5, Pattern: "0.0.1", Action: "block", Periods: always},
	}
	for host, want := range map[string]int{
		"example.com": 1, "www.example.com": 1, "a.ok.example.com": 3, "late.example.com": 1, "notexample.com": 0, "10.0.0.1": 0,
	} {
		got, _ := decide(rules, host, at("2027-01-04 12:00:00"))
		if got == nil && want != 0 || got != nil && got.ID != want {
			t.Errorf("%s: %+v, want rule %d", host, got, want)
		}
	}
	if got, _ := decide(rules, "late.example.com", at("2027-01-04 20:30:00")); got.ID != 4 {
		t.Errorf("in its period: %+v", got)
	}
}

func TestCheckPage(t *testing.T) {
	s, db := newSite(t)
	if _, err := db.Exec(`
INSERT INTO filter.groups (id, name, require_sign_in) VALUES (20, 'Staff', FALSE), (30, 'Pupils', TRUE);
INSERT INTO filter.rules (id, type, pattern, action) VALUES
  (1, 'domain', 'games.example', 'block'), (2, 'domain', 'chess.games.example', 'accept_sign_in'), (3, 'keyword', 'bad words', 'block'), (4, 'domain', 'games.example', 'accept');
INSERT INTO filter.rule_groups VALUES (1, 30), (2, 30), (3, 30), (4, 20), (4, 30);
INSERT INTO filter.rule_schedules SELECT id, '00:00', '23:59:59.999999', 127 FROM filter.rules;
INSERT INTO filter.users VALUES ('head', 20);
INSERT INTO filter.login_groups (name, group_id) VALUES ('year9', 30);
INSERT INTO filter.group_networks VALUES ('10.0.0.0/8', 30), ('10.5.0.0/16', 20);
INSERT INTO filter.client_sessions VALUES
  ('10.5.0.1', 'ann', 'oidc', '', now(), now(), now(), '{year9}'), ('10.5.0.2', 'bob', 'radius', '', now(), now(), now(), '{}'), ('192.0.2.1', 'cat', 'radius', '', now(), now(), now(), '{}');
INSERT INTO signin.settings (login_url) VALUES ('https://login.example/login')`); err != nil {
		t.Fatal(err)
	}
	const when = "&when=2027-01-04T12:00&site="
	s.Want(t, "/filter/check", nil, 200, "Check a website")
	s.Want(t, "/filter/check?group=30"+when+"https://www.Games.example/play", nil, 200, "www.games.example", ": blocked", "Monday 4 January 2027, 12:00", "The rule above is stricter", "requires people to sign in first")
	s.Want(t, "/filter/check?group=30"+when+"chess.games.example", nil, 200, "allowed after signing in", "more specific")
	s.Want(t, "/filter/check?group=30"+when+"other.example", nil, 200, "pages are inspected", "in force for this group: 1")
	s.Want(t, "/filter/check?group=20"+when+"other.example", nil, 200, "no blocked words or phrases")
	s.Want(t, "/filter/check?group=20"+when+"games.example", nil, 200, "allowed, and not inspected")
	s.Want(t, "/filter/check?group=30"+when+"login.example", nil, 200, "always allowed")
	s.Want(t, "/filter/check?group=77&when=x&site=", nil, 422, "Enter a website", "Choose a group", "Enter a date and time")

	for person, want := range map[string]string{
		"HEAD": "Staff, because they are listed under People", "ann": "Pupils, because they were in the login group year9",
		"bob": "Staff, because they last signed in on the network 10.5.0.0/16", "cat": "Default, because",
	} {
		s.Want(t, "/filter/check?person="+person+when+"games.example", nil, 200, want)
	}
	s.Want(t, "/filter/check?person=nobody"+when+"games.example", nil, 422, "hasn&#39;t signed in recently")

	// The group page and the filtered list of rules.
	s.Want(t, "/filter/groups/30", nil, 200, "Blocked (2)", "Accepted (1)", "Accepted with sign in (1)", "bad words")
	s.Want(t, "/filter/groups/1", nil, 200, "No rules apply to this group")
	if page := s.Want(t, "/filter/rules?group=30&action=accept_sign_in", nil, 200, "chess.games.example"); strings.Contains(page, "bad words") {
		t.Error("the action filter shows other rules")
	}
	s.Want(t, "/filter/rules/new?group=30", nil, 200, `value="30" checked`)
	if _, err := db.Exec(`INSERT INTO filter.rules (id, type, pattern, action) SELECT 100 + n, 'domain', 'site' || n || '.example', 'block' FROM generate_series(1, 40) n;
		INSERT INTO filter.rule_groups SELECT id, 30 FROM filter.rules WHERE id > 100`); err != nil {
		t.Fatal(err)
	}
	s.Want(t, "/filter/groups/30", nil, 200, "See all 42", "/filter/rules?group=30&amp;action=block")

	// Each part needs its own permission.
	s.Admin = auth.NewAdmin("a@school.example", false, "filter.rules")
	if page := s.Want(t, "/filter/check?person=head&group=30"+when+"games.example", nil, 200, "Pupils"); strings.Contains(page, "listed under People") {
		t.Error("shows someone's group without permission")
	}
	s.Admin = auth.NewAdmin("a@school.example", false, "filter.groups")
	s.Want(t, "/filter/check", nil, 403)
	if page := s.Want(t, "/filter/groups/30", nil, 200); strings.Contains(page, "bad words") {
		t.Error("shows rules without permission")
	}
}
