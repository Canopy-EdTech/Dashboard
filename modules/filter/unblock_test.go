package filter

import (
	"testing"

	"github.com/Canopy-EdTech/Dashboard/internal/auth"
)

func TestParseRequestID(t *testing.T) {
	for in, want := range map[string]string{"ABCD-EFGH-2345": "ABCD-EFGH-2345", " abcd efgh2345 ": "ABCD-EFGH-2345", "0BCD-1FGH-8345": "OBCD-IFGH-B345", "ABCD": "", "": "", "ABCD-EFGH-234'": ""} {
		if got, ok := parseRequestID(in); got != want || ok != (want != "") {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestUnblockRequests(t *testing.T) {
	s, db := newSite(t)
	if _, err := db.Exec(`
INSERT INTO filter.groups (id, name) VALUES (20, 'Staff'), (30, 'Pupils');
INSERT INTO filter.rules (id, type, pattern, action) VALUES (101, 'domain', 'games.example', 'block'), (102, 'domain', 'video.example', 'block'), (103, 'keyword', 'bad words', 'block');
INSERT INTO filter.rule_groups VALUES (101, 20), (101, 30), (102, 30), (103, 30);
INSERT INTO filter.rule_schedules SELECT id, '00:00', '23:59:59.999999', 127 FROM filter.rules;
INSERT INTO filter.unblock_requests (request_id, blocked_at, client_ip, user_name, group_id, host, url, reason) VALUES
  ('AAAA-AAAA-AAAA', now(), '10.0.0.1', 'ann', 30, 'www.games.example', 'https://www.games.example/<play>', 'domain rule matched: games.example'),
  ('BBBB-BBBB-BBBB', now(), '10.0.0.2', NULL, 30, 'games.example', NULL, 'domain rule matched: games.example'),
  ('CCCC-CCCC-CCCC', now(), '10.0.0.1', 'ann', 30, 'lessons.video.example', NULL, 'domain rule matched: video.example'),
  ('DDDD-DDDD-DDDD', now(), '10.0.0.1', 'ann', 30, 'wiki.example', NULL, 'keyword rule matched: "bad words"'),
  ('EEEE-EEEE-EEEE', now(), '10.0.0.1', 'ann', 30, 'no.example', NULL, 'domain rule matched');
CREATE TABLE filter.access_log_dash PARTITION OF filter.access_log DEFAULT;
INSERT INTO filter.access_log (logged_at, client_ip, user_name, group_id, kind, method, host, url, reason, request_id) VALUES
  (now(), '10.0.0.9', 'bob', 20, 'block', 'GET', 'games.example', 'https://games.example/', 'domain rule matched: games.example', 'FFFF-FFFF-FFFF')`); err != nil {
		t.Fatal(err)
	}
	groupsOf := func(rule string) string {
		return one(t, db, `SELECT string_agg(group_id::text, ',' ORDER BY group_id) FROM filter.rule_groups WHERE rule_id = `+rule)
	}
	accepts := `SELECT string_agg(pattern || '=' || (SELECT string_agg(group_id::text, ',') FROM filter.rule_groups WHERE rule_id = r.id) || '=' || (SELECT count(*) FROM filter.rule_schedules WHERE rule_id = r.id), ' ' ORDER BY id) FROM filter.rules r WHERE action = 'accept'`
	status := func(id string) string {
		return one(t, db, `SELECT status FROM filter.unblock_requests WHERE request_id = '`+id+`'`)
	}

	s.Want(t, "/filter/", nil, 200, "5 unblock requests waiting")
	s.Want(t, "/filter/unblock", nil, 200, "www.games.example", "ann", "Not signed in")
	s.Want(t, "/filter/unblock?id=junk", nil, 422, "Enter the request ID")
	s.Want(t, "/filter/unblock?id=ABCD-EFGH-2345", nil, 422, "No blocked page has")
	s.Want(t, "/filter/unblock?id=aaaaaaaaaaaa", nil, 303)
	s.Want(t, "/filter/unblock/AAAA-AAAA-AAAA", nil, 200, `value="games.example"`, "Blocked by the rule for", "&lt;play&gt;")
	s.Want(t, "/filter/unblock/ABCD-EFGH-2345", nil, 404)

	approve := func(id string) string { return "/filter/unblock/" + id + "/approve" }
	s.Want(t, approve("AAAA-AAAA-AAAA"), form("site", "other.example", "group", "77"), 422, "a website it is part of", "Choose a group")

	// Blocked by a rule for this very site: the group leaves that rule, and the
	// same request from someone else in the group is answered too.
	s.Want(t, approve("AAAA-AAAA-AAAA"), form("site", "games.example", "group", "30"), 303)
	if groupsOf("101") != "20" || one(t, db, accepts) != "" || status("BBBB-BBBB-BBBB") != "approved" || status("CCCC-CCCC-CCCC") != "pending" {
		t.Errorf("groups %q, accepts %q", groupsOf("101"), one(t, db, accepts))
	}
	s.Want(t, approve("AAAA-AAAA-AAAA"), form("site", "games.example", "group", "30"), 404) // already answered

	// Blocked by a rule for the parent: an exception, for this group only.
	s.Want(t, approve("CCCC-CCCC-CCCC"), form("site", "lessons.video.example", "group", "30"), 303)
	if got := one(t, db, accepts); got != "lessons.video.example=30=1" || groupsOf("102") != "30" {
		t.Errorf("accepts %q", got)
	}
	// Blocked for a word on it.
	s.Want(t, "/filter/unblock/DDDD-DDDD-DDDD", nil, 200, "accepts the whole website")
	s.Want(t, approve("DDDD-DDDD-DDDD"), form("site", "wiki.example", "group", "30"), 303)
	if got := one(t, db, accepts); got != "lessons.video.example=30=1 wiki.example=30=1" {
		t.Errorf("accepts %q", got)
	}

	s.Want(t, "/filter/unblock/EEEE-EEEE-EEEE/refuse", form(), 303)
	s.Want(t, "/filter/unblock/EEEE-EEEE-EEEE/refuse", form(), 404)
	s.Want(t, "/filter/unblock/EEEE-EEEE-EEEE", nil, 200, "Refused by owner@school.example")
	s.Want(t, "/filter/unblock", nil, 200, "No requests are waiting", "Approved", "Refused")

	// A block that nobody asked about, found by its ID.
	s.Want(t, "/filter/unblock/FFFF-FFFF-FFFF/refuse", form(), 404)
	s.Want(t, "/filter/unblock/FFFF-FFFF-FFFF", nil, 200, "Nobody has asked", "bob")
	s.Want(t, approve("FFFF-FFFF-FFFF"), form("site", "games.example", "group", "20"), 303)
	if groupsOf("101") != "" || status("FFFF-FFFF-FFFF") != "approved" {
		t.Errorf("groups %q", groupsOf("101"))
	}
	if got := one(t, db, `SELECT string_agg(action, ', ' ORDER BY id) FROM dashboard.audit_log`); got != "approved unblock request, approved unblock request, approved unblock request, refused unblock request, looked up blocked page, approved unblock request" {
		t.Errorf("audit log: %s", got)
	}

	s.Admin = auth.NewAdmin("a@school.example", false, "filter.logs")
	s.Want(t, "/filter/unblock", nil, 403)
	s.Want(t, approve("EEEE-EEEE-EEEE"), form("site", "no.example", "group", "30"), 403)
}
