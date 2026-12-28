package filter

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/dash"
)

// This file works out what the filter would do. It follows the rules in
// pkg/filter in the Filter repository (lookupDomain, compile and activeAt), so
// change it when those change.

const whenFormat = "2006-01-02T15:04" // of a datetime-local input

// activeAt reports whether the period covers t. Both ends are inclusive.
func (p period) activeAt(t time.Time) bool {
	now, start, end := t.Format("15:04:05.000000"), microseconds(p.Start), microseconds(p.End)
	weekday := (int(t.Weekday()) + 6) % 7 // 0 is Monday
	today, yesterday := p.Days&(1<<weekday) != 0, p.Days&(1<<((weekday+6)%7)) != 0
	if start <= end {
		return today && now >= start && now <= end
	}
	return today && now >= start || yesterday && now <= end
}

// microseconds pads a time from Postgres so that times compare as text.
func microseconds(s string) string {
	if len(s) == len("15:04:05") {
		s += "."
	}
	return s + strings.Repeat("0", max(0, len("15:04:05.000000")-len(s)))
}

func (r ruleRow) activeAt(t time.Time) bool {
	for _, p := range r.Periods {
		if p.activeAt(t) {
			return true
		}
	}
	return false
}

// strictness orders actions; the strictest rule for a site wins.
var strictness = map[string]int{"block": 3, "accept_sign_in": 2, "accept": 1}

// domainsCovering returns the patterns that match host, most specific first.
func domainsCovering(host string) []string {
	domains := []string{host}
	if _, err := netip.ParseAddr(host); err == nil {
		return domains
	}
	for {
		_, parent, found := strings.Cut(host, ".")
		if !found || parent == "" {
			return domains
		}
		domains = append(domains, parent)
		host = parent
	}
}

// storedDomain tidies a pattern as the filter does, as rules may have been
// added without the dashboard.
func storedDomain(pattern string) string {
	return strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(pattern)), "*."), ".")
}

// decide returns the rule that applies to host at t, if any, and the others
// that cover it.
func decide(rules []ruleRow, host string, t time.Time) (winner *ruleRow, others []otherRule) {
	covering := domainsCovering(host)
	for _, domain := range covering {
		for i := range rules {
			r := &rules[i]
			if storedDomain(r.Pattern) == domain && r.activeAt(t) && (winner == nil || strictness[r.Action] > strictness[winner.Action]) {
				winner = r
			}
		}
		if winner != nil {
			break
		}
	}
	for _, domain := range covering {
		for i := range rules {
			r := &rules[i]
			if r == winner || storedDomain(r.Pattern) != domain {
				continue
			}
			why := "Doesn't apply at this time"
			if r.activeAt(t) {
				why = "The rule above is stricter"
				if storedDomain(winner.Pattern) != domain {
					why = "The rule above is more specific"
				} else if r.Action == winner.Action {
					why = "Says the same"
				}
			}
			others = append(others, otherRule{*r, why})
		}
	}
	return winner, others
}

type otherRule struct {
	ruleRow
	Why string
}

type checkResult struct {
	Host, Group, GroupReason string
	GroupID                  int
	When                     time.Time
	Outcome                  string // block, accept, accept_sign_in, inspect or login
	Rule                     *ruleRow
	Others                   []otherRule
	Keywords                 int  // blocked words in force
	SignInFirst              bool // the group requires it
	YouTube                  bool // this is YouTube, and more is set for it
}

func (m *Module) check(c *dash.Ctx) error {
	query := c.R.URL.Query()
	form := &dash.Form{Values: query}
	groups, err := m.groupOptions(c.Context())
	if err != nil {
		return err
	}
	// Who belongs where is for those who manage groups.
	people := c.Admin.Can("filter.groups")
	show := func(result *checkResult) error {
		return c.RenderForm("check", "Check a website", form, map[string]any{"Groups": groups, "People": people, "Result": result})
	}
	if _, submitted := query["site"]; !submitted {
		if form.Get("group") == "" {
			form.Values.Set("group", strconv.Itoa(defaultGroup))
		}
		form.Values.Set("when", time.Now().In(c.Loc).Format(whenFormat))
		return show(nil)
	}

	var result checkResult
	if form.Get("site") == "" {
		form.Fail("site", "Enter a website")
	} else if result.Host, err = normalizeDomain(form.Get("site")); err != nil {
		form.Fail("site", err.Error())
	}
	result.When, err = time.ParseInLocation(whenFormat, form.Get("when"), c.Loc)
	if err != nil {
		form.Fail("when", "Enter a date and time")
	}
	person := strings.ToLower(form.Get("person"))
	if people && person != "" {
		result.GroupID, result.GroupReason, err = m.groupOf(c.Context(), person)
		if errors.Is(err, errUnknownPerson) {
			form.Fail("person", "This person isn't listed under People and hasn't signed in recently, so choose a group instead")
		} else if err != nil {
			return err
		}
	} else {
		if !validOption(groups, form.Get("group")) {
			form.Fail("group", "Choose a group")
		}
		result.GroupID, _ = strconv.Atoi(form.Get("group"))
	}
	if !form.Valid() {
		return show(nil)
	}
	if err := m.fillCheck(c.Context(), &result); err != nil {
		return err
	}
	if result.GroupReason != "" { // they are taken to be signed in
		result.SignInFirst = false
	}
	return show(&result)
}

func (m *Module) fillCheck(ctx context.Context, result *checkResult) error {
	var login string
	if err := m.db.QueryRowContext(ctx, `
SELECT g.name, g.require_sign_in, COALESCE((SELECT login_url FROM signin.settings, filter.sign_in_settings WHERE browser_sign_in), '')
FROM filter.groups g WHERE g.id = $1`, result.GroupID).Scan(&result.Group, &result.SignInFirst, &login); err != nil {
		return err
	}
	// The filter always lets people reach the login page.
	if u, err := url.Parse(login); err == nil && login != "" && strings.EqualFold(u.Hostname(), result.Host) {
		result.Outcome = "login"
		return nil
	}

	domains, err := rulesCovering(ctx, m.db, result.Host, result.GroupID)
	if err != nil {
		return err
	}
	result.Rule, result.Others = decide(domains, result.Host, result.When)
	if result.Rule != nil {
		result.Outcome = result.Rule.Action
		return nil
	}
	result.Outcome = "inspect"
	if covers("youtube.com", result.Host) {
		if err := m.db.QueryRowContext(ctx, `
SELECT youtube_only_allowed OR youtube_shorts <> 'allow' OR youtube_hide_comments OR youtube_mode <> 'off'
    OR EXISTS (SELECT 1 FROM filter.rules r JOIN filter.rule_groups rg ON rg.rule_id = r.id WHERE rg.group_id = g.id AND r.type LIKE 'youtube%')
FROM filter.groups g WHERE id = $1`, result.GroupID).Scan(&result.YouTube); err != nil {
			return err
		}
	}
	keywords, err := m.queryRules(ctx, `
WHERE r.type = 'keyword' AND r.action = 'block' AND EXISTS (SELECT 1 FROM filter.rule_groups rg WHERE rg.rule_id = r.id AND rg.group_id = $1)`, result.GroupID)
	if err != nil {
		return err
	}
	for _, r := range keywords {
		if r.activeAt(result.When) {
			result.Keywords++
		}
	}
	return nil
}

// querier is a database or a transaction.
type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (m *Module) queryRules(ctx context.Context, where string, args ...any) ([]ruleRow, error) {
	return queryRules(ctx, m.db, where, args...)
}

func queryRules(ctx context.Context, db querier, where string, args ...any) ([]ruleRow, error) {
	rows, err := db.QueryContext(ctx, ruleColumns+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []ruleRow
	for rows.Next() {
		r, err := scanRule(rows.Scan)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

var errUnknownPerson = errors.New("nothing is known about this person")

// groupOf works out the group of a signed-in person, and why. Login groups and
// networks are those of their last sign-in.
func (m *Module) groupOf(ctx context.Context, username string) (id int, reason string, err error) {
	err = m.db.QueryRowContext(ctx, `SELECT group_id FROM filter.users WHERE username = $1`, username).Scan(&id)
	if !errors.Is(err, sql.ErrNoRows) {
		return id, "they are listed under People", err
	}
	var login, network, networkName sql.NullString
	err = m.db.QueryRowContext(ctx, `
SELECT COALESCE(l.group_id, n.group_id, $2), l.name, n.group_id::text, n.network::text
FROM (SELECT ip, login_groups FROM filter.client_sessions WHERE username = $1 ORDER BY updated_at DESC LIMIT 1) s
LEFT JOIN LATERAL (SELECT group_id, name FROM filter.login_groups WHERE name = ANY(s.login_groups) ORDER BY position, name LIMIT 1) l ON TRUE
LEFT JOIN LATERAL (SELECT group_id, network FROM filter.group_networks WHERE network >>= s.ip ORDER BY masklen(network) DESC LIMIT 1) n ON TRUE`,
		username, defaultGroup).Scan(&id, &login, &network, &networkName)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return 0, "", errUnknownPerson
	case err != nil:
		return 0, "", err
	case login.Valid:
		return id, "they were in the login group " + login.String + " when they last signed in", nil
	case network.Valid:
		return id, "they last signed in on the network " + networkName.String, nil
	}
	return id, "they aren't in any other group", nil
}

// ruleList is the part of a group's rules with one action.
type ruleList struct {
	Action string
	Rules  []ruleRow
	Total  int
}

// rulesPerList keeps the group page readable; the rest are on the rules page.
const rulesPerList = 25

func (m *Module) groupRules(ctx context.Context, group int) ([]ruleList, error) {
	var lists []ruleList
	for _, action := range actionOptions {
		list := ruleList{Action: action.Value}
		where := ` WHERE r.action = $2 AND EXISTS (SELECT 1 FROM filter.rule_groups rg WHERE rg.rule_id = r.id AND rg.group_id = $1)`
		if err := m.db.QueryRowContext(ctx, `SELECT count(*) FROM filter.rules r`+where, group, action.Value).Scan(&list.Total); err != nil {
			return nil, err
		}
		if list.Total == 0 {
			continue
		}
		var err error
		if list.Rules, err = m.queryRules(ctx, where+` ORDER BY lower(COALESCE(r.label, r.pattern)), r.id LIMIT `+strconv.Itoa(rulesPerList), group, action.Value); err != nil {
			return nil, err
		}
		lists = append(lists, list)
	}
	return lists, nil
}
