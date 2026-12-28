package filter

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math/bits"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/dash"
	"github.com/lib/pq"
	"golang.org/x/net/idna"
)

const (
	rulePageSize = 50
	everyDay     = 127
	dayStart     = "00:00:00"
	dayEnd       = "23:59:59.999999"
)

var (
	typeOptions = []dash.Option{
		{Value: "domain", Label: "A website", Hint: "Includes all its subdomains"},
		{Value: "keyword", Label: "A word or phrase", Hint: "Matches whole words inside pages and in what people submit"},
	}
	actionOptions = []dash.Option{
		{Value: "block", Label: "Block"},
		{Value: "accept", Label: "Accept", Hint: "The site is never inspected, and works without signing in"},
		{Value: "accept_sign_in", Label: "Accept with sign in", Hint: "People must sign in first, even if their group doesn't require it. After that, the site is never inspected. Don't use this for the site people sign in with"},
	}
	whenOptions = []dash.Option{{Value: "always", Label: "All the time"}, {Value: "times", Label: "At certain times"}}
	dayNames    = []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}
)

func dayOptions() []dash.Option {
	var options []dash.Option
	for i, name := range dayNames {
		options = append(options, dash.Option{Value: strconv.Itoa(1 << i), Label: name})
	}
	return options
}

// period is when a rule is in force: on the days in Days (bit 0 is Monday),
// from Start to End. If Start is later than End it runs past midnight.
type period struct {
	Start, End string // as Postgres writes them
	Days       int
}

func (p period) String() string {
	days := describeDays(p.Days)
	if p.Start == dayStart && strings.HasPrefix(p.End, "23:59") {
		if p.Days == everyDay {
			return "All the time"
		}
		return days + ", all day"
	}
	text := days + ", " + p.Start[:5] + " to " + p.End[:5]
	if p.Start > p.End {
		text += " the next day"
	}
	return text
}

func describeDays(mask int) string {
	mask &= everyDay
	switch mask {
	case everyDay:
		return "Every day"
	case 0:
		return "Never"
	}
	first, count := bits.TrailingZeros(uint(mask)), bits.OnesCount(uint(mask))
	if count > 2 && mask>>first == 1<<count-1 {
		return dayNames[first] + " to " + dayNames[first+count-1]
	}
	var names []string
	for i, name := range dayNames {
		if mask&(1<<i) != 0 {
			names = append(names, name)
		}
	}
	if len(names) == 1 {
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

type ruleRow struct {
	ID                    int
	Type, Pattern, Action string
	Label                 string   // a readable name for a pattern that is an ID
	Groups                []string // names
	GroupIDs              []string
	Periods               []period
}

const ruleColumns = `
SELECT r.id, r.type, r.pattern, r.action, COALESCE(r.label, ''),
       ARRAY(SELECT g.name FROM filter.rule_groups rg JOIN filter.groups g ON g.id = rg.group_id WHERE rg.rule_id = r.id ORDER BY g.id),
       ARRAY(SELECT rg.group_id::text FROM filter.rule_groups rg WHERE rg.rule_id = r.id ORDER BY rg.group_id),
       COALESCE((SELECT json_agg(json_build_object('Start', s.start_time::text, 'End', s.end_time::text, 'Days', s.days_mask) ORDER BY s.days_mask, s.start_time)
                 FROM filter.rule_schedules s WHERE s.rule_id = r.id), '[]')
FROM filter.rules r`

func scanRule(scan func(...any) error) (ruleRow, error) {
	var (
		r       ruleRow
		periods []byte
	)
	if err := scan(&r.ID, &r.Type, &r.Pattern, &r.Action, &r.Label, pq.Array(&r.Groups), pq.Array(&r.GroupIDs), &periods); err != nil {
		return r, err
	}
	return r, json.Unmarshal(periods, &r.Periods)
}

func (m *Module) rules(c *dash.Ctx) error {
	query := c.R.URL.Query()
	form := &dash.Form{Values: query}
	page, err := strconv.Atoi(query.Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	groups, err := m.groupOptions(c.Context())
	if err != nil {
		return err
	}
	groups = append([]dash.Option{{Label: "All groups"}}, groups...)
	group := form.Get("group")
	if !validOption(groups, group) {
		group = ""
	}
	actions := append([]dash.Option{{Label: "All actions"}}, actionOptions...)
	action := form.Get("action")
	if !validOption(actions, action) {
		action = ""
	}
	rules, err := m.queryRules(c.Context(), `
WHERE (r.pattern ILIKE $1 OR r.label ILIKE $1) AND ($2 = '' OR EXISTS (SELECT 1 FROM filter.rule_groups rg WHERE rg.rule_id = r.id AND rg.group_id::text = $2))
  AND ($5 = '' OR r.action = $5)
ORDER BY lower(COALESCE(r.label, r.pattern)), r.id LIMIT $3 OFFSET $4`,
		"%"+escapeLike(form.Get("search"))+"%", group, rulePageSize+1, (page-1)*rulePageSize, action)
	if err != nil {
		return err
	}
	next := ""
	if len(rules) > rulePageSize {
		rules = rules[:rulePageSize]
		query.Set("page", strconv.Itoa(page+1))
		next = "/filter/rules?" + query.Encode()
	}
	return c.RenderForm("rules", "Rules", form, map[string]any{"Rules": rules, "Groups": groups, "Actions": actions, "Next": next})
}

func (m *Module) rule(c *dash.Ctx) (ruleRow, error) {
	id, err := pathID(c)
	if err != nil {
		return ruleRow{}, err
	}
	return scanRule(m.db.QueryRowContext(c.Context(), ruleColumns+` WHERE r.id = $1`, id).Scan)
}

func (m *Module) showRule(c *dash.Ctx, form *dash.Form, rule *ruleRow) error {
	groups, err := m.groupOptions(c.Context())
	if err != nil {
		return err
	}
	title, actions := "Add a rule", actionOptions
	if rule != nil {
		title = rule.Name()
		if rule.YouTube() {
			actions = youTubeActions
		}
	}
	return c.RenderForm("rule", title, form, map[string]any{
		"Rule": rule, "Groups": groups, "Types": typeOptions, "Actions": actions, "When": whenOptions, "Days": dayOptions(),
	})
}

func (m *Module) newRule(c *dash.Ctx) error {
	group := c.R.URL.Query().Get("group")
	if group == "" {
		group = strconv.Itoa(defaultGroup)
	}
	return m.showRule(c, dash.NewForm("type", "domain", "action", "block", "when", "always", "groups", group), nil)
}

func ruleForm(r ruleRow) *dash.Form {
	form := dash.NewForm("type", r.Type, "pattern", r.Pattern, "action", r.Action)
	form.Values["groups"] = r.GroupIDs
	return form
}

// readRule validates the details of a rule.
// existing is the rule being changed, if any: what a YouTube rule is about
// can't be changed.
func (m *Module) readRule(ctx context.Context, form *dash.Form, existing *ruleRow) (kind, pattern, action string, groups []string, err error) {
	kind, action, pattern = form.Get("type"), form.Get("action"), form.Get("pattern")
	youTube := existing != nil && existing.YouTube()
	if youTube {
		kind, pattern = existing.Type, existing.Pattern
		if !validOption(youTubeActions, action) {
			form.Fail("action", "Choose block or allow")
		}
	} else {
		if !validOption(typeOptions, kind) {
			form.Fail("type", "Choose a website or a word or phrase")
		}
		if !validOption(actionOptions, action) {
			form.Fail("action", "Choose block, accept or accept with sign in")
		}
	}
	switch {
	case youTube:
	case pattern == "":
		form.Fail("pattern", "Enter a website, word or phrase")
	case kind == "domain":
		domain, err := normalizeDomain(pattern)
		if err != nil {
			form.Fail("pattern", err.Error())
		}
		pattern = domain
	case kind == "keyword":
		if len([]rune(pattern)) < 2 {
			form.Fail("pattern", "The word or phrase must be at least 2 characters")
		}
		if action == "accept" || action == "accept_sign_in" {
			form.Fail("action", "Words and phrases can only be blocked")
		}
	}
	options, err := m.groupOptions(ctx)
	if err != nil {
		return
	}
	for _, o := range options {
		if form.Has("groups", o.Value) {
			groups = append(groups, o.Value)
		}
	}
	if len(groups) == 0 {
		form.Fail("groups", "Choose at least one group")
	}
	return
}

// normalizeDomain accepts anything from "example.com" to a pasted address, and
// returns the host as browsers send it.
func normalizeDomain(s string) (string, error) {
	invalid := errors.New("Enter a website, like example.com")
	s = strings.ToLower(strings.TrimSpace(s))
	if !strings.Contains(s, "://") {
		s = "http://" + strings.TrimPrefix(s, "//")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", invalid
	}
	host := strings.Trim(strings.TrimPrefix(u.Hostname(), "*."), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), nil
	}
	if !strings.Contains(host, ".") {
		return "", errors.New("Enter a full website, like example.com, not just part of one")
	}
	host, err = idna.Lookup.ToASCII(host)
	if err != nil {
		return "", invalid
	}
	return host, nil
}

// readPeriod validates the days and times of a rule.
func readPeriod(form *dash.Form) period {
	var p period
	for _, day := range form.Values["days"] {
		if n, err := strconv.Atoi(day); err == nil && bits.OnesCount(uint(n)) == 1 && n <= everyDay {
			p.Days |= n
		}
	}
	if p.Days == 0 {
		form.Fail("days", "Choose at least one day")
	}
	read := func(field, message string) string {
		t, err := time.Parse("15:04", form.Get(field))
		if err != nil {
			form.Fail(field, message)
			return ""
		}
		return t.Format(time.TimeOnly)
	}
	p.Start = read("start", "Enter a start time, like 09:00")
	p.End = read("end", "Enter an end time, like 15:30")
	if p.Start != "" && p.Start == p.End {
		form.Fail("end", "The end time must be different from the start time")
	}
	if p.End == "23:59:00" { // meant as the end of the day
		p.End = dayEnd
	}
	return p
}

func insertPeriod(ctx context.Context, tx *sql.Tx, rule int, p period) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO filter.rule_schedules (rule_id, start_time, end_time, days_mask) VALUES ($1, $2, $3, $4)`, rule, p.Start, p.End, p.Days)
	return err
}

func setGroups(ctx context.Context, tx *sql.Tx, rule int, groups []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM filter.rule_groups WHERE rule_id = $1`, rule); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO filter.rule_groups (rule_id, group_id) SELECT $1, unnest($2::int[])`, rule, pq.Array(groups))
	return err
}

func (m *Module) createRule(c *dash.Ctx) error {
	form, err := c.Form()
	if err != nil {
		return err
	}
	kind, pattern, action, groups, err := m.readRule(c.Context(), form, nil)
	if err != nil {
		return err
	}
	when := period{Start: dayStart, End: dayEnd, Days: everyDay}
	switch form.Get("when") {
	case "always":
	case "times":
		when = readPeriod(form)
	default:
		form.Fail("when", "Choose when the rule applies")
	}
	if !form.Valid() {
		return m.showRule(c, form, nil)
	}
	details := map[string]any{"type": kind, "action": action, "groups": groups, "when": when.String()}
	err = c.Change("added rule", pattern, details, func(tx *sql.Tx) error {
		var id int
		if err := tx.QueryRowContext(c.Context(), `INSERT INTO filter.rules (type, pattern, action) VALUES ($1, $2, $3) RETURNING id`, kind, pattern, action).Scan(&id); err != nil {
			return err
		}
		if err := setGroups(c.Context(), tx, id, groups); err != nil {
			return err
		}
		return insertPeriod(c.Context(), tx, id, when)
	})
	if err != nil {
		return err
	}
	return c.Done("/rules", "Rule added for "+pattern+"."+applies)
}

func (m *Module) editRule(c *dash.Ctx) error {
	rule, err := m.rule(c)
	if err != nil {
		return err
	}
	return m.showRule(c, ruleForm(rule), &rule)
}

func (m *Module) saveRule(c *dash.Ctx) error {
	rule, err := m.rule(c)
	if err != nil {
		return err
	}
	form, err := c.Form()
	if err != nil {
		return err
	}
	kind, pattern, action, groups, err := m.readRule(c.Context(), form, &rule)
	if err != nil {
		return err
	}
	if !form.Valid() {
		return m.showRule(c, form, &rule)
	}
	details := map[string]any{
		"before": map[string]any{"type": rule.Type, "pattern": rule.Pattern, "action": rule.Action, "groups": rule.GroupIDs},
		"after":  map[string]any{"type": kind, "pattern": pattern, "action": action, "groups": groups},
	}
	err = c.Change("changed rule", cmp.Or(rule.Label, pattern), details, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(c.Context(), `UPDATE filter.rules SET type = $2, pattern = $3, action = $4 WHERE id = $1`, rule.ID, kind, pattern, action)); err != nil {
			return err
		}
		return setGroups(c.Context(), tx, rule.ID, groups)
	})
	if err != nil {
		return err
	}
	rule.Pattern = pattern
	return c.Done("/rules", "Rule saved for "+rule.Name()+"."+applies)
}

func (m *Module) confirmDeleteRule(c *dash.Ctx) error {
	rule, err := m.rule(c)
	if err != nil {
		return err
	}
	return c.Render("rule-delete", "Delete rule", rule)
}

func (m *Module) deleteRule(c *dash.Ctx) error {
	rule, err := m.rule(c)
	if err != nil {
		return err
	}
	details := map[string]any{"type": rule.Type, "action": rule.Action, "groups": rule.Groups}
	err = c.Change("deleted rule", rule.Name(), details, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(c.Context(), `DELETE FROM filter.rules WHERE id = $1`, rule.ID))
	})
	if err != nil {
		return err
	}
	return c.Done("/rules", "Rule deleted for "+rule.Name()+"."+applies)
}

func (m *Module) addTime(c *dash.Ctx) error {
	rule, err := m.rule(c)
	if err != nil {
		return err
	}
	submitted, err := c.Form()
	if err != nil {
		return err
	}
	when := readPeriod(submitted)
	if !submitted.Valid() {
		form := ruleForm(rule) // keep the rest of the page as it was
		for _, name := range []string{"days", "start", "end"} {
			form.Values[name] = submitted.Values[name]
		}
		form.Errors = submitted.Errors
		return m.showRule(c, form, &rule)
	}
	err = c.Change("added time to rule", rule.Name(), map[string]any{"when": when.String()}, func(tx *sql.Tx) error {
		return insertPeriod(c.Context(), tx, rule.ID, when)
	})
	if err != nil {
		return err
	}
	return c.Done("/rules/"+strconv.Itoa(rule.ID), "Time added."+applies)
}

func (m *Module) deleteTime(c *dash.Ctx) error {
	rule, err := m.rule(c)
	if err != nil {
		return err
	}
	form, err := c.Form()
	if err != nil {
		return err
	}
	for _, p := range rule.Periods {
		if p.Start != form.Get("start") || p.End != form.Get("end") || strconv.Itoa(p.Days) != form.Get("days") {
			continue
		}
		err := c.Change("removed time from rule", rule.Name(), map[string]any{"when": p.String()}, func(tx *sql.Tx) error {
			return affected(tx.ExecContext(c.Context(), `DELETE FROM filter.rule_schedules WHERE rule_id = $1 AND start_time = $2 AND end_time = $3 AND days_mask = $4`, rule.ID, p.Start, p.End, p.Days))
		})
		if err != nil {
			return err
		}
		return c.Done("/rules/"+strconv.Itoa(rule.ID), "Time removed."+applies)
	}
	return dash.ErrNotFound
}
