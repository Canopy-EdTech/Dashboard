package filter

import (
	"database/sql"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Canopy-EdTech/Dashboard/internal/dash"
	"github.com/lib/pq"
)

const peoplePageSize = 100

var youTubeOptions = []dash.Option{
	{Value: "off", Label: "Off"},
	{Value: "moderate", Label: "Moderate", Hint: "Hides videos YouTube considers unsuitable"},
	{Value: "strict", Label: "Strict", Hint: "Hides much more, including many harmless videos"},
}

// YouTubeOptions lists the choices for the group page.
func (groupRow) YouTubeOptions() []dash.Option { return youTubeOptions }

type groupRow struct {
	ID                   int
	Name                 string
	RequireSignIn        bool
	SafeSearch           bool
	YouTube              string
	Networks             []string
	Rules, People        int
	Default, NoLoginPage bool

	// Only filled for the group page, for those who may manage rules.
	ShowRules bool
	RuleLists []ruleList
}

const groupColumns = `
SELECT g.id, g.name, g.require_sign_in, g.safe_search, g.youtube_mode,
       ARRAY(SELECT network::text FROM filter.group_networks n WHERE n.group_id = g.id ORDER BY network),
       (SELECT count(*) FROM filter.rule_groups rg WHERE rg.group_id = g.id),
       (SELECT count(*) FROM filter.users u WHERE u.group_id = g.id),
       NOT EXISTS (SELECT 1 FROM signin.settings, filter.sign_in_settings WHERE browser_sign_in)
FROM filter.groups g`

func scanGroup(scan func(...any) error) (groupRow, error) {
	var g groupRow
	err := scan(&g.ID, &g.Name, &g.RequireSignIn, &g.SafeSearch, &g.YouTube, pq.Array(&g.Networks), &g.Rules, &g.People, &g.NoLoginPage)
	g.Default = g.ID == defaultGroup
	return g, err
}

func (m *Module) showGroups(c *dash.Ctx, form *dash.Form) error {
	rows, err := m.db.QueryContext(c.Context(), groupColumns+` ORDER BY g.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var groups []groupRow
	for rows.Next() {
		g, err := scanGroup(rows.Scan)
		if err != nil {
			return err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return c.RenderForm("groups", "Groups", form, groups)
}

func (m *Module) groups(c *dash.Ctx) error { return m.showGroups(c, dash.NewForm()) }

func (m *Module) createGroup(c *dash.Ctx) error {
	form, err := c.Form()
	if err != nil {
		return err
	}
	name := form.Get("name")
	if name == "" {
		form.Fail("name", "Enter a name for the group")
		return m.showGroups(c, form)
	}
	var id int
	err = c.Change("added group", name, nil, func(tx *sql.Tx) error {
		return tx.QueryRowContext(c.Context(), `INSERT INTO filter.groups (name) VALUES ($1) RETURNING id`, name).Scan(&id)
	})
	if isCode(err, uniqueViolation) {
		form.Fail("name", "There is already a group with this name")
		return m.showGroups(c, form)
	}
	if err != nil {
		return err
	}
	return c.Done("/groups/"+strconv.Itoa(id), "Group added. It has no rules yet, so nothing is blocked for it.")
}

func (m *Module) group(c *dash.Ctx) (groupRow, error) {
	id, err := pathID(c)
	if err != nil {
		return groupRow{}, err
	}
	g, err := scanGroup(m.db.QueryRowContext(c.Context(), groupColumns+` WHERE g.id = $1`, id).Scan)
	if err != nil || !c.Admin.Can("filter.rules") {
		return g, err
	}
	g.ShowRules = true
	g.RuleLists, err = m.groupRules(c.Context(), g.ID)
	return g, err
}

func groupForm(g groupRow) *dash.Form {
	form := dash.NewForm("name", g.Name, "youtube_mode", g.YouTube)
	if g.SafeSearch {
		form.Values.Set("safe_search", "yes")
	}
	if g.RequireSignIn {
		form.Values.Set("require_sign_in", "yes")
	}
	return form
}

func (m *Module) editGroup(c *dash.Ctx) error {
	g, err := m.group(c)
	if err != nil {
		return err
	}
	return c.RenderForm("group", g.Name, groupForm(g), g)
}

func (m *Module) saveGroup(c *dash.Ctx) error {
	g, err := m.group(c)
	if err != nil {
		return err
	}
	form, err := c.Form()
	if err != nil {
		return err
	}
	name, require := form.Get("name"), form.Get("require_sign_in") == "yes"
	safeSearch, youTube := form.Get("safe_search") == "yes", form.Get("youtube_mode")
	if name == "" {
		form.Fail("name", "Enter a name for the group")
	}
	if !validOption(youTubeOptions, youTube) {
		form.Fail("youtube_mode", "Choose how YouTube is restricted")
	}
	if !form.Valid() {
		return c.RenderForm("group", g.Name, form, g)
	}
	details := map[string]any{
		"before": map[string]any{"name": g.Name, "require_sign_in": g.RequireSignIn, "safe_search": g.SafeSearch, "youtube": g.YouTube},
		"after":  map[string]any{"name": name, "require_sign_in": require, "safe_search": safeSearch, "youtube": youTube},
	}
	err = c.Change("changed group", name, details, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(c.Context(), `UPDATE filter.groups SET name = $2, require_sign_in = $3, safe_search = $4, youtube_mode = $5 WHERE id = $1`, g.ID, name, require, safeSearch, youTube))
	})
	if isCode(err, uniqueViolation) {
		form.Fail("name", "There is already a group with this name")
		return c.RenderForm("group", g.Name, form, g)
	}
	if err != nil {
		return err
	}
	return c.Done("/groups/"+strconv.Itoa(g.ID), "Group saved."+applies)
}

func (m *Module) deleteGroup(c *dash.Ctx) error {
	g, err := m.group(c)
	if err != nil {
		return err
	}
	inUse := func() error {
		form := groupForm(g)
		form.Fail("delete", "This group can't be deleted while rules, networks, people or login groups belong to it")
		return c.RenderForm("group", g.Name, form, g)
	}
	if g.Default {
		return dash.ErrForbidden
	}
	err = c.Change("deleted group", g.Name, nil, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(c.Context(), `DELETE FROM filter.groups WHERE id = $1`, g.ID))
	})
	if isCode(err, foreignKeyViolation) || isCode(err, "23001") {
		return inUse()
	}
	if err != nil {
		return err
	}
	return c.Done("/groups", g.Name+" deleted.")
}

// parseNetwork accepts a range or a single address.
func parseNetwork(s string) (netip.Prefix, error) {
	invalid := errors.New("Enter a network, like 10.20.0.0/16, or a single address")
	if addr, err := netip.ParseAddr(s); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	network, err := netip.ParsePrefix(s)
	if err != nil {
		return network, invalid
	}
	if network.Addr().Is4In6() {
		return network, errors.New("Write IPv4 networks as IPv4, like 10.20.0.0/16")
	}
	return network.Masked(), nil
}

func (m *Module) addNetwork(c *dash.Ctx) error {
	g, err := m.group(c)
	if err != nil {
		return err
	}
	submitted, err := c.Form()
	if err != nil {
		return err
	}
	fail := func(message string) error {
		form := groupForm(g)
		form.Values.Set("network", submitted.Get("network"))
		form.Fail("network", message)
		return c.RenderForm("group", g.Name, form, g)
	}
	network, err := parseNetwork(submitted.Get("network"))
	if err != nil {
		return fail(err.Error())
	}
	err = c.Change("added network to group", g.Name, map[string]any{"network": network.String()}, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(c.Context(), `INSERT INTO filter.group_networks (network, group_id) VALUES ($1, $2)`, network.String(), g.ID)
		return err
	})
	if isCode(err, uniqueViolation) {
		var owner string
		if err := m.db.QueryRowContext(c.Context(), `SELECT g.name FROM filter.group_networks n JOIN filter.groups g ON g.id = n.group_id WHERE n.network = $1`, network.String()).Scan(&owner); err != nil {
			return err
		}
		return fail("This network already belongs to " + owner)
	}
	if err != nil {
		return err
	}
	return c.Done("/groups/"+strconv.Itoa(g.ID), network.String()+" added."+applies)
}

func (m *Module) deleteNetwork(c *dash.Ctx) error {
	g, err := m.group(c)
	if err != nil {
		return err
	}
	form, err := c.Form()
	if err != nil {
		return err
	}
	network, err := parseNetwork(form.Get("network"))
	if err != nil {
		return dash.ErrNotFound
	}
	err = c.Change("removed network from group", g.Name, map[string]any{"network": network.String()}, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(c.Context(), `DELETE FROM filter.group_networks WHERE network = $1 AND group_id = $2`, network.String(), g.ID))
	})
	if err != nil {
		return err
	}
	return c.Done("/groups/"+strconv.Itoa(g.ID), network.String()+" removed."+applies)
}

type person struct{ Username, Group string }

func (m *Module) showPeople(c *dash.Ctx, form *dash.Form) error {
	search := strings.TrimSpace(c.R.URL.Query().Get("search"))
	form.Values.Set("search", search)
	groups, err := m.groupOptions(c.Context())
	if err != nil {
		return err
	}
	rows, err := m.db.QueryContext(c.Context(), `
SELECT u.username, g.name FROM filter.users u JOIN filter.groups g ON g.id = u.group_id
WHERE u.username LIKE $1 AND u.username > $2 ORDER BY u.username LIMIT $3`,
		"%"+escapeLike(strings.ToLower(search))+"%", c.R.URL.Query().Get("after"), peoplePageSize+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	var people []person
	for rows.Next() {
		var p person
		if err := rows.Scan(&p.Username, &p.Group); err != nil {
			return err
		}
		people = append(people, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	next := ""
	if len(people) > peoplePageSize {
		people = people[:peoplePageSize]
		query := c.R.URL.Query()
		query.Set("after", people[peoplePageSize-1].Username)
		next = "/filter/people?" + query.Encode()
	}
	return c.RenderForm("people", "People", form, map[string]any{"People": people, "Groups": groups, "Next": next})
}

func (m *Module) people(c *dash.Ctx) error { return m.showPeople(c, dash.NewForm()) }

func (m *Module) addPerson(c *dash.Ctx) error {
	form, err := c.Form()
	if err != nil {
		return err
	}
	username := strings.ToLower(form.Get("username"))
	if username == "" || strings.ContainsAny(username, " \x00") {
		form.Fail("username", "Enter a username, exactly as they sign in with it")
	}
	groups, err := m.groupOptions(c.Context())
	if err != nil {
		return err
	}
	group := ""
	for _, o := range groups {
		if o.Value == form.Get("group") {
			group = o.Label
		}
	}
	if group == "" {
		form.Fail("group", "Choose a group")
	}
	if !form.Valid() {
		return m.showPeople(c, form)
	}
	err = c.Change("put person in group", username, map[string]any{"group": group}, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(c.Context(), `INSERT INTO filter.users (username, group_id) VALUES ($1, $2) ON CONFLICT (username) DO UPDATE SET group_id = EXCLUDED.group_id`, username, form.Get("group"))
		return err
	})
	if err != nil {
		return err
	}
	return c.Done("/people", username+" is now in "+group+".")
}

func (m *Module) deletePerson(c *dash.Ctx) error {
	form, err := c.Form()
	if err != nil {
		return err
	}
	username := form.Get("username")
	err = c.Change("took person out of group", username, nil, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(c.Context(), `DELETE FROM filter.users WHERE username = $1`, username))
	})
	if err != nil {
		return err
	}
	return c.Done("/people", username+" no longer has a group of their own.")
}
