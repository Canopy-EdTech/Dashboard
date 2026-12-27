package filter

import (
	"database/sql"
	"strings"

	"github.com/Canopy-EdTech/Dashboard/internal/dash"
	"github.com/lib/pq"
)

// loginGroup links a group at the login provider to a filter group.
type loginGroup struct{ Name, Group string }

func (m *Module) showLoginGroups(c *dash.Ctx, form *dash.Form) error {
	groups, err := m.groupOptions(c.Context())
	if err != nil {
		return err
	}
	rows, err := m.db.QueryContext(c.Context(), `SELECT l.name, g.name FROM filter.login_groups l JOIN filter.groups g ON g.id = l.group_id ORDER BY l.position, l.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var linked []loginGroup
	for rows.Next() {
		var l loginGroup
		if err := rows.Scan(&l.Name, &l.Group); err != nil {
			return err
		}
		linked = append(linked, l)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// Providers don't always use the names people know, so show what they send.
	var seen []string
	if err := m.db.QueryRowContext(c.Context(), `
SELECT ARRAY(SELECT DISTINCT name FROM filter.client_sessions, unnest(login_groups) AS name
             WHERE name NOT IN (SELECT name FROM filter.login_groups) ORDER BY name LIMIT 100)`).Scan(pq.Array(&seen)); err != nil {
		return err
	}
	return c.RenderForm("login-groups", "Login groups", form, map[string]any{"Linked": linked, "Seen": seen, "Groups": groups})
}

func (m *Module) loginGroups(c *dash.Ctx) error { return m.showLoginGroups(c, dash.NewForm()) }

func (m *Module) addLoginGroup(c *dash.Ctx) error {
	form, err := c.Form()
	if err != nil {
		return err
	}
	name := strings.ToLower(form.Get("name"))
	if name == "" || strings.Contains(name, "\x00") {
		form.Fail("name", "Enter the name of a group at your login provider")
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
		return m.showLoginGroups(c, form)
	}
	err = c.Change("linked login group", name, map[string]any{"group": group}, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(c.Context(), `INSERT INTO filter.login_groups (name, group_id) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET group_id = EXCLUDED.group_id`, name, form.Get("group"))
		return err
	})
	if err != nil {
		return err
	}
	return c.Done("/login-groups", "People in "+name+" now get "+group+"."+applies)
}

// moveLoginGroup swaps a login group with the one above it.
func (m *Module) moveLoginGroup(c *dash.Ctx) error {
	form, err := c.Form()
	if err != nil {
		return err
	}
	name := form.Get("name")
	err = c.Change("moved login group up", name, nil, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(c.Context(), `LOCK TABLE filter.login_groups IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		return affected(tx.ExecContext(c.Context(), `
WITH pair AS (
    SELECT name, position, lag(name) OVER w AS above, lag(position) OVER w AS above_position
    FROM filter.login_groups WINDOW w AS (ORDER BY position, name)
), swap AS (SELECT * FROM pair WHERE name = $1 AND above IS NOT NULL)
UPDATE filter.login_groups l SET position = CASE WHEN l.name = swap.name THEN swap.above_position ELSE swap.position END
FROM swap WHERE l.name IN (swap.name, swap.above)`, name))
	})
	if err != nil {
		return err
	}
	return c.Done("/login-groups", name+" moved up."+applies)
}

func (m *Module) deleteLoginGroup(c *dash.Ctx) error {
	form, err := c.Form()
	if err != nil {
		return err
	}
	name := form.Get("name")
	err = c.Change("unlinked login group", name, nil, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(c.Context(), `DELETE FROM filter.login_groups WHERE name = $1`, name))
	})
	if err != nil {
		return err
	}
	return c.Done("/login-groups", name+" removed."+applies)
}
