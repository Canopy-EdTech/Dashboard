package filter

import (
	"database/sql"
	"strconv"

	"github.com/Canopy-EdTech/Dashboard/internal/dash"
)

type settings struct {
	RetentionDays, IdleMinutes, MaxHours int
	BrowserSignIn                        bool
	LoginURL                             string // empty if canopy-signin was never started
}

func (m *Module) loadSettings(c *dash.Ctx) (settings, error) {
	var s settings
	err := m.db.QueryRowContext(c.Context(), `
SELECT l.retention_days, s.browser_sign_in, COALESCE((SELECT login_url FROM signin.settings), ''), s.idle_minutes, s.max_hours FROM filter.log_settings l, filter.sign_in_settings s`).
		Scan(&s.RetentionDays, &s.BrowserSignIn, &s.LoginURL, &s.IdleMinutes, &s.MaxHours)
	return s, err
}

func (s settings) form() *dash.Form {
	form := dash.NewForm("retention_days", strconv.Itoa(s.RetentionDays),
		"idle_minutes", strconv.Itoa(s.IdleMinutes), "max_hours", strconv.Itoa(s.MaxHours))
	if s.BrowserSignIn {
		form.Values.Set("browser_sign_in", "yes")
	}
	return form
}

func (m *Module) showSettings(c *dash.Ctx, s settings, form *dash.Form, confirm int) error {
	return c.RenderForm("settings", "Settings", form, map[string]any{"ConfirmDays": confirm, "LoginURL": s.LoginURL})
}

func (m *Module) settings(c *dash.Ctx) error {
	s, err := m.loadSettings(c)
	if err != nil {
		return err
	}
	return m.showSettings(c, s, s.form(), 0)
}

// number reads a whole number between low and high.
func number(form *dash.Form, field, what string, low, high int) int {
	n, err := strconv.Atoi(form.Get(field))
	if err != nil || n < low || n > high {
		form.Fail(field, what+" must be a number from "+strconv.Itoa(low)+" to "+strconv.Itoa(high))
	}
	return n
}

// merge shows the current settings with what was submitted on top.
func (s settings) merge(submitted *dash.Form) *dash.Form {
	form := s.form()
	for name, values := range submitted.Values {
		form.Values[name] = values
	}
	form.Errors = submitted.Errors
	return form
}

func (m *Module) saveHistory(c *dash.Ctx) error {
	current, err := m.loadSettings(c)
	if err != nil {
		return err
	}
	form, err := c.Form()
	if err != nil {
		return err
	}
	days := number(form, "retention_days", "Days to keep browsing history", 1, 3650)
	if !form.Valid() {
		return m.showSettings(c, current, current.merge(form), 0)
	}
	// Shortening deletes history for good, so ask about this exact number.
	if days < current.RetentionDays && form.Get("confirm") != strconv.Itoa(days) {
		form.Fail("confirm", "Confirm that older browsing history can be deleted")
		return m.showSettings(c, current, current.merge(form), days)
	}
	err = c.Change("changed how long browsing history is kept", "", map[string]any{"before": current.RetentionDays, "after": days}, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(c.Context(), `UPDATE filter.log_settings SET retention_days = $1`, days))
	})
	if err != nil {
		return err
	}
	return c.Done("/settings", "Browsing history is now kept for "+strconv.Itoa(days)+" days.")
}

func (m *Module) saveSignIn(c *dash.Ctx) error {
	current, err := m.loadSettings(c)
	if err != nil {
		return err
	}
	form, err := c.Form()
	if err != nil {
		return err
	}
	browser := form.Get("browser_sign_in") == "yes"
	idle := number(form, "idle_minutes", "Minutes without activity", 2, 1440)
	hours := number(form, "max_hours", "Longest sign-in", 1, 720)
	if !form.Valid() {
		current.BrowserSignIn = browser // boxes that are not ticked aren't submitted
		return m.showSettings(c, current, current.merge(form), 0)
	}
	details := map[string]any{
		"before": map[string]any{"browser_sign_in": current.BrowserSignIn, "idle_minutes": current.IdleMinutes, "max_hours": current.MaxHours},
		"after":  map[string]any{"browser_sign_in": browser, "idle_minutes": idle, "max_hours": hours},
	}
	err = c.Change("changed sign-in settings", "", details, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(c.Context(), `UPDATE filter.sign_in_settings SET browser_sign_in = $1, idle_minutes = $2, max_hours = $3`, browser, idle, hours))
	})
	if err != nil {
		return err
	}
	return c.Done("/settings", "Sign-in settings saved.")
}
