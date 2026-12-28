package filter

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/dash"
)

const logPageSize = 50

var kindOptions = []dash.Option{
	{Value: "", Label: "Everything"}, {Value: "visit", Label: "Pages visited"}, {Value: "block", Label: "Blocked"},
	{Value: "prefetch", Label: "Loaded in advance"}, {Value: "tunnel", Label: "Accepted sites"},
}

type logEntry struct {
	ID                      int64
	At                      time.Time
	Kind, Person, IP, Group string
	Host, URL, Reason       string
	Title, Channel          string // on YouTube
}

// logs searches browsing history. Nothing is shown until a search is made, and
// each search is recorded before its results are.
func (m *Module) logs(c *dash.Ctx) error {
	query := c.R.URL.Query()
	today := time.Now().In(c.Loc)
	data := struct {
		Kinds    []dash.Option
		Searched bool
		Entries  []logEntry
		Next     string
	}{Kinds: kindOptions}

	if query.Get("search") == "" {
		form := dash.NewForm("from", today.AddDate(0, 0, -6).Format(time.DateOnly), "to", today.Format(time.DateOnly),
			"person", query.Get("person"), "site", query.Get("site"), "kind", query.Get("kind"))
		return c.RenderForm("logs", "Browsing history", form, data)
	}

	form := &dash.Form{Values: query}
	from, err := time.ParseInLocation(time.DateOnly, form.Get("from"), c.Loc)
	if err != nil {
		form.Fail("from", "Enter the first day to search")
	}
	to, err := time.ParseInLocation(time.DateOnly, form.Get("to"), c.Loc)
	if err != nil {
		form.Fail("to", "Enter the last day to search")
	}
	if form.Valid() && to.Before(from) {
		form.Fail("to", "The last day must be the same as or after the first day")
	}
	if !validOption(kindOptions, form.Get("kind")) {
		form.Fail("kind", "Choose what to show")
	}
	if !form.Valid() {
		return c.RenderForm("logs", "Browsing history", form, data)
	}

	var where strings.Builder
	args := []any{from, to.AddDate(0, 0, 1)}
	// Each ? in condition stands for the next value.
	add := func(condition string, values ...any) {
		for _, value := range values {
			args = append(args, value)
			condition = strings.Replace(condition, "?", "$"+strconv.Itoa(len(args)), 1)
		}
		where.WriteString(" AND " + condition)
	}
	if person := form.Get("person"); person != "" {
		if ip, err := netip.ParseAddr(person); err == nil {
			add("l.client_ip = ?::inet", ip.Unmap().WithZone("").String())
		} else {
			add("l.user_name LIKE ?", "%"+escapeLike(strings.ToLower(person))+"%")
		}
	}
	if site := form.Get("site"); site != "" {
		if host, err := normalizeDomain(site); err == nil {
			add("(l.host = ? OR l.host LIKE ?)", host, "%."+escapeLike(host))
		} else { // part of a name, such as "youtube"
			add("l.host LIKE ?", "%"+escapeLike(strings.ToLower(site))+"%")
		}
	}
	if kind := form.Get("kind"); kind != "" {
		add("l.kind = ?", kind)
	}
	if at, id, ok := parseCursor(query.Get("before")); ok {
		add("(l.logged_at, l.id) < (?, ?)", at, id)
	}
	rows, err := m.db.QueryContext(c.Context(), `
SELECT l.id, l.logged_at, l.kind, COALESCE(l.user_name, ''), COALESCE(host(l.client_ip), ''), COALESCE(g.name, 'Deleted group'),
       l.host, COALESCE(l.url, ''), COALESCE(l.reason, ''), COALESCE(y.title, ''), COALESCE(y.channel_name, '')
FROM filter.access_log l LEFT JOIN filter.groups g ON g.id = l.group_id LEFT JOIN filter.youtube_items y ON y.id = l.youtube_id
WHERE l.logged_at >= $1 AND l.logged_at < $2`+where.String()+`
ORDER BY l.logged_at DESC, l.id DESC LIMIT `+strconv.Itoa(logPageSize+1), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e logEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Kind, &e.Person, &e.IP, &e.Group, &e.Host, &e.URL, &e.Reason, &e.Title, &e.Channel); err != nil {
			return err
		}
		data.Entries = append(data.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	data.Searched = true

	details := map[string]any{"from": form.Get("from"), "to": form.Get("to")}
	for _, name := range []string{"person", "site", "kind"} {
		if value := form.Get(name); value != "" {
			details[name] = value
		}
	}
	if query.Get("before") != "" {
		details["page"] = "further results"
	}
	if err := c.Audit("searched browsing history", form.Get("person"), details); err != nil {
		return err
	}

	if len(data.Entries) > logPageSize {
		data.Entries = data.Entries[:logPageSize]
		last := data.Entries[logPageSize-1]
		query.Set("before", fmt.Sprintf("%d.%d", last.At.UnixMicro(), last.ID))
		data.Next = "/filter/logs?" + query.Encode()
	}
	return c.RenderForm("logs", "Browsing history", form, data)
}

func validOption(options []dash.Option, value string) bool {
	for _, o := range options {
		if o.Value == value {
			return true
		}
	}
	return false
}

func parseCursor(s string) (at time.Time, id int64, ok bool) {
	micros, rest, found := strings.Cut(s, ".")
	us, err1 := strconv.ParseInt(micros, 10, 64)
	id, err2 := strconv.ParseInt(rest, 10, 64)
	return time.UnixMicro(us), id, found && err1 == nil && err2 == nil
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
