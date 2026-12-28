package filter

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/dash"
	"github.com/lib/pq"
)

const answeredShown = 25

// blockedPage is a block that someone may have asked to have lifted.
type blockedPage struct {
	ID                       string
	Status                   string // pending, approved, refused, or empty if nobody asked
	RequestedAt              time.Time
	BlockedAt                time.Time
	Person, IP               string
	GroupID                  int
	Group, Host, URL, Reason string
	youTubeItem
	DecidedBy string
	DecidedAt time.Time
}

// youTubeItem is the video or channel a block is about, if it is about one.
// Only the ID is certain to be known.
type youTubeItem struct {
	YouTubeID, Title             string
	ChannelID, Channel, Category string
}

// IsChannel reports whether a channel's page was blocked, not a video.
func (i youTubeItem) IsChannel() bool { return channelID.MatchString(i.YouTubeID) }

// Address is where to see it.
func (i youTubeItem) Address() string {
	kind := typeVideo
	if i.IsChannel() {
		kind = typeChannel
	}
	return ruleRow{Type: kind, Pattern: i.YouTubeID}.Address()
}

// Name is what to call the blocked page.
func (b blockedPage) Name() string {
	if b.Title != "" {
		return b.Title
	}
	return b.Host
}

// ByYouTubeRule reports whether a rule for something on YouTube caused the
// block. Its reasons start with this in the filter.
func (b blockedPage) ByYouTubeRule() bool { return strings.HasPrefix(b.Reason, "YouTube ") }

// ByShorts reports whether it was blocked for being a Short.
func (b blockedPage) ByShorts() bool { return strings.HasPrefix(b.Reason, "YouTube Shorts") }

// OnYouTube reports whether the answer is about a video or channel, rather
// than a website.
func (b blockedPage) OnYouTube() bool { return b.YouTubeID != "" && (b.ByYouTubeRule() || b.ByWord()) }

// ByWord reports whether a word on the page caused the block, rather than the
// website.
func (b blockedPage) ByWord() bool { return strings.HasPrefix(b.Reason, "keyword") }

const requestColumns = `
SELECT u.request_id, u.status, u.requested_at, u.blocked_at, COALESCE(u.user_name, ''), COALESCE(host(u.client_ip), ''),
       u.group_id, COALESCE(g.name, 'Deleted group'), u.host, COALESCE(u.url, ''), COALESCE(u.reason, ''),
       COALESCE(u.decided_by, ''), COALESCE(u.decided_at, u.requested_at),
       COALESCE(u.youtube_id, ''), COALESCE(y.title, ''), COALESCE(y.channel_id, ''), COALESCE(y.channel_name, ''), COALESCE(y.category, '')
FROM filter.unblock_requests u LEFT JOIN filter.groups g ON g.id = u.group_id LEFT JOIN filter.youtube_items y ON y.id = u.youtube_id`

func scanRequest(scan func(...any) error) (b blockedPage, err error) {
	err = scan(&b.ID, &b.Status, &b.RequestedAt, &b.BlockedAt, &b.Person, &b.IP, &b.GroupID, &b.Group, &b.Host, &b.URL, &b.Reason, &b.DecidedBy, &b.DecidedAt,
		&b.YouTubeID, &b.Title, &b.ChannelID, &b.Channel, &b.Category)
	return b, err
}

func (m *Module) requests(ctx context.Context, rest string, args ...any) ([]blockedPage, error) {
	rows, err := m.db.QueryContext(ctx, requestColumns+rest, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []blockedPage
	for rows.Next() {
		b, err := scanRequest(rows.Scan)
		if err != nil {
			return nil, err
		}
		list = append(list, b)
	}
	return list, rows.Err()
}

var requestID = regexp.MustCompile(`^[A-Z2-7]{12}$`)

// parseRequestID accepts an ID as people type it. IDs never contain 0, 1 or 8,
// so those must be the letters they look like.
func parseRequestID(s string) (string, bool) {
	s = strings.NewReplacer("-", "", " ", "", "0", "O", "1", "I", "8", "B").Replace(strings.ToUpper(s))
	if !requestID.MatchString(s) {
		return "", false
	}
	return s[:4] + "-" + s[4:8] + "-" + s[8:], true
}

func (m *Module) unblockRequests(c *dash.Ctx) error {
	form := &dash.Form{Values: c.R.URL.Query()}
	if form.Values.Has("id") {
		id, ok := parseRequestID(form.Get("id"))
		if !ok {
			form.Fail("id", "Enter the request ID from the block page, like ABCD-EFGH-2345")
		} else if _, err := m.blockedPage(c.Context(), id); errors.Is(err, sql.ErrNoRows) {
			form.Fail("id", "No blocked page has this request ID. Check it, or it may have been deleted with old browsing history")
		} else if err != nil {
			return err
		} else {
			return c.Redirect("/unblock/" + id)
		}
	}
	pending, err := m.requests(c.Context(), ` WHERE u.status = 'pending' ORDER BY u.requested_at LIMIT 200`)
	if err != nil {
		return err
	}
	answered, err := m.requests(c.Context(), ` WHERE u.status <> 'pending' ORDER BY u.decided_at DESC LIMIT `+strconv.Itoa(answeredShown))
	if err != nil {
		return err
	}
	return c.RenderForm("unblock", "Unblock requests", form, map[string]any{"Pending": pending, "Answered": answered})
}

// blockedPage finds a block by its ID, whether or not anyone asked about it.
func (m *Module) blockedPage(ctx context.Context, id string) (blockedPage, error) {
	b, err := scanRequest(m.db.QueryRowContext(ctx, requestColumns+` WHERE u.request_id = $1`, id).Scan)
	if !errors.Is(err, sql.ErrNoRows) {
		return b, err
	}
	b = blockedPage{ID: id}
	err = m.db.QueryRowContext(ctx, `
SELECT l.logged_at, COALESCE(l.user_name, ''), COALESCE(host(l.client_ip), ''), l.group_id, COALESCE(g.name, 'Deleted group'),
       l.host, COALESCE(l.url, ''), COALESCE(l.reason, ''),
       COALESCE(l.youtube_id, ''), COALESCE(y.title, ''), COALESCE(y.channel_id, ''), COALESCE(y.channel_name, ''), COALESCE(y.category, '')
FROM filter.access_log l LEFT JOIN filter.groups g ON g.id = l.group_id LEFT JOIN filter.youtube_items y ON y.id = l.youtube_id
WHERE l.request_id = $1 AND l.kind = 'block' LIMIT 1`, id).Scan(&b.BlockedAt, &b.Person, &b.IP, &b.GroupID, &b.Group, &b.Host, &b.URL, &b.Reason,
		&b.YouTubeID, &b.Title, &b.ChannelID, &b.Channel, &b.Category)
	return b, err
}

func (m *Module) requestFromPath(c *dash.Ctx) (blockedPage, error) {
	id, ok := parseRequestID(c.R.PathValue("id"))
	if !ok {
		return blockedPage{}, dash.ErrNotFound
	}
	b, err := m.blockedPage(c.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		err = dash.ErrNotFound
	}
	return b, err
}

func (m *Module) unblockRequest(c *dash.Ctx) error {
	b, err := m.requestFromPath(c)
	if err != nil {
		return err
	}
	if b.Status == "" { // part of someone's history that they didn't send in
		if err := c.Audit("looked up blocked page", b.ID, map[string]any{"person": b.Person, "site": b.Host}); err != nil {
			return err
		}
	}
	// People think of www.example.com and example.com as the same site.
	return m.showRequest(c, b, dash.NewForm("site", strings.TrimPrefix(b.Host, "www."), "group", strconv.Itoa(b.GroupID), "what", "video"))
}

func (m *Module) showRequest(c *dash.Ctx, b blockedPage, form *dash.Form) error {
	groups, err := m.groupOptions(c.Context())
	if err != nil {
		return err
	}
	var now *checkResult
	if validOption(groups, strconv.Itoa(b.GroupID)) {
		now = &checkResult{Host: b.Host, GroupID: b.GroupID, When: time.Now().In(c.Loc)}
		if err := m.fillCheck(c.Context(), now); err != nil {
			return err
		}
	}
	return c.RenderForm("unblock-request", b.Name(), form, map[string]any{"Block": b, "Groups": groups, "Now": now, "What": b.choices()})
}

// allowSite changes the rules so that a group can open host, and says how.
// Exceptions are only added if taking the group out of rules isn't enough,
// because accepted sites are not inspected.
func allowSite(ctx context.Context, tx *sql.Tx, host string, group int, byWord bool) (did []string, err error) {
	if _, err := tx.ExecContext(ctx, `LOCK TABLE filter.rule_groups IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return nil, err
	}
	rules, err := rulesCovering(ctx, tx, host, group)
	if err != nil {
		return nil, err
	}
	blockedAbove, accepted := false, false
	for _, r := range rules {
		exact := storedDomain(r.Pattern) == host
		switch {
		case r.Action == "block" && exact:
			if _, err := tx.ExecContext(ctx, `DELETE FROM filter.rule_groups WHERE rule_id = $1 AND group_id = $2`, r.ID, group); err != nil {
				return nil, err
			}
			did = append(did, "took the group out of the block rule for "+r.Pattern)
		case r.Action == "block":
			blockedAbove = true
		case exact && r.always():
			accepted = true
		}
	}
	if (byWord || blockedAbove) && !accepted {
		if _, err := insertRule(ctx, tx, ruleRow{Type: "domain", Pattern: host, Action: "accept", GroupIDs: []string{strconv.Itoa(group)}}); err != nil {
			return nil, err
		}
		did = append(did, "added an accept rule for "+host)
	}
	return did, nil
}

func (r ruleRow) always() bool {
	for _, p := range r.Periods {
		if p.Days&everyDay == everyDay && p.Start == dayStart && strings.HasPrefix(p.End, "23:59") {
			return true
		}
	}
	return false
}

func (m *Module) approveRequest(c *dash.Ctx) error {
	b, err := m.requestFromPath(c)
	if err != nil {
		return err
	}
	form, err := c.Form()
	if err != nil {
		return err
	}
	var host string
	if b.OnYouTube() {
		if !validOption(b.choices(), form.Get("what")) {
			form.Fail("what", "Choose what to unblock")
		}
	} else if host, err = normalizeDomain(form.Get("site")); err != nil {
		form.Fail("site", err.Error())
	} else if !covers(host, b.Host) {
		form.Fail("site", "This must be "+b.Host+" or a website it is part of")
	}
	groups, err := m.groupOptions(c.Context())
	if err != nil {
		return err
	}
	name := ""
	for _, o := range groups {
		if o.Value == form.Get("group") {
			name = o.Label
		}
	}
	if name == "" {
		form.Fail("group", "Choose a group")
	}
	if !form.Valid() {
		return m.showRequest(c, b, form)
	}
	group, _ := strconv.Atoi(form.Get("group"))

	if b.OnYouTube() {
		return m.approveYouTube(c, b, form.Get("what") == "channel", group, name)
	}

	var did []string
	details := map[string]any{"request": b.ID, "person": b.Person, "group": name}
	err = c.Change("approved unblock request", host, details, func(tx *sql.Tx) error {
		if err := decideRequest(c, tx, b, "approved"); err != nil {
			return err
		}
		if did, err = allowSite(c.Context(), tx, host, group, b.ByWord()); err != nil {
			return err
		}
		details["changes"] = did
		// The same answer goes for others in the group who asked for this site
		// because it was blocked, but not because of words on it.
		_, err := tx.ExecContext(c.Context(), `
UPDATE filter.unblock_requests SET status = 'approved', decided_by = $1, decided_at = now()
WHERE status = 'pending' AND group_id = $2 AND (host = $3 OR host = 'www.' || $3) AND (COALESCE(reason, '') NOT LIKE 'keyword%' OR $4)
  AND COALESCE(reason, '') NOT LIKE 'YouTube %'`,
			c.Admin.Email, group, host, b.ByWord())
		return err
	})
	if err != nil {
		return err
	}
	if len(did) == 0 {
		return c.Done("/unblock", "Approved. No rule had to change: "+host+" is no longer blocked for "+name+".")
	}
	return c.Done("/unblock", "Approved for "+name+": "+strings.Join(did, ", and ")+"."+applies)
}

// choices lists what can be unblocked on YouTube.
func (b blockedPage) choices() []dash.Option {
	video := dash.Option{Value: "video", Label: "Only this video"}
	channel := dash.Option{Value: "channel", Label: "Everything from " + cmp.Or(b.Channel, "this channel")}
	switch {
	case b.IsChannel():
		channel.Value = "video" // what was asked for; there is nothing to choose
		return []dash.Option{channel}
	case b.ChannelID == "" || b.ByShorts(): // a rule for a channel doesn't let Shorts through
		return []dash.Option{video}
	}
	return []dash.Option{video, channel}
}

func (m *Module) approveYouTube(c *dash.Ctx, b blockedPage, wholeChannel bool, group int, groupName string) error {
	what, channel := cmp.Or(b.Title, b.YouTubeID), ""
	if b.IsChannel() {
		wholeChannel, b.ChannelID, b.Channel = true, b.YouTubeID, b.Title
	}
	if wholeChannel {
		what, channel = cmp.Or(b.Channel, b.ChannelID), b.ChannelID
	}
	var did []string
	details := map[string]any{"request": b.ID, "person": b.Person, "group": groupName, "youtube_id": b.YouTubeID}
	err := c.Change("approved unblock request", what, details, func(tx *sql.Tx) (err error) {
		if err := decideRequest(c, tx, b, "approved"); err != nil {
			return err
		}
		if did, err = allowYouTube(c.Context(), tx, b, wholeChannel, group); err != nil {
			return err
		}
		details["changes"] = did
		// The same answer goes for others in the group who asked for this.
		_, err = tx.ExecContext(c.Context(), `
UPDATE filter.unblock_requests u SET status = 'approved', decided_by = $1, decided_at = now()
WHERE u.status = 'pending' AND u.group_id = $2
  AND (u.youtube_id = $3 OR u.youtube_id = $4 OR EXISTS (SELECT 1 FROM filter.youtube_items y WHERE y.id = u.youtube_id AND y.channel_id = $4)
       AND u.reason NOT LIKE 'YouTube Shorts%' AND u.reason NOT LIKE 'YouTube video rule%')
  AND (u.reason LIKE 'YouTube %' OR u.reason LIKE 'keyword%')`, c.Admin.Email, group, b.YouTubeID, channel)
		return err
	})
	if err != nil {
		return err
	}
	if len(did) == 0 {
		return c.Done("/unblock", "Approved. No rule had to change: "+what+" is no longer blocked for "+groupName+".")
	}
	return c.Done("/unblock", "Approved for "+groupName+": "+strings.Join(did, ", and ")+"."+applies)
}

// covers reports whether a rule for domain applies to host.
func covers(domain, host string) bool {
	for _, d := range domainsCovering(host) {
		if d == domain {
			return true
		}
	}
	return false
}

func (m *Module) refuseRequest(c *dash.Ctx) error {
	b, err := m.requestFromPath(c)
	if err != nil {
		return err
	}
	err = c.Change("refused unblock request", b.Name(), map[string]any{"request": b.ID, "person": b.Person}, func(tx *sql.Tx) error {
		return decideRequest(c, tx, b, "refused")
	})
	if err != nil {
		return err
	}
	return c.Done("/unblock", "Refused. "+b.Name()+" stays blocked.")
}

// decideRequest records an answer. A page that nobody asked about, or that was
// refused before, can still be approved.
func decideRequest(c *dash.Ctx, tx *sql.Tx, b blockedPage, status string) error {
	return affected(tx.ExecContext(c.Context(), `
INSERT INTO filter.unblock_requests AS u (request_id, blocked_at, client_ip, user_name, group_id, host, url, reason, status, decided_by, decided_at, youtube_id)
SELECT $1::text, $2::timestamptz, NULLIF($3, '')::inet, NULLIF($4, ''), $5::int, $6::text, NULLIF($7, ''), NULLIF($8, ''), $9::text, $10::text, now(), NULLIF($12, '')
WHERE $9 = 'approved' OR $11 = 'pending'
ON CONFLICT (request_id) DO UPDATE SET status = EXCLUDED.status, decided_by = EXCLUDED.decided_by, decided_at = EXCLUDED.decided_at
WHERE u.status = 'pending' OR u.status = 'refused' AND EXCLUDED.status = 'approved'`,
		b.ID, b.BlockedAt, b.IP, b.Person, b.GroupID, b.Host, b.URL, b.Reason, status, c.Admin.Email, b.Status, b.YouTubeID))
}

// rulesCovering returns a group's website rules that match host.
func rulesCovering(ctx context.Context, db querier, host string, group int) ([]ruleRow, error) {
	return queryRules(ctx, db, `
WHERE r.type = 'domain' AND EXISTS (SELECT 1 FROM filter.rule_groups rg WHERE rg.rule_id = r.id AND rg.group_id = $1)
  AND btrim(regexp_replace(lower(btrim(r.pattern)), '^\*\.', ''), '.') = ANY($2) ORDER BY r.id`, group, pq.Array(domainsCovering(host)))
}
