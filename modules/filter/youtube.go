package filter

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/dash"
	"github.com/lib/pq"
)

// Rules for YouTube are stored with the others, as these types. Their pattern
// is an ID, or the English name of a category.
const (
	typeVideo    = "youtube_video"
	typeChannel  = "youtube_channel"
	typeCategory = "youtube_category"
)

var (
	youTubeModes = []dash.Option{
		{Value: "off", Label: "Off"},
		{Value: "moderate", Label: "Moderate", Hint: "Hides videos YouTube considers unsuitable"},
		{Value: "strict", Label: "Strict", Hint: "Hides much more, including many harmless videos"},
	}
	youTubeVideos = []dash.Option{
		{Value: "all", Label: "All videos, except those you block"},
		{Value: "allowed", Label: "Only videos you allow", Hint: "By channel, category or video"},
	}
	youTubeShorts = []dash.Option{
		{Value: "allow", Label: "Allow"},
		{Value: "hide", Label: "Hide", Hint: "No Shorts feed. A link to a Short opens it as an ordinary video"},
		{Value: "block", Label: "Block", Hint: "Shorts can't be watched at all, unless you allow the video itself"},
	}
	youTubeActions = []dash.Option{{Value: "block", Label: "Block"}, {Value: "accept", Label: "Allow"}}

	// The categories that uploaders can choose from.
	youTubeCategories = []string{"Autos & Vehicles", "Comedy", "Education", "Entertainment", "Film & Animation", "Gaming", "Howto & Style", "Music",
		"News & Politics", "Nonprofits & Activism", "People & Blogs", "Pets & Animals", "Science & Technology", "Sports", "Travel & Events"}
)

func categoryOptions() []dash.Option {
	var options []dash.Option
	for _, name := range youTubeCategories {
		options = append(options, dash.Option{Value: name, Label: name})
	}
	return options
}

// YouTube reports whether the rule is about something on YouTube.
func (r ruleRow) YouTube() bool { return strings.HasPrefix(r.Type, "youtube_") }

// Name is what people call the thing the rule is about.
func (r ruleRow) Name() string {
	if r.Label != "" {
		return r.Label
	}
	return r.Pattern
}

// Kind describes everything but websites.
func (r ruleRow) Kind() string {
	switch r.Type {
	case "keyword":
		return "phrase"
	case typeVideo:
		return "YouTube video"
	case typeChannel:
		return "YouTube channel"
	case typeCategory:
		return "YouTube category"
	}
	return ""
}

// Address is where to see the video or channel.
func (r ruleRow) Address() string {
	switch r.Type {
	case typeVideo:
		return "https://www.youtube.com/watch?v=" + r.Pattern
	case typeChannel:
		return "https://www.youtube.com/channel/" + r.Pattern
	}
	return ""
}

type youTubePage struct {
	Group                                         int
	Groups, Modes, Videos, Shorts, Actions, Names []dash.Option
	Rules                                         []ruleRow
	Site                                          *ruleRow // a rule for the whole of YouTube
}

func (m *Module) youTube(c *dash.Ctx) error {
	group, err := strconv.Atoi(c.R.URL.Query().Get("group"))
	if err != nil {
		group = defaultGroup
	}
	return m.showYouTube(c, group, nil)
}

// showYouTube shows the page for a group. submitted is a form with problems,
// or nil.
func (m *Module) showYouTube(c *dash.Ctx, group int, submitted *dash.Form) error {
	page := youTubePage{Group: group, Modes: youTubeModes, Videos: youTubeVideos, Shorts: youTubeShorts, Actions: youTubeActions, Names: categoryOptions()}
	form, err := m.youTubeSettings(c.Context(), group)
	if errors.Is(err, sql.ErrNoRows) {
		return dash.ErrNotFound
	} else if err != nil {
		return err
	}
	form.Values.Set("group", strconv.Itoa(group))
	form.Values.Set("action", "block")
	form.Values.Set("category_action", "block")
	if submitted != nil {
		for name, values := range submitted.Values {
			form.Values[name] = values
		}
		form.Errors = submitted.Errors
	}
	if page.Groups, err = m.groupOptions(c.Context()); err != nil {
		return err
	}
	if page.Rules, err = m.queryRules(c.Context(), `
WHERE r.type LIKE 'youtube%' AND EXISTS (SELECT 1 FROM filter.rule_groups rg WHERE rg.rule_id = r.id AND rg.group_id = $1)
ORDER BY r.type, lower(COALESCE(r.label, r.pattern)), r.id`, group); err != nil {
		return err
	}
	site, err := rulesCovering(c.Context(), m.db, "www.youtube.com", group)
	if err != nil {
		return err
	}
	page.Site, _ = decide(site, "www.youtube.com", time.Now().In(c.Loc))
	return c.RenderForm("youtube", "YouTube", form, page)
}

func (m *Module) youTubeSettings(ctx context.Context, group int) (*dash.Form, error) {
	var mode, shorts string
	var only, hide bool
	if err := m.db.QueryRowContext(ctx, `SELECT youtube_mode, youtube_only_allowed, youtube_shorts, youtube_hide_comments FROM filter.groups WHERE id = $1`, group).
		Scan(&mode, &only, &shorts, &hide); err != nil {
		return nil, err
	}
	form := dash.NewForm("mode", mode, "shorts", shorts, "videos", "all")
	if only {
		form.Values.Set("videos", "allowed")
	}
	if hide {
		form.Values.Set("hide_comments", "yes")
	}
	return form, nil
}

// youTubeForm reads a form and the group it is for.
func (m *Module) youTubeForm(c *dash.Ctx) (form *dash.Form, group int, name string, err error) {
	if form, err = c.Form(); err != nil {
		return
	}
	group, err = strconv.Atoi(form.Get("group"))
	if err != nil {
		return nil, 0, "", dash.ErrNotFound
	}
	err = m.db.QueryRowContext(c.Context(), `SELECT name FROM filter.groups WHERE id = $1`, group).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		err = dash.ErrNotFound
	}
	return
}

func youTubePath(group int) string { return "/youtube?group=" + strconv.Itoa(group) }

func (m *Module) saveYouTube(c *dash.Ctx) error {
	form, group, name, err := m.youTubeForm(c)
	if err != nil {
		return err
	}
	if !validOption(youTubeVideos, form.Get("videos")) {
		form.Fail("videos", "Choose which videos can be watched")
	}
	if !validOption(youTubeShorts, form.Get("shorts")) {
		form.Fail("shorts", "Choose what happens to Shorts")
	}
	if !validOption(youTubeModes, form.Get("mode")) {
		form.Fail("mode", "Choose how YouTube is restricted")
	}
	if !form.Valid() {
		return m.showYouTube(c, group, form)
	}
	before, err := m.youTubeSettings(c.Context(), group)
	if err != nil {
		return err
	}
	settings := func(f *dash.Form) map[string]any {
		return map[string]any{"restricted_mode": f.Get("mode"), "videos": f.Get("videos"), "shorts": f.Get("shorts"), "hide_comments": f.Get("hide_comments") == "yes"}
	}
	details := map[string]any{"before": settings(before), "after": settings(form)}
	err = c.Change("changed YouTube settings", name, details, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(c.Context(), `
UPDATE filter.groups SET youtube_mode = $2, youtube_only_allowed = $3, youtube_shorts = $4, youtube_hide_comments = $5 WHERE id = $1`,
			group, form.Get("mode"), form.Get("videos") == "allowed", form.Get("shorts"), form.Get("hide_comments") == "yes"))
	})
	if err != nil {
		return err
	}
	return c.Done(youTubePath(group), "YouTube settings saved for "+name+"."+applies)
}

// hasRule reports whether a group has any rule about something on YouTube.
func (m *Module) hasRule(ctx context.Context, kind, pattern string, group int) (found bool, err error) {
	err = m.db.QueryRowContext(ctx, `
SELECT EXISTS (SELECT 1 FROM filter.rules r JOIN filter.rule_groups rg ON rg.rule_id = r.id WHERE r.type = $1 AND r.pattern = $2 AND rg.group_id = $3)`, kind, pattern, group).Scan(&found)
	return found, err
}

func (m *Module) addYouTube(c *dash.Ctx) error {
	form, group, name, err := m.youTubeForm(c)
	if err != nil {
		return err
	}
	action := form.Get("action")
	if !validOption(youTubeActions, action) {
		form.Fail("action", "Choose block or allow")
	}
	var found youTubeThing
	if form.Get("address") == "" {
		form.Fail("address", "Enter a channel or video")
	} else if found, err = m.finder.find(c.Context(), form.Get("address")); err != nil {
		var problem findError
		if !errors.As(err, &problem) {
			return err
		}
		form.Fail("address", problem.Error())
	} else if has, err := m.hasRule(c.Context(), found.Type, found.ID, group); err != nil {
		return err
	} else if has {
		form.Fail("address", found.name()+" already has a rule for this group. Change it in the list")
	}
	if !form.Valid() {
		return m.showYouTube(c, group, form)
	}
	err = c.Change("added rule", found.name(), map[string]any{"type": found.Type, "id": found.ID, "action": action, "groups": []string{name}}, func(tx *sql.Tx) error {
		_, err := insertRule(c.Context(), tx, ruleRow{Type: found.Type, Pattern: found.ID, Label: found.Label, Action: action, GroupIDs: []string{strconv.Itoa(group)}})
		return err
	})
	if err != nil {
		return err
	}
	return c.Done(youTubePath(group), actionDone(action)+" "+found.name()+" for "+name+"."+applies)
}

func actionDone(action string) string {
	if action == "accept" {
		return "Allowed"
	}
	return "Blocked"
}

func (m *Module) addYouTubeCategories(c *dash.Ctx) error {
	form, group, name, err := m.youTubeForm(c)
	if err != nil {
		return err
	}
	action := form.Get("category_action")
	if !validOption(youTubeActions, action) {
		form.Fail("category_action", "Choose block or allow")
	}
	var chosen, existing []string
	for _, category := range youTubeCategories {
		if !form.Has("categories", category) {
			continue
		}
		chosen = append(chosen, category)
		has, err := m.hasRule(c.Context(), typeCategory, category, group)
		if err != nil {
			return err
		}
		if has {
			existing = append(existing, category)
		}
	}
	if len(chosen) == 0 {
		form.Fail("categories", "Choose at least one category")
	}
	if len(existing) > 0 {
		form.Fail("categories", "This group already has a rule for "+strings.Join(existing, ", ")+". Change it in the list")
	}
	if !form.Valid() {
		return m.showYouTube(c, group, form)
	}
	err = c.Change("added rules", "YouTube categories", map[string]any{"categories": chosen, "action": action, "groups": []string{name}}, func(tx *sql.Tx) error {
		for _, category := range chosen {
			if _, err := insertRule(c.Context(), tx, ruleRow{Type: typeCategory, Pattern: category, Action: action, GroupIDs: []string{strconv.Itoa(group)}}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.Done(youTubePath(group), actionDone(action)+" "+strings.Join(chosen, ", ")+" for "+name+"."+applies)
}

// insertRule adds a rule that applies all the time.
func insertRule(ctx context.Context, tx *sql.Tx, r ruleRow) (id int, err error) {
	if err := tx.QueryRowContext(ctx, `INSERT INTO filter.rules (type, pattern, action, label) VALUES ($1, $2, $3, NULLIF($4, '')) RETURNING id`,
		r.Type, r.Pattern, r.Action, r.Label).Scan(&id); err != nil {
		return 0, err
	}
	if err := setGroups(ctx, tx, id, r.GroupIDs); err != nil {
		return 0, err
	}
	return id, insertPeriod(ctx, tx, id, period{Start: dayStart, End: dayEnd, Days: everyDay})
}

// youTubeThing is a video or channel, as found on YouTube.
type youTubeThing struct{ Type, ID, Label string }

func (t youTubeThing) name() string {
	if t.Label != "" {
		return t.Label
	}
	return t.ID
}

// findError is a problem to show beside the address.
type findError string

func (e findError) Error() string { return string(e) }

// youTubeFinder looks up names on YouTube.
type youTubeFinder struct {
	site   string // https://www.youtube.com, except in tests
	client *http.Client
}

var (
	videoID       = regexp.MustCompile(`^[A-Za-z0-9_-]{11}$`)
	channelID     = regexp.MustCompile(`^UC[A-Za-z0-9_-]{22}$`)
	channelLink   = regexp.MustCompile(`<link rel="canonical" href="https://www\.youtube\.com/channel/(UC[A-Za-z0-9_-]{22})">`)
	channelTitle  = regexp.MustCompile(`<meta property="og:title" content="([^"]*)">`)
	errNotYouTube = findError("Paste the address of a YouTube channel or video, or enter a channel's name starting with @")
)

// parseYouTube works out what an address or name leads to: a video with its
// ID, or the path of a channel.
func parseYouTube(s string) (video, channel string, err error) {
	s = strings.TrimSpace(s)
	switch {
	case channelID.MatchString(s):
		return "", "channel/" + s, nil
	case strings.HasPrefix(s, "@"):
		return "", s, checkHandle(s)
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", errNotYouTube
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	first, second := parts[0], ""
	if len(parts) > 1 {
		second = parts[1]
	}
	switch {
	case host == "youtu.be":
		video = first
	case host != "youtube.com" && host != "m.youtube.com" && host != "music.youtube.com" && host != "youtube-nocookie.com":
		return "", "", errNotYouTube
	case first == "watch":
		video = u.Query().Get("v")
	case slices.Contains([]string{"shorts", "embed", "live", "v"}, first):
		video = second
	case strings.HasPrefix(first, "@"):
		return "", first, checkHandle(first)
	case first == "channel" && channelID.MatchString(second), (first == "c" || first == "user") && second != "":
		return "", first + "/" + second, nil
	}
	if !videoID.MatchString(video) {
		return "", "", errNotYouTube
	}
	return video, "", nil
}

func checkHandle(s string) error {
	if len(s) < 3 || strings.ContainsAny(s, " /?#") {
		return errNotYouTube
	}
	return nil
}

func (f youTubeFinder) find(ctx context.Context, address string) (youTubeThing, error) {
	video, channel, err := parseYouTube(address)
	if err != nil {
		return youTubeThing{}, err
	}
	if video != "" {
		thing := youTubeThing{Type: typeVideo, ID: video}
		query := url.Values{"format": {"json"}, "url": {"https://www.youtube.com/watch?v=" + video}}
		body, status, err := f.get(ctx, "/oembed?"+query.Encode())
		if err == nil && (status == http.StatusNotFound || status == http.StatusBadRequest) {
			return thing, findError("There is no YouTube video at this address")
		}
		// The ID is all a rule needs, so carry on without a name.
		var about struct {
			Title  string `json:"title"`
			Author string `json:"author_name"`
		}
		if err == nil && status == http.StatusOK && json.Unmarshal(body, &about) == nil && about.Title != "" {
			thing.Label = videoLabel(about.Title, about.Author)
		}
		return thing, nil
	}

	id := strings.TrimPrefix(channel, "channel/")
	u := url.URL{Path: "/" + channel}
	body, status, err := f.get(ctx, u.EscapedPath())
	if err == nil && status == http.StatusNotFound {
		return youTubeThing{}, findError("There is no YouTube channel with this name or address")
	}
	if err == nil && status == http.StatusOK {
		if match := channelLink.FindSubmatch(body); match != nil {
			thing := youTubeThing{Type: typeChannel, ID: string(match[1])}
			if title := channelTitle.FindSubmatch(body); title != nil {
				thing.Label = html.UnescapeString(string(title[1]))
			}
			return thing, nil
		}
	}
	if channelID.MatchString(id) {
		return youTubeThing{Type: typeChannel, ID: id}, nil
	}
	return youTubeThing{}, findError("The dashboard couldn't look this up on YouTube. Try again later, or enter the channel's ID, which starts with UC. It is on the channel's page under more, Share channel, Copy channel ID")
}

func videoLabel(title, author string) string {
	if author == "" {
		return title
	}
	return title + ", by " + author
}

func (f youTubeFinder) get(ctx context.Context, path string) (body []byte, status int, err error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.site+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Cookie", "SOCS=CAI") // skips the page about cookies
	req.Header.Set("Accept-Language", "en")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return body, resp.StatusCode, err
}

// allowYouTube changes the rules so that a group can open a blocked video, or
// everything from its channel, and says how.
func allowYouTube(ctx context.Context, tx *sql.Tx, b blockedPage, wholeChannel bool, group int) (did []string, err error) {
	if _, err := tx.ExecContext(ctx, `LOCK TABLE filter.rule_groups IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return nil, err
	}
	var onlyAllowed bool
	if err := tx.QueryRowContext(ctx, `SELECT youtube_only_allowed FROM filter.groups WHERE id = $1`, group).Scan(&onlyAllowed); err != nil {
		return nil, err
	}
	rules, err := queryRules(ctx, tx, `
WHERE r.type LIKE 'youtube%' AND EXISTS (SELECT 1 FROM filter.rule_groups rg WHERE rg.rule_id = r.id AND rg.group_id = $1) AND r.pattern = ANY($2) ORDER BY r.id`,
		group, pq.Array([]string{b.YouTubeID, b.ChannelID, b.Category}))
	if err != nil {
		return nil, err
	}
	allow := ruleRow{Type: typeVideo, Pattern: b.YouTubeID, Label: videoLabel(b.Title, b.Channel), Action: "accept", GroupIDs: []string{strconv.Itoa(group)}}
	if b.Title == "" {
		allow.Label = ""
	}
	if wholeChannel {
		allow.Type, allow.Pattern, allow.Label = typeChannel, b.ChannelID, b.Channel
	}
	needed := b.ByWord() || onlyAllowed || b.ByShorts() || b.Category == "" && !wholeChannel
	allowed := false
	for _, r := range rules {
		switch {
		case r.Action == "accept":
			allowed = allowed || r.Type == allow.Type && r.always()
		// A rule for the video itself would still stop it if the channel is
		// allowed.
		case r.Type == typeVideo, r.Type == allow.Type:
			if _, err := tx.ExecContext(ctx, `DELETE FROM filter.rule_groups WHERE rule_id = $1 AND group_id = $2`, r.ID, group); err != nil {
				return nil, err
			}
			did = append(did, fmt.Sprintf("took the group out of the block rule for %s", r.Name()))
		default:
			needed = true // blocked by something wider
		}
	}
	if needed && !allowed {
		if _, err := insertRule(ctx, tx, allow); err != nil {
			return nil, err
		}
		did = append(did, "added a rule that allows "+allow.Name())
	}
	return did, nil
}
