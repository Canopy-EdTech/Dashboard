package filter

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Canopy-EdTech/Dashboard/internal/auth"
	"github.com/Canopy-EdTech/Dashboard/internal/dashtest"
	"github.com/Canopy-EdTech/Dashboard/internal/pgtest"
)

const (
	video   = "jNQXAC9IVRw"
	channel = "UC4QobU6STFB0P71PMvOGN5A"
)

func TestParseYouTube(t *testing.T) {
	for in, want := range map[string][2]string{
		"https://www.youtube.com/watch?v=" + video + "&t=4": {video, ""}, "youtu.be/" + video + "?si=x": {video, ""}, "m.youtube.com/shorts/" + video: {video, ""},
		"https://www.youtube.com/embed/" + video: {video, ""}, "@jawed": {"", "@jawed"}, "https://youtube.com/@jawed/videos": {"", "@jawed"},
		channel: {"", "channel/" + channel}, "https://www.youtube.com/channel/" + channel + "/about": {"", "channel/" + channel}, "youtube.com/c/Name": {"", "c/Name"},
		"": {}, "jawed": {}, "@": {}, "@a/../b": {}, "https://example.com/watch?v=" + video: {}, "https://www.youtube.com/": {}, "https://www.youtube.com/watch?v=x": {}, "youtube.com/channel/x": {},
	} {
		v, c, err := parseYouTube(in)
		if v != want[0] || (err == nil && c != want[1]) || (err != nil) != (want == [2]string{}) {
			t.Errorf("%q: %q %q %v", in, v, c, err)
		}
	}
}

// fakeYouTube answers as YouTube's site does, or not at all.
func fakeYouTube(t *testing.T) youTubeFinder {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/@jawed", "/channel/" + channel:
			io.WriteString(w, `<link rel="canonical" href="https://www.youtube.com/channel/`+channel+`"><meta property="og:title" content="Jawed &amp; co">`)
		case "/oembed":
			if r.URL.Query().Get("url") != "https://www.youtube.com/watch?v="+video {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			io.WriteString(w, `{"title":"Me at the zoo","author_name":"jawed"}`)
		case "/@limited":
			http.Error(w, "", http.StatusTooManyRequests)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return youTubeFinder{site: s.URL, client: s.Client()}
}

func TestFindOffline(t *testing.T) {
	f := youTubeFinder{site: "http://127.0.0.1:1", client: http.DefaultClient}
	if got, err := f.find(context.Background(), channel); err != nil || got.ID != channel || got.name() != channel {
		t.Errorf("%+v %v", got, err)
	}
	if got, err := f.find(context.Background(), "youtu.be/"+video); err != nil || got.ID != video {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := f.find(context.Background(), "@jawed"); err == nil {
		t.Error("found a channel by name while offline")
	}
}

func TestYouTubePage(t *testing.T) {
	db := pgtest.NewDB(t, schema)
	m := New(db)
	m.finder = fakeYouTube(t)
	s := dashtest.New(t, db, m)
	if _, err := db.Exec(`INSERT INTO filter.groups (id, name) VALUES (20, 'Staff')`); err != nil {
		t.Fatal(err)
	}
	page, add, categories := "/filter/youtube", "/filter/youtube/add", "/filter/youtube/categories"

	s.Want(t, page, nil, 200, "This group has no rules", `value="all" checked`)
	s.Want(t, page+"?group=99", nil, 404)
	s.Want(t, page, form("group", "20", "videos", "x", "shorts", "x", "mode", "x"), 422, "Choose which videos", "Choose what happens to Shorts", "Choose how YouTube")
	s.Want(t, page, form("group", "20", "videos", "allowed", "shorts", "hide", "mode", "strict", "hide_comments", "yes"), 303)
	if got := one(t, db, `SELECT string_agg(concat_ws(' ', id, youtube_mode, youtube_only_allowed, youtube_shorts, youtube_hide_comments), ', ' ORDER BY id) FROM filter.groups`); got != "1 off f allow f, 20 strict t hide t" {
		t.Errorf("settings %q", got)
	}
	s.Want(t, page+"?group=20", nil, 200, `value="allowed" checked`, `value="hide" checked`, `value="strict" checked`)

	s.Want(t, add, form("group", "20", "address", "nonsense"), 422, "Paste the address", "Choose block or allow", `value="nonsense"`)
	s.Want(t, add, form("group", "20", "address", "@nobody", "action", "accept"), 422, "There is no YouTube channel")
	s.Want(t, add, form("group", "20", "address", "youtu.be/aaaaaaaaaaa", "action", "accept"), 422, "There is no YouTube video")
	s.Want(t, add, form("group", "20", "address", "@limited", "action", "accept"), 422, "look this up on YouTube")
	s.Want(t, add, form("group", "20", "address", "@jawed", "action", "accept"), 303)
	s.Want(t, add, form("group", "20", "address", channel, "action", "block"), 422, "already has a rule")
	s.Want(t, add, form("group", "1", "address", "https://youtu.be/"+video, "action", "block"), 303)
	s.Want(t, categories, form("group", "20", "categories", "Nonsense"), 422, "at least one category", "Choose block or allow")
	s.Want(t, categories, form("group", "20", "categories", "Gaming", "categories", "Pets & Animals", "category_action", "block"), 303)
	s.Want(t, categories, form("group", "20", "categories", "Gaming", "categories", "Music", "category_action", "block"), 422, "already has a rule for Gaming.")
	if got := one(t, db, `SELECT string_agg(concat_ws(' ', r.type, pattern, label, action, group_id, days_mask), '; ' ORDER BY r.id) FROM filter.rules r JOIN filter.rule_groups g ON g.rule_id = r.id JOIN filter.rule_schedules s ON s.rule_id = r.id`); got !=
		"youtube_channel "+channel+" Jawed & co accept 20 127; youtube_video "+video+" Me at the zoo, by jawed block 1 127; youtube_category Gaming block 20 127; youtube_category Pets & Animals block 20 127" {
		t.Errorf("rules %q", got)
	}
	s.Want(t, page+"?group=20", nil, 200, "Jawed &amp; co", "YouTube channel", "Gaming")

	// Among the other rules.
	s.Want(t, "/filter/rules?search=jawed+%26", nil, 200, "Jawed &amp; co", "Allow")
	s.Want(t, "/filter/groups/20", nil, 200, "Jawed &amp; co", "YouTube category")
	s.Want(t, "/filter/rules/1", nil, 200, "https://www.youtube.com/channel/"+channel)
	s.Want(t, "/filter/rules/1", form("action", "accept_sign_in", "groups", "20"), 422, "Choose block or allow")
	s.Want(t, "/filter/rules/1", form("type", "domain", "pattern", "x.example", "action", "block", "groups", "1"), 303)
	if got := one(t, db, `SELECT concat_ws(' ', type, pattern, label, action) FROM filter.rules WHERE id = 1`); got != "youtube_channel "+channel+" Jawed & co block" {
		t.Errorf("changed to %q", got)
	}
	s.Want(t, "/filter/check?site=youtube.com&group=20&when=2026-01-05T10:00", nil, 200, "what can be watched on YouTube")

	s.Want(t, "/filter/rules/new", form("type", "domain", "pattern", "youtube.com", "action", "accept", "groups", "20", "when", "always"), 303)
	s.Want(t, page+"?group=20", nil, 200, "never inspected")

	s.Admin = auth.NewAdmin("a@school.example", false, "filter.groups")
	s.Want(t, page, nil, 403)
	s.Want(t, add, form("group", "1"), 403)
}

func TestYouTubeRequests(t *testing.T) {
	s, db := newSite(t)
	const other = "UCaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := db.Exec(`
INSERT INTO filter.groups (id, name) VALUES (20, 'Staff'), (30, 'Pupils');
INSERT INTO filter.youtube_items (id, title, channel_id, channel_name, category) VALUES
  ('v1111111111', 'Volcanoes <1>', '` + channel + `', 'Science', 'Education'), ('v2222222222', 'Rocks', '` + channel + `', 'Science', 'Education'),
  ('v3333333333', 'A game', '` + other + `', 'Games', 'Gaming'), ('v4444444444', 'A Short', '` + other + `', 'Games', 'Gaming'), ('` + channel + `', 'Science', '` + channel + `', 'Science', NULL);
INSERT INTO filter.rules (id, type, pattern, action, label) VALUES (101, 'youtube_channel', '` + channel + `', 'block', 'Science'), (102, 'youtube_category', 'Gaming', 'block', NULL), (103, 'youtube_video', 'v2222222222', 'block', 'Rocks');
INSERT INTO filter.rule_groups VALUES (101, 30), (101, 20), (102, 30), (103, 30);
INSERT INTO filter.rule_schedules SELECT id, '00:00', '23:59:59.999999', 127 FROM filter.rules;
INSERT INTO filter.unblock_requests (request_id, blocked_at, user_name, group_id, host, youtube_id, reason) VALUES
  ('AAAA-AAAA-AAAA', now(), 'ann', 30, 'www.youtube.com', 'v1111111111', 'YouTube channel rule matched: Science'),
  ('BBBB-BBBB-BBBB', now(), 'bob', 30, 'www.youtube.com', 'v1111111111', 'YouTube channel rule matched: Science'),
  ('CCCC-CCCC-CCCC', now(), 'ann', 30, 'www.youtube.com', 'v2222222222', 'YouTube video rule matched: v2222222222'),
  ('DDDD-DDDD-DDDD', now(), 'ann', 30, 'www.youtube.com', 'v3333333333', 'keyword rule matched: "x"'),
  ('EEEE-EEEE-EEEE', now(), 'ann', 30, 'www.youtube.com', 'v4444444444', 'YouTube Shorts are blocked'),
  ('GGGG-GGGG-GGGG', now(), 'ann', 30, 'www.youtube.com', 'v5555555555', 'YouTube video could not be checked'),
  ('HHHH-HHHH-HHHH', now(), 'cat', 30, 'www.youtube.com', '` + channel + `', 'YouTube channel rule matched: Science'),
  ('IIII-IIII-IIII', now(), 'ann', 30, 'www.youtube.com', NULL, 'domain rule matched: youtube.com')`); err != nil {
		t.Fatal(err)
	}
	rules := func() string {
		return one(t, db, `SELECT string_agg(concat_ws(' ', substr(type, 9), pattern, action), ', ' ORDER BY r.id < 100, r.id) FROM filter.rules r JOIN filter.rule_groups g ON g.rule_id = r.id WHERE group_id = 30 AND type LIKE 'youtube%'`)
	}
	status := func() string {
		return one(t, db, `SELECT string_agg(substr(request_id, 1, 1), '' ORDER BY request_id) FROM filter.unblock_requests WHERE status = 'approved'`)
	}
	approve := func(id string, values ...string) {
		t.Helper()
		s.Want(t, "/filter/unblock/"+id+"/approve", form(append([]string{"group", "30"}, values...)...), 303)
	}
	s.Want(t, "/filter/unblock", nil, 200, "Volcanoes &lt;1&gt;", "YouTube video by Science, Education", "YouTube channel")
	s.Want(t, "/filter/unblock/AAAA-AAAA-AAAA", nil, 200, "Volcanoes &lt;1&gt;", "Education", "Only this video", "Everything from Science", "watch?v=v1111111111")
	s.Want(t, "/filter/unblock/AAAA-AAAA-AAAA/approve", form("group", "30", "what", "all"), 422, "Choose what to unblock")

	// One video of a blocked channel: an exception. Others who asked for it are
	// answered too, but not those who asked for the channel.
	approve("AAAA-AAAA-AAAA", "what", "video")
	want := "channel " + channel + " block, category Gaming block, video v2222222222 block, video v1111111111 accept"
	if rules() != want || status() != "AB" {
		t.Errorf("rules %q, approved %q", rules(), status())
	}
	// Everything from the channel, asked for a video with a rule of its own.
	approve("CCCC-CCCC-CCCC", "what", "channel")
	want = "category Gaming block, video v1111111111 accept"
	if rules() != want || status() != "ABCH" {
		t.Errorf("rules %q, approved %q", rules(), status())
	}
	if got := one(t, db, `SELECT string_agg(group_id::text, ',') FROM filter.rule_groups WHERE rule_id = 101`); got != "20" {
		t.Errorf("the channel is blocked for %q", got)
	}
	// Blocked for a word: only this video, never the whole site.
	s.Want(t, "/filter/unblock/DDDD-DDDD-DDDD", nil, 200, "ignores blocked words")
	approve("DDDD-DDDD-DDDD", "what", "video")
	want += ", video v3333333333 accept"
	if rules() != want {
		t.Errorf("rules %q", rules())
	}
	s.Want(t, "/filter/unblock/EEEE-EEEE-EEEE/approve", form("group", "30", "what", "channel"), 422, "Choose what to unblock")
	approve("EEEE-EEEE-EEEE", "what", "video")
	// Nothing but its ID is known.
	s.Want(t, "/filter/unblock/GGGG-GGGG-GGGG", nil, 200, "Open on YouTube")
	approve("GGGG-GGGG-GGGG", "what", "video")
	want += ", video v4444444444 accept, video v5555555555 accept"
	if rules() != want || one(t, db, `SELECT count(*) FROM filter.rules WHERE type = 'domain'`) != "0" {
		t.Errorf("rules %q", rules())
	}
	// All of YouTube is still an ordinary website.
	s.Want(t, "/filter/unblock/IIII-IIII-IIII", nil, 200, `name="site"`)
}
