package signin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/pgtest"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

// idp is an identity provider that signs everybody in as claims.
type idp struct {
	url string

	mu        sync.Mutex
	claims    map[string]any
	userInfo  map[string]any // served only if set
	scopes    []string       // advertised only if set
	scope     string         // last requested
	nonce     string
	challenge string
}

func newIDP(t *testing.T, claims map[string]any) *idp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &idp{claims: claims}
	keys := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "k", Algorithm: "RS256"}}}
	mux := http.NewServeMux()
	mux.Handle("/", keys)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{"issuer": p.url, "authorization_endpoint": p.url + "/auth", "token_endpoint": p.url + "/token",
			"jwks_uri": p.url + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}}
		if p.scopes != nil {
			doc["scopes_supported"] = p.scopes
		}
		if p.userInfo != nil {
			doc["userinfo_endpoint"] = p.url + "/userinfo"
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer a" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(p.userInfo)
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		p.mu.Lock()
		p.nonce, p.challenge, p.scope = q.Get("nonce"), q.Get("code_challenge"), q.Get("scope")
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=c&state="+q.Get("state"), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge {
			http.Error(w, "bad verifier", http.StatusBadRequest)
			return
		}
		all := map[string]any{"iss": p.url, "aud": "client", "sub": "1", "nonce": p.nonce, "exp": time.Now().Add(time.Hour).Unix()}
		for k, v := range p.claims {
			all[k] = v
		}
		raw, _ := json.Marshal(all)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "a", "token_type": "Bearer",
			"id_token": oidctest.SignIDToken(key, "k", "RS256", string(raw))})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p.url = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	keys.SetIssuer(p.url)
	return p
}

func newService(t *testing.T, p *idp) (*httptest.Server, *sql.DB) {
	t.Helper()
	db := pgtest.NewDB(t)
	if err := Register(context.Background(), db, "shop", "https://shop.example/done?kept=1"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(nil)
	cfg := Config{PublicURL: "http://" + srv.Listener.Addr().String(), Issuer: p.url, ClientID: "client", ClientSecret: "s",
		UsernameClaim: "email", GroupsClaim: "groups", AllowedDomains: []string{"school.example"}}
	s, err := New(context.Background(), cfg, db, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = s.Handler()
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, db
}

// newBrowser follows redirects, but not back to the product.
func newBrowser(t *testing.T) *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host == "shop.example" {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

// visit opens a page and returns the status and where it leads.
func visit(t *testing.T, target string) (int, *url.URL) {
	t.Helper()
	resp, err := newBrowser(t).Get(target)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	to, _ := url.Parse(resp.Header.Get("Location"))
	return resp.StatusCode, to
}

func TestSignIn(t *testing.T) {
	ctx := context.Background()
	srv, db := newService(t, newIDP(t, map[string]any{"email": "Ann@School.example", "email_verified": true}))
	if login, err := LoginURL(ctx, db); err != nil || login != srv.URL+"/login" {
		t.Fatalf("published %q, %v", login, err)
	}
	_, to := visit(t, srv.URL+"/login?service=shop&state=abc&return="+url.QueryEscape("https://site.example/a?b=c"))
	q := to.Query()
	if to.Host != "shop.example" || to.Path != "/done" || q.Get("kept") != "1" || q.Get("state") != "abc" || q.Get("return") != "https://site.example/a?b=c" {
		t.Fatalf("sent to %q", to)
	}
	if _, err := Redeem(ctx, db, "other", q.Get("code")); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("another service used the code: %v", err)
	}
	if name, err := Redeem(ctx, db, "shop", q.Get("code")); err != nil || name != "ann@school.example" {
		t.Errorf("%q, %v", name, err)
	}
	if _, err := Redeem(ctx, db, "shop", q.Get("code")); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("the code worked twice: %v", err)
	}
}

func TestPagesHaveTheirStyles(t *testing.T) {
	srv, _ := newService(t, newIDP(t, nil))
	for path, want := range map[string]int{"/login": 400, "/callback": 400, "/nothing": 404, "/static/canopy.css": 200, "/static/logo.png": 200, "/static/govuk-frontend.min.css": 200} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want || want != 200 && !strings.Contains(string(body), "/static/canopy.css") {
			t.Errorf("%s: %d %.200s", path, resp.StatusCode, body)
		}
	}
}

func TestLoginNeedsAKnownService(t *testing.T) {
	srv, _ := newService(t, newIDP(t, nil))
	for _, query := range []string{"", "?service=unknown", "?service=shop&state=" + strings.Repeat("x", maxParameter+1)} {
		if status, _ := visit(t, srv.URL+"/login"+query); status != http.StatusBadRequest {
			t.Errorf("%.40s: status %d", query, status)
		}
	}
}

func TestSignInRejected(t *testing.T) {
	for name, claims := range map[string]map[string]any{
		"other domain":       {"email": "ann@gmail.example"},
		"lookalike domain":   {"email": "ann@evil-school.example"},
		"subdomain":          {"email": "ann@x.school.example"},
		"unverified":         {"email": "ann@school.example", "email_verified": false},
		"unverified string":  {"email": "ann@school.example", "email_verified": "false"},
		"no email":           {},
		"other audience":     {"email": "ann@school.example", "aud": "someone-else"},
		"expired":            {"email": "ann@school.example", "exp": 1},
		"nonce from another": {"email": "ann@school.example", "nonce": "other"},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := newService(t, newIDP(t, claims))
			if status, to := visit(t, srv.URL+"/login?service=shop"); status != http.StatusForbidden || to.String() != "" {
				t.Fatalf("%d to %q", status, to)
			}
		})
	}
}

func TestDetailsFromUserInfo(t *testing.T) {
	for name, tt := range map[string]struct {
		info map[string]any
		want string
	}{
		"email":        {map[string]any{"sub": "1", "email": "ann@school.example", "email_verified": true}, "ann@school.example"},
		"unverified":   {map[string]any{"sub": "1", "email": "ann@school.example", "email_verified": false}, ""},
		"another user": {map[string]any{"sub": "2", "email": "ann@school.example", "email_verified": true}, ""},
		"no email":     {map[string]any{"sub": "1"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			p := newIDP(t, nil)
			p.userInfo = tt.info
			srv, db := newService(t, p)
			status, to := visit(t, srv.URL+"/login?service=shop")
			if name, _ := Redeem(context.Background(), db, "shop", to.Query().Get("code")); name != tt.want {
				t.Fatalf("%d, signed in as %q, want %q", status, name, tt.want)
			}
		})
	}
}

func TestGroups(t *testing.T) {
	ann := func(extra map[string]any) map[string]any {
		claims := map[string]any{"email": "ann@school.example"}
		for k, v := range extra {
			claims[k] = v
		}
		return claims
	}
	for name, tt := range map[string]struct {
		claims, info map[string]any
		scopes       []string
		want         string
	}{
		"ID token":          {claims: ann(map[string]any{"groups": []any{"Teachers", "teachers", "", 5, "Chess Club"}}), want: "teachers,chess club"},
		"one name":          {claims: ann(map[string]any{"groups": "Staff"}), want: "staff"},
		"Nextcloud":         {info: map[string]any{"sub": "1", "email": "ann@school.example", "email_verified": true, "groups": []any{"admin"}}, scopes: []string{"openid", "groups"}, want: "admin"},
		"only in user info": {claims: ann(nil), info: map[string]any{"sub": "1", "groups": []any{"staff"}, "email_verified": false}, want: "staff"},
		"another user":      {claims: ann(nil), info: map[string]any{"sub": "2", "groups": []any{"staff"}}},
		"no user info":      {claims: ann(nil)},
		"no groups":         {claims: ann(nil), info: map[string]any{"sub": "1"}},
		"too many":          {claims: ann(map[string]any{"_claim_names": map[string]any{"groups": "src1"}, "_claim_sources": map[string]any{"src1": map[string]any{"endpoint": "https://graph.example/"}}})},
	} {
		t.Run(name, func(t *testing.T) {
			p := newIDP(t, tt.claims)
			p.userInfo, p.scopes = tt.info, tt.scopes
			srv, db := newService(t, p)
			if status, to := visit(t, srv.URL+"/login?service=shop"); to.Query().Get("code") == "" {
				t.Fatalf("not signed in: %d", status)
			}
			var got string
			if err := db.QueryRow(`SELECT array_to_string(groups, ',') FROM signin.codes`).Scan(&got); err != nil || got != tt.want {
				t.Errorf("groups %q (err %v), want %q", got, err, tt.want)
			}
			if asked := strings.Contains(p.scope, "groups"); asked != (tt.scopes != nil) {
				t.Errorf("asked for %q", p.scope)
			}
		})
	}
}

func TestCallbackNeedsTheBrowserThatStarted(t *testing.T) {
	srv, _ := newService(t, newIDP(t, nil))
	resp, err := http.Get(srv.URL + "/callback?code=c&state=abc")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestGoogleAccountsMustBeManaged(t *testing.T) {
	s := &Service{cfg: Config{Issuer: googleIssuer, UsernameClaim: "email", AllowedDomains: []string{"school.example"}}}
	if _, err := s.username(map[string]any{"email": "ann@school.example", "email_verified": true}); err == nil {
		t.Error("personal account accepted")
	}
	if _, err := s.username(map[string]any{"email": "ann@school.example", "email_verified": true, "hd": "school.example"}); err != nil {
		t.Error(err)
	}
}

func TestLoadConfig(t *testing.T) {
	example, err := os.ReadFile("../../signin.example.json")
	if err != nil {
		t.Fatal(err)
	}
	load := func(content string) error {
		path := filepath.Join(t.TempDir(), "signin.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(path)
		return err
	}
	if err := load(string(example)); err == nil {
		t.Error("placeholder secrets accepted")
	}
	good := strings.ReplaceAll(string(example), "CHANGE_ME", "x")
	if err := load(good); err != nil {
		t.Error(err)
	}
	for name, edit := range map[string][2]string{
		"plain http":  {"https://signin.school.example", "http://signin.school.example"},
		"path":        {"https://signin.school.example", "https://signin.school.example/x"},
		"no domains":  {`["school.example"]`, `[]`},
		"wildcard":    {`["school.example"]`, `["*.example"]`},
		"half of tls": {"certs/signin.key", ""},
	} {
		if err := load(strings.Replace(good, edit[0], edit[1], 1)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
