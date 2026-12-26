package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Dashboard/internal/config"
	"github.com/Canopy-EdTech/Dashboard/internal/pgtest"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

// newIDP starts an identity provider that signs everybody in with claims.
// With viaUserInfo, the email address is only in the UserInfo response.
func newIDP(t *testing.T, claims map[string]any, viaUserInfo bool) string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer, nonce, challenge string
	keys := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "k", Algorithm: "RS256"}}}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.Handle("/", keys)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token",
			"userinfo_endpoint": issuer + "/userinfo", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		info := map[string]any{"sub": "1"}
		if viaUserInfo {
			for k, v := range claims {
				info[k] = v
			}
		}
		reply(w, info)
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		nonce, challenge = q.Get("nonce"), q.Get("code_challenge")
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=c&state="+q.Get("state"), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			http.Error(w, "bad verifier", http.StatusBadRequest)
			return
		}
		all := map[string]any{"iss": issuer, "aud": "client", "sub": "1", "nonce": nonce, "exp": time.Now().Add(time.Hour).Unix()}
		if !viaUserInfo {
			for k, v := range claims {
				all[k] = v
			}
		}
		raw, _ := json.Marshal(all)
		reply(w, map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": oidctest.SignIDToken(key, "k", "RS256", string(raw))})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	issuer = srv.URL
	keys.SetIssuer(issuer)
	return issuer
}

func newService(db *sql.DB, issuer string) *Service {
	return New(config.Config{PublicURL: "https://dash.example", Owners: []string{"owner@school.example"},
		OIDC: config.OIDC{Issuer: issuer, ClientID: "client", ClientSecret: "s", UsernameClaim: "email"}}, db)
}

// signIn goes through the whole sign-in and returns the resulting cookies.
func signIn(t *testing.T, s *Service, tamper func(callback *http.Request)) (cookies []*http.Cookie, email, to string, err error) {
	t.Helper()
	w := httptest.NewRecorder()
	login, err := s.Begin(w, httptest.NewRequest("GET", "/auth/start?return=/filter/rules", nil))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(login)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	callback := httptest.NewRequest("GET", resp.Header.Get("Location"), nil)
	for _, c := range w.Result().Cookies() {
		callback.AddCookie(c)
	}
	if tamper != nil {
		tamper(callback)
	}
	w = httptest.NewRecorder()
	email, to, err = s.Finish(w, callback)
	return w.Result().Cookies(), email, to, err
}

func with(cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range cookies {
		if c.MaxAge >= 0 {
			r.AddCookie(c)
		}
	}
	return r
}

func current(t *testing.T, s *Service, r *http.Request) *Admin {
	t.Helper()
	a, err := s.Current(r)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func exec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestOwner(t *testing.T) {
	db := pgtest.NewDB(t)
	for _, viaUserInfo := range []bool{false, true} {
		s := newService(db, newIDP(t, map[string]any{"email": "Owner@School.example", "email_verified": true}, viaUserInfo))
		cookies, _, to, err := signIn(t, s, nil)
		if err != nil || to != "/filter/rules" {
			t.Fatalf("to %q, err %v", to, err)
		}
		r := with(cookies)
		if a := current(t, s, r); a == nil || !a.Owner || !a.Can("anything.at-all") {
			t.Fatalf("admin = %+v", a)
		}
		if err := s.End(httptest.NewRecorder(), r); err != nil {
			t.Fatal(err)
		}
		if current(t, s, r) != nil {
			t.Error("the session still works after signing out")
		}
	}
}

func TestListedAdmin(t *testing.T) {
	db := pgtest.NewDB(t, `INSERT INTO dashboard.admins VALUES ('it@school.example', now(), 'x'); INSERT INTO dashboard.admin_permissions VALUES ('it@school.example', 'filter.rules')`)
	s := newService(db, newIDP(t, map[string]any{"email": "it@school.example"}, false))
	cookies, _, _, err := signIn(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := with(cookies)
	if a := current(t, s, r); a == nil || a.Owner || !a.Can("filter.rules") || !a.Can("filter.*") || a.Can("filter.logs") {
		t.Fatalf("admin = %+v", a)
	}
	exec(t, db, `DELETE FROM dashboard.admin_permissions`)
	if current(t, s, r).Can("filter.rules") {
		t.Error("a withdrawn permission still works")
	}
	exec(t, db, `UPDATE dashboard.sessions SET seen_at = now() - interval '61 minutes'`)
	if current(t, s, r) != nil {
		t.Error("an idle session still works")
	}
	exec(t, db, `UPDATE dashboard.sessions SET seen_at = now(), created_at = now() - interval '11 hours'`)
	if current(t, s, r) != nil {
		t.Error("an old session still works")
	}
	exec(t, db, `UPDATE dashboard.sessions SET created_at = now()`)
	exec(t, db, `DELETE FROM dashboard.admins`)
	if current(t, s, r) != nil {
		t.Error("a removed administrator is still signed in")
	}
}

func TestRefused(t *testing.T) {
	db := pgtest.NewDB(t)
	s := newService(db, newIDP(t, map[string]any{"email": "pupil@school.example"}, false))
	if cookies, email, _, err := signIn(t, s, nil); !errors.Is(err, ErrNoAccess) || email != "pupil@school.example" || current(t, s, with(cookies)) != nil {
		t.Errorf("someone else: email %q, err %v", email, err)
	}
	for name, claims := range map[string]map[string]any{
		"unverified": {"email_verified": false}, "unverified text": {"email_verified": "false"}, "no address": {"email": "owner"},
		"other audience": {"aud": "other"}, "expired": {"exp": 1}, "other nonce": {"nonce": "other"},
	} {
		all := map[string]any{"email": "owner@school.example"}
		for k, v := range claims {
			all[k] = v
		}
		if _, _, _, err := signIn(t, newService(db, newIDP(t, all, false)), nil); err == nil || errors.Is(err, ErrNoAccess) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	owner := newService(db, newIDP(t, map[string]any{"email": "owner@school.example"}, false))
	if _, _, _, err := signIn(t, owner, func(r *http.Request) { r.Header.Del("Cookie") }); err == nil {
		t.Error("finished a sign-in started in another browser")
	}
	if _, _, _, err := signIn(t, owner, func(r *http.Request) {
		r.URL.RawQuery = url.Values{"code": {"c"}, "state": {"other"}}.Encode()
	}); err == nil {
		t.Error("accepted an unknown state")
	}
}

func TestGoogleNeedsWorkspace(t *testing.T) {
	s := newService(nil, googleIssuer)
	if _, err := s.email(map[string]any{"email": "a@school.example"}); err == nil {
		t.Error("accepted a personal account")
	}
	if _, err := s.email(map[string]any{"email": "a@school.example", "hd": "school.example"}); err != nil {
		t.Error(err)
	}
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"/filter/logs?a=b": "/filter/logs?a=b", "": "/", "//evil.example": "/", "https://evil.example": "/", `/\evil.example`: "/",
		"/\t/evil.example": "/", "/auth/start": "/",
	} {
		if got := SafeReturn(in); got != want {
			t.Errorf("SafeReturn(%q) = %q", in, got)
		}
	}
	if strings.HasPrefix(SafeReturn("/%2f/evil.example"), "//") {
		t.Error("left the site")
	}
}
