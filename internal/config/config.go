// Package config loads the dashboard's settings file. Anything administrators
// change day to day lives in the database instead.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// Placeholder is the value secrets have in config.example.json.
const Placeholder = "CHANGE_ME"

// Config is the content of config.json.
type Config struct {
	ListenAddr  string `json:"listen_addr"`
	PublicURL   string `json:"public_url"` // how browsers reach the dashboard, without a path
	TLSCertPath string `json:"tls_cert_path"`
	TLSKeyPath  string `json:"tls_key_path"`
	DatabaseURL string `json:"database_url"`
	LogLevel    string `json:"log_level"`
	Timezone    string `json:"timezone"` // IANA zone that times are shown in
	// Owners always have full access, so nobody can be locked out.
	Owners []string `json:"owners"`
	// Modules lists the Canopy products to manage.
	Modules []string `json:"modules"`
	OIDC    OIDC     `json:"oidc"`

	Location *time.Location `json:"-"`
}

// OIDC describes the OpenID Connect provider administrators sign in with.
type OIDC struct {
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	// UsernameClaim is the claim holding the person's email address.
	UsernameClaim string `json:"username_claim"`
}

// Load reads and validates the file at path.
func Load(path string) (Config, error) {
	cfg := Config{ListenAddr: "127.0.0.1:8090", LogLevel: "info", Timezone: "Local", Modules: []string{"filter"}, OIDC: OIDC{UsernameClaim: "email"}}
	f, err := os.Open(path)
	if err != nil {
		return cfg, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return cfg, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) validate() error {
	for _, field := range []struct{ name, value string }{
		{"listen_addr", c.ListenAddr}, {"database_url", c.DatabaseURL}, {"oidc.client_id", c.OIDC.ClientID},
		{"oidc.client_secret", c.OIDC.ClientSecret}, {"oidc.username_claim", c.OIDC.UsernameClaim},
	} {
		if field.value == "" || field.value == Placeholder {
			return fmt.Errorf("%s must be set", field.name)
		}
	}
	public, err := secureURL("public_url", c.PublicURL)
	if err != nil {
		return err
	}
	if strings.Trim(public.Path, "/") != "" || public.RawQuery != "" {
		return errors.New("public_url must not have a path")
	}
	c.PublicURL = public.Scheme + "://" + public.Host
	if _, err := secureURL("oidc.issuer", c.OIDC.Issuer); err != nil {
		return err
	}
	if (c.TLSCertPath == "") != (c.TLSKeyPath == "") {
		return errors.New("tls_cert_path and tls_key_path must be set together")
	}
	if len(c.Owners) == 0 {
		return errors.New("owners must list at least one email address")
	}
	for i, owner := range c.Owners {
		owner = strings.ToLower(strings.TrimSpace(owner))
		if !strings.Contains(owner, "@") {
			return fmt.Errorf("owners: %q is not an email address", c.Owners[i])
		}
		c.Owners[i] = owner
	}
	if c.Location, err = time.LoadLocation(c.Timezone); err != nil || c.Timezone == "" {
		return fmt.Errorf("timezone %q is not a valid IANA zone", c.Timezone)
	}
	return nil
}

// secureURL requires HTTPS, except on this machine for development.
func secureURL(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("%s must be a full URL", name)
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, fmt.Errorf("%s must use https", name)
	}
	return u, nil
}
