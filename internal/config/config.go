// Package config loads the dashboard's settings file. Anything administrators
// change day to day lives in the database instead.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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

	Location *time.Location `json:"-"`
}

// Decode reads the JSON file at path into v. Fields the file omits keep the
// values already in v; unknown fields are rejected so typos are noticed.
func Decode(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	return nil
}

// NewLogger returns a JSON logger on standard output.
func NewLogger(level string) (*slog.Logger, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log_level: %w", err)
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l})), nil
}

// Load reads and validates the file at path.
func Load(path string) (Config, error) {
	cfg := Config{ListenAddr: "127.0.0.1:8090", LogLevel: "info", Timezone: "Local", Modules: []string{"filter"}}
	if err := Decode(path, &cfg); err != nil {
		return cfg, err
	}
	if err := cfg.validate(); err != nil {
		return cfg, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) validate() error {
	if c.ListenAddr == "" {
		return errors.New("listen_addr must be set")
	}
	if c.DatabaseURL == "" || strings.Contains(c.DatabaseURL, Placeholder) {
		return errors.New("database_url must be set")
	}
	var err error
	if c.PublicURL, err = Origin("public_url", c.PublicURL); err != nil {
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

// Origin checks a public_url setting and returns it without a trailing slash.
func Origin(name, raw string) (string, error) {
	u, err := SecureURL(name, raw)
	if err != nil {
		return "", err
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return "", fmt.Errorf("%s must not have a path", name)
	}
	return u.Scheme + "://" + u.Host, nil
}

// SecureURL requires HTTPS, except on this machine for development.
func SecureURL(name, raw string) (*url.URL, error) {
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
