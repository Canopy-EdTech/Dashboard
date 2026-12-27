package signin

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Canopy-EdTech/Dashboard/internal/config"
)

// Config is the content of signin.json.
type Config struct {
	ListenAddr string `json:"listen_addr"`
	// PublicURL is how browsers reach this service, without a path.
	PublicURL string `json:"public_url"`
	// TLSCertPath and TLSKeyPath are optional: leave them empty behind a
	// reverse proxy that handles HTTPS.
	TLSCertPath string `json:"tls_cert_path"`
	TLSKeyPath  string `json:"tls_key_path"`
	DatabaseURL string `json:"database_url"`
	LogLevel    string `json:"log_level"`

	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	// UsernameClaim is the ID token claim holding the user's email address.
	UsernameClaim string `json:"username_claim"`
	// GroupsClaim holds the names of the groups the user is in at the identity
	// provider. Products can use them to decide what the person may do.
	GroupsClaim string `json:"groups_claim"`
	// AllowedDomains are the email domains that may sign in. Without this,
	// anyone with a personal Google account could.
	AllowedDomains []string `json:"allowed_domains"`
}

// LoadConfig reads and validates the config file at path.
func LoadConfig(path string) (Config, error) {
	cfg := Config{ListenAddr: ":8443", LogLevel: "info", UsernameClaim: "email", GroupsClaim: "groups"}
	if err := config.Decode(path, &cfg); err != nil {
		return cfg, err
	}
	if err := cfg.validate(); err != nil {
		return cfg, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) validate() error {
	for name, value := range map[string]string{
		"listen_addr": c.ListenAddr, "database_url": c.DatabaseURL, "client_id": c.ClientID,
		"client_secret": c.ClientSecret, "username_claim": c.UsernameClaim,
	} {
		if value == "" || value == config.Placeholder {
			return fmt.Errorf("%s must be set", name)
		}
	}
	var err error
	if c.PublicURL, err = config.Origin("public_url", c.PublicURL); err != nil {
		return err
	}
	if _, err := config.SecureURL("issuer", c.Issuer); err != nil {
		return err
	}
	if (c.TLSCertPath == "") != (c.TLSKeyPath == "") {
		return errors.New("tls_cert_path and tls_key_path must be set together")
	}
	if len(c.AllowedDomains) == 0 {
		return errors.New("allowed_domains must list your school's email domains")
	}
	for i, domain := range c.AllowedDomains {
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain == "" || strings.ContainsAny(domain, "@*/ ") {
			return fmt.Errorf("allowed_domains: %q is not a domain", c.AllowedDomains[i])
		}
		c.AllowedDomains[i] = domain
	}
	return nil
}
