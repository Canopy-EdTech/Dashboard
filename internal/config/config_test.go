package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const valid = `{"public_url":"https://canopy.school.example/","database_url":"postgres://x","owners":[" Head@School.example"]}`

func load(t *testing.T, text string) (Config, error) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestLoad(t *testing.T) {
	cfg, err := load(t, valid)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PublicURL != "https://canopy.school.example" || cfg.Owners[0] != "head@school.example" || cfg.Modules[0] != "filter" {
		t.Errorf("%+v", cfg)
	}
	for old, new := range map[string]string{
		"https://canopy": "http://canopy", ".example/": ".example/path", `" Head@School.example"`: "", `"owners"`: `"ownres"`,
		"postgres://x": "postgres://x:CHANGE_ME@y",
	} {
		if _, err := load(t, strings.Replace(valid, old, new, 1)); err == nil {
			t.Errorf("accepted %q in place of %q", new, old)
		}
	}
}

func TestExampleNeedsEditing(t *testing.T) {
	if _, err := Load("../../config.example.json"); err == nil || !strings.Contains(err.Error(), "must be set") {
		t.Errorf("example config: %v", err)
	}
}
