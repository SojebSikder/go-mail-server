package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDotEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.env")
	content := "MAIL_DOMAIN=fromfile.org\nMAIL_HOSTNAME=mx.fromfile.org\n# comment\nMAX_RECIPIENTS=7\nALIASES=\"postmaster:alice\"\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ENV_FILE", path)
	t.Setenv("MAIL_HOSTNAME", "mx.fromenv.org") // real env must win
	// make sure the others start unset (t.Setenv restores them afterwards)
	for _, k := range []string{"MAIL_DOMAIN", "MAX_RECIPIENTS", "ALIASES"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}

	got, err := LoadDotEnv()
	if err != nil || got != path {
		t.Fatalf("LoadDotEnv = %q, %v", got, err)
	}
	c := Load()
	if c.Domain != "fromfile.org" || c.Hostname != "mx.fromenv.org" || c.MaxRecipients != 7 {
		t.Fatalf("config = %+v", c)
	}
	if c.ResolveAlias("postmaster@fromfile.org") != "alice@fromfile.org" {
		t.Fatalf("aliases = %v", c.Aliases)
	}
}

func TestLoadDotEnvMissing(t *testing.T) {
	t.Chdir(t.TempDir())
	os.Unsetenv("ENV_FILE")
	if got, err := LoadDotEnv(); err != nil || got != "" {
		t.Fatalf("missing default .env should be ignored: %q %v", got, err)
	}
	t.Setenv("ENV_FILE", "does-not-exist.env")
	if _, err := LoadDotEnv(); err == nil {
		t.Fatal("missing explicit ENV_FILE must be an error")
	}
}
