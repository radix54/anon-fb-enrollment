package config

import "testing"

// envOf returns a getenv function backed by m.
func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	c, err := load(envOf(map[string]string{"DB_USER": "enroll_svc", "DB_PASSWORD_FILE": "/run/secrets/db_password"})) //nolint:gosec // a file path, not a password
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.DB.Host != "postgres" || c.DB.Name != "apocm" || c.DB.User != "enroll_svc" ||
		c.KSFile != "/run/secrets/k_s" || c.OIDC.Audience != "apocm-api" ||
		c.OIDC.Issuer != "https://auth.localhost/realms/apocm" {
		t.Fatalf("config = %+v", c)
	}
}

func TestLoadOverrides(t *testing.T) {
	c, err := load(envOf(map[string]string{
		"ADDR": ":9000", "DB_HOST": "db", "DB_NAME": "x", "DB_USER": "u", "DB_PASSWORD_FILE": "/p",
		"OIDC_ISSUER": "https://i", "OIDC_AUDIENCE": "a", "OIDC_JWKS_URL": "http://k", "K_S_FILE": "/k",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":9000" || c.DB.Host != "db" || c.DB.Name != "x" || c.OIDC.Issuer != "https://i" ||
		c.OIDC.Audience != "a" || c.OIDC.JWKSURL != "http://k" || c.KSFile != "/k" {
		t.Fatalf("config = %+v", c)
	}
}

func TestLoadRequires(t *testing.T) {
	if _, err := load(envOf(map[string]string{"DB_PASSWORD_FILE": "/p"})); err == nil {
		t.Error("missing DB_USER accepted")
	}
	if _, err := load(envOf(map[string]string{"DB_USER": "u"})); err == nil {
		t.Error("missing DB_PASSWORD_FILE accepted")
	}
}
