// Package config reads the service configuration from the environment.
// Secrets are never passed as values: only paths to Docker secret files.
package config

import (
	"errors"
	"os"

	"github.com/radix54/anon-fb-service/db"
	"github.com/radix54/authkit"
)

// Config is the service configuration.
type Config struct {
	Addr   string         // listen address
	DB     db.Config      // the database and the enroll_svc role
	OIDC   authkit.Config // token issuer, audience and signing keys
	KSFile string         // k_S, 32 raw bytes; only this service mounts it
}

// Load reads the configuration from the process environment and checks that
// required values are set.
func Load() (Config, error) { return load(os.Getenv) }

// load reads the configuration through getenv; an empty value means unset.
func load(getenv func(string) string) (Config, error) {
	env := func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return def
	}
	c := Config{
		Addr: env("ADDR", ":8080"),
		DB: db.Config{
			Host:         env("DB_HOST", "postgres"),
			Name:         env("DB_NAME", "apocm"),
			User:         env("DB_USER", ""),
			PasswordFile: env("DB_PASSWORD_FILE", ""),
		},
		OIDC: authkit.Config{
			Issuer:   env("OIDC_ISSUER", "https://auth.localhost/realms/apocm"),
			Audience: env("OIDC_AUDIENCE", "apocm-api"),
			JWKSURL:  env("OIDC_JWKS_URL", "http://keycloak:8080/realms/apocm/protocol/openid-connect/certs"),
		},
		KSFile: env("K_S_FILE", "/run/secrets/k_s"),
	}
	if c.DB.User == "" {
		return Config{}, errors.New("config: DB_USER is required")
	}
	if c.DB.PasswordFile == "" {
		return Config{}, errors.New("config: DB_PASSWORD_FILE is required")
	}
	return c, nil
}
