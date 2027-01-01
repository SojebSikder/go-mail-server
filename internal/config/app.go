// Package config loads runtime configuration from environment variables.
package config

import (
	"crypto/tls"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds every runtime setting. Ports come from CLI flags, everything
// else from the environment so the same image can be deployed anywhere.
type Config struct {
	// Domain is the operator's primary mail domain. It is provisioned
	// automatically and bare user names are qualified with it. Optional:
	// customer domains are added by sign-up or `smail domain-add`.
	Domain string
	// Hostname is the public FQDN of this machine, used in the SMTP banner,
	// EHLO and Received headers. It should match the PTR record of the IP.
	// Every hosted domain points its MX record here.
	Hostname string

	DBPath string

	// TLS certificate used for STARTTLS (SMTP), implicit TLS (465/993) and
	// IMAP. Without it the server runs in plaintext development mode.
	TLSCertFile string
	TLSKeyFile  string

	// DKIMKeyFile optionally pins the DKIM key of the primary domain to a
	// file (`smail dkim-keygen`). Every other domain gets a key generated
	// and stored in the database on first use.
	DKIMKeyFile  string
	DKIMSelector string

	// Aliases maps a local address to the account that receives its mail,
	// e.g. ALIASES="postmaster:alice,abuse:alice". Per-domain aliases are
	// managed in the admin panel; these static ones apply on top.
	Aliases map[string]string

	MaxMessageBytes int64
	MaxRecipients   int

	// RegistrationEnabled allows anyone to create an account on the primary
	// domain from the web UI. Keep it off on a public server.
	RegistrationEnabled bool

	// SignupEnabled lets businesses sign up with their own domain from the
	// web UI, becoming the admin of a new organization.
	SignupEnabled bool
	// DomainVerification requires self-service domains to prove ownership
	// with a DNS TXT record before they can send or receive mail.
	DomainVerification bool
	// UnverifiedDomainTTL is how long an unverified domain is kept before
	// it is deleted (freeing the name for its real owner).
	UnverifiedDomainTTL time.Duration

	// Default limits of new organizations (0 = unlimited).
	OrgMaxDomains     int
	OrgMaxUsers       int
	DefaultQuotaBytes int64

	// SendLimitPerHour caps the external recipients a single account may
	// send to per hour, so one compromised account cannot get the shared
	// IP blocklisted (0 = unlimited).
	SendLimitPerHour int

	// PublicURL is the externally visible URL of the web UI (e.g.
	// https://mail.example.com). When it is https, cookies are marked Secure.
	PublicURL string

	// TrustProxy makes the web UI take the client IP from X-Forwarded-For /
	// X-Real-IP. Enable only when it runs behind a reverse proxy.
	TrustProxy bool

	LogFormat string // "text" or "json"
	LogLevel  string // "debug", "info", "warn", "error"
}

// Load reads configuration from the environment.
func Load() *Config {
	domain := strings.ToLower(firstEnv("MAIL_DOMAIN", "ALLOWED_SENDER_DOMAIN"))
	hostname := strings.ToLower(strings.TrimSpace(os.Getenv("MAIL_HOSTNAME")))
	if hostname == "" {
		if domain == "" || domain == "localhost" {
			hostname = "localhost"
		} else {
			hostname = "mail." + domain
		}
	}

	c := &Config{
		Domain:              domain,
		Hostname:            hostname,
		DBPath:              envOr("DB_PATH", "emails.db"),
		TLSCertFile:         os.Getenv("TLS_CERT_FILE"),
		TLSKeyFile:          os.Getenv("TLS_KEY_FILE"),
		DKIMKeyFile:         os.Getenv("DKIM_KEY_FILE"),
		DKIMSelector:        envOr("DKIM_SELECTOR", "smail"),
		MaxMessageBytes:     envInt64("MAX_MESSAGE_BYTES", 25<<20),
		MaxRecipients:       int(envInt64("MAX_RECIPIENTS", 100)),
		RegistrationEnabled: envBool("REGISTRATION_ENABLED", false),
		SignupEnabled:       envBool("SIGNUP_ENABLED", false),
		DomainVerification:  envBool("DOMAIN_VERIFICATION", true),
		UnverifiedDomainTTL: envDuration("UNVERIFIED_DOMAIN_TTL", 7*24*time.Hour),
		OrgMaxDomains:       int(envLimit("ORG_MAX_DOMAINS", 10)),
		OrgMaxUsers:         int(envLimit("ORG_MAX_USERS", 100)),
		DefaultQuotaBytes:   envLimit("DEFAULT_QUOTA_BYTES", 5<<30),
		SendLimitPerHour:    int(envLimit("SEND_LIMIT_PER_HOUR", 500)),
		PublicURL:           os.Getenv("PUBLIC_URL"),
		TrustProxy:          envBool("TRUST_PROXY", false),
		LogFormat:           envOr("LOG_FORMAT", "text"),
		LogLevel:            envOr("LOG_LEVEL", "info"),
	}
	c.Aliases = parseAliases(os.Getenv("ALIASES"), domain)
	return c
}

// parseAliases parses "from:to,from2:to2"; bare local parts get @domain
// (and are dropped when there is no primary domain).
func parseAliases(s, domain string) map[string]string {
	out := map[string]string{}
	qualify := func(a string) string {
		a = strings.ToLower(strings.TrimSpace(a))
		if a != "" && !strings.Contains(a, "@") {
			if domain == "" {
				return ""
			}
			a += "@" + domain
		}
		return a
	}
	for _, pair := range strings.Split(s, ",") {
		from, to, ok := strings.Cut(pair, ":")
		if !ok {
			continue
		}
		if f, t := qualify(from), qualify(to); f != "" && t != "" {
			out[f] = t
		}
	}
	return out
}

// ResolveAlias returns the account address that receives mail for addr.
func (c *Config) ResolveAlias(addr string) string {
	addr = strings.ToLower(addr)
	if t, ok := c.Aliases[addr]; ok {
		return t
	}
	return addr
}

// TLSEnabled reports whether a certificate has been configured.
func (c *Config) TLSEnabled() bool {
	return c.TLSCertFile != "" && c.TLSKeyFile != ""
}

// SecureCookies reports whether web cookies should carry the Secure flag.
func (c *Config) SecureCookies() bool {
	return strings.HasPrefix(strings.ToLower(c.PublicURL), "https://")
}

// TLSConfig builds a server TLS config that reloads the certificate from disk
// on every handshake when the files change, so certbot renewals are picked up
// without a restart.
func (c *Config) TLSConfig() (*tls.Config, error) {
	if !c.TLSEnabled() {
		return nil, nil
	}
	loader := &certLoader{certFile: c.TLSCertFile, keyFile: c.TLSKeyFile}
	if _, err := loader.get(nil); err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: loader.get,
	}, nil
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt64(key string, def int64) int64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}

// envLimit is like envInt64 but accepts 0, meaning "unlimited".
func envLimit(key string, def int64) int64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}
