// Package config loads runtime configuration from environment variables.
package config

import (
	"crypto/tls"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds every runtime setting. Ports come from CLI flags, everything
// else from the environment so the same image can be deployed anywhere.
type Config struct {
	// Domain is the mail domain served by this instance (user@Domain).
	Domain string
	// Hostname is the public FQDN of this machine, used in the SMTP banner,
	// EHLO and Received headers. It should match the PTR record of the IP.
	Hostname string

	DBPath string

	// TLS certificate used for STARTTLS (SMTP), implicit TLS (465/993) and
	// IMAP. Without it the server runs in plaintext development mode.
	TLSCertFile string
	TLSKeyFile  string

	// DKIM signing of outbound mail. Generate with `smail dkim-keygen`.
	DKIMKeyFile  string
	DKIMSelector string

	// Aliases maps a local address to the account that receives its mail,
	// e.g. ALIASES="postmaster:alice,abuse:alice".
	Aliases map[string]string

	MaxMessageBytes int64
	MaxRecipients   int

	// RegistrationEnabled allows anyone to create an account from the web UI.
	// Keep it off on a public server and create users with `smail useradd`.
	RegistrationEnabled bool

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
	if domain == "" {
		domain = "localhost"
	}
	hostname := strings.ToLower(os.Getenv("MAIL_HOSTNAME"))
	if hostname == "" {
		if domain == "localhost" {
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
		PublicURL:           os.Getenv("PUBLIC_URL"),
		TrustProxy:          envBool("TRUST_PROXY", false),
		LogFormat:           envOr("LOG_FORMAT", "text"),
		LogLevel:            envOr("LOG_LEVEL", "info"),
	}
	c.Aliases = parseAliases(os.Getenv("ALIASES"), domain)
	return c
}

// parseAliases parses "from:to,from2:to2"; bare local parts get @domain.
func parseAliases(s, domain string) map[string]string {
	out := map[string]string{}
	qualify := func(a string) string {
		a = strings.ToLower(strings.TrimSpace(a))
		if a != "" && !strings.Contains(a, "@") {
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

// IsLocalAddress reports whether addr belongs to the served domain.
func (c *Config) IsLocalAddress(addr string) bool {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return false
	}
	return strings.EqualFold(addr[at+1:], c.Domain)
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

func envBool(key string, def bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}
