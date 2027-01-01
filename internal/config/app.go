package config

import "os"

func GetAllowedSenderDomain() string {
	domain := os.Getenv("ALLOWED_SENDER_DOMAIN")
	if domain == "" {
		return "jabokivabe.com" // default fallback
	}
	return domain
}

// GetDBPath returns the SQLite database file path (DB_PATH), defaulting to
// emails.db in the working directory.
func GetDBPath() string {
	if p := os.Getenv("DB_PATH"); p != "" {
		return p
	}
	return "emails.db"
}
