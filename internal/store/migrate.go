package store

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"gorm.io/gorm"
)

// legacyEmail is the pre-mailbox schema (single "emails" table).
type legacyEmail struct {
	ID         uint
	Sender     string
	Receiver   string
	Body       string
	ReceivedAt time.Time
}

func (legacyEmail) TableName() string { return "emails" }

func (s *Store) migrate() error {
	m := s.DB.Migrator()

	// v0.1 stored bare usernames in users.username; rename to address.
	if m.HasTable("users") && m.HasColumn("users", "username") && !m.HasColumn("users", "address") {
		if s.Domain == "" {
			return errors.New("MAIL_DOMAIN must be set to migrate the legacy users table")
		}
		slog.Info("migrating legacy users table")
		if err := s.DB.Exec(`ALTER TABLE users RENAME COLUMN username TO address`).Error; err != nil {
			return err
		}
		if err := s.DB.Exec(`UPDATE users SET address = lower(address) || '@' || ? WHERE address NOT LIKE '%@%'`, s.Domain).Error; err != nil {
			return err
		}
		if err := s.DB.Exec(`UPDATE users SET address = lower(address)`).Error; err != nil {
			return err
		}
	}

	if err := s.DB.AutoMigrate(&Organization{}, &Domain{}, &Alias{}, &User{}, &Mailbox{}, &Message{}, &WebSession{}, &QueuedMessage{}); err != nil {
		return err
	}
	if s.Domain != "" {
		if _, err := s.ensurePrimaryDomain(s.Domain); err != nil {
			return fmt.Errorf("provision %s: %w", s.Domain, err)
		}
	}
	if err := s.attachUsersToDomains(); err != nil {
		return err
	}

	var users []User
	if err := s.DB.Find(&users).Error; err != nil {
		return err
	}
	for _, u := range users {
		if err := s.EnsureDefaultMailboxes(u.ID); err != nil {
			return err
		}
	}

	if m.HasTable("emails") {
		if err := s.migrateLegacyEmails(users); err != nil {
			return err
		}
	}
	return nil
}

// attachUsersToDomains links accounts created before multi-tenancy to their
// domain, provisioning each domain (verified, in its own organization).
func (s *Store) attachUsersToDomains() error {
	var orphans []User
	if err := s.DB.Where("domain_id = 0 OR domain_id IS NULL").Find(&orphans).Error; err != nil {
		return err
	}
	for _, u := range orphans {
		name := DomainOf(u.Address)
		if name == "" {
			continue
		}
		d, err := s.ensurePrimaryDomain(name)
		if err != nil {
			return fmt.Errorf("provision %s: %w", name, err)
		}
		if err := s.DB.Model(&User{}).Where("id = ?", u.ID).Update("domain_id", d.ID).Error; err != nil {
			return err
		}
	}
	if len(orphans) > 0 {
		slog.Info("attached existing accounts to their domains; grant admin rights with 'smail admin <address>'", "accounts", len(orphans))
	}
	return nil
}

// migrateLegacyEmails copies rows of the old "emails" table into mailboxes:
// mail received by a local user goes to their INBOX, mail sent by a local
// user to a non-local address goes to their Sent folder. The old table is
// renamed, not dropped, so nothing is lost if something goes wrong.
func (s *Store) migrateLegacyEmails(users []User) error {
	byAddr := map[string]uint{}
	for _, u := range users {
		byAddr[u.Address] = u.ID
	}
	var rows []legacyEmail
	if err := s.DB.Order("id").Find(&rows).Error; err != nil {
		return err
	}
	slog.Info("migrating legacy emails table", "rows", len(rows))

	err := s.DB.Transaction(func(tx *gorm.DB) error {
		for _, r := range rows {
			raw := []byte(strings.ReplaceAll(strings.ReplaceAll(r.Body, "\r\n", "\n"), "\n", "\r\n"))
			folder, uid := "INBOX", byAddr[s.NormalizeAddress(r.Receiver)]
			if uid == 0 {
				if sid := byAddr[s.NormalizeAddress(r.Sender)]; sid != 0 {
					folder, uid = "Sent", sid
				}
			}
			if uid == 0 {
				continue
			}
			var mb Mailbox
			if err := tx.Where("user_id = ? AND name = ?", uid, folder).First(&mb).Error; err != nil {
				return err
			}
			flags := []string{}
			if folder == "Sent" {
				flags = append(flags, FlagSeen)
			}
			if _, err := appendTx(tx, mb.ID, raw, flags, r.ReceivedAt); err != nil {
				return err
			}
		}
		return tx.Exec(`ALTER TABLE emails RENAME TO emails_legacy_migrated`).Error
	})
	return err
}
