// Package store persists users, mailboxes, messages, web sessions and the
// outbound delivery queue in SQLite.
package store

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/glebarez/sqlite"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// User is a mailbox owner. Address is the full, lowercase e-mail address.
type User struct {
	ID           uint   `gorm:"primaryKey"`
	Address      string `gorm:"uniqueIndex;not null"`
	PasswordHash string `gorm:"not null"`
	DomainID     uint   `gorm:"index"`
	// IsAdmin lets the user manage the domains, accounts and aliases of
	// their organization.
	IsAdmin bool
	// QuotaBytes overrides the organization's default quota (0 = default).
	QuotaBytes int64
	CreatedAt  time.Time
}

// Mailbox is an IMAP folder.
type Mailbox struct {
	ID          uint   `gorm:"primaryKey"`
	UserID      uint   `gorm:"uniqueIndex:idx_user_mailbox;not null"`
	Name        string `gorm:"uniqueIndex:idx_user_mailbox;not null"`
	SpecialUse  string
	Subscribed  bool
	UIDValidity uint32 `gorm:"not null"`
	UIDNext     uint32 `gorm:"not null"`
	// HighestModSeq is the CONDSTORE (RFC 7162) mod-sequence of the last
	// change in the mailbox.
	HighestModSeq uint64 `gorm:"not null;default:1"`
}

// Message is a stored message. Raw holds the full RFC 5322 bytes; From,
// Subject and Snippet are cached for list views.
type Message struct {
	ID           uint   `gorm:"primaryKey"`
	MailboxID    uint   `gorm:"uniqueIndex:idx_mailbox_uid;index:idx_mailbox_modseq,priority:1;not null"`
	UID          uint32 `gorm:"uniqueIndex:idx_mailbox_uid;not null"`
	ModSeq       uint64 `gorm:"index:idx_mailbox_modseq,priority:2;not null;default:1"`
	Flags        string
	InternalDate time.Time
	Size         uint32
	Sender       string
	Subject      string
	Snippet      string
	Raw          []byte
}

// WebSession is a logged-in browser session. Only the SHA-256 of the token
// is stored, so a leaked database does not leak live sessions.
type WebSession struct {
	TokenHash string    `gorm:"primaryKey"`
	UserID    uint      `gorm:"index;not null"`
	ExpiresAt time.Time `gorm:"index"`
	CreatedAt time.Time
}

// QueuedMessage is one pending remote delivery (one row per recipient).
type QueuedMessage struct {
	ID            uint `gorm:"primaryKey"`
	Sender        string
	Recipient     string
	Raw           []byte
	Attempts      int
	NextAttemptAt time.Time `gorm:"index"`
	LastError     string
	CreatedAt     time.Time
}

// Default folders created for every user, with their RFC 6154 special use.
var DefaultMailboxes = []struct{ Name, SpecialUse string }{
	{"INBOX", ""},
	{"Sent", `\Sent`},
	{"Drafts", `\Drafts`},
	{"Junk", `\Junk`},
	{"Trash", `\Trash`},
}

var (
	ErrNotFound      = errors.New("not found")
	ErrExists        = errors.New("already exists")
	ErrInvalidInput  = errors.New("invalid input")
	ErrAuthFailed    = errors.New("invalid credentials")
	ErrProtectedName = errors.New("mailbox cannot be changed")
)

// Store wraps the database handle.
type Store struct {
	DB *gorm.DB
	// Domain is the primary domain (MAIL_DOMAIN): it is provisioned
	// automatically and bare user names ("bob") are qualified with it. It
	// may be empty on a pure multi-tenant deployment.
	Domain string
	// Limits are applied to newly created organizations.
	Limits Limits
	// DKIMSelector is used for the DKIM keys of new domains.
	DKIMSelector string

	hub hub
}

// Open connects to (and migrates) the SQLite database at path. A non-empty
// domain is provisioned as a verified primary domain.
func Open(path, domain string) (*Store, error) {
	dsn := path + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		return nil, err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	// SQLite allows one writer; a single connection avoids SQLITE_BUSY.
	sqlDB.SetMaxOpenConns(1)

	s := &Store{DB: db, Domain: strings.ToLower(strings.TrimSpace(domain)), DKIMSelector: "smail"}
	if err := s.migrate(); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

// Close releases the database.
func (s *Store) Close() error {
	sqlDB, err := s.DB.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// Ping checks database health.
func (s *Store) Ping() error {
	sqlDB, err := s.DB.DB()
	if err != nil {
		return err
	}
	return sqlDB.Ping()
}

var localPartRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?$`)

// NormalizeAddress lowercases an address and appends the local domain when
// only a local part is given ("bob" -> "bob@example.com").
func (s *Store) NormalizeAddress(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if addr != "" && !strings.Contains(addr, "@") {
		addr += "@" + s.Domain
	}
	return addr
}

// ValidateNewAddress checks an address is acceptable for a new account: its
// domain must be hosted here and the local part well-formed.
func (s *Store) ValidateNewAddress(addr string) error {
	if _, err := s.GetDomain(DomainOf(addr)); err != nil {
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%w: domain %q is not hosted here", ErrInvalidInput, DomainOf(addr))
		}
		return err
	}
	if err := s.validateLocalPart(addr); err != nil {
		return err
	}
	local := addr[:strings.LastIndexByte(addr, '@')]
	for _, r := range reservedLocalParts {
		if local == r {
			return fmt.Errorf("%w: %q is reserved", ErrInvalidInput, local)
		}
	}
	return nil
}

var reservedLocalParts = []string{"postmaster", "abuse", "mailer-daemon", "root", "hostmaster", "webmaster"}

func (s *Store) validateLocalPart(addr string) error {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return fmt.Errorf("%w: %q is not an e-mail address", ErrInvalidInput, addr)
	}
	local := addr[:at]
	if !localPartRe.MatchString(local) || strings.Contains(local, "..") {
		return fmt.Errorf("%w: username may contain a-z, 0-9, '.', '_', '+', '-'", ErrInvalidInput)
	}
	return nil
}

// ValidatePassword enforces the minimum password policy.
func ValidatePassword(pw string) error {
	if len(pw) < 10 {
		return fmt.Errorf("%w: password must be at least 10 characters", ErrInvalidInput)
	}
	if len(pw) > 72 {
		return fmt.Errorf("%w: password must be at most 72 bytes", ErrInvalidInput)
	}
	return nil
}

// CreateUser adds a local account with its default mailboxes.
func (s *Store) CreateUser(address, password string, allowReserved bool) (*User, error) {
	address = s.NormalizeAddress(address)
	if err := s.ValidateNewAddress(address); err != nil {
		if !(allowReserved && strings.Contains(err.Error(), "reserved")) {
			return nil, err
		}
	}
	if err := ValidatePassword(password); err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return nil, err
	}
	d, err := s.GetDomain(DomainOf(address))
	if err != nil {
		return nil, fmt.Errorf("%w: domain %q is not hosted here", ErrInvalidInput, DomainOf(address))
	}
	u := &User{Address: address, PasswordHash: string(hash), DomainID: d.ID}
	err = s.DB.Transaction(func(tx *gorm.DB) error {
		var n int64
		if err := tx.Model(&User{}).Where("address = ?", address).Count(&n).Error; err != nil {
			return err
		}
		if n > 0 {
			return ErrExists
		}
		if err := tx.Model(&Alias{}).Where("source = ?", address).Count(&n).Error; err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: %s is an alias", ErrExists, address)
		}
		var org Organization
		if err := tx.First(&org, d.OrgID).Error; err != nil {
			return err
		}
		if org.MaxUsers > 0 {
			sub := tx.Model(&Domain{}).Select("id").Where("org_id = ?", org.ID)
			if err := tx.Model(&User{}).Where("domain_id IN (?)", sub).Count(&n).Error; err != nil {
				return err
			}
			if n >= int64(org.MaxUsers) {
				return fmt.Errorf("%w: your plan allows %d accounts", ErrLimitReached, org.MaxUsers)
			}
		}
		if err := tx.Create(u).Error; err != nil {
			return err
		}
		return ensureDefaultMailboxes(tx, u.ID)
	})
	if err != nil {
		return nil, err
	}
	return u, nil
}

// SetPassword changes a user's password.
func (s *Store) SetPassword(address, password string) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return err
	}
	res := s.DB.Model(&User{}).Where("address = ?", s.NormalizeAddress(address)).Update("password_hash", string(hash))
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	// invalidate existing web sessions after a password change
	u, err := s.GetUserByAddress(address)
	if err == nil {
		s.DB.Where("user_id = ?", u.ID).Delete(&WebSession{})
	}
	return nil
}

// BcryptCost is the password hashing cost (lowered in tests).
var BcryptCost = 12

var (
	dummyHashOnce sync.Once
	dummyHash     []byte
)

// Authenticate verifies credentials. It spends the same bcrypt time for
// unknown users so response timing does not reveal which accounts exist.
func (s *Store) Authenticate(address, password string) (*User, error) {
	u, err := s.GetUserByAddress(address)
	if err != nil {
		dummyHashOnce.Do(func() { dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy-password"), BcryptCost) })
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		if errors.Is(err, ErrNotFound) {
			return nil, ErrAuthFailed
		}
		return nil, err
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		return nil, ErrAuthFailed
	}
	if _, o, err := s.UserDomain(u); err == nil && o.Suspended {
		return nil, ErrSuspended
	}
	return u, nil
}

// GetUserByAddress looks up a user by (normalized) address.
func (s *Store) GetUserByAddress(address string) (*User, error) {
	var u User
	err := s.DB.Where("address = ?", s.NormalizeAddress(address)).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &u, err
}

// GetUserByID looks up a user by id.
func (s *Store) GetUserByID(id uint) (*User, error) {
	var u User
	err := s.DB.First(&u, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &u, err
}

// ListUsers returns all accounts.
func (s *Store) ListUsers() ([]User, error) {
	var users []User
	err := s.DB.Order("address").Find(&users).Error
	return users, err
}

// DeleteUser removes an account and all its mail.
func (s *Store) DeleteUser(address string) error {
	u, err := s.GetUserByAddress(address)
	if err != nil {
		return err
	}
	var mbIDs []uint
	s.DB.Model(&Mailbox{}).Where("user_id = ?", u.ID).Pluck("id", &mbIDs)
	defer s.notify(mbIDs...)
	return s.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("target = ?", u.Address).Delete(&Alias{}).Error; err != nil {
			return err
		}
		if err := tx.Model(&Domain{}).Where("catch_all = ?", u.Address).Update("catch_all", "").Error; err != nil {
			return err
		}
		sub := tx.Model(&Mailbox{}).Select("id").Where("user_id = ?", u.ID)
		if err := tx.Where("mailbox_id IN (?)", sub).Delete(&Message{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", u.ID).Delete(&Mailbox{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", u.ID).Delete(&WebSession{}).Error; err != nil {
			return err
		}
		return tx.Delete(u).Error
	})
}
