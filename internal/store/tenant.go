package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"gorm.io/gorm"
)

// Organization is a tenant: one business with its own domains, users,
// aliases and limits.
type Organization struct {
	ID   uint   `gorm:"primaryKey"`
	Name string `gorm:"not null"`
	// Limits; 0 means unlimited.
	MaxDomains int
	MaxUsers   int
	QuotaBytes int64 // default mailbox quota of each user
	Suspended  bool
	CreatedAt  time.Time
}

// Domain is a mail domain hosted for an organization. Mail is only accepted
// and sent for a domain once it has been verified (ownership proven by a DNS
// TXT record, or added by the operator).
type Domain struct {
	ID           uint   `gorm:"primaryKey"`
	OrgID        uint   `gorm:"index;not null"`
	Name         string `gorm:"uniqueIndex;not null"`
	VerifyToken  string
	VerifiedAt   *time.Time
	DKIMSelector string
	DKIMKey      string // PEM private key; generated on first use
	// CatchAll receives mail for unknown addresses of the domain ("" rejects).
	CatchAll  string
	CreatedAt time.Time
}

// Verified reports whether the domain may send and receive mail.
func (d Domain) Verified() bool { return d.VerifiedAt != nil }

// VerifyRecord is the TXT value that proves ownership of the domain.
func (d Domain) VerifyRecord() string { return "smail-verify=" + d.VerifyToken }

// Alias forwards mail for Source to the local account Target.
type Alias struct {
	ID        uint   `gorm:"primaryKey"`
	DomainID  uint   `gorm:"index;not null"`
	Source    string `gorm:"uniqueIndex;not null"`
	Target    string `gorm:"not null"`
	CreatedAt time.Time
}

// Limits are the default limits given to new organizations (0 = unlimited).
type Limits struct {
	MaxDomains int
	MaxUsers   int
	QuotaBytes int64
}

var (
	ErrLimitReached  = errors.New("limit reached")
	ErrQuotaExceeded = errors.New("mailbox quota exceeded")
	ErrSuspended     = errors.New("organization is suspended")
	ErrNotVerified   = errors.New("domain is not verified")
)

var domainRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)

// NormalizeDomain lowercases and checks a domain name.
func NormalizeDomain(name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if len(name) > 253 || !domainRe.MatchString(name) {
		return "", fmt.Errorf("%w: %q is not a valid domain name", ErrInvalidInput, name)
	}
	return name, nil
}

// DomainOf returns the lowercase domain part of an address.
func DomainOf(addr string) string {
	if at := strings.LastIndexByte(addr, '@'); at >= 0 {
		return strings.ToLower(addr[at+1:])
	}
	return ""
}

func randomToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func notFound(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrNotFound
	}
	return err
}

// CreateOrganization adds a tenant with the store's default limits.
func (s *Store) CreateOrganization(name string) (*Organization, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return nil, fmt.Errorf("%w: organization name must be 1-100 characters", ErrInvalidInput)
	}
	o := &Organization{Name: name, MaxDomains: s.Limits.MaxDomains, MaxUsers: s.Limits.MaxUsers, QuotaBytes: s.Limits.QuotaBytes}
	return o, s.DB.Create(o).Error
}

// GetOrganization loads an organization by id.
func (s *Store) GetOrganization(id uint) (*Organization, error) {
	var o Organization
	return &o, notFound(s.DB.First(&o, id).Error)
}

// ListOrganizations returns all tenants.
func (s *Store) ListOrganizations() ([]Organization, error) {
	var out []Organization
	return out, s.DB.Order("id").Find(&out).Error
}

// UpdateOrganization saves limits, name and suspension state.
func (s *Store) UpdateOrganization(o *Organization) error {
	return s.DB.Model(o).Select("name", "max_domains", "max_users", "quota_bytes", "suspended").Updates(o).Error
}

// DeleteOrganization removes a tenant with all its domains, users and mail.
func (s *Store) DeleteOrganization(id uint) error {
	doms, err := s.ListDomains(id)
	if err != nil {
		return err
	}
	for _, d := range doms {
		if err := s.DeleteDomain(d.ID); err != nil {
			return err
		}
	}
	return s.DB.Delete(&Organization{}, id).Error
}

// AddDomain registers a domain for an organization. Operator-added domains
// are passed verified=true; self-service ones must prove ownership first.
func (s *Store) AddDomain(orgID uint, name string, verified bool) (*Domain, error) {
	name, err := NormalizeDomain(name)
	if err != nil {
		return nil, err
	}
	return s.addDomain(s.DB, orgID, name, verified)
}

func (s *Store) addDomain(db *gorm.DB, orgID uint, name string, verified bool) (*Domain, error) {
	d := &Domain{OrgID: orgID, Name: name, VerifyToken: randomToken(), DKIMSelector: s.DKIMSelector}
	if verified {
		now := time.Now()
		d.VerifiedAt = &now
	}
	err := db.Transaction(func(tx *gorm.DB) error {
		var org Organization
		if err := tx.First(&org, orgID).Error; err != nil {
			return notFound(err)
		}
		var n int64
		if err := tx.Model(&Domain{}).Where("name = ?", name).Count(&n).Error; err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: %s is already registered", ErrExists, name)
		}
		if org.MaxDomains > 0 {
			if err := tx.Model(&Domain{}).Where("org_id = ?", orgID).Count(&n).Error; err != nil {
				return err
			}
			if n >= int64(org.MaxDomains) {
				return fmt.Errorf("%w: your plan allows %d domains", ErrLimitReached, org.MaxDomains)
			}
		}
		return tx.Create(d).Error
	})
	if err != nil {
		return nil, err
	}
	return d, nil
}

// GetDomain looks up a domain by name (any verification state).
func (s *Store) GetDomain(name string) (*Domain, error) {
	var d Domain
	return &d, notFound(s.DB.Where("name = ?", strings.ToLower(name)).First(&d).Error)
}

// GetDomainByID looks up a domain by id.
func (s *Store) GetDomainByID(id uint) (*Domain, error) {
	var d Domain
	return &d, notFound(s.DB.First(&d, id).Error)
}

// ListDomains returns an organization's domains.
func (s *Store) ListDomains(orgID uint) ([]Domain, error) {
	var out []Domain
	return out, s.DB.Where("org_id = ?", orgID).Order("name").Find(&out).Error
}

// ListAllDomains returns every hosted domain.
func (s *Store) ListAllDomains() ([]Domain, error) {
	var out []Domain
	return out, s.DB.Order("name").Find(&out).Error
}

// MarkDomainVerified records successful ownership verification.
func (s *Store) MarkDomainVerified(id uint) error {
	return s.DB.Model(&Domain{}).Where("id = ?", id).Update("verified_at", time.Now()).Error
}

// SetDomainDKIM stores the DKIM key of a domain.
func (s *Store) SetDomainDKIM(id uint, selector, keyPEM string) error {
	return s.DB.Model(&Domain{}).Where("id = ?", id).
		Updates(map[string]any{"dkim_selector": selector, "dkim_key": keyPEM}).Error
}

// SetCatchAll sets (or clears, with "") the catch-all account of a domain.
// The target must be a user of the same organization.
func (s *Store) SetCatchAll(domainID uint, target string) error {
	d, err := s.GetDomainByID(domainID)
	if err != nil {
		return err
	}
	if target != "" {
		u, err := s.GetUserByAddress(target)
		if err != nil || !s.sameOrg(u, d.OrgID) {
			return fmt.Errorf("%w: catch-all must be an account of your organization", ErrInvalidInput)
		}
		target = u.Address
	}
	return s.DB.Model(&Domain{}).Where("id = ?", domainID).Update("catch_all", target).Error
}

func (s *Store) sameOrg(u *User, orgID uint) bool {
	d, err := s.GetDomainByID(u.DomainID)
	return err == nil && d.OrgID == orgID
}

// DeleteDomain removes a domain with its users, their mail and its aliases.
func (s *Store) DeleteDomain(id uint) error {
	var users []User
	if err := s.DB.Where("domain_id = ?", id).Find(&users).Error; err != nil {
		return err
	}
	for _, u := range users {
		if err := s.DeleteUser(u.Address); err != nil {
			return err
		}
	}
	return s.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("domain_id = ?", id).Delete(&Alias{}).Error; err != nil {
			return err
		}
		return tx.Delete(&Domain{}, id).Error
	})
}

// PurgeUnverifiedDomains deletes self-service domains that were never
// verified within ttl, so abandoned sign-ups don't block a domain name
// forever. Organizations left without any domain are removed too.
func (s *Store) PurgeUnverifiedDomains(ttl time.Duration) (int, error) {
	var stale []Domain
	if err := s.DB.Where("verified_at IS NULL AND created_at < ?", time.Now().Add(-ttl)).Find(&stale).Error; err != nil {
		return 0, err
	}
	for _, d := range stale {
		if err := s.DeleteDomain(d.ID); err != nil {
			return 0, err
		}
		var n int64
		if err := s.DB.Model(&Domain{}).Where("org_id = ?", d.OrgID).Count(&n).Error; err == nil && n == 0 {
			s.DB.Delete(&Organization{}, d.OrgID)
		}
	}
	return len(stale), nil
}

// ActiveDomain returns the domain if mail may be exchanged for it: it
// exists, is verified and its organization is not suspended.
func (s *Store) ActiveDomain(name string) (*Domain, error) {
	d, err := s.GetDomain(name)
	if err != nil {
		return nil, err
	}
	if !d.Verified() {
		return nil, ErrNotVerified
	}
	org, err := s.GetOrganization(d.OrgID)
	if err != nil {
		return nil, err
	}
	if org.Suspended {
		return nil, ErrSuspended
	}
	return d, nil
}

// IsLocalDomain reports whether mail for domain is handled by this server.
func (s *Store) IsLocalDomain(domain string) bool {
	_, err := s.ActiveDomain(domain)
	return err == nil
}

// IsLocalAddress reports whether addr belongs to an active hosted domain.
func (s *Store) IsLocalAddress(addr string) bool {
	return s.IsLocalDomain(DomainOf(addr))
}

// ResolveRecipient finds the account that receives mail for addr: the user
// itself, an alias target or the domain's catch-all. The domain must be
// active.
func (s *Store) ResolveRecipient(addr string) (*User, error) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	d, err := s.ActiveDomain(DomainOf(addr))
	if err != nil {
		return nil, ErrNotFound
	}
	if u, err := s.GetUserByAddress(addr); err == nil {
		return u, nil
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	var a Alias
	err = s.DB.Where("source = ?", addr).First(&a).Error
	if err == nil {
		return s.GetUserByAddress(a.Target)
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	if d.CatchAll != "" {
		return s.GetUserByAddress(d.CatchAll)
	}
	return nil, ErrNotFound
}

// CreateAlias adds source -> target. Both must be in the same organization
// and source must not be an existing account.
func (s *Store) CreateAlias(source, target string) (*Alias, error) {
	source = s.NormalizeAddress(source)
	if err := s.validateLocalPart(source); err != nil {
		return nil, err
	}
	d, err := s.GetDomain(DomainOf(source))
	if err != nil {
		return nil, fmt.Errorf("%w: domain %s is not hosted here", ErrInvalidInput, DomainOf(source))
	}
	u, err := s.GetUserByAddress(target)
	if err != nil || !s.sameOrg(u, d.OrgID) {
		return nil, fmt.Errorf("%w: alias target must be an account of your organization", ErrInvalidInput)
	}
	if _, err := s.GetUserByAddress(source); err == nil {
		return nil, fmt.Errorf("%w: %s is an account", ErrExists, source)
	}
	var n int64
	if err := s.DB.Model(&Alias{}).Where("source = ?", source).Count(&n).Error; err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, fmt.Errorf("%w: alias %s", ErrExists, source)
	}
	a := &Alias{DomainID: d.ID, Source: source, Target: u.Address}
	return a, s.DB.Create(a).Error
}

// ListAliases returns the aliases of a domain.
func (s *Store) ListAliases(domainID uint) ([]Alias, error) {
	var out []Alias
	return out, s.DB.Where("domain_id = ?", domainID).Order("source").Find(&out).Error
}

// GetAlias loads an alias by id.
func (s *Store) GetAlias(id uint) (*Alias, error) {
	var a Alias
	return &a, notFound(s.DB.First(&a, id).Error)
}

// DeleteAlias removes an alias.
func (s *Store) DeleteAlias(id uint) error {
	return s.DB.Delete(&Alias{}, id).Error
}

// UserDomain returns the domain and organization of a user.
func (s *Store) UserDomain(u *User) (*Domain, *Organization, error) {
	d, err := s.GetDomainByID(u.DomainID)
	if err != nil {
		return nil, nil, err
	}
	o, err := s.GetOrganization(d.OrgID)
	if err != nil {
		return nil, nil, err
	}
	return d, o, nil
}

// SenderAllowed reports whether u may send mail: the domain must be
// verified and the organization active.
func (s *Store) SenderAllowed(u *User) error {
	d, o, err := s.UserDomain(u)
	if err != nil {
		return err
	}
	if o.Suspended {
		return ErrSuspended
	}
	if !d.Verified() {
		return ErrNotVerified
	}
	return nil
}

// ListOrgUsers returns all accounts of an organization.
func (s *Store) ListOrgUsers(orgID uint) ([]User, error) {
	var out []User
	sub := s.DB.Model(&Domain{}).Select("id").Where("org_id = ?", orgID)
	return out, s.DB.Where("domain_id IN (?)", sub).Order("address").Find(&out).Error
}

// CountDomainUsers returns the number of accounts on a domain.
func (s *Store) CountDomainUsers(domainID uint) (int64, error) {
	var n int64
	return n, s.DB.Model(&User{}).Where("domain_id = ?", domainID).Count(&n).Error
}

// SetAdmin grants or revokes organization admin rights.
func (s *Store) SetAdmin(userID uint, admin bool) error {
	return s.DB.Model(&User{}).Where("id = ?", userID).Update("is_admin", admin).Error
}

// SetUserQuota sets a per-user quota override (0 = organization default).
func (s *Store) SetUserQuota(userID uint, bytes int64) error {
	return s.DB.Model(&User{}).Where("id = ?", userID).Update("quota_bytes", max(bytes, 0)).Error
}

// QuotaFor returns the effective quota of a user in bytes (0 = unlimited).
func (s *Store) QuotaFor(u *User) int64 {
	if u.QuotaBytes > 0 {
		return u.QuotaBytes
	}
	if _, o, err := s.UserDomain(u); err == nil {
		return o.QuotaBytes
	}
	return 0
}

// UsageBytes returns the total size of all of a user's messages.
func (s *Store) UsageBytes(userID uint) (int64, error) {
	var n int64
	sub := s.DB.Model(&Mailbox{}).Select("id").Where("user_id = ?", userID)
	err := s.DB.Model(&Message{}).Select("COALESCE(SUM(size), 0)").Where("mailbox_id IN (?)", sub).Scan(&n).Error
	return n, err
}

// OverQuota reports whether the user has used up their quota.
func (s *Store) OverQuota(u *User) bool {
	quota := s.QuotaFor(u)
	if quota <= 0 {
		return false
	}
	used, err := s.UsageBytes(u.ID)
	return err == nil && used >= quota
}

// checkQuota fails with ErrQuotaExceeded if adding n bytes would put the
// user over quota.
func (s *Store) checkQuota(userID uint, n int64) error {
	u, err := s.GetUserByID(userID)
	if err != nil {
		return err
	}
	quota := s.QuotaFor(u)
	if quota <= 0 {
		return nil
	}
	used, err := s.UsageBytes(userID)
	if err != nil {
		return err
	}
	if used+n > quota {
		return ErrQuotaExceeded
	}
	return nil
}

// SignUp creates an organization with its first domain and an admin
// account in one step (the self-service business sign-up).
func (s *Store) SignUp(orgName, domain, adminLocal, password string, verified bool) (*User, *Domain, error) {
	domain, err := NormalizeDomain(domain)
	if err != nil {
		return nil, nil, err
	}
	addr := strings.ToLower(strings.TrimSpace(adminLocal)) + "@" + domain
	if err := s.validateLocalPart(addr); err != nil {
		return nil, nil, err
	}
	if err := ValidatePassword(password); err != nil {
		return nil, nil, err
	}
	if _, err := s.GetDomain(domain); err == nil {
		return nil, nil, fmt.Errorf("%w: %s is already registered", ErrExists, domain)
	}
	org, err := s.CreateOrganization(orgName)
	if err != nil {
		return nil, nil, err
	}
	d, err := s.addDomain(s.DB, org.ID, domain, verified)
	if err == nil {
		var u *User
		if u, err = s.CreateUser(addr, password, true); err == nil {
			if err = s.SetAdmin(u.ID, true); err == nil {
				u.IsAdmin = true
				return u, d, nil
			}
		}
	}
	// roll back the partial sign-up
	if d != nil {
		_ = s.DeleteDomain(d.ID)
	}
	s.DB.Delete(&Organization{}, org.ID)
	return nil, nil, err
}

// ensurePrimaryDomain makes sure the operator's MAIL_DOMAIN exists as a
// verified domain, in an organization of its own.
func (s *Store) ensurePrimaryDomain(name string) (*Domain, error) {
	if d, err := s.GetDomain(name); err == nil {
		if !d.Verified() {
			if err := s.MarkDomainVerified(d.ID); err != nil {
				return nil, err
			}
		}
		return d, nil
	}
	org := &Organization{Name: name}
	if err := s.DB.Create(org).Error; err != nil {
		return nil, err
	}
	return s.addDomain(s.DB, org.ID, name, true)
}
