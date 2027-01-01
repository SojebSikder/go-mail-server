package store

import (
	"errors"
	"sort"
	"strings"
	"time"

	"gorm.io/gorm"
	"sojebsikder/go-smtp-server/internal/mailmsg"
)

// Well-known IMAP flags.
const (
	FlagSeen     = `\Seen`
	FlagDeleted  = `\Deleted`
	FlagAnswered = `\Answered`
	FlagFlagged  = `\Flagged`
	FlagDraft    = `\Draft`
)

// CanonicalMailboxName maps any casing of INBOX to "INBOX" (RFC 3501 5.1).
func CanonicalMailboxName(name string) string {
	if strings.EqualFold(name, "INBOX") {
		return "INBOX"
	}
	return name
}

func ensureDefaultMailboxes(tx *gorm.DB, userID uint) error {
	for _, d := range DefaultMailboxes {
		var n int64
		if err := tx.Model(&Mailbox{}).Where("user_id = ? AND name = ?", userID, d.Name).Count(&n).Error; err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		mb := Mailbox{UserID: userID, Name: d.Name, SpecialUse: d.SpecialUse, Subscribed: true,
			UIDValidity: uint32(time.Now().Unix()), UIDNext: 1}
		if err := tx.Create(&mb).Error; err != nil {
			return err
		}
	}
	return nil
}

// EnsureDefaultMailboxes creates any missing default folder for the user.
func (s *Store) EnsureDefaultMailboxes(userID uint) error {
	return s.DB.Transaction(func(tx *gorm.DB) error { return ensureDefaultMailboxes(tx, userID) })
}

// ListMailboxes returns the user's folders, default folders first.
func (s *Store) ListMailboxes(userID uint) ([]Mailbox, error) {
	var mbs []Mailbox
	if err := s.DB.Where("user_id = ?", userID).Find(&mbs).Error; err != nil {
		return nil, err
	}
	order := map[string]int{}
	for i, d := range DefaultMailboxes {
		order[d.Name] = i + 1
	}
	sort.SliceStable(mbs, func(i, j int) bool {
		oi, oj := order[mbs[i].Name], order[mbs[j].Name]
		if oi == 0 {
			oi = 1000
		}
		if oj == 0 {
			oj = 1000
		}
		if oi != oj {
			return oi < oj
		}
		return mbs[i].Name < mbs[j].Name
	})
	return mbs, nil
}

// GetMailbox returns a user's folder by name.
func (s *Store) GetMailbox(userID uint, name string) (*Mailbox, error) {
	var mb Mailbox
	err := s.DB.Where("user_id = ? AND name = ?", userID, CanonicalMailboxName(name)).First(&mb).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &mb, err
}

// GetMailboxByID reloads a mailbox.
func (s *Store) GetMailboxByID(id uint) (*Mailbox, error) {
	var mb Mailbox
	err := s.DB.First(&mb, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &mb, err
}

// CreateMailbox adds a user folder.
func (s *Store) CreateMailbox(userID uint, name string) error {
	name = CanonicalMailboxName(strings.TrimSpace(name))
	if name == "" || len(name) > 200 || strings.ContainsAny(name, "\r\n*%") {
		return ErrInvalidInput
	}
	if _, err := s.GetMailbox(userID, name); err == nil {
		return ErrExists
	}
	return s.DB.Create(&Mailbox{UserID: userID, Name: name, Subscribed: true,
		UIDValidity: uint32(time.Now().Unix()), UIDNext: 1}).Error
}

// DeleteMailbox removes a folder and its messages. INBOX cannot be deleted.
func (s *Store) DeleteMailbox(userID uint, name string) error {
	mb, err := s.GetMailbox(userID, name)
	if err != nil {
		return err
	}
	if mb.Name == "INBOX" {
		return ErrProtectedName
	}
	return s.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("mailbox_id = ?", mb.ID).Delete(&Message{}).Error; err != nil {
			return err
		}
		return tx.Delete(mb).Error
	})
}

// RenameMailbox renames a folder. Renaming INBOX is not supported.
func (s *Store) RenameMailbox(userID uint, oldName, newName string) error {
	mb, err := s.GetMailbox(userID, oldName)
	if err != nil {
		return err
	}
	newName = CanonicalMailboxName(strings.TrimSpace(newName))
	if mb.Name == "INBOX" || newName == "INBOX" {
		return ErrProtectedName
	}
	if newName == "" || strings.ContainsAny(newName, "\r\n*%") {
		return ErrInvalidInput
	}
	if _, err := s.GetMailbox(userID, newName); err == nil {
		return ErrExists
	}
	return s.DB.Model(mb).Updates(map[string]any{"name": newName, "uid_validity": uint32(time.Now().Unix())}).Error
}

// SetSubscribed toggles the IMAP subscription flag.
func (s *Store) SetSubscribed(mailboxID uint, sub bool) error {
	return s.DB.Model(&Mailbox{}).Where("id = ?", mailboxID).Update("subscribed", sub).Error
}

// MailboxCounts returns total and unseen message counts.
func (s *Store) MailboxCounts(mailboxID uint) (total, unseen int64, err error) {
	if err = s.DB.Model(&Message{}).Where("mailbox_id = ?", mailboxID).Count(&total).Error; err != nil {
		return
	}
	err = s.DB.Model(&Message{}).Where("mailbox_id = ? AND (' ' || flags || ' ') NOT LIKE ?", mailboxID, `% \Seen %`).Count(&unseen).Error
	return
}

// AppendMessage stores raw in the mailbox and returns the assigned UID.
func (s *Store) AppendMessage(mailboxID uint, raw []byte, flags []string, date time.Time) (uint32, error) {
	var uid uint32
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		uid, err = appendTx(tx, mailboxID, raw, flags, date)
		return err
	})
	return uid, err
}

func appendTx(tx *gorm.DB, mailboxID uint, raw []byte, flags []string, date time.Time) (uint32, error) {
	var mb Mailbox
	if err := tx.First(&mb, mailboxID).Error; err != nil {
		return 0, err
	}
	uid := mb.UIDNext
	if err := tx.Model(&Mailbox{}).Where("id = ?", mb.ID).Update("uid_next", uid+1).Error; err != nil {
		return 0, err
	}
	if date.IsZero() {
		date = time.Now()
	}
	sum := mailmsg.Summarize(raw)
	msg := Message{
		MailboxID: mb.ID, UID: uid, Flags: JoinFlags(flags), InternalDate: date,
		Size: uint32(len(raw)), Sender: sum.From, Subject: sum.Subject, Snippet: sum.Snippet, Raw: raw,
	}
	return uid, tx.Create(&msg).Error
}

// DeliverLocal appends raw to the INBOX of a local address.
func (s *Store) DeliverLocal(address string, raw []byte) error {
	u, err := s.GetUserByAddress(address)
	if err != nil {
		return err
	}
	return s.AppendToFolder(u.ID, "INBOX", raw, nil)
}

// AppendToFolder appends raw to one of the user's folders by name,
// creating the default folders if needed.
func (s *Store) AppendToFolder(userID uint, folder string, raw []byte, flags []string) error {
	mb, err := s.GetMailbox(userID, folder)
	if errors.Is(err, ErrNotFound) {
		if err := s.EnsureDefaultMailboxes(userID); err != nil {
			return err
		}
		mb, err = s.GetMailbox(userID, folder)
	}
	if err != nil {
		return err
	}
	_, err = s.AppendMessage(mb.ID, raw, flags, time.Now())
	return err
}

// metaColumns excludes Raw so listings do not load message bodies.
var metaColumns = []string{"id", "mailbox_id", "uid", "flags", "internal_date", "size", "sender", "subject", "snippet"}

// ListMessageMeta returns all messages of a mailbox ordered by UID, without
// bodies. The slice index + 1 is the IMAP sequence number.
func (s *Store) ListMessageMeta(mailboxID uint) ([]Message, error) {
	var msgs []Message
	err := s.DB.Select(metaColumns).Where("mailbox_id = ?", mailboxID).Order("uid").Find(&msgs).Error
	return msgs, err
}

// ListMessagesPage returns newest-first messages for the web UI.
func (s *Store) ListMessagesPage(mailboxID uint, offset, limit int) ([]Message, error) {
	var msgs []Message
	err := s.DB.Select(metaColumns).Where("mailbox_id = ?", mailboxID).
		Order("uid desc").Offset(offset).Limit(limit).Find(&msgs).Error
	return msgs, err
}

// SearchMessages does a simple case-insensitive search over cached fields.
func (s *Store) SearchMessages(userID uint, query string, limit int) ([]Message, error) {
	var msgs []Message
	like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(query) + "%"
	sub := s.DB.Model(&Mailbox{}).Select("id").Where("user_id = ? AND name <> ?", userID, "Trash")
	err := s.DB.Select(metaColumns).
		Where("mailbox_id IN (?)", sub).
		Where(`(sender LIKE ? ESCAPE '\' OR subject LIKE ? ESCAPE '\' OR snippet LIKE ? ESCAPE '\')`, like, like, like).
		Order("internal_date desc").Limit(limit).Find(&msgs).Error
	return msgs, err
}

// GetRaw returns the body of a message by id.
func (s *Store) GetRaw(id uint) ([]byte, error) {
	var m Message
	if err := s.DB.Select("raw").First(&m, id).Error; err != nil {
		return nil, err
	}
	return m.Raw, nil
}

// GetUserMessage loads a full message, checking that userID owns it.
func (s *Store) GetUserMessage(userID, messageID uint) (*Message, *Mailbox, error) {
	var m Message
	if err := s.DB.First(&m, messageID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	mb, err := s.GetMailboxByID(m.MailboxID)
	if err != nil || mb.UserID != userID {
		return nil, nil, ErrNotFound
	}
	return &m, mb, nil
}

// SetMessageFlags replaces the flags of one message.
func (s *Store) SetMessageFlags(id uint, flags []string) error {
	return s.DB.Model(&Message{}).Where("id = ?", id).Update("flags", JoinFlags(flags)).Error
}

// CopyMessages duplicates messages (by id) into destMailboxID.
func (s *Store) CopyMessages(ids []uint, destMailboxID uint) error {
	return s.DB.Transaction(func(tx *gorm.DB) error {
		return copyTx(tx, ids, destMailboxID)
	})
}

func copyTx(tx *gorm.DB, ids []uint, dest uint) error {
	for _, id := range ids {
		var m Message
		if err := tx.First(&m, id).Error; err != nil {
			return err
		}
		if _, err := appendTx(tx, dest, m.Raw, ParseFlags(m.Flags), m.InternalDate); err != nil {
			return err
		}
	}
	return nil
}

// MoveMessages moves messages (by id) into destMailboxID.
func (s *Store) MoveMessages(ids []uint, destMailboxID uint) error {
	return s.DB.Transaction(func(tx *gorm.DB) error {
		if err := copyTx(tx, ids, destMailboxID); err != nil {
			return err
		}
		return tx.Where("id IN ?", ids).Delete(&Message{}).Error
	})
}

// DeleteMessages permanently removes messages by id.
func (s *Store) DeleteMessages(ids []uint) error {
	if len(ids) == 0 {
		return nil
	}
	return s.DB.Where("id IN ?", ids).Delete(&Message{}).Error
}

// ParseFlags splits the stored flag string.
func ParseFlags(s string) []string {
	return strings.Fields(s)
}

// JoinFlags normalizes and joins flags for storage (deduplicated, sorted).
func JoinFlags(flags []string) string {
	seen := map[string]bool{}
	out := make([]string, 0, len(flags))
	for _, f := range flags {
		f = strings.TrimSpace(f)
		if f == "" || f == `\Recent` || seen[strings.ToLower(f)] {
			continue
		}
		seen[strings.ToLower(f)] = true
		out = append(out, f)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// HasFlag reports whether the stored flag string contains flag.
func HasFlag(flags, flag string) bool {
	for _, f := range strings.Fields(flags) {
		if strings.EqualFold(f, flag) {
			return true
		}
	}
	return false
}
