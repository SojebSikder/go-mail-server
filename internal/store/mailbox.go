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
			UIDValidity: uint32(time.Now().Unix()), UIDNext: 1, HighestModSeq: 1}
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
		UIDValidity: uint32(time.Now().Unix()), UIDNext: 1, HighestModSeq: 1}).Error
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
	defer s.notify(mb.ID)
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
	defer s.notify(mb.ID)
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

// AppendMessage stores raw in the mailbox and returns the assigned UID. It
// fails with ErrQuotaExceeded when the owner is over quota.
func (s *Store) AppendMessage(mailboxID uint, raw []byte, flags []string, date time.Time) (uint32, error) {
	return s.appendMessage(mailboxID, raw, flags, date, true)
}

func (s *Store) appendMessage(mailboxID uint, raw []byte, flags []string, date time.Time, enforceQuota bool) (uint32, error) {
	if enforceQuota {
		mb, err := s.GetMailboxByID(mailboxID)
		if err != nil {
			return 0, err
		}
		if err := s.checkQuota(mb.UserID, int64(len(raw))); err != nil {
			return 0, err
		}
	}
	var uid uint32
	var err error
	err = s.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		uid, err = appendTx(tx, mailboxID, raw, flags, date)
		return err
	})
	if err == nil {
		s.notify(mailboxID)
	}
	return uid, err
}

// bumpModSeq increments and returns the mailbox's HIGHESTMODSEQ.
func bumpModSeq(tx *gorm.DB, mailboxID uint) (uint64, error) {
	if err := tx.Model(&Mailbox{}).Where("id = ?", mailboxID).
		Update("highest_mod_seq", gorm.Expr("highest_mod_seq + 1")).Error; err != nil {
		return 0, err
	}
	var mb Mailbox
	if err := tx.Select("highest_mod_seq").First(&mb, mailboxID).Error; err != nil {
		return 0, err
	}
	return mb.HighestModSeq, nil
}

func appendTx(tx *gorm.DB, mailboxID uint, raw []byte, flags []string, date time.Time) (uint32, error) {
	var mb Mailbox
	if err := tx.First(&mb, mailboxID).Error; err != nil {
		return 0, err
	}
	uid := mb.UIDNext
	modseq := mb.HighestModSeq + 1
	if err := tx.Model(&Mailbox{}).Where("id = ?", mb.ID).
		Updates(map[string]any{"uid_next": uid + 1, "highest_mod_seq": modseq}).Error; err != nil {
		return 0, err
	}
	if date.IsZero() {
		date = time.Now()
	}
	sum := mailmsg.Summarize(raw)
	msg := Message{
		MailboxID: mb.ID, UID: uid, ModSeq: modseq, Flags: JoinFlags(flags), InternalDate: date,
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
// creating the default folders if needed. It enforces the quota.
func (s *Store) AppendToFolder(userID uint, folder string, raw []byte, flags []string) error {
	return s.appendToFolder(userID, folder, raw, flags, true)
}

// DeliverInbound stores a message accepted from the internet. The quota was
// checked when the recipient was accepted (see OverQuota), so one message
// may overshoot it rather than be lost after the SMTP transaction.
func (s *Store) DeliverInbound(userID uint, folder string, raw []byte) error {
	return s.appendToFolder(userID, folder, raw, nil, false)
}

func (s *Store) appendToFolder(userID uint, folder string, raw []byte, flags []string, enforceQuota bool) error {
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
	_, err = s.appendMessage(mb.ID, raw, flags, time.Now(), enforceQuota)
	return err
}

// metaColumns excludes Raw so listings do not load message bodies.
var metaColumns = []string{"id", "mailbox_id", "uid", "mod_seq", "flags", "internal_date", "size", "sender", "subject", "snippet"}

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
	_, err := s.UpdateFlags(id, func([]string) []string { return flags }, 0)
	return err
}

// FlagUpdate is the outcome of UpdateFlags.
type FlagUpdate struct {
	Flags   string
	ModSeq  uint64
	Applied bool // false when UNCHANGEDSINCE failed
}

// UpdateFlags atomically rewrites the flags of a message with fn. When
// unchangedSince is non-zero and the message's mod-sequence is greater, the
// update is refused (CONDSTORE STORE UNCHANGEDSINCE). The mod-sequence only
// advances when the flags actually change.
func (s *Store) UpdateFlags(id uint, fn func(old []string) []string, unchangedSince uint64) (FlagUpdate, error) {
	var res FlagUpdate
	var mailboxID uint
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		var m Message
		if err := tx.Select("id", "mailbox_id", "flags", "mod_seq").First(&m, id).Error; err != nil {
			return notFound(err)
		}
		mailboxID = m.MailboxID
		res = FlagUpdate{Flags: m.Flags, ModSeq: m.ModSeq}
		if unchangedSince > 0 && m.ModSeq > unchangedSince {
			return nil
		}
		res.Applied = true
		flags := JoinFlags(fn(ParseFlags(m.Flags)))
		if flags == m.Flags {
			return nil
		}
		modseq, err := bumpModSeq(tx, m.MailboxID)
		if err != nil {
			return err
		}
		res.Flags, res.ModSeq = flags, modseq
		return tx.Model(&Message{}).Where("id = ?", id).Updates(map[string]any{"flags": flags, "mod_seq": modseq}).Error
	})
	if err == nil && res.Applied && mailboxID != 0 {
		s.notify(mailboxID)
	}
	return res, err
}

// CopyMessages duplicates messages (by id) into destMailboxID.
func (s *Store) CopyMessages(ids []uint, destMailboxID uint) error {
	dest, err := s.GetMailboxByID(destMailboxID)
	if err != nil {
		return err
	}
	var size int64
	if len(ids) > 0 {
		if err := s.DB.Model(&Message{}).Select("COALESCE(SUM(size), 0)").Where("id IN ?", ids).Scan(&size).Error; err != nil {
			return err
		}
	}
	if err := s.checkQuota(dest.UserID, size); err != nil {
		return err
	}
	err = s.DB.Transaction(func(tx *gorm.DB) error {
		return copyTx(tx, ids, destMailboxID)
	})
	if err == nil {
		s.notify(destMailboxID)
	}
	return err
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
	if len(ids) == 0 {
		return nil
	}
	var sources []uint
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if err := copyTx(tx, ids, destMailboxID); err != nil {
			return err
		}
		var err error
		sources, err = deleteTx(tx, ids)
		return err
	})
	if err == nil {
		s.notify(append(sources, destMailboxID)...)
	}
	return err
}

// DeleteMessages permanently removes messages by id.
func (s *Store) DeleteMessages(ids []uint) error {
	if len(ids) == 0 {
		return nil
	}
	var sources []uint
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		sources, err = deleteTx(tx, ids)
		return err
	})
	if err == nil {
		s.notify(sources...)
	}
	return err
}

// deleteTx removes messages and advances the mod-sequence of their
// mailboxes, returning the ids of the mailboxes touched.
func deleteTx(tx *gorm.DB, ids []uint) ([]uint, error) {
	var mailboxes []uint
	if err := tx.Model(&Message{}).Distinct("mailbox_id").Where("id IN ?", ids).Pluck("mailbox_id", &mailboxes).Error; err != nil {
		return nil, err
	}
	if err := tx.Where("id IN ?", ids).Delete(&Message{}).Error; err != nil {
		return nil, err
	}
	for _, mb := range mailboxes {
		if _, err := bumpModSeq(tx, mb); err != nil {
			return nil, err
		}
	}
	return mailboxes, nil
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
