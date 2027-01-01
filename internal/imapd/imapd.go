// Package imapd exposes the store over IMAP4rev1 using go-imap.
package imapd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/backend"
	"github.com/emersion/go-imap/backend/backendutil"
	"github.com/emersion/go-imap/server"
	"github.com/emersion/go-message"
	"github.com/emersion/go-message/textproto"

	"sojebsikder/go-smtp-server/internal/config"
	"sojebsikder/go-smtp-server/internal/ratelimit"
	"sojebsikder/go-smtp-server/internal/store"
)

// Backend implements backend.Backend on top of the store.
type Backend struct {
	Store *store.Store
	Cfg   *config.Config
	Log   *slog.Logger

	failures *ratelimit.FailureLimiter
}

// NewBackend creates the IMAP backend.
func NewBackend(st *store.Store, cfg *config.Config, log *slog.Logger) *Backend {
	return &Backend{Store: st, Cfg: cfg, Log: log, failures: ratelimit.NewFailureLimiter(10, 15*time.Minute)}
}

// NewServer builds an IMAP server. tlsCfg enables STARTTLS; without it
// plaintext LOGIN is allowed (development only).
func NewServer(be *Backend, tlsCfg *tls.Config) *server.Server {
	s := server.New(be)
	s.TLSConfig = tlsCfg
	s.AllowInsecureAuth = tlsCfg == nil
	s.AutoLogout = 30 * time.Minute
	s.MaxLiteralSize = uint32(min(be.Cfg.MaxMessageBytes, 1<<31))
	s.ErrorLog = logAdapter{be.Log.With("component", "imap")}
	return s
}

// Serve runs s on ln until ctx is cancelled.
func Serve(ctx context.Context, s *server.Server, ln net.Listener, log *slog.Logger) {
	go func() {
		<-ctx.Done()
		s.Close()
	}()
	if err := s.Serve(ln); err != nil && ctx.Err() == nil {
		log.Error("IMAP server stopped", "addr", ln.Addr().String(), "err", err)
	}
}

var errTooManyFailures = errors.New("too many failed login attempts, try again later")

// Login authenticates a user.
func (b *Backend) Login(ci *imap.ConnInfo, username, password string) (backend.User, error) {
	ip := ""
	if ci != nil {
		ip = ratelimit.IP(ci.RemoteAddr)
	}
	if b.failures.Blocked(ip) {
		return nil, errTooManyFailures
	}
	u, err := b.Store.Authenticate(username, password)
	if err != nil {
		b.failures.Fail(ip)
		b.Log.Warn("IMAP login failed", "ip", ip, "user", username)
		return nil, backend.ErrInvalidCredentials
	}
	b.failures.Reset(ip)
	if err := b.Store.EnsureDefaultMailboxes(u.ID); err != nil {
		return nil, err
	}
	return &user{b: b, u: u}, nil
}

type user struct {
	b *Backend
	u *store.User
}

func (u *user) Username() string { return u.u.Address }

func (u *user) ListMailboxes(subscribed bool) ([]backend.Mailbox, error) {
	mbs, err := u.b.Store.ListMailboxes(u.u.ID)
	if err != nil {
		return nil, err
	}
	out := make([]backend.Mailbox, 0, len(mbs))
	for _, mb := range mbs {
		if subscribed && !mb.Subscribed {
			continue
		}
		out = append(out, &mailbox{b: u.b, mb: mb})
	}
	return out, nil
}

func (u *user) GetMailbox(name string) (backend.Mailbox, error) {
	mb, err := u.b.Store.GetMailbox(u.u.ID, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return &mailbox{b: u.b, mb: *mb}, nil
}

func (u *user) CreateMailbox(name string) error {
	return mapErr(u.b.Store.CreateMailbox(u.u.ID, name))
}

func (u *user) DeleteMailbox(name string) error {
	return mapErr(u.b.Store.DeleteMailbox(u.u.ID, name))
}

func (u *user) RenameMailbox(existing, newName string) error {
	return mapErr(u.b.Store.RenameMailbox(u.u.ID, existing, newName))
}

func (u *user) Logout() error { return nil }

func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return backend.ErrNoSuchMailbox
	case errors.Is(err, store.ErrExists):
		return backend.ErrMailboxAlreadyExists
	case errors.Is(err, store.ErrProtectedName):
		return errors.New("this mailbox cannot be deleted or renamed")
	case errors.Is(err, store.ErrInvalidInput):
		return errors.New("invalid mailbox name")
	}
	return err
}

type mailbox struct {
	b  *Backend
	mb store.Mailbox
}

var permanentFlags = []string{imap.SeenFlag, imap.AnsweredFlag, imap.FlaggedFlag, imap.DeletedFlag, imap.DraftFlag}

func (m *mailbox) Name() string { return m.mb.Name }

func (m *mailbox) Info() (*imap.MailboxInfo, error) {
	info := &imap.MailboxInfo{Delimiter: "/", Name: m.mb.Name}
	if m.mb.SpecialUse != "" {
		info.Attributes = []string{m.mb.SpecialUse}
	}
	return info, nil
}

func (m *mailbox) Status(items []imap.StatusItem) (*imap.MailboxStatus, error) {
	mb, err := m.b.Store.GetMailboxByID(m.mb.ID)
	if err != nil {
		return nil, err
	}
	metas, err := m.b.Store.ListMessageMeta(mb.ID)
	if err != nil {
		return nil, err
	}
	st := imap.NewMailboxStatus(mb.Name, items)
	st.Flags = permanentFlags
	st.PermanentFlags = append(append([]string{}, permanentFlags...), `\*`)
	for _, it := range items {
		switch it {
		case imap.StatusMessages:
			st.Messages = uint32(len(metas))
		case imap.StatusRecent:
			st.Recent = 0
		case imap.StatusUidNext:
			st.UidNext = mb.UIDNext
		case imap.StatusUidValidity:
			st.UidValidity = mb.UIDValidity
		case imap.StatusUnseen:
			for i, msg := range metas {
				if !store.HasFlag(msg.Flags, imap.SeenFlag) {
					if st.UnseenSeqNum == 0 {
						st.UnseenSeqNum = uint32(i + 1)
					}
					st.Unseen++
				}
			}
		}
	}
	return st, nil
}

func (m *mailbox) SetSubscribed(sub bool) error {
	m.mb.Subscribed = sub
	return m.b.Store.SetSubscribed(m.mb.ID, sub)
}

func (m *mailbox) Check() error { return nil }

// selection resolves a (possibly dynamic, "*") sequence set against the
// current mailbox contents and returns the matching messages with their
// sequence numbers.
func (m *mailbox) selection(uid bool, seqset *imap.SeqSet) ([]store.Message, []uint32, error) {
	metas, err := m.b.Store.ListMessageMeta(m.mb.ID)
	if err != nil {
		return nil, nil, err
	}
	var max uint32
	if len(metas) > 0 {
		if uid {
			max = metas[len(metas)-1].UID
		} else {
			max = uint32(len(metas))
		}
	}
	set := resolveStar(seqset, max)
	var msgs []store.Message
	var seqs []uint32
	for i, msg := range metas {
		seq := uint32(i + 1)
		id := seq
		if uid {
			id = msg.UID
		}
		if set.Contains(id) {
			msgs = append(msgs, msg)
			seqs = append(seqs, seq)
		}
	}
	return msgs, seqs, nil
}

func resolveStar(in *imap.SeqSet, max uint32) *imap.SeqSet {
	if in == nil || !in.Dynamic() {
		return in
	}
	out := new(imap.SeqSet)
	for _, s := range in.Set {
		start, stop := s.Start, s.Stop
		if start == 0 {
			start = max
		}
		if stop == 0 {
			stop = max
		}
		if start > stop {
			start, stop = stop, start
		}
		if start > 0 {
			out.AddRange(start, stop)
		}
	}
	return out
}

func needsBody(items []imap.FetchItem) (body, markSeen bool) {
	for _, it := range items {
		switch it {
		case imap.FetchFlags, imap.FetchInternalDate, imap.FetchRFC822Size, imap.FetchUid:
		case imap.FetchEnvelope, imap.FetchBody, imap.FetchBodyStructure, imap.FetchRFC822Header:
			body = true
		case imap.FetchRFC822, imap.FetchRFC822Text:
			body, markSeen = true, true
		default:
			body = true
			if sec, err := imap.ParseBodySectionName(it); err == nil && !sec.Peek {
				markSeen = true
			}
		}
	}
	return
}

func (m *mailbox) ListMessages(uid bool, seqset *imap.SeqSet, items []imap.FetchItem, ch chan<- *imap.Message) error {
	defer close(ch)
	msgs, seqs, err := m.selection(uid, seqset)
	if err != nil {
		return err
	}
	loadBody, markSeen := needsBody(items)
	for i, msg := range msgs {
		if markSeen && !store.HasFlag(msg.Flags, imap.SeenFlag) {
			flags := append(store.ParseFlags(msg.Flags), imap.SeenFlag)
			if err := m.b.Store.SetMessageFlags(msg.ID, flags); err == nil {
				msg.Flags = store.JoinFlags(flags)
			}
		}
		var raw []byte
		if loadBody {
			if raw, err = m.b.Store.GetRaw(msg.ID); err != nil {
				return err
			}
		}
		fetched, err := fetch(msg, raw, seqs[i], items)
		if err != nil {
			m.b.Log.Warn("IMAP fetch failed", "message_id", msg.ID, "err", err)
			continue
		}
		ch <- fetched
	}
	return nil
}

func fetch(msg store.Message, raw []byte, seq uint32, items []imap.FetchItem) (*imap.Message, error) {
	out := imap.NewMessage(seq, items)
	headerAndBody := func() (textproto.Header, io.Reader, error) {
		br := bufio.NewReader(bytes.NewReader(raw))
		h, err := textproto.ReadHeader(br)
		return h, br, err
	}
	for _, it := range items {
		switch it {
		case imap.FetchEnvelope:
			h, _, err := headerAndBody()
			if err != nil {
				return nil, err
			}
			if out.Envelope, err = backendutil.FetchEnvelope(h); err != nil {
				return nil, err
			}
		case imap.FetchBody, imap.FetchBodyStructure:
			h, body, err := headerAndBody()
			if err != nil {
				return nil, err
			}
			if out.BodyStructure, err = backendutil.FetchBodyStructure(h, body, it == imap.FetchBodyStructure); err != nil {
				return nil, err
			}
		case imap.FetchFlags:
			out.Flags = store.ParseFlags(msg.Flags)
		case imap.FetchInternalDate:
			out.InternalDate = msg.InternalDate
		case imap.FetchRFC822Size:
			out.Size = msg.Size
		case imap.FetchUid:
			out.Uid = msg.UID
		default:
			sec, err := imap.ParseBodySectionName(it)
			if err != nil {
				continue
			}
			h, body, err := headerAndBody()
			if err != nil {
				return nil, err
			}
			l, err := backendutil.FetchBodySection(h, body, sec)
			if err != nil {
				// RFC 3501: a missing section returns an empty string
				l = bytes.NewReader(nil)
			}
			out.Body[sec] = l
		}
	}
	return out, nil
}

func (m *mailbox) SearchMessages(uid bool, c *imap.SearchCriteria) ([]uint32, error) {
	metas, err := m.b.Store.ListMessageMeta(m.mb.ID)
	if err != nil {
		return nil, err
	}
	onlyFlags := criteriaFlagsOnly(c)
	var ids []uint32
	for i, msg := range metas {
		seq := uint32(i + 1)
		var e *message.Entity
		if onlyFlags {
			e, _ = message.Read(strings.NewReader("\r\n"))
		} else {
			raw, err := m.b.Store.GetRaw(msg.ID)
			if err != nil {
				return nil, err
			}
			if e, err = message.Read(bytes.NewReader(raw)); err != nil && e == nil {
				continue
			}
		}
		ok, err := backendutil.Match(e, seq, msg.UID, msg.InternalDate, store.ParseFlags(msg.Flags), c)
		if err != nil || !ok {
			continue
		}
		if uid {
			ids = append(ids, msg.UID)
		} else {
			ids = append(ids, seq)
		}
	}
	return ids, nil
}

// criteriaFlagsOnly reports whether a search can be answered without bodies.
func criteriaFlagsOnly(c *imap.SearchCriteria) bool {
	if c == nil {
		return true
	}
	if len(c.Header) > 0 || len(c.Body) > 0 || len(c.Text) > 0 || c.Larger > 0 || c.Smaller > 0 ||
		!c.SentSince.IsZero() || !c.SentBefore.IsZero() {
		return false
	}
	for _, n := range c.Not {
		if !criteriaFlagsOnly(n) {
			return false
		}
	}
	for _, or := range c.Or {
		if !criteriaFlagsOnly(or[0]) || !criteriaFlagsOnly(or[1]) {
			return false
		}
	}
	return true
}

func (m *mailbox) CreateMessage(flags []string, date time.Time, body imap.Literal) error {
	raw, err := io.ReadAll(io.LimitReader(body, m.b.Cfg.MaxMessageBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > m.b.Cfg.MaxMessageBytes {
		return fmt.Errorf("message exceeds %d bytes", m.b.Cfg.MaxMessageBytes)
	}
	_, err = m.b.Store.AppendMessage(m.mb.ID, raw, flags, date)
	return err
}

func (m *mailbox) UpdateMessagesFlags(uid bool, seqset *imap.SeqSet, op imap.FlagsOp, flags []string) error {
	msgs, _, err := m.selection(uid, seqset)
	if err != nil {
		return err
	}
	for _, msg := range msgs {
		updated := backendutil.UpdateFlags(store.ParseFlags(msg.Flags), op, flags)
		if err := m.b.Store.SetMessageFlags(msg.ID, updated); err != nil {
			return err
		}
	}
	return nil
}

func (m *mailbox) destID(dest string) (uint, error) {
	mb, err := m.b.Store.GetMailbox(m.mb.UserID, dest)
	if err != nil {
		return 0, mapErr(err)
	}
	return mb.ID, nil
}

func ids(msgs []store.Message) []uint {
	out := make([]uint, len(msgs))
	for i, m := range msgs {
		out[i] = m.ID
	}
	return out
}

func (m *mailbox) CopyMessages(uid bool, seqset *imap.SeqSet, dest string) error {
	destID, err := m.destID(dest)
	if err != nil {
		return err
	}
	msgs, _, err := m.selection(uid, seqset)
	if err != nil {
		return err
	}
	return m.b.Store.CopyMessages(ids(msgs), destID)
}

// MoveMessages implements the MOVE extension (RFC 6851).
func (m *mailbox) MoveMessages(uid bool, seqset *imap.SeqSet, dest string) error {
	destID, err := m.destID(dest)
	if err != nil {
		return err
	}
	msgs, _, err := m.selection(uid, seqset)
	if err != nil {
		return err
	}
	return m.b.Store.MoveMessages(ids(msgs), destID)
}

func (m *mailbox) Expunge() error {
	metas, err := m.b.Store.ListMessageMeta(m.mb.ID)
	if err != nil {
		return err
	}
	var del []uint
	for _, msg := range metas {
		if store.HasFlag(msg.Flags, imap.DeletedFlag) {
			del = append(del, msg.ID)
		}
	}
	return m.b.Store.DeleteMessages(del)
}

type logAdapter struct{ l *slog.Logger }

func (a logAdapter) Printf(format string, v ...any) { a.l.Debug(fmt.Sprintf(format, v...)) }
func (a logAdapter) Println(v ...any)               { a.l.Debug(strings.TrimSpace(fmt.Sprintln(v...))) }
