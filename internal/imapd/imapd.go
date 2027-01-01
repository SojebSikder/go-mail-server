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
	// Enable drops extensions that override MOVE/IDLE/UNSELECT, so the
	// extension only starts handing out commands once it is registered.
	ext := &extension{}
	s.Enable(ext)
	ext.armed = true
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

// user is one logged-in IMAP connection.
type user struct {
	b *Backend
	u *store.User

	// condstore is set once the client used a CONDSTORE-enabling command
	// (RFC 7162 3.1); MODSEQ is then reported with every flag change.
	condstore bool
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
		out = append(out, &mailbox{b: u.b, u: u, mb: mb})
	}
	return out, nil
}

func (u *user) GetMailbox(name string) (backend.Mailbox, error) {
	mb, err := u.b.Store.GetMailbox(u.u.ID, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return &mailbox{b: u.b, u: u, mb: *mb}, nil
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

// entry is a message as known to the client of one IMAP session.
type entry struct {
	id     uint
	uid    uint32
	modseq uint64 // last mod-sequence the client has been told about
}

type mailbox struct {
	b  *Backend
	u  *user
	mb store.Mailbox

	// Only used while selected: the messages the client knows, in sequence
	// number order. Sequence numbers are resolved against this snapshot, so
	// they change only when the client is told (EXPUNGE/EXISTS responses from
	// poll), whatever other sessions or SMTP delivery do meanwhile.
	snap     []entry
	maxUID   uint32 // highest UID announced to the client
	readOnly bool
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

// Status serves STATUS for any mailbox, straight from the database.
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
		case statusHighestModSeq:
			m.u.condstore = true
			st.Items[it] = modSeqAtom(mb.HighestModSeq)
		}
	}
	return st, nil
}

func (m *mailbox) SetSubscribed(sub bool) error {
	m.mb.Subscribed = sub
	return m.b.Store.SetSubscribed(m.mb.ID, sub)
}

func (m *mailbox) Check() error { return nil }

// open takes the snapshot when the mailbox is selected and returns the
// sequence number of the first unseen message (0 if none).
func (m *mailbox) open() (firstUnseen uint32, err error) {
	// Read the mailbox row before the messages: the HIGHESTMODSEQ reported
	// can then never cover a change the snapshot does not reflect.
	mb, err := m.b.Store.GetMailboxByID(m.mb.ID)
	if err != nil {
		return 0, err
	}
	m.mb = *mb
	metas, err := m.b.Store.ListMessageMeta(mb.ID)
	if err != nil {
		return 0, err
	}
	m.snap = make([]entry, len(metas))
	m.maxUID = 0
	for i, msg := range metas {
		m.snap[i] = entry{id: msg.ID, uid: msg.UID, modseq: msg.ModSeq}
		m.maxUID = msg.UID
		if firstUnseen == 0 && !store.HasFlag(msg.Flags, imap.SeenFlag) {
			firstUnseen = uint32(i + 1)
		}
	}
	return firstUnseen, nil
}

// current loads the messages of the mailbox keyed by id.
func (m *mailbox) current() (map[uint]store.Message, []store.Message, error) {
	metas, err := m.b.Store.ListMessageMeta(m.mb.ID)
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[uint]store.Message, len(metas))
	for _, msg := range metas {
		byID[msg.ID] = msg
	}
	return byID, metas, nil
}

// selection resolves a (possibly dynamic, "*") sequence or UID set against
// the snapshot. It returns the snapshot positions of the matching messages
// and their current metadata; messages deleted meanwhile are skipped.
func (m *mailbox) selection(uid bool, seqset *imap.SeqSet) ([]int, []store.Message, error) {
	byID, _, err := m.current()
	if err != nil {
		return nil, nil, err
	}
	var max uint32
	if n := len(m.snap); n > 0 {
		if uid {
			max = m.snap[n-1].uid
		} else {
			max = uint32(n)
		}
	}
	set := resolveStar(seqset, max)
	var pos []int
	var msgs []store.Message
	for i, e := range m.snap {
		id := uint32(i + 1)
		if uid {
			id = e.uid
		}
		if !set.Contains(id) {
			continue
		}
		if msg, ok := byID[e.id]; ok {
			pos = append(pos, i)
			msgs = append(msgs, msg)
		}
	}
	return pos, msgs, nil
}

// resolveStar replaces "*" in a sequence set with the largest number in use.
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

// poll brings the snapshot up to date and returns the untagged responses
// that tell the client: EXPUNGE for removed messages, FETCH for flag
// changes made elsewhere and EXISTS for new messages. With expunge false,
// removed messages stay in the snapshot (and are skipped by commands):
// RFC 3501 7.4.1 forbids EXPUNGE responses during FETCH, STORE and SEARCH,
// while EXISTS and FETCH responses are allowed.
func (m *mailbox) poll(expunge bool) ([]imap.WriterTo, error) {
	byID, metas, err := m.current()
	if err != nil {
		return nil, err
	}
	var out []imap.WriterTo
	// from the end, so each number is valid at the time it is sent
	for i := len(m.snap) - 1; i >= 0 && expunge; i-- {
		if _, ok := byID[m.snap[i].id]; !ok {
			out = append(out, imap.NewUntaggedResp([]interface{}{uint32(i + 1), imap.RawString("EXPUNGE")}))
			m.snap = append(m.snap[:i], m.snap[i+1:]...)
		}
	}
	for i := range m.snap {
		msg, ok := byID[m.snap[i].id]
		if ok && msg.ModSeq > m.snap[i].modseq {
			m.snap[i].modseq = msg.ModSeq
			out = append(out, m.flagsResp(uint32(i+1), msg, true, true))
		}
	}
	added := false
	for _, msg := range metas {
		if msg.UID > m.maxUID {
			m.snap = append(m.snap, entry{id: msg.ID, uid: msg.UID, modseq: msg.ModSeq})
			m.maxUID = msg.UID
			added = true
		}
	}
	if added {
		out = append(out, imap.NewUntaggedResp([]interface{}{uint32(len(m.snap)), imap.RawString("EXISTS")}))
	}
	return out, nil
}

// flagsResp builds "* seq FETCH (UID u FLAGS (...) MODSEQ (n))", adding
// MODSEQ only once CONDSTORE is enabled.
func (m *mailbox) flagsResp(seq uint32, msg store.Message, withUID, withFlags bool) imap.WriterTo {
	var fields []interface{}
	if withUID {
		fields = append(fields, imap.RawString("UID"), msg.UID)
	}
	if withFlags {
		flags := store.ParseFlags(msg.Flags)
		list := make([]interface{}, len(flags))
		for i, f := range flags {
			list[i] = imap.RawString(f)
		}
		fields = append(fields, imap.RawString("FLAGS"), list)
	}
	if m.u.condstore {
		fields = append(fields, imap.RawString("MODSEQ"), []interface{}{modSeqAtom(msg.ModSeq)})
	}
	return imap.NewUntaggedResp([]interface{}{seq, imap.RawString("FETCH"), fields})
}

func needsBody(items []imap.FetchItem) (body, markSeen bool) {
	for _, it := range items {
		switch it {
		case imap.FetchFlags, imap.FetchInternalDate, imap.FetchRFC822Size, imap.FetchUid, fetchModSeq:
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

func hasItem(items []imap.FetchItem, item imap.FetchItem) bool {
	for _, it := range items {
		if it == item {
			return true
		}
	}
	return false
}

func (m *mailbox) ListMessages(uid bool, seqset *imap.SeqSet, items []imap.FetchItem, ch chan<- *imap.Message) error {
	defer close(ch)
	return m.listMessages(uid, seqset, items, 0, false, ch)
}

// listMessages serves FETCH. changedSince > 0 restricts it to messages
// changed after that mod-sequence (CONDSTORE CHANGEDSINCE); withModSeq adds
// the MODSEQ item.
func (m *mailbox) listMessages(uid bool, seqset *imap.SeqSet, items []imap.FetchItem, changedSince uint64, withModSeq bool, ch chan<- *imap.Message) error {
	pos, msgs, err := m.selection(uid, seqset)
	if err != nil {
		return err
	}
	loadBody, markSeen := needsBody(items)
	markSeen = markSeen && !m.readOnly
	for k, msg := range msgs {
		if changedSince > 0 && msg.ModSeq <= changedSince {
			continue
		}
		e := &m.snap[pos[k]]
		its := items
		if markSeen && !store.HasFlag(msg.Flags, imap.SeenFlag) {
			res, err := m.b.Store.UpdateFlags(msg.ID, func(f []string) []string { return append(f, imap.SeenFlag) }, 0)
			if err == nil {
				msg.Flags, msg.ModSeq = res.Flags, res.ModSeq
				// RFC 3501 6.4.5: report the implicit \Seen change
				if !hasItem(its, imap.FetchFlags) {
					its = append(append([]imap.FetchItem{}, its...), imap.FetchFlags)
				}
			}
		}
		if hasItem(its, imap.FetchFlags) && msg.ModSeq > e.modseq {
			e.modseq = msg.ModSeq // the client now has the current flags
		}
		var raw []byte
		if loadBody {
			if raw, err = m.b.Store.GetRaw(msg.ID); err != nil {
				return err
			}
		}
		fetched, err := fetch(msg, raw, uint32(pos[k]+1), its)
		if err != nil {
			m.b.Log.Warn("IMAP fetch failed", "message_id", msg.ID, "err", err)
			continue
		}
		if withModSeq {
			fetched.Items[fetchModSeq] = []interface{}{modSeqAtom(msg.ModSeq)}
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
		case fetchModSeq:
			// filled in by the caller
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
	ids, _, err := m.search(uid, c, 0)
	return ids, err
}

// search matches the snapshot against c, skipping messages whose
// mod-sequence is below minModSeq (CONDSTORE MODSEQ criterion). It also
// returns the highest mod-sequence among the matches.
func (m *mailbox) search(uid bool, c *imap.SearchCriteria, minModSeq uint64) ([]uint32, uint64, error) {
	byID, _, err := m.current()
	if err != nil {
		return nil, 0, err
	}
	onlyFlags := criteriaFlagsOnly(c)
	var ids []uint32
	var highest uint64
	for i, e := range m.snap {
		msg, ok := byID[e.id]
		if !ok || msg.ModSeq < minModSeq {
			continue
		}
		seq := uint32(i + 1)
		var ent *message.Entity
		if onlyFlags {
			ent, _ = message.Read(strings.NewReader("\r\n"))
		} else {
			raw, err := m.b.Store.GetRaw(msg.ID)
			if err != nil {
				return nil, 0, err
			}
			if ent, err = message.Read(bytes.NewReader(raw)); err != nil && ent == nil {
				continue
			}
		}
		if ok, err := backendutil.Match(ent, seq, msg.UID, msg.InternalDate, store.ParseFlags(msg.Flags), c); err != nil || !ok {
			continue
		}
		if uid {
			ids = append(ids, msg.UID)
		} else {
			ids = append(ids, seq)
		}
		highest = max(highest, msg.ModSeq)
	}
	return ids, highest, nil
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
		return &imap.ErrStatusResp{Resp: &imap.StatusResp{Type: imap.StatusRespNo, Code: "TOOBIG",
			Info: fmt.Sprintf("message exceeds %d bytes", m.b.Cfg.MaxMessageBytes)}}
	}
	_, err = m.b.Store.AppendMessage(m.mb.ID, raw, flags, date)
	return quotaErr(err)
}

func (m *mailbox) UpdateMessagesFlags(uid bool, seqset *imap.SeqSet, op imap.FlagsOp, flags []string) error {
	_, msgs, err := m.selection(uid, seqset)
	if err != nil {
		return err
	}
	for _, msg := range msgs {
		fn := func(old []string) []string { return backendutil.UpdateFlags(old, op, flags) }
		if _, err := m.b.Store.UpdateFlags(msg.ID, fn, 0); err != nil {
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
	_, msgs, err := m.selection(uid, seqset)
	if err != nil {
		return err
	}
	return quotaErr(m.b.Store.CopyMessages(ids(msgs), destID))
}

// MoveMessages implements the MOVE extension (RFC 6851). The EXPUNGE
// responses are sent by the poll that follows the command.
func (m *mailbox) MoveMessages(uid bool, seqset *imap.SeqSet, dest string) error {
	destID, err := m.destID(dest)
	if err != nil {
		return err
	}
	if destID == m.mb.ID {
		return nil
	}
	_, msgs, err := m.selection(uid, seqset)
	if err != nil {
		return err
	}
	return m.b.Store.MoveMessages(ids(msgs), destID)
}

// Expunge permanently removes the \Deleted messages the client knows about.
func (m *mailbox) Expunge() error {
	byID, _, err := m.current()
	if err != nil {
		return err
	}
	var del []uint
	for _, e := range m.snap {
		if msg, ok := byID[e.id]; ok && store.HasFlag(msg.Flags, imap.DeletedFlag) {
			del = append(del, msg.ID)
		}
	}
	return m.b.Store.DeleteMessages(del)
}

type logAdapter struct{ l *slog.Logger }

func (a logAdapter) Printf(format string, v ...any) { a.l.Debug(fmt.Sprintf(format, v...)) }
func (a logAdapter) Println(v ...any)               { a.l.Debug(strings.TrimSpace(fmt.Sprintln(v...))) }
