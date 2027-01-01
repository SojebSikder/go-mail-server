package imapd

import (
	"bufio"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/backend"
	"github.com/emersion/go-imap/backend/backendutil"
	"github.com/emersion/go-imap/commands"
	"github.com/emersion/go-imap/responses"
	"github.com/emersion/go-imap/server"

	"sojebsikder/go-smtp-server/internal/store"
)

// go-imap v1 only knows a backend-wide update channel and has no per-session
// view of a mailbox, so this extension replaces the commands that depend on
// one: sequence numbers come from each session's snapshot, changes made
// elsewhere are pushed during IDLE (and reported on NOOP/CHECK and after
// commands that change the mailbox), and CONDSTORE (RFC 7162) is added on top.

const (
	capCondStore                        = "CONDSTORE"
	statusHighestModSeq imap.StatusItem = "HIGHESTMODSEQ"
	fetchModSeq         imap.FetchItem  = "MODSEQ"
)

type extension struct{ armed bool }

func (e *extension) Capabilities(server.Conn) []string {
	return []string{"ENABLE", capCondStore}
}

func (e *extension) Command(name string) server.HandlerFactory {
	if !e.armed {
		return nil
	}
	switch name {
	case "SELECT":
		return func() server.Handler { return &selectCmd{} }
	case "EXAMINE":
		return func() server.Handler { h := &selectCmd{}; h.ReadOnly = true; return h }
	case "ENABLE":
		return func() server.Handler { return &enableCmd{} }
	case "FETCH":
		return func() server.Handler { return &fetchCmd{} }
	case "STORE":
		return func() server.Handler { return &storeCmd{} }
	case "SEARCH":
		return func() server.Handler { return &searchCmd{} }
	case "IDLE":
		return func() server.Handler { return &idleCmd{} }
	case "NOOP", "CHECK":
		return func() server.Handler { return &pollAfter{Handler: &server.Noop{}} }
	case "EXPUNGE":
		return func() server.Handler { return &expungeCmd{} }
	case "CLOSE":
		return func() server.Handler { return &closeCmd{} }
	case "APPEND":
		return func() server.Handler { return &appendCmd{} }
	case "COPY":
		return func() server.Handler { return &pollAfter{Handler: &server.Copy{}} }
	case "MOVE":
		return func() server.Handler { return &pollAfter{Handler: &server.Move{}} }
	}
	return nil
}

func sessionUser(conn server.Conn) *user {
	u, _ := conn.Context().User.(*user)
	return u
}

func selected(conn server.Conn) *mailbox {
	m, _ := conn.Context().Mailbox.(*mailbox)
	return m
}

// respList writes several responses with a single flush.
type respList []imap.WriterTo

func (l respList) WriteTo(w *imap.Writer) error {
	for _, r := range l {
		if err := r.WriteTo(w); err != nil {
			return err
		}
	}
	return nil
}

// flush reports pending changes of the selected mailbox to the client.
func flush(conn server.Conn) error { return report(conn, true) }

// announce reports new messages and flag changes but no expunges, for use
// at the start of FETCH, STORE and SEARCH. Clients that poll with
// "UID FETCH n:*" instead of NOOP or IDLE thus still see new mail.
func announce(conn server.Conn) error { return report(conn, false) }

func report(conn server.Conn, expunge bool) error {
	m := selected(conn)
	if m == nil {
		return nil
	}
	resps, err := m.poll(expunge)
	if err != nil || len(resps) == 0 {
		return err
	}
	return conn.WriteResp(respList(resps))
}

func modSeqAtom(n uint64) imap.RawString { return imap.RawString(strconv.FormatUint(n, 10)) }

func parseModSeq(f interface{}) (uint64, error) {
	var s string
	switch v := f.(type) {
	case string:
		s = v
	case imap.RawString:
		s = string(v)
	case uint32:
		return uint64(v), nil
	}
	n, err := strconv.ParseUint(s, 10, 63)
	if err != nil {
		return 0, fmt.Errorf("invalid mod-sequence %v", f)
	}
	return n, nil
}

func quotaErr(err error) error {
	if errors.Is(err, store.ErrQuotaExceeded) {
		return &imap.ErrStatusResp{Resp: &imap.StatusResp{Type: imap.StatusRespNo, Code: "OVERQUOTA", Info: "Mailbox quota exceeded"}}
	}
	return err
}

// pollAfter runs a built-in command, then reports the resulting changes
// (e.g. the EXPUNGEs of MOVE, RFC 6851 3.3).
type pollAfter struct{ server.Handler }

func (h *pollAfter) Handle(conn server.Conn) error {
	if err := h.Handler.Handle(conn); err != nil {
		return err
	}
	return flush(conn)
}

func (h *pollAfter) UidHandle(conn server.Conn) error {
	uh, ok := h.Handler.(server.UidHandler)
	if !ok {
		return errors.New("Command unsupported with UID")
	}
	if err := uh.UidHandle(conn); err != nil {
		return err
	}
	return flush(conn)
}

// selectCmd is SELECT/EXAMINE with the (CONDSTORE) parameter and the
// HIGHESTMODSEQ response code.
type selectCmd struct {
	commands.Select
	condstore bool
}

func (c *selectCmd) Parse(fields []interface{}) error {
	if len(fields) > 1 {
		params, ok := fields[1].([]interface{})
		if !ok {
			return errors.New("SELECT parameters must be a list")
		}
		for _, p := range params {
			if s, _ := p.(string); !strings.EqualFold(s, capCondStore) {
				return fmt.Errorf("unsupported SELECT parameter %v", p)
			}
			c.condstore = true
		}
		fields = fields[:1]
	}
	return c.Select.Parse(fields)
}

func (c *selectCmd) Handle(conn server.Conn) error {
	ctx := conn.Context()
	// a failed SELECT leaves no mailbox selected (RFC 3501 6.3.1)
	ctx.Mailbox = nil
	ctx.MailboxReadOnly = false
	u := sessionUser(conn)
	if u == nil {
		return server.ErrNotAuthenticated
	}
	if c.condstore {
		u.condstore = true
	}
	mbox, err := u.GetMailbox(c.Mailbox)
	if err != nil {
		return err
	}
	m := mbox.(*mailbox)
	m.readOnly = c.ReadOnly
	unseen, err := m.open()
	if err != nil {
		return err
	}

	st := imap.NewMailboxStatus(m.mb.Name, []imap.StatusItem{
		imap.StatusMessages, imap.StatusRecent, imap.StatusUidNext, imap.StatusUidValidity,
	})
	st.Flags = permanentFlags
	st.PermanentFlags = append(append([]string{}, permanentFlags...), `\*`)
	if m.readOnly {
		st.PermanentFlags = []string{}
	}
	st.Messages = uint32(len(m.snap))
	st.UnseenSeqNum = unseen
	st.UidNext = m.mb.UIDNext
	st.UidValidity = m.mb.UIDValidity
	err = conn.WriteResp(respList{
		&responses.Select{Mailbox: st},
		&imap.StatusResp{Type: imap.StatusRespOk, Code: "HIGHESTMODSEQ",
			Arguments: []interface{}{modSeqAtom(m.mb.HighestModSeq)}, Info: "Highest"},
	})
	if err != nil {
		return err
	}

	ctx.Mailbox = m
	ctx.MailboxReadOnly = m.readOnly
	code := imap.CodeReadWrite
	if m.readOnly {
		code = imap.CodeReadOnly
	}
	return &imap.ErrStatusResp{Resp: &imap.StatusResp{Type: imap.StatusRespOk, Code: code}}
}

// enableCmd is ENABLE (RFC 5161); only CONDSTORE can be enabled.
type enableCmd struct{ caps []string }

func (c *enableCmd) Parse(fields []interface{}) error {
	if len(fields) == 0 {
		return errors.New("Missing capability")
	}
	for _, f := range fields {
		s, ok := f.(string)
		if !ok {
			return errors.New("Capability must be an atom")
		}
		c.caps = append(c.caps, strings.ToUpper(s))
	}
	return nil
}

func (c *enableCmd) Handle(conn server.Conn) error {
	u := sessionUser(conn)
	if u == nil {
		return server.ErrNotAuthenticated
	}
	fields := []interface{}{imap.RawString("ENABLED")}
	for _, name := range c.caps {
		if name == capCondStore && !u.condstore {
			u.condstore = true
			fields = append(fields, imap.RawString(capCondStore))
		}
	}
	return conn.WriteResp(imap.NewUntaggedResp(fields))
}

// fetchCmd is FETCH with the MODSEQ item and the CHANGEDSINCE modifier.
type fetchCmd struct {
	commands.Fetch
	changedSince uint64
}

func (c *fetchCmd) Parse(fields []interface{}) error {
	if len(fields) > 2 {
		mods, ok := fields[2].([]interface{})
		if !ok || len(mods) != 2 {
			return errors.New("invalid FETCH modifier")
		}
		if name, _ := mods[0].(string); !strings.EqualFold(name, "CHANGEDSINCE") {
			return fmt.Errorf("unsupported FETCH modifier %v", mods[0])
		}
		n, err := parseModSeq(mods[1])
		if err != nil {
			return err
		}
		c.changedSince = n
		fields = fields[:2]
	}
	return c.Fetch.Parse(fields)
}

func (c *fetchCmd) handle(uid bool, conn server.Conn) error {
	m := selected(conn)
	if m == nil {
		return server.ErrNoMailboxSelected
	}
	withModSeq := c.changedSince > 0 || hasItem(c.Items, fetchModSeq)
	if withModSeq {
		m.u.condstore = true
	}
	if err := announce(conn); err != nil {
		return err
	}

	ch := make(chan *imap.Message)
	done := make(chan error, 1)
	go func() {
		done <- conn.WriteResp(&responses.Fetch{Messages: ch})
		for range ch {
		}
	}()
	err := m.listMessages(uid, c.SeqSet, c.Items, c.changedSince, withModSeq, ch)
	close(ch)
	if werr := <-done; err == nil {
		err = werr
	}
	return err
}

func (c *fetchCmd) Handle(conn server.Conn) error { return c.handle(false, conn) }

func (c *fetchCmd) UidHandle(conn server.Conn) error {
	if !hasItem(c.Items, imap.FetchUid) {
		c.Items = append(c.Items, imap.FetchUid)
	}
	return c.handle(true, conn)
}

// storeCmd is STORE with the UNCHANGEDSINCE modifier.
type storeCmd struct {
	commands.Store
	unchangedSince *uint64
}

func (c *storeCmd) Parse(fields []interface{}) error {
	if len(fields) > 1 {
		if mods, ok := fields[1].([]interface{}); ok {
			if len(mods) != 2 {
				return errors.New("invalid STORE modifier")
			}
			if name, _ := mods[0].(string); !strings.EqualFold(name, "UNCHANGEDSINCE") {
				return fmt.Errorf("unsupported STORE modifier %v", mods[0])
			}
			n, err := parseModSeq(mods[1])
			if err != nil {
				return err
			}
			c.unchangedSince = &n
			fields = append([]interface{}{fields[0]}, fields[2:]...)
		}
	}
	return c.Store.Parse(fields)
}

func (c *storeCmd) handle(uid bool, conn server.Conn) error {
	m := selected(conn)
	if m == nil {
		return server.ErrNoMailboxSelected
	}
	if conn.Context().MailboxReadOnly {
		return server.ErrMailboxReadOnly
	}
	op, silent, err := imap.ParseFlagsOp(c.Item)
	if err != nil {
		return err
	}
	var flags []string
	if list, ok := c.Value.([]interface{}); ok {
		if flags, err = imap.ParseStringList(list); err != nil {
			return err
		}
	} else {
		f, err := imap.ParseString(c.Value)
		if err != nil {
			return err
		}
		flags = []string{f}
	}
	for i, f := range flags {
		flags[i] = imap.CanonicalFlag(f)
	}
	if c.unchangedSince != nil {
		m.u.condstore = true
	}
	if err := announce(conn); err != nil {
		return err
	}

	pos, msgs, err := m.selection(uid, c.SeqSet)
	if err != nil {
		return err
	}
	var modified imap.SeqSet
	var out respList
	update := func(old []string) []string { return backendutil.UpdateFlags(old, op, flags) }
	for k, msg := range msgs {
		seq := uint32(pos[k] + 1)
		res := store.FlagUpdate{Flags: msg.Flags, ModSeq: msg.ModSeq}
		switch {
		case c.unchangedSince != nil && *c.unchangedSince == 0:
			// every message has a mod-sequence > 0, so this always fails
		case c.unchangedSince != nil:
			res, err = m.b.Store.UpdateFlags(msg.ID, update, *c.unchangedSince)
		default:
			res, err = m.b.Store.UpdateFlags(msg.ID, update, 0)
		}
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue // expunged meanwhile
			}
			return err
		}
		if !res.Applied {
			if uid {
				modified.AddNum(msg.UID)
			} else {
				modified.AddNum(seq)
			}
			continue
		}
		msg.Flags, msg.ModSeq = res.Flags, res.ModSeq
		if e := &m.snap[pos[k]]; msg.ModSeq > e.modseq {
			e.modseq = msg.ModSeq
		}
		// With CONDSTORE a FETCH carrying MODSEQ is due even for .SILENT
		// (RFC 7162 3.1.3).
		if !silent || m.u.condstore {
			out = append(out, m.flagsResp(seq, msg, uid, !silent))
		}
	}
	if len(out) > 0 {
		if err := conn.WriteResp(out); err != nil {
			return err
		}
	}
	if len(modified.Set) > 0 {
		return &imap.ErrStatusResp{Resp: &imap.StatusResp{Type: imap.StatusRespOk, Code: "MODIFIED",
			Arguments: []interface{}{imap.RawString(modified.String())}, Info: "Conditional STORE failed"}}
	}
	return nil
}

func (c *storeCmd) Handle(conn server.Conn) error    { return c.handle(false, conn) }
func (c *storeCmd) UidHandle(conn server.Conn) error { return c.handle(true, conn) }

// searchCmd is SEARCH with the CONDSTORE MODSEQ criterion (top level only).
type searchCmd struct {
	commands.Search
	modSeq *uint64
}

func (c *searchCmd) Parse(fields []interface{}) error {
	fields, n, found := extractModSeq(fields)
	if found {
		c.modSeq = &n
	}
	rest := fields
	if len(rest) >= 2 {
		if s, _ := rest[0].(string); strings.EqualFold(s, "CHARSET") {
			rest = rest[2:]
		}
	}
	if len(rest) == 0 {
		fields = append(fields, "ALL")
	}
	return c.Search.Parse(fields)
}

// extractModSeq removes "MODSEQ [<entry-name> <entry-type>] <n>" from the
// top level of search keys. A MODSEQ that doesn't fit the grammar (e.g. the
// value of SUBJECT) is left alone.
func extractModSeq(fields []interface{}) ([]interface{}, uint64, bool) {
	for i := 0; i < len(fields); i++ {
		if s, _ := fields[i].(string); !strings.EqualFold(s, "MODSEQ") {
			continue
		}
		j := i + 1
		if j < len(fields) {
			if _, err := parseModSeq(fields[j]); err != nil && j+2 < len(fields) {
				typ, _ := fields[j+1].(string)
				switch strings.ToLower(typ) {
				case "priv", "shared", "all":
					j += 2
				}
			}
		}
		if j >= len(fields) {
			continue
		}
		n, err := parseModSeq(fields[j])
		if err != nil {
			continue
		}
		out := append(append([]interface{}{}, fields[:i]...), fields[j+1:]...)
		return out, n, true
	}
	return fields, 0, false
}

func (c *searchCmd) handle(uid bool, conn server.Conn) error {
	m := selected(conn)
	if m == nil {
		return server.ErrNoMailboxSelected
	}
	var min uint64
	if c.modSeq != nil {
		m.u.condstore = true
		min = *c.modSeq
	}
	if err := announce(conn); err != nil {
		return err
	}
	ids, highest, err := m.search(uid, c.Criteria, min)
	if err != nil {
		return err
	}
	if c.modSeq == nil || len(ids) == 0 {
		return conn.WriteResp(&responses.Search{Ids: ids})
	}
	fields := []interface{}{imap.RawString("SEARCH")}
	for _, id := range ids {
		fields = append(fields, id)
	}
	fields = append(fields, []interface{}{imap.RawString("MODSEQ"), modSeqAtom(highest)})
	return conn.WriteResp(imap.NewUntaggedResp(fields))
}

func (c *searchCmd) Handle(conn server.Conn) error    { return c.handle(false, conn) }
func (c *searchCmd) UidHandle(conn server.Conn) error { return c.handle(true, conn) }

// idleCmd is IDLE (RFC 2177) with real push: changes to the selected
// mailbox are sent as soon as they are committed.
type idleCmd struct{ commands.Idle }

func (c *idleCmd) Handle(conn server.Conn) error {
	var changes <-chan struct{}
	if m := selected(conn); m != nil {
		// subscribe before the first poll so no change falls in between
		ch, cancel := m.b.Store.Subscribe(m.mb.ID)
		defer cancel()
		changes = ch
	}
	if err := conn.WriteResp(&imap.ContinuationReq{Info: "idling"}); err != nil {
		return err
	}

	done := make(chan error, 1)
	go func() { done <- readDone(conn) }()

	report := func() {
		// Errors are only logged: returning before DONE has been read
		// would let the command loop read the connection concurrently.
		if err := flush(conn); err != nil {
			if m := selected(conn); m != nil {
				m.b.Log.Warn("IMAP IDLE update failed", "err", err)
			}
		}
	}
	if changes != nil {
		report()
	}
	for {
		select {
		case err := <-done:
			return err
		case <-changes:
			report()
		}
	}
}

// readDone waits for the client's DONE line. It reads through the
// connection's buffered IMAP reader when available, so no input is lost.
func readDone(conn server.Conn) error {
	var line string
	if r, ok := conn.(interface{ ReadLine() ([]interface{}, error) }); ok {
		fields, err := r.ReadLine()
		if err != nil {
			return err
		}
		if len(fields) == 1 {
			line, _ = fields[0].(string)
		}
	} else {
		sc := bufio.NewScanner(conn)
		if !sc.Scan() {
			if err := sc.Err(); err != nil {
				return err
			}
			return errors.New("connection closed")
		}
		line = sc.Text()
	}
	if !strings.EqualFold(line, "DONE") {
		return errors.New("Expected DONE")
	}
	return nil
}

// expungeCmd removes \Deleted messages and reports every EXPUNGE from the
// session snapshot (including removals made by other sessions).
type expungeCmd struct{ commands.Expunge }

func (c *expungeCmd) Handle(conn server.Conn) error {
	m := selected(conn)
	if m == nil {
		return server.ErrNoMailboxSelected
	}
	if conn.Context().MailboxReadOnly {
		return server.ErrMailboxReadOnly
	}
	if err := m.Expunge(); err != nil {
		return err
	}
	return flush(conn)
}

// closeCmd is CLOSE: a silent expunge, except in a mailbox opened with
// EXAMINE (RFC 3501 6.4.2).
type closeCmd struct{ commands.Close }

func (c *closeCmd) Handle(conn server.Conn) error {
	ctx := conn.Context()
	m := selected(conn)
	if m == nil {
		return server.ErrNoMailboxSelected
	}
	readOnly := ctx.MailboxReadOnly
	ctx.Mailbox = nil
	ctx.MailboxReadOnly = false
	if readOnly {
		return nil
	}
	return m.Expunge()
}

// appendCmd is APPEND; the new message is announced with EXISTS when it
// lands in the selected mailbox.
type appendCmd struct{ commands.Append }

func (c *appendCmd) Handle(conn server.Conn) error {
	u := sessionUser(conn)
	if u == nil {
		return server.ErrNotAuthenticated
	}
	mbox, err := u.GetMailbox(c.Mailbox)
	if errors.Is(err, backend.ErrNoSuchMailbox) {
		return &imap.ErrStatusResp{Resp: &imap.StatusResp{Type: imap.StatusRespNo, Code: imap.CodeTryCreate, Info: err.Error()}}
	} else if err != nil {
		return err
	}
	if err := mbox.CreateMessage(c.Flags, c.Date, c.Message); err != nil {
		return err
	}
	return flush(conn)
}
