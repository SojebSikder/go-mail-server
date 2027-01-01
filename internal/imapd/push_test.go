package imapd

import (
	"bufio"
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"sojebsikder/go-smtp-server/internal/store"
)

// rawConn speaks the IMAP text protocol directly, for what the go-imap v1
// client cannot express (IDLE push, CONDSTORE).
type rawConn struct {
	t   *testing.T
	c   net.Conn
	r   *bufio.Reader
	tag int
}

func dialRaw(t *testing.T, addr string) *rawConn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	rc := &rawConn{t: t, c: c, r: bufio.NewReader(c)}
	rc.line() // greeting
	return rc
}

func (rc *rawConn) line() string {
	rc.t.Helper()
	rc.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	l, err := rc.r.ReadString('\n')
	if err != nil {
		rc.t.Fatalf("read: %v", err)
	}
	return strings.TrimRight(l, "\r\n")
}

func (rc *rawConn) send(s string) {
	rc.t.Helper()
	if _, err := rc.c.Write([]byte(s + "\r\n")); err != nil {
		rc.t.Fatal(err)
	}
}

// cmd sends a tagged command and returns its untagged responses and the
// tagged completion line.
func (rc *rawConn) cmd(s string) ([]string, string) {
	rc.t.Helper()
	rc.tag++
	tag := "a" + strconv.Itoa(rc.tag)
	rc.send(tag + " " + s)
	var untagged []string
	for {
		l := rc.line()
		if strings.HasPrefix(l, tag+" ") {
			return untagged, strings.TrimPrefix(l, tag+" ")
		}
		untagged = append(untagged, l)
	}
}

func (rc *rawConn) ok(s string) []string {
	rc.t.Helper()
	u, done := rc.cmd(s)
	if !strings.HasPrefix(done, "OK") {
		rc.t.Fatalf("%s: %s", s, done)
	}
	return u
}

// expect reads lines until one matches re.
func (rc *rawConn) expect(re string) []string {
	rc.t.Helper()
	rx := regexp.MustCompile(re)
	for {
		l := rc.line()
		if m := rx.FindStringSubmatch(l); m != nil {
			return m
		}
	}
}

func login(t *testing.T, addr string) *rawConn {
	rc := dialRaw(t, addr)
	rc.ok("LOGIN bob@example.com bobpassword1")
	return rc
}

const newMsg = "From: carol@remote.org\r\nTo: bob@example.com\r\nSubject: Fourth\r\n\r\nbody\r\n"

func inboxIDs(t *testing.T, st *store.Store, u *store.User) []uint {
	inbox, _ := st.GetMailbox(u.ID, "INBOX")
	metas, _ := st.ListMessageMeta(inbox.ID)
	out := make([]uint, len(metas))
	for i, m := range metas {
		out[i] = m.ID
	}
	return out
}

func TestIdlePush(t *testing.T) {
	addr, st, u := setupServer(t)
	rc := login(t, addr)
	rc.ok("SELECT INBOX")
	ids := inboxIDs(t, st, u)

	rc.send("i1 IDLE")
	if l := rc.line(); !strings.HasPrefix(l, "+") {
		t.Fatalf("IDLE continuation: %q", l)
	}

	if err := st.DeliverLocal("bob", []byte(newMsg)); err != nil {
		t.Fatal(err)
	}
	rc.expect(`^\* 4 EXISTS$`)

	if err := st.SetMessageFlags(ids[0], []string{`\Flagged`}); err != nil {
		t.Fatal(err)
	}
	rc.expect(`^\* 1 FETCH \(UID 1 FLAGS \(\\Flagged\)\)$`)

	if err := st.DeleteMessages([]uint{ids[1]}); err != nil {
		t.Fatal(err)
	}
	rc.expect(`^\* 2 EXPUNGE$`)

	rc.send("DONE")
	rc.expect(`^i1 OK`)

	// the session's numbering follows what it was told: UID 4 is now seq 3
	if u := rc.ok("FETCH 3 (UID)"); len(u) != 1 || u[0] != "* 3 FETCH (UID 4)" {
		t.Fatalf("FETCH after IDLE: %q", u)
	}
}

func TestIdleSecondSession(t *testing.T) {
	addr, _, _ := setupServer(t)
	a, b := login(t, addr), login(t, addr)
	a.ok("SELECT INBOX")
	b.ok("SELECT INBOX")

	a.send("i1 IDLE")
	a.line()
	b.ok(`STORE 2 +FLAGS.SILENT (\Deleted)`)
	a.expect(`^\* 2 FETCH \(UID 2 FLAGS \(\\Deleted\)\)$`)
	b.ok("EXPUNGE")
	a.expect(`^\* 2 EXPUNGE$`)
	b.ok("MOVE 1 Trash")
	a.expect(`^\* 1 EXPUNGE$`)
	a.send("DONE")
	a.expect(`^i1 OK`)
}

func TestNoopAndStableSequenceNumbers(t *testing.T) {
	addr, st, u := setupServer(t)
	rc := login(t, addr)
	rc.ok("SELECT INBOX")
	ids := inboxIDs(t, st, u)

	// removed behind the session's back: its number stays valid but empty,
	// and no EXPUNGE may be sent during FETCH
	st.DeleteMessages([]uint{ids[2]})
	if u := rc.ok("FETCH 3 (UID)"); len(u) != 0 {
		t.Fatalf("FETCH of vanished message: %q", u)
	}
	// new mail is announced (EXISTS) before FETCH results, so clients that
	// poll with "FETCH n:*" see it; the vanished message keeps its number
	st.DeliverLocal("bob", []byte(newMsg))
	got := strings.Join(rc.ok("FETCH 1:* (UID)"), "|")
	if got != "* 4 EXISTS|* 1 FETCH (UID 1)|* 2 FETCH (UID 2)|* 4 FETCH (UID 4)" {
		t.Fatalf("FETCH with new mail: %q", got)
	}

	// NOOP finally reports the expunge and renumbers
	if got := strings.Join(rc.ok("NOOP"), "|"); got != "* 3 EXPUNGE" {
		t.Fatalf("NOOP: %q", got)
	}
	if u := rc.ok("FETCH 3 (UID)"); len(u) != 1 || u[0] != "* 3 FETCH (UID 4)" {
		t.Fatalf("FETCH after NOOP: %q", u)
	}
	// own APPEND is announced too
	if u := rc.ok("APPEND INBOX {6+}\r\nhello!"); strings.Join(u, "|") != "* 4 EXISTS" {
		t.Fatalf("APPEND: %q", u)
	}
}

var modseqRe = regexp.MustCompile(`MODSEQ \((\d+)\)`)

func TestCondStore(t *testing.T) {
	addr, st, _ := setupServer(t)
	rc := login(t, addr)

	caps := strings.Join(rc.ok("CAPABILITY"), " ")
	for _, c := range []string{" IDLE", " CONDSTORE", " ENABLE"} {
		if !strings.Contains(caps, c) {
			t.Errorf("CAPABILITY lacks%s: %s", c, caps)
		}
	}
	if u := rc.ok("ENABLE CONDSTORE"); len(u) != 1 || u[0] != "* ENABLED CONDSTORE" {
		t.Fatalf("ENABLE: %q", u)
	}

	var base uint64
	for _, l := range rc.ok("SELECT INBOX (CONDSTORE)") {
		if m := regexp.MustCompile(`\[HIGHESTMODSEQ (\d+)\]`).FindStringSubmatch(l); m != nil {
			base, _ = strconv.ParseUint(m[1], 10, 64)
		}
	}
	if base == 0 {
		t.Fatal("SELECT without HIGHESTMODSEQ")
	}

	// STORE reports the new MODSEQ
	u := rc.ok(`STORE 1 +FLAGS (\Flagged)`)
	m := modseqRe.FindStringSubmatch(strings.Join(u, ""))
	if len(u) != 1 || !strings.Contains(u[0], `FLAGS (\Flagged)`) || m == nil {
		t.Fatalf("STORE: %q", u)
	}
	ms1, _ := strconv.ParseUint(m[1], 10, 64)
	if ms1 <= base {
		t.Fatalf("modseq %d not above %d", ms1, base)
	}

	// CHANGEDSINCE returns only the changed message, with MODSEQ
	u = rc.ok("FETCH 1:* (FLAGS) (CHANGEDSINCE " + strconv.FormatUint(base, 10) + ")")
	if len(u) != 1 || !strings.HasPrefix(u[0], "* 1 FETCH") || !strings.Contains(u[0], "MODSEQ ("+m[1]+")") {
		t.Fatalf("CHANGEDSINCE: %q", u)
	}

	// conditional STORE: message 1 changed after base, message 2 did not
	u, done := rc.cmd(`STORE 1:2 (UNCHANGEDSINCE ` + strconv.FormatUint(base, 10) + `) +FLAGS (\Seen)`)
	if !strings.HasPrefix(done, "OK [MODIFIED 1]") || len(u) != 1 || !strings.HasPrefix(u[0], "* 2 FETCH") {
		t.Fatalf("UNCHANGEDSINCE: %q %s", u, done)
	}
	_, done = rc.cmd(`UID STORE 1 (UNCHANGEDSINCE 0) +FLAGS (\Seen)`)
	if !strings.HasPrefix(done, "OK [MODIFIED 1]") {
		t.Fatalf("UNCHANGEDSINCE 0: %s", done)
	}

	u = rc.ok("STATUS INBOX (MESSAGES HIGHESTMODSEQ)")
	if len(u) != 1 || !strings.Contains(u[0], "HIGHESTMODSEQ ") || !strings.Contains(u[0], "MESSAGES 3") {
		t.Fatalf("STATUS: %q", u)
	}

	u = rc.ok("SEARCH MODSEQ " + strconv.FormatUint(ms1, 10))
	if len(u) != 1 || !regexp.MustCompile(`^\* SEARCH 1 2 \(MODSEQ \d+\)$`).MatchString(u[0]) {
		t.Fatalf("SEARCH MODSEQ: %q", u)
	}
	u = rc.ok(`UID SEARCH MODSEQ "/flags/\\flagged" all ` + strconv.FormatUint(ms1, 10) + ` FLAGGED`)
	if len(u) != 1 || !strings.HasPrefix(u[0], "* SEARCH 1 (MODSEQ ") {
		t.Fatalf("UID SEARCH MODSEQ entry: %q", u)
	}

	// unsolicited flag updates carry MODSEQ once CONDSTORE is enabled
	inbox, _ := st.GetMailbox(1, "INBOX")
	metas, _ := st.ListMessageMeta(inbox.ID)
	st.SetMessageFlags(metas[2].ID, []string{`\Answered`})
	if u := rc.ok("NOOP"); len(u) != 1 || !strings.Contains(u[0], "MODSEQ (") {
		t.Fatalf("NOOP with CONDSTORE: %q", u)
	}

	// EXAMINE is read-only
	rc.ok("EXAMINE INBOX")
	if _, done := rc.cmd(`STORE 1 +FLAGS (\Deleted)`); !strings.HasPrefix(done, "NO") {
		t.Fatalf("STORE in EXAMINE: %s", done)
	}
}

func TestAppendOverQuota(t *testing.T) {
	addr, st, _ := setupServer(t)
	st.DB.Model(&store.Organization{}).Where("1 = 1").Update("quota_bytes", 100)
	rc := login(t, addr)
	if _, done := rc.cmd("APPEND INBOX {6+}\r\nhello!"); !strings.HasPrefix(done, "NO [OVERQUOTA]") {
		t.Fatalf("APPEND over quota: %s", done)
	}
}
