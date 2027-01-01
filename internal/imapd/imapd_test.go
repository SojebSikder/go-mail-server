package imapd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/client"
	"golang.org/x/crypto/bcrypt"

	"sojebsikder/go-smtp-server/internal/config"
	"sojebsikder/go-smtp-server/internal/store"
)

func setup(t *testing.T) (*client.Client, *store.Store, *store.User) {
	t.Helper()
	addr, st, u := setupServer(t)
	c, err := client.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Logout() })
	return c, st, u
}

// setupServer starts a server with user bob and three INBOX messages.
func setupServer(t *testing.T) (string, *store.Store, *store.User) {
	t.Helper()
	store.BcryptCost = bcrypt.MinCost
	cfg := &config.Config{Domain: "example.com", Hostname: "mail.example.com", MaxMessageBytes: 1 << 20}
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"), cfg.Domain)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	u, _ := st.CreateUser("bob", "bobpassword1", false)
	for i, subj := range []string{"First", "Second", "Third"} {
		raw := "From: Alice <alice@remote.org>\r\nTo: bob@example.com\r\nSubject: " + subj +
			"\r\nMessage-ID: <" + subj + "@x>\r\n\r\nbody " + subj + "\r\n"
		if err := st.DeliverLocal("bob", []byte(raw)); err != nil {
			t.Fatal(i, err)
		}
	}

	log := slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go Serve(ctx, NewServer(NewBackend(st, cfg, log), nil), ln, log)
	return ln.Addr().String(), st, u
}

func fetchAll(t *testing.T, c *client.Client, set string, uid bool, items ...imap.FetchItem) []*imap.Message {
	t.Helper()
	seq, _ := imap.ParseSeqSet(set)
	ch := make(chan *imap.Message, 100)
	var err error
	if uid {
		err = c.UidFetch(seq, items, ch)
	} else {
		err = c.Fetch(seq, items, ch)
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []*imap.Message
	for m := range ch {
		out = append(out, m)
	}
	return out
}

func TestIMAPSession(t *testing.T) {
	c, st, u := setup(t)

	if err := c.Login("bob", "nope"); err == nil {
		t.Fatal("bad password accepted")
	}
	if err := c.Login("bob@example.com", "bobpassword1"); err != nil {
		t.Fatal(err)
	}

	ch := make(chan *imap.MailboxInfo, 10)
	if err := c.List("", "*", ch); err != nil {
		t.Fatal(err)
	}
	special := map[string]string{}
	for mb := range ch {
		if len(mb.Attributes) > 0 {
			special[mb.Name] = mb.Attributes[0]
		} else {
			special[mb.Name] = ""
		}
	}
	if special["Sent"] != `\Sent` || special["Trash"] != `\Trash` {
		t.Fatalf("LIST special-use: %v", special)
	}

	status, err := c.Select("INBOX", false)
	if err != nil {
		t.Fatal(err)
	}
	if status.Messages != 3 || status.UidNext != 4 || status.UidValidity == 0 {
		t.Fatalf("SELECT: %+v", status)
	}

	// "*" means the last message (the go-imap v1 client drops responses to a
	// bare "*", so use a range ending in "*")
	last := fetchAll(t, c, "2:*", false, imap.FetchEnvelope, imap.FetchUid)
	if len(last) != 2 || last[1].Envelope.Subject != "Third" || last[1].Uid != 3 {
		t.Fatalf("FETCH 2:*: %+v", last)
	}
	if m := fetchAll(t, c, "3:*", true, imap.FetchUid); len(m) != 1 || m[0].Uid != 3 {
		t.Fatalf("UID FETCH 3:*: %+v", m)
	}

	// BODY.PEEK must not set \Seen, BODY[] must
	section := &imap.BodySectionName{Peek: true}
	fetchAll(t, c, "1", false, section.FetchItem())
	if m := fetchAll(t, c, "1", false, imap.FetchFlags); hasFlag(m[0].Flags, imap.SeenFlag) {
		t.Fatal("PEEK set \\Seen")
	}
	body := fetchAll(t, c, "1", false, (&imap.BodySectionName{}).FetchItem(), imap.FetchBodyStructure)
	var buf bytes.Buffer
	for _, l := range body[0].Body {
		io.Copy(&buf, l)
	}
	if !strings.Contains(buf.String(), "body First") {
		t.Fatalf("BODY[]: %q", buf.String())
	}
	if m := fetchAll(t, c, "1", false, imap.FetchFlags); !hasFlag(m[0].Flags, imap.SeenFlag) {
		t.Fatal("BODY[] did not set \\Seen")
	}

	// SEARCH
	crit := imap.NewSearchCriteria()
	crit.Header.Add("Subject", "Second")
	if ids, err := c.Search(crit); err != nil || len(ids) != 1 || ids[0] != 2 {
		t.Fatalf("SEARCH subject: %v %v", ids, err)
	}
	unseen := imap.NewSearchCriteria()
	unseen.WithoutFlags = []string{imap.SeenFlag}
	if ids, _ := c.Search(unseen); len(ids) != 2 {
		t.Fatalf("SEARCH UNSEEN: %v", ids)
	}

	// MOVE message 2 to Trash
	seq, _ := imap.ParseSeqSet("2")
	if err := c.Move(seq, "Trash"); err != nil {
		t.Fatal(err)
	}
	trash, _ := st.GetMailbox(u.ID, "Trash")
	if m, _ := st.ListMessageMeta(trash.ID); len(m) != 1 || m[0].Subject != "Second" {
		t.Fatalf("after MOVE trash=%+v", m)
	}

	// STORE \Deleted + EXPUNGE
	seq, _ = imap.ParseSeqSet("1")
	if err := c.Store(seq, imap.FormatFlagsOp(imap.AddFlags, true), []interface{}{imap.DeletedFlag}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Expunge(nil); err != nil {
		t.Fatal(err)
	}
	inbox, _ := st.GetMailbox(u.ID, "INBOX")
	if m, _ := st.ListMessageMeta(inbox.ID); len(m) != 1 || m[0].Subject != "Third" {
		t.Fatalf("after EXPUNGE inbox=%+v", m)
	}

	// APPEND to Drafts
	draft := "From: bob@example.com\r\nSubject: Draft\r\n\r\nwip\r\n"
	if err := c.Append("Drafts", []string{imap.DraftFlag}, time.Now(), bytes.NewBufferString(draft)); err != nil {
		t.Fatal(err)
	}
	drafts, _ := st.GetMailbox(u.ID, "Drafts")
	if m, _ := st.ListMessageMeta(drafts.ID); len(m) != 1 || !store.HasFlag(m[0].Flags, imap.DraftFlag) {
		t.Fatalf("APPEND: %+v", m)
	}

	// folder management
	if err := c.Create("Projects"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rename("Projects", "Archive"); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete("INBOX"); err == nil {
		t.Fatal("deleting INBOX must fail")
	}
}

func hasFlag(flags []string, f string) bool {
	for _, x := range flags {
		if x == f {
			return true
		}
	}
	return false
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

func TestResolveStar(t *testing.T) {
	for _, tc := range []struct {
		set string
		max uint32
		in  []uint32
		out []uint32
	}{
		{"*", 3, []uint32{3}, []uint32{1, 2}},
		{"2:*", 5, []uint32{2, 5}, []uint32{1}},
		{"5:*", 3, []uint32{3}, []uint32{1, 2}}, // RFC 3501: n:* with n > max is max:n
		{"1:2", 9, []uint32{1, 2}, []uint32{3}},
	} {
		s, _ := imap.ParseSeqSet(tc.set)
		r := resolveStar(s, tc.max)
		for _, q := range tc.in {
			if !r.Contains(q) {
				t.Errorf("%s (max %d) should contain %d", tc.set, tc.max, q)
			}
		}
		for _, q := range tc.out {
			if r.Contains(q) {
				t.Errorf("%s (max %d) should not contain %d", tc.set, tc.max, q)
			}
		}
	}
}
