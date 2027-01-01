package store

import (
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/glebarez/sqlite"
)

func init() { BcryptCost = bcrypt.MinCost }

func newTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "test.db"), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

const testMsg = "From: a@remote.org\r\nTo: bob@example.com\r\nSubject: Hello\r\n\r\nBody text here\r\n"

func TestUserLifecycle(t *testing.T) {
	st := newTestStore(t)

	if _, err := st.CreateUser("Bob", "short", false); err == nil {
		t.Fatal("expected short password to be rejected")
	}
	if _, err := st.CreateUser("postmaster", "longenough1", false); err == nil {
		t.Fatal("expected reserved name to be rejected")
	}
	if _, err := st.CreateUser("eve@other.org", "longenough1", false); err == nil {
		t.Fatal("expected foreign domain to be rejected")
	}
	u, err := st.CreateUser("Bob", "longenough1", false)
	if err != nil {
		t.Fatal(err)
	}
	if u.Address != "bob@example.com" {
		t.Fatalf("address = %q", u.Address)
	}
	if _, err := st.CreateUser("bob@example.com", "longenough1", false); err != ErrExists {
		t.Fatalf("duplicate: got %v", err)
	}
	if _, err := st.Authenticate("BOB", "longenough1"); err != nil {
		t.Fatalf("auth by local part: %v", err)
	}
	if _, err := st.Authenticate("bob@example.com", "wrong"); err != ErrAuthFailed {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := st.Authenticate("nobody", "x"); err != ErrAuthFailed {
		t.Fatalf("unknown user: %v", err)
	}

	mbs, _ := st.ListMailboxes(u.ID)
	if len(mbs) != len(DefaultMailboxes) || mbs[0].Name != "INBOX" {
		t.Fatalf("default mailboxes: %+v", mbs)
	}

	tok, _ := st.CreateSession(u.ID, time.Hour)
	if got, err := st.SessionUser(tok); err != nil || got.ID != u.ID {
		t.Fatalf("session: %v", err)
	}
	if err := st.SetPassword("bob", "anotherpass1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SessionUser(tok); err == nil {
		t.Fatal("password change must revoke sessions")
	}
}

func TestAppendMoveExpunge(t *testing.T) {
	st := newTestStore(t)
	u, _ := st.CreateUser("bob", "longenough1", false)
	inbox, _ := st.GetMailbox(u.ID, "inbox")

	for i := 0; i < 3; i++ {
		uid, err := st.AppendMessage(inbox.ID, []byte(testMsg), nil, time.Time{})
		if err != nil || uid != uint32(i+1) {
			t.Fatalf("append %d: uid=%d err=%v", i, uid, err)
		}
	}
	metas, _ := st.ListMessageMeta(inbox.ID)
	if len(metas) != 3 || metas[0].Subject != "Hello" || metas[0].Snippet != "Body text here" || len(metas[0].Raw) != 0 {
		t.Fatalf("meta: %+v", metas[0])
	}
	total, unseen, _ := st.MailboxCounts(inbox.ID)
	if total != 3 || unseen != 3 {
		t.Fatalf("counts %d/%d", total, unseen)
	}
	_ = st.SetMessageFlags(metas[0].ID, []string{FlagSeen})
	if _, unseen, _ = st.MailboxCounts(inbox.ID); unseen != 2 {
		t.Fatalf("unseen after flag = %d", unseen)
	}

	trash, _ := st.GetMailbox(u.ID, "Trash")
	if err := st.MoveMessages([]uint{metas[1].ID}, trash.ID); err != nil {
		t.Fatal(err)
	}
	tm, _ := st.ListMessageMeta(trash.ID)
	if len(tm) != 1 || tm[0].UID != 1 {
		t.Fatalf("trash: %+v", tm)
	}
	// UIDs are never reused after a move
	uid, _ := st.AppendMessage(inbox.ID, []byte(testMsg), nil, time.Time{})
	if uid != 4 {
		t.Fatalf("uid after move = %d", uid)
	}

	res, _ := st.SearchMessages(u.ID, "hello", 10)
	if len(res) != 3 { // Trash is excluded
		t.Fatalf("search results = %d", len(res))
	}
	if err := st.DeleteMailbox(u.ID, "INBOX"); err != ErrProtectedName {
		t.Fatalf("delete INBOX: %v", err)
	}
}

func TestLegacyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := gorm.Open(sqlite.Open(path), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("oldpassword"), bcrypt.MinCost)
	for _, q := range []string{
		`CREATE TABLE users (id integer primary key, username text not null unique, password_hash text not null, created_at datetime)`,
		`CREATE TABLE emails (id integer primary key, sender text, receiver text, body text, received_at datetime)`,
	} {
		if err := db.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	db.Exec(`INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)`, "alice", string(hash), time.Now())
	db.Exec(`INSERT INTO emails (sender, receiver, body, received_at) VALUES (?,?,?,?)`, "x@remote.org", "alice@example.com", "Subject: in\n\nhello", time.Now())
	db.Exec(`INSERT INTO emails (sender, receiver, body, received_at) VALUES (?,?,?,?)`, "alice@example.com", "y@remote.org", "Subject: out\n\nbye", time.Now())
	sqlDB, _ := db.DB()
	sqlDB.Close()

	st, err := Open(path, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	u, err := st.Authenticate("alice", "oldpassword")
	if err != nil {
		t.Fatalf("legacy user login: %v", err)
	}
	inbox, _ := st.GetMailbox(u.ID, "INBOX")
	sent, _ := st.GetMailbox(u.ID, "Sent")
	im, _ := st.ListMessageMeta(inbox.ID)
	sm, _ := st.ListMessageMeta(sent.ID)
	if len(im) != 1 || im[0].Subject != "in" || len(sm) != 1 || sm[0].Subject != "out" {
		t.Fatalf("migrated inbox=%+v sent=%+v", im, sm)
	}
	if st.DB.Migrator().HasTable("emails") {
		t.Fatal("legacy table should be renamed")
	}
}
