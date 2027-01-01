package mta

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-smtp"
	"golang.org/x/crypto/bcrypt"

	"sojebsikder/go-smtp-server/internal/config"
	"sojebsikder/go-smtp-server/internal/store"
)

// fakeMX is a remote SMTP server that records messages or rejects them.
type fakeMX struct {
	mu       sync.Mutex
	received []fakeMsg
	rcptErr  error
}

type fakeMsg struct {
	from, to string
	data     []byte
}

type fakeSession struct {
	mx       *fakeMX
	from, to string
}

func (s *fakeSession) Reset()        {}
func (s *fakeSession) Logout() error { return nil }
func (s *fakeSession) Mail(f string, _ *smtp.MailOptions) error {
	s.from = f
	return nil
}
func (s *fakeSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if s.mx.rcptErr != nil {
		return s.mx.rcptErr
	}
	s.to = to
	return nil
}
func (s *fakeSession) Data(r io.Reader) error {
	b, _ := io.ReadAll(r)
	s.mx.mu.Lock()
	s.mx.received = append(s.mx.received, fakeMsg{s.from, s.to, b})
	s.mx.mu.Unlock()
	return nil
}

func startFakeMX(t *testing.T, mx *fakeMX) string {
	t.Helper()
	srv := smtp.NewServer(smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) { return &fakeSession{mx: mx}, nil }))
	srv.Domain = "mx.remote.test"
	srv.AllowInsecureAuth = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func newTestAgent(t *testing.T) (*Agent, *store.Store, *store.User) {
	t.Helper()
	store.BcryptCost = bcrypt.MinCost
	cfg := &config.Config{Domain: "example.com", Hostname: "mail.example.com", MaxMessageBytes: 1 << 20, MaxRecipients: 10}
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"), cfg.Domain)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	u, err := st.CreateUser("alice", "longenough1", false)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.LookupMX = func(context.Context, string) ([]*net.MX, error) {
		return []*net.MX{{Host: "127.0.0.1.", Pref: 10}}, nil
	}
	return a, st, u
}

const outMsg = "From: alice@example.com\r\nTo: bob@remote.test\r\nSubject: Hi\r\nDate: Mon, 01 Jan 2027 00:00:00 +0000\r\nMessage-ID: <1@example.com>\r\n\r\nHello there\r\n"

func TestSubmitRemoteDelivered(t *testing.T) {
	a, st, u := newTestAgent(t)
	mx := &fakeMX{}
	a.RemotePort = startFakeMX(t, mx)

	if err := a.Submit(u, []string{"bob@remote.test"}, []byte(outMsg)); err != nil {
		t.Fatal(err)
	}
	a.RunOnce(context.Background())

	if len(mx.received) != 1 || mx.received[0].to != "bob@remote.test" || mx.received[0].from != "alice@example.com" {
		t.Fatalf("remote received: %+v", mx.received)
	}
	if q, _ := st.ListQueued(); len(q) != 0 {
		t.Fatalf("queue not drained: %+v", q)
	}
	sent, _ := st.GetMailbox(u.ID, "Sent")
	if m, _ := st.ListMessageMeta(sent.ID); len(m) != 1 || !store.HasFlag(m[0].Flags, store.FlagSeen) {
		t.Fatalf("sent copy: %+v", m)
	}
}

func TestPermanentFailureBounces(t *testing.T) {
	a, st, u := newTestAgent(t)
	mx := &fakeMX{rcptErr: &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "no such user"}}
	a.RemotePort = startFakeMX(t, mx)

	_ = a.Submit(u, []string{"ghost@remote.test"}, []byte(outMsg))
	a.RunOnce(context.Background())

	if q, _ := st.ListQueued(); len(q) != 0 {
		t.Fatalf("permanent failure must leave queue: %+v", q)
	}
	inbox, _ := st.GetMailbox(u.ID, "INBOX")
	m, _ := st.ListMessageMeta(inbox.ID)
	if len(m) != 1 || m[0].Subject != "Undelivered Mail Returned to Sender" {
		t.Fatalf("bounce: %+v", m)
	}
	raw, _ := st.GetRaw(m[0].ID)
	if !bytes.Contains(raw, []byte("Status: 5.1.1")) || !bytes.Contains(raw, []byte("Final-Recipient: rfc822; ghost@remote.test")) {
		t.Fatalf("bad DSN:\n%s", raw)
	}
}

func TestTemporaryFailureRetries(t *testing.T) {
	a, st, u := newTestAgent(t)
	mx := &fakeMX{rcptErr: &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "try later"}}
	a.RemotePort = startFakeMX(t, mx)

	_ = a.Submit(u, []string{"bob@remote.test"}, []byte(outMsg))
	a.RunOnce(context.Background())

	q, _ := st.ListQueued()
	if len(q) != 1 || q[0].Attempts != 1 || !strings.Contains(q[0].LastError, "451") {
		t.Fatalf("queue after temp failure: %+v", q)
	}
	if d := time.Until(q[0].NextAttemptAt); d < 30*time.Second || d > 2*time.Minute {
		t.Fatalf("next attempt in %v, want ~1m", d)
	}

	// once the message is older than MaxQueueAge it is bounced
	st.DB.Model(&store.QueuedMessage{}).Where("id = ?", q[0].ID).
		Updates(map[string]any{"created_at": time.Now().Add(-MaxQueueAge - time.Hour), "next_attempt_at": time.Now()})
	a.RunOnce(context.Background())
	if q, _ := st.ListQueued(); len(q) != 0 {
		t.Fatalf("expired message must be bounced: %+v", q)
	}
}

func TestNullMXIsPermanent(t *testing.T) {
	a, _, _ := newTestAgent(t)
	a.LookupMX = func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "."}}, nil }
	err := a.DeliverRemote(context.Background(), "alice@example.com", "x@nomail.test", []byte(outMsg))
	if !IsPermanent(err) {
		t.Fatalf("null MX should be permanent, got %v", err)
	}
}

func TestDKIMSignVerify(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "dkim.pem")
	rec, err := GenerateDKIMKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := LoadDKIMSigner(keyPath, "example.com", "sel")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := s.Sign([]byte(outMsg))
	if err != nil {
		t.Fatal(err)
	}
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(signed), &dkim.VerifyOptions{
		LookupTXT: func(domain string) ([]string, error) {
			if domain != "sel._domainkey.example.com" {
				t.Errorf("lookup %s", domain)
			}
			return []string{rec}, nil
		},
	})
	if err != nil || len(vs) != 1 || vs[0].Err != nil {
		t.Fatalf("verify: %v %+v", err, vs)
	}
	if !strings.HasPrefix(rec, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("record %q", rec)
	}
	if _, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(rec, "v=DKIM1; k=rsa; p=")); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateDKIMKey(keyPath); err == nil {
		t.Fatal("keygen must not overwrite an existing key")
	}
}

// Each hosted domain signs with its own key, generated on first use.
func TestPerDomainDKIM(t *testing.T) {
	a, st, _ := newTestAgent(t)
	mx := &fakeMX{}
	a.RemotePort = startFakeMX(t, mx)
	org, _ := st.CreateOrganization("Acme")
	st.AddDomain(org.ID, "acme.test", true)
	carol, err := st.CreateUser("carol@acme.test", "longenough1", false)
	if err != nil {
		t.Fatal(err)
	}

	msg := strings.Replace(outMsg, "alice@example.com", "carol@acme.test", 1)
	if err := a.Submit(carol, []string{"bob@remote.test"}, []byte(msg)); err != nil {
		t.Fatal(err)
	}
	a.RunOnce(context.Background())
	if len(mx.received) != 1 {
		t.Fatalf("remote received %d", len(mx.received))
	}

	signer, err := a.SignerFor("acme.test")
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := signer.PublicRecord()
	d, _ := st.GetDomain("acme.test")
	if d.DKIMKey == "" || d.DKIMSelector != "smail" {
		t.Fatalf("key not stored: selector %q", d.DKIMSelector)
	}
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(mx.received[0].data), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) {
			if name != "smail._domainkey.acme.test" {
				t.Errorf("lookup %s", name)
			}
			return []string{rec}, nil
		},
	})
	if err != nil || len(vs) != 1 || vs[0].Err != nil || vs[0].Domain != "acme.test" {
		t.Fatalf("verify: %v %+v", err, vs)
	}

	// the key is reused, not regenerated
	if again, _ := a.SignerFor("acme.test"); again != signer {
		t.Fatal("signer not cached")
	}
}

func TestSendLimit(t *testing.T) {
	a, _, u := newTestAgent(t)
	a.cfg.SendLimitPerHour = 2
	a.RemotePort = startFakeMX(t, &fakeMX{})
	if err := a.Submit(u, []string{"a@remote.test", "b@remote.test"}, []byte(outMsg)); err != nil {
		t.Fatal(err)
	}
	if err := a.Submit(u, []string{"c@remote.test"}, []byte(outMsg)); !errors.Is(err, ErrSendLimit) {
		t.Fatalf("third external recipient: %v", err)
	}
	// local recipients don't count
	if err := a.Submit(u, []string{"alice@example.com"}, []byte(outMsg)); err != nil {
		t.Fatal(err)
	}
}
