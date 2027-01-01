package smtpd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"golang.org/x/crypto/bcrypt"

	"sojebsikder/go-smtp-server/internal/config"
	"sojebsikder/go-smtp-server/internal/mta"
	"sojebsikder/go-smtp-server/internal/store"
)

type env struct {
	st      *store.Store
	svc     *Service
	alice   *store.User
	bob     *store.User
	inbound string
	submit  string
}

func setup(t *testing.T, checker *Checker) *env {
	t.Helper()
	store.BcryptCost = bcrypt.MinCost
	cfg := &config.Config{Domain: "example.com", Hostname: "mail.example.com", MaxMessageBytes: 64 << 10,
		MaxRecipients: 5, Aliases: map[string]string{"postmaster@example.com": "alice@example.com"}}
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"), cfg.Domain)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	alice, _ := st.CreateUser("alice", "alicepassword", false)
	bob, _ := st.CreateUser("bob", "bobpassword1", false)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	agent, err := mta.New(cfg, st, log)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(cfg, st, agent, log, checker)
	e := &env{st: st, svc: svc, alice: alice, bob: bob}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	for _, m := range []Mode{Inbound, Submission} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go Serve(ctx, svc.NewServer(m, nil), ln, log)
		if m == Inbound {
			e.inbound = ln.Addr().String()
		} else {
			e.submit = ln.Addr().String()
		}
	}
	return e
}

func (e *env) messages(t *testing.T, u *store.User, folder string) []store.Message {
	t.Helper()
	mb, err := e.st.GetMailbox(u.ID, folder)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := e.st.ListMessageMeta(mb.ID)
	return m
}

func smtpCode(err error) int {
	var se *smtp.SMTPError
	if errors.As(err, &se) {
		return se.Code
	}
	return 0
}

const inMsg = "From: someone@remote.org\r\nTo: bob@example.com\r\nSubject: Inbound\r\n\r\nHi Bob\r\n"

func TestInbound(t *testing.T) {
	e := setup(t, nil)
	c, err := smtp.Dial(e.inbound)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Hello("mx.remote.org"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.Extension("AUTH"); ok {
		t.Error("port 25 must not offer AUTH")
	}
	if err := c.Mail("someone@remote.org", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("victim@gmail.com", nil); smtpCode(err) != 550 {
		t.Fatalf("relay must be denied, got %v", err)
	}
	if err := c.Rcpt("nobody@example.com", nil); smtpCode(err) != 550 {
		t.Fatalf("unknown user must be rejected, got %v", err)
	}
	if err := c.Rcpt("BOB@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("postmaster@example.com", nil); err != nil {
		t.Fatalf("postmaster alias: %v", err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, inMsg)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	m := e.messages(t, e.bob, "INBOX")
	if len(m) != 1 || m[0].Subject != "Inbound" {
		t.Fatalf("bob inbox: %+v", m)
	}
	if len(e.messages(t, e.alice, "INBOX")) != 1 {
		t.Fatal("postmaster alias not delivered to alice")
	}
	raw, _ := e.st.GetRaw(m[0].ID)
	if !bytes.HasPrefix(raw, []byte("Received: from mx.remote.org ([127.0.0.1])")) {
		t.Fatalf("missing Received header:\n%s", raw)
	}
}

func TestInboundSizeLimit(t *testing.T) {
	e := setup(t, nil)
	c, _ := smtp.Dial(e.inbound)
	defer c.Close()
	c.Mail("a@remote.org", nil)
	c.Rcpt("bob@example.com", nil)
	w, _ := c.Data()
	w.Write([]byte(inMsg + strings.Repeat("x", 70<<10) + "\r\n"))
	// go-smtp answers 552 and may drop the connection mid-write
	if err := w.Close(); err == nil {
		t.Fatal("oversized message accepted")
	}
	if len(e.messages(t, e.bob, "INBOX")) != 0 {
		t.Fatal("oversized message stored")
	}
}

func TestSubmission(t *testing.T) {
	e := setup(t, nil)
	c, err := smtp.Dial(e.submit)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if err := c.Mail("alice@example.com", nil); smtpCode(err) != 530 && smtpCode(err) != 502 {
		t.Fatalf("MAIL before AUTH: %v", err)
	}
	if err := c.Auth(sasl.NewPlainClient("", "alice", "wrong")); smtpCode(err) != 535 {
		t.Fatalf("bad password: %v", err)
	}
	if err := c.Auth(sasl.NewPlainClient("", "alice", "alicepassword")); err != nil {
		t.Fatal(err)
	}
	if err := c.Mail("bob@example.com", nil); smtpCode(err) != 553 {
		t.Fatalf("spoofed MAIL FROM: %v", err)
	}
	if err := c.Mail("alice@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("bob@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("friend@remote.org", nil); err != nil {
		t.Fatal(err)
	}

	// header From must match the authenticated user
	w, _ := c.Data()
	io.WriteString(w, "From: bob@example.com\r\nSubject: spoof\r\n\r\nx\r\n")
	if err := w.Close(); smtpCode(err) != 550 {
		t.Fatalf("spoofed header From: %v", err)
	}

	c.Reset()
	c.Mail("alice@example.com", nil)
	c.Rcpt("bob@example.com", nil)
	c.Rcpt("friend@remote.org", nil)
	w, _ = c.Data()
	io.WriteString(w, "From: Alice <alice@example.com>\nTo: bob@example.com\nSubject: Submitted\n\nHello\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	bm := e.messages(t, e.bob, "INBOX")
	if len(bm) != 1 || bm[0].Subject != "Submitted" {
		t.Fatalf("bob inbox: %+v", bm)
	}
	raw, _ := e.st.GetRaw(bm[0].ID)
	if !bytes.HasPrefix(raw, []byte("Received: ")) {
		t.Errorf("Received must be the first header:\n%s", raw)
	}
	for _, h := range []string{"Message-ID: <", "Date: ", "with ESMTPA"} {
		if !bytes.Contains(raw, []byte(h)) {
			t.Errorf("submitted message missing %q:\n%s", h, raw)
		}
	}
	if bytes.Contains(bytes.ReplaceAll(raw, []byte("\r\n"), nil), []byte("\n")) {
		t.Error("bare LF left in stored message")
	}
	if len(e.messages(t, e.alice, "Sent")) != 1 {
		t.Error("no Sent copy")
	}
	q, _ := e.st.ListQueued()
	if len(q) != 1 || q[0].Recipient != "friend@remote.org" || q[0].Sender != "alice@example.com" {
		t.Fatalf("queue: %+v", q)
	}
}

func TestAuthLoginAndLockout(t *testing.T) {
	e := setup(t, nil)
	for i := 0; i < 10; i++ {
		c, _ := smtp.Dial(e.submit)
		c.Auth(sasl.NewPlainClient("", "alice", "bad"))
		c.Close()
	}
	c, _ := smtp.Dial(e.submit)
	defer c.Close()
	if err := c.Auth(sasl.NewPlainClient("", "alice", "alicepassword")); smtpCode(err) != 454 {
		t.Fatalf("expected lockout after repeated failures, got %v", err)
	}
	e.svc.authFailures.Reset("127.0.0.1")

	c2, _ := smtp.Dial(e.submit)
	defer c2.Close()
	if err := c2.Auth(&loginClient{"alice@example.com", "alicepassword"}); err != nil {
		t.Fatalf("AUTH LOGIN: %v", err)
	}
}

type loginClient struct{ user, pass string }

func (l *loginClient) Start() (string, []byte, error) { return "LOGIN", nil, nil }
func (l *loginClient) Next(ch []byte) ([]byte, error) {
	if strings.HasPrefix(string(ch), "User") {
		return []byte(l.user), nil
	}
	return []byte(l.pass), nil
}

func fakeChecker(spfRes spf.Result, policy dmarc.Policy) *Checker {
	return &Checker{
		SPF:  func(context.Context, net.IP, string, string) (spf.Result, error) { return spfRes, nil },
		DKIM: func([]byte) ([]*dkim.Verification, error) { return nil, nil },
		DMARC: func(domain string) (*dmarc.Record, error) {
			if domain != "bank.com" {
				return nil, dmarc.ErrNoPolicy
			}
			return &dmarc.Record{Policy: policy, SPFAlignment: dmarc.AlignmentRelaxed, DKIMAlignment: dmarc.AlignmentRelaxed}, nil
		},
	}
}

func sendInbound(t *testing.T, addr, from, body string) error {
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Mail(from, nil)
	if err := c.Rcpt("bob@example.com", nil); err != nil {
		t.Fatal(err)
	}
	w, _ := c.Data()
	io.WriteString(w, body)
	return w.Close()
}

func TestDMARCEnforcement(t *testing.T) {
	spoof := "From: Bank <alerts@bank.com>\r\nSubject: Verify your account\r\n\r\nclick\r\n"

	e := setup(t, fakeChecker(spf.Fail, dmarc.PolicyReject))
	if err := sendInbound(t, e.inbound, "attacker@evil.org", spoof); smtpCode(err) != 550 {
		t.Fatalf("DMARC p=reject spoof must be rejected, got %v", err)
	}

	e = setup(t, fakeChecker(spf.Fail, dmarc.PolicyQuarantine))
	if err := sendInbound(t, e.inbound, "attacker@evil.org", spoof); err != nil {
		t.Fatal(err)
	}
	if len(e.messages(t, e.bob, "Junk")) != 1 || len(e.messages(t, e.bob, "INBOX")) != 0 {
		t.Fatal("DMARC p=quarantine should go to Junk")
	}

	e = setup(t, fakeChecker(spf.Pass, dmarc.PolicyReject))
	if err := sendInbound(t, e.inbound, "bounces@mail.bank.com", spoof); err != nil {
		t.Fatalf("aligned SPF pass must be accepted: %v", err)
	}
	m := e.messages(t, e.bob, "INBOX")
	raw, _ := e.st.GetRaw(m[0].ID)
	if !bytes.Contains(raw, []byte("spf=pass smtp.mailfrom=bounces@mail.bank.com")) || !bytes.Contains(raw, []byte("dmarc=pass header.from=bank.com")) {
		t.Fatalf("Authentication-Results missing:\n%s", raw)
	}
}

func TestMultiTenantInbound(t *testing.T) {
	e := setup(t, nil)
	org, _ := e.st.CreateOrganization("Acme")
	e.st.AddDomain(org.ID, "acme.test", true)
	carol, _ := e.st.CreateUser("carol@acme.test", "carolpassword", false)
	e.st.CreateAlias("sales@acme.test", "carol@acme.test")
	pending, _ := e.st.CreateOrganization("Pending")
	e.st.AddDomain(pending.ID, "pending.test", false)
	e.st.CreateUser("dave@pending.test", "davepassword", false)

	c, _ := smtp.Dial(e.inbound)
	defer c.Close()
	c.Mail("someone@remote.org", nil)
	if err := c.Rcpt("dave@pending.test", nil); smtpCode(err) != 550 {
		t.Fatalf("unverified domain must not receive mail: %v", err)
	}
	if err := c.Rcpt("carol@acme.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("sales@acme.test", nil); err != nil {
		t.Fatalf("alias: %v", err)
	}
	w, _ := c.Data()
	io.WriteString(w, inMsg)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if m := e.messages(t, carol, "INBOX"); len(m) != 1 {
		t.Fatalf("carol must get exactly one copy, got %d", len(m))
	}

	// over quota: refused at RCPT with a temporary error
	e.st.SetUserQuota(carol.ID, 10)
	c2, _ := smtp.Dial(e.inbound)
	defer c2.Close()
	c2.Mail("someone@remote.org", nil)
	if err := c2.Rcpt("carol@acme.test", nil); smtpCode(err) != 452 {
		t.Fatalf("over quota: %v", err)
	}
}

func TestSubmissionFromUnverifiedDomain(t *testing.T) {
	e := setup(t, nil)
	org, _ := e.st.CreateOrganization("Pending")
	e.st.AddDomain(org.ID, "pending.test", false)
	e.st.CreateUser("dave@pending.test", "davepassword", false)

	c, _ := smtp.Dial(e.submit)
	defer c.Close()
	if err := c.Auth(sasl.NewPlainClient("", "dave@pending.test", "davepassword")); err != nil {
		t.Fatal(err)
	}
	if err := c.Mail("dave@pending.test", nil); smtpCode(err) != 550 {
		t.Fatalf("unverified domain must not send: %v", err)
	}
}
