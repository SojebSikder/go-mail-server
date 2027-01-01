package web

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"sojebsikder/go-smtp-server/internal/config"
	"sojebsikder/go-smtp-server/internal/dnscheck"
	"sojebsikder/go-smtp-server/internal/mta"
	"sojebsikder/go-smtp-server/internal/store"
)

type webEnv struct {
	app   *Server
	srv   *httptest.Server
	st    *store.Store
	cfg   *config.Config
	alice *store.User
	bob   *store.User
}

func setup(t *testing.T, registration bool) *webEnv {
	t.Helper()
	store.BcryptCost = bcrypt.MinCost
	cfg := &config.Config{Domain: "example.com", Hostname: "mail.example.com", MaxMessageBytes: 1 << 20,
		MaxRecipients: 10, RegistrationEnabled: registration}
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"), cfg.Domain)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	alice, _ := st.CreateUser("alice", "alicepassword", false)
	bob, _ := st.CreateUser("bob", "bobpassword1", false)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	agent, _ := mta.New(cfg, st, log)
	app := New(cfg, st, agent, log)
	app.DNS = &dnscheck.Resolver{
		LookupTXT: func(context.Context, string) ([]string, error) { return nil, &net.DNSError{IsNotFound: true} },
		LookupMX:  func(context.Context, string) ([]*net.MX, error) { return nil, &net.DNSError{IsNotFound: true} },
	}
	srv := httptest.NewServer(app.Handler())
	t.Cleanup(srv.Close)
	return &webEnv{app: app, srv: srv, st: st, cfg: cfg, alice: alice, bob: bob}
}

func (e *webEnv) client(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (e *webEnv) login(t *testing.T, user, pass string) *http.Client {
	t.Helper()
	c := e.client(t)
	resp, err := c.PostForm(e.srv.URL+"/login", url.Values{"username": {user}, "password": {pass}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/mail" {
		t.Fatalf("login status %d", resp.StatusCode)
	}
	return c
}

func get(t *testing.T, c *http.Client, u string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestAuthFlow(t *testing.T) {
	e := setup(t, false)
	c := e.client(t)

	if resp, _ := get(t, c, e.srv.URL+"/mail"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unauthenticated /mail: %d", resp.StatusCode)
	}
	if resp, _ := get(t, c, e.srv.URL+"/register"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("registration disabled should 404, got %d", resp.StatusCode)
	}
	resp, _ := c.PostForm(e.srv.URL+"/login", url.Values{"username": {"alice"}, "password": {"wrong"}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad login: %d", resp.StatusCode)
	}

	c = e.login(t, "alice", "alicepassword")
	resp, body := get(t, c, e.srv.URL+"/mail")
	if resp.StatusCode != 200 || !strings.Contains(body, "alice@example.com") {
		t.Fatalf("inbox: %d", resp.StatusCode)
	}
	for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"} {
		if resp.Header.Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("CSP should block scripts")
	}

	resp, _ = c.PostForm(e.srv.URL+"/logout", nil)
	resp.Body.Close()
	if resp, _ := get(t, c, e.srv.URL+"/mail"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("session still valid after logout")
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := setup(t, false)
	c := e.client(t)
	for i := 0; i < 10; i++ {
		resp, _ := c.PostForm(e.srv.URL+"/login", url.Values{"username": {"alice"}, "password": {"wrong"}})
		resp.Body.Close()
	}
	resp, _ := c.PostForm(e.srv.URL+"/login", url.Values{"username": {"alice"}, "password": {"alicepassword"}})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated failures, got %d", resp.StatusCode)
	}
}

func TestRegistration(t *testing.T) {
	e := setup(t, true)
	c := e.client(t)
	resp, _ := c.PostForm(e.srv.URL+"/register", url.Values{"username": {"carol"}, "password": {"carolpassword"}, "password2": {"carolpassword"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("register: %d", resp.StatusCode)
	}
	resp, _ = c.PostForm(e.srv.URL+"/register", url.Values{"username": {"abuse"}, "password": {"carolpassword"}, "password2": {"carolpassword"}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("reserved name: %d", resp.StatusCode)
	}
	e.login(t, "carol@example.com", "carolpassword")
}

func TestCrossOriginPostRejected(t *testing.T) {
	e := setup(t, false)
	c := e.login(t, "alice", "alicepassword")
	req, _ := http.NewRequest("POST", e.srv.URL+"/send", strings.NewReader("to=bob%40example.com&subject=x&body=y"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", "https://evil.example")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF: got %d", resp.StatusCode)
	}
}

func TestHTMLIsSanitized(t *testing.T) {
	e := setup(t, false)
	raw := "From: x@remote.org\r\nTo: alice@example.com\r\nSubject: Evil\r\nContent-Type: text/html\r\n\r\n" +
		`<p>Hello</p><script>alert(1)</script><img src=x onerror="alert(2)"><a href="javascript:alert(3)">x</a>` + "\r\n"
	if err := e.st.DeliverLocal("alice", []byte(raw)); err != nil {
		t.Fatal(err)
	}
	inbox, _ := e.st.GetMailbox(e.alice.ID, "INBOX")
	m, _ := e.st.ListMessageMeta(inbox.ID)

	c := e.login(t, "alice", "alicepassword")
	resp, body := get(t, c, e.srv.URL+"/mail/"+itoa(m[0].ID))
	if resp.StatusCode != 200 || !strings.Contains(body, "<p>Hello</p>") {
		t.Fatalf("message view %d", resp.StatusCode)
	}
	for _, bad := range []string{"<script", "onerror", "javascript:"} {
		if strings.Contains(body, bad) {
			t.Errorf("unsanitized %q in output", bad)
		}
	}
	if m, _ := e.st.ListMessageMeta(inbox.ID); !store.HasFlag(m[0].Flags, store.FlagSeen) {
		t.Error("opening a message should mark it read")
	}

	// other users cannot read it
	cb := e.login(t, "bob", "bobpassword1")
	if resp, _ := get(t, cb, e.srv.URL+"/mail/"+itoa(m[0].ID)); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("IDOR: bob got %d", resp.StatusCode)
	}
}

func TestSendLocalWithAttachment(t *testing.T) {
	e := setup(t, false)
	c := e.login(t, "alice", "alicepassword")

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("to", "Bob <bob@example.com>")
	mw.WriteField("subject", "Report\r\nBcc: victim@evil.org")
	mw.WriteField("body", "See attached.")
	fw, _ := mw.CreateFormFile("attachments", "report.txt")
	fw.Write([]byte("quarterly numbers"))
	mw.Close()

	req, _ := http.NewRequest("POST", e.srv.URL+"/send", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("send: %d", resp.StatusCode)
	}

	inbox, _ := e.st.GetMailbox(e.bob.ID, "INBOX")
	m, _ := e.st.ListMessageMeta(inbox.ID)
	if len(m) != 1 {
		t.Fatalf("bob inbox: %+v", m)
	}
	raw, _ := e.st.GetRaw(m[0].ID)
	if bytes.Contains(raw, []byte("\r\nBcc:")) {
		t.Fatalf("header injection via subject:\n%s", raw)
	}
	sent, _ := e.st.GetMailbox(e.alice.ID, "Sent")
	if s, _ := e.st.ListMessageMeta(sent.ID); len(s) != 1 {
		t.Fatal("no Sent copy")
	}

	cb := e.login(t, "bob", "bobpassword1")
	_, body := get(t, cb, e.srv.URL+"/mail/"+itoa(m[0].ID))
	if !strings.Contains(body, "report.txt") {
		t.Fatal("attachment not listed")
	}
	resp, data := get(t, cb, e.srv.URL+"/mail/"+itoa(m[0].ID)+"/part/1")
	if data != "quarterly numbers" || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("attachment download: %q %q", data, resp.Header.Get("Content-Disposition"))
	}

	// unknown local recipient is rejected up front
	resp, _ = c.PostForm(e.srv.URL+"/send", url.Values{"to": {"ghost@example.com"}, "subject": {"x"}, "body": {"y"}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown local rcpt: %d", resp.StatusCode)
	}
}

func TestDeleteMovesToTrash(t *testing.T) {
	e := setup(t, false)
	e.st.DeliverLocal("alice", []byte("Subject: bye\r\n\r\nx\r\n"))
	inbox, _ := e.st.GetMailbox(e.alice.ID, "INBOX")
	m, _ := e.st.ListMessageMeta(inbox.ID)
	c := e.login(t, "alice", "alicepassword")

	resp, _ := c.PostForm(e.srv.URL+"/mail/"+itoa(m[0].ID)+"/delete", nil)
	resp.Body.Close()
	trash, _ := e.st.GetMailbox(e.alice.ID, "Trash")
	tm, _ := e.st.ListMessageMeta(trash.ID)
	if len(tm) != 1 {
		t.Fatal("delete should move to Trash")
	}
	resp, _ = c.PostForm(e.srv.URL+"/mail/"+itoa(tm[0].ID)+"/delete", nil)
	resp.Body.Close()
	if tm, _ := e.st.ListMessageMeta(trash.ID); len(tm) != 0 {
		t.Fatal("delete in Trash should purge")
	}
}

func itoa(n uint) string { return strconv.FormatUint(uint64(n), 10) }
