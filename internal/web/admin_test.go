package web

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"sojebsikder/go-smtp-server/internal/store"
)

func post(t *testing.T, c *http.Client, u string, form url.Values) (*http.Response, string) {
	t.Helper()
	resp, err := c.PostForm(u, form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestSignupAndVerify(t *testing.T) {
	e := setup(t, false)
	c := e.client(t)
	if resp, _ := get(t, c, e.srv.URL+"/signup"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("sign-up disabled should 404, got %d", resp.StatusCode)
	}
	e.cfg.SignupEnabled, e.cfg.DomainVerification = true, true

	form := url.Values{"company": {"Acme"}, "domain": {"acme.test"}, "username": {"jane"},
		"password": {"janepassword"}, "password2": {"janepassword"}}
	if resp, body := post(t, c, e.srv.URL+"/signup", url.Values{"company": {"Dup"}, "domain": {"example.com"},
		"username": {"x"}, "password": {"janepassword"}, "password2": {"janepassword"}}); resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(body, "already registered") {
		t.Fatalf("sign-up for a taken domain: %d", resp.StatusCode)
	}
	resp, _ := post(t, c, e.srv.URL+"/signup", form)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/admin/domains/") {
		t.Fatalf("sign-up: %d %s", resp.StatusCode, loc)
	}
	d, err := e.st.GetDomain("acme.test")
	if err != nil || d.Verified() {
		t.Fatalf("domain after sign-up: %+v %v", d, err)
	}

	// signed in as the new admin, looking at the DNS records
	resp, body := get(t, c, e.srv.URL+strings.Split(loc, "?")[0])
	for _, want := range []string{"Pending verification", d.VerifyRecord(), "smail._domainkey.acme.test", "v=DKIM1; k=rsa; p=", "mail.example.com"} {
		if !strings.Contains(body, want) {
			t.Errorf("domain page lacks %q", want)
		}
	}
	if _, body := get(t, c, e.srv.URL+"/mail"); !strings.Contains(body, "is not verified yet") {
		t.Error("missing unverified-domain banner")
	}

	verify := e.srv.URL + "/admin/domains/" + itoa(d.ID) + "/verify"
	if resp, _ := post(t, c, verify, nil); !strings.Contains(resp.Header.Get("Location"), "err=not-verified") {
		t.Fatalf("verify without record: %s", resp.Header.Get("Location"))
	}
	e.app.DNS.LookupTXT = func(_ context.Context, name string) ([]string, error) {
		if name == "acme.test" {
			return []string{"v=spf1 -all", d.VerifyRecord()}, nil
		}
		return nil, nil
	}
	if resp, _ := post(t, c, verify, nil); !strings.Contains(resp.Header.Get("Location"), "msg=verified") {
		t.Fatalf("verify with record: %s", resp.Header.Get("Location"))
	}
	if d, _ := e.st.GetDomain("acme.test"); !d.Verified() {
		t.Fatal("domain not verified")
	}
}

func TestAdminIsolation(t *testing.T) {
	e := setup(t, false)
	e.st.SetAdmin(e.alice.ID, true)
	org, _ := e.st.CreateOrganization("Other")
	other, _ := e.st.AddDomain(org.ID, "other.test", true)
	oscar, _ := e.st.CreateUser("oscar@other.test", "oscarpassword", false)

	bob := e.login(t, "bob", "bobpassword1")
	if resp, _ := get(t, bob, e.srv.URL+"/admin/domains"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin: %d", resp.StatusCode)
	}

	c := e.login(t, "alice", "alicepassword")
	_, body := get(t, c, e.srv.URL+"/admin/domains")
	if !strings.Contains(body, "example.com") || strings.Contains(body, "other.test") {
		t.Fatal("domain list must show exactly the organization's domains")
	}
	if resp, _ := get(t, c, e.srv.URL+"/admin/domains/"+itoa(other.ID)); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other organization's domain: %d", resp.StatusCode)
	}
	for _, path := range []string{"/delete", "/password", "/admin", "/quota"} {
		resp, _ := post(t, c, e.srv.URL+"/admin/users/"+itoa(oscar.ID)+path, url.Values{"password": {"hijacked123"}, "quota_mb": {"1"}})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s on another organization's account: %d", path, resp.StatusCode)
		}
	}
	if _, err := e.st.Authenticate("oscar@other.test", "oscarpassword"); err != nil {
		t.Fatal("other organization's account was modified")
	}
	if resp, _ := post(t, c, e.srv.URL+"/admin/domains/"+itoa(other.ID)+"/aliases", url.Values{"local": {"x"}, "target": {"alice@example.com"}}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("alias on another organization's domain: %d", resp.StatusCode)
	}

	primary, _ := e.st.GetDomain("example.com")
	// account management within the organization
	resp, _ := post(t, c, e.srv.URL+"/admin/users", url.Values{"local": {"carol"}, "domain_id": {itoa(primary.ID)},
		"password": {"carolpassword"}, "password2": {"carolpassword"}, "admin": {"1"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create account: %d", resp.StatusCode)
	}
	if u, err := e.st.GetUserByAddress("carol@example.com"); err != nil || !u.IsAdmin {
		t.Fatalf("carol: %+v %v", u, err)
	}
	if resp, _ := post(t, c, e.srv.URL+"/admin/users", url.Values{"local": {"x"}, "domain_id": {itoa(other.ID)},
		"password": {"xpassword12"}, "password2": {"xpassword12"}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("account on another organization's domain: %d", resp.StatusCode)
	}
	if resp, body := post(t, c, e.srv.URL+"/admin/domains/"+itoa(primary.ID)+"/aliases",
		url.Values{"local": {"sales"}, "target": {"oscar@other.test"}}); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "account of your organization") {
		t.Fatalf("alias to another organization: %d", resp.StatusCode)
	}
	if resp, _ := post(t, c, e.srv.URL+"/admin/domains/"+itoa(primary.ID)+"/aliases",
		url.Values{"local": {"sales"}, "target": {"bob@example.com"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("alias: %d", resp.StatusCode)
	}
	if u, err := e.st.ResolveRecipient("sales@example.com"); err != nil || u.ID != e.bob.ID {
		t.Fatalf("alias resolves to %+v %v", u, err)
	}
	if resp, _ := post(t, c, e.srv.URL+"/admin/domains/"+itoa(primary.ID)+"/delete", url.Values{"confirm": {"example.com"}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("deleting own domain: %d", resp.StatusCode)
	}
	if resp, _ := post(t, c, e.srv.URL+"/admin/users/"+itoa(e.alice.ID)+"/delete", nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("deleting own account: %d", resp.StatusCode)
	}
	if resp, _ := post(t, c, e.srv.URL+"/admin/users/"+itoa(e.bob.ID)+"/delete", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("deleting a member: %d", resp.StatusCode)
	}
	if _, err := e.st.GetUserByAddress("bob@example.com"); err != store.ErrNotFound {
		t.Fatal("bob not deleted")
	}
}

func TestSuspendedOrganizationIsSignedOut(t *testing.T) {
	e := setup(t, false)
	c := e.login(t, "alice", "alicepassword")
	_, org, _ := e.st.UserDomain(e.alice)
	org.Suspended = true
	e.st.UpdateOrganization(org)
	if resp, _ := get(t, c, e.srv.URL+"/mail"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("suspended session: %d", resp.StatusCode)
	}
	resp, body := post(t, e.client(t), e.srv.URL+"/login", url.Values{"username": {"alice"}, "password": {"alicepassword"}})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "suspended") {
		t.Fatalf("suspended login: %d", resp.StatusCode)
	}
}
