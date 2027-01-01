package store

import (
	"errors"
	"testing"
	"time"
)

// newOrg creates an organization with a domain; verified controls whether
// the domain may exchange mail.
func newOrg(t *testing.T, st *Store, domain string, verified bool) (*Organization, *Domain) {
	t.Helper()
	org, err := st.CreateOrganization(domain + " Inc")
	if err != nil {
		t.Fatal(err)
	}
	d, err := st.AddDomain(org.ID, domain, verified)
	if err != nil {
		t.Fatal(err)
	}
	return org, d
}

func TestPrimaryDomainProvisioned(t *testing.T) {
	st := newTestStore(t)
	d, err := st.ActiveDomain("example.com")
	if err != nil || !d.Verified() {
		t.Fatalf("primary domain: %+v %v", d, err)
	}
	u, err := st.CreateUser("bob", "longenough1", false)
	if err != nil || u.DomainID != d.ID {
		t.Fatalf("user on primary domain: %+v %v", u, err)
	}
}

func TestDomainLifecycle(t *testing.T) {
	st := newTestStore(t)
	_, d := newOrg(t, st, "acme.test", false)

	if _, err := st.AddDomain(d.OrgID, "ACME.test", true); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate domain: %v", err)
	}
	if _, err := st.AddDomain(d.OrgID, "not a domain", true); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid domain: %v", err)
	}

	alice, err := st.CreateUser("alice@acme.test", "longenough1", false)
	if err != nil {
		t.Fatal(err)
	}
	// pending domain: accounts exist but no mail flows
	if st.IsLocalAddress("alice@acme.test") {
		t.Fatal("unverified domain must not be local")
	}
	if _, err := st.ResolveRecipient("alice@acme.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resolve on unverified domain: %v", err)
	}
	if err := st.SenderAllowed(alice); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("sender on unverified domain: %v", err)
	}

	if err := st.MarkDomainVerified(d.ID); err != nil {
		t.Fatal(err)
	}
	if u, err := st.ResolveRecipient("ALICE@acme.test"); err != nil || u.ID != alice.ID {
		t.Fatalf("resolve: %+v %v", u, err)
	}
	if err := st.SenderAllowed(alice); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ResolveRecipient("nobody@acme.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown address: %v", err)
	}

	// aliases and catch-all stay inside the organization
	if _, err := st.CreateAlias("sales@acme.test", "alice@acme.test"); err != nil {
		t.Fatal(err)
	}
	if u, err := st.ResolveRecipient("sales@acme.test"); err != nil || u.ID != alice.ID {
		t.Fatalf("alias: %+v %v", u, err)
	}
	other, _ := st.CreateUser("bob", "longenough1", false) // example.com, another org
	if _, err := st.CreateAlias("spy@acme.test", other.Address); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cross-org alias: %v", err)
	}
	if _, err := st.CreateAlias("alice@acme.test", "alice@acme.test"); !errors.Is(err, ErrExists) {
		t.Fatalf("alias shadowing an account: %v", err)
	}
	if _, err := st.CreateUser("sales@acme.test", "longenough1", false); !errors.Is(err, ErrExists) {
		t.Fatalf("account shadowing an alias: %v", err)
	}
	if err := st.SetCatchAll(d.ID, other.Address); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cross-org catch-all: %v", err)
	}
	if err := st.SetCatchAll(d.ID, "alice@acme.test"); err != nil {
		t.Fatal(err)
	}
	if u, err := st.ResolveRecipient("anything@acme.test"); err != nil || u.ID != alice.ID {
		t.Fatalf("catch-all: %+v %v", u, err)
	}

	if err := st.DeleteDomain(d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetUserByAddress("alice@acme.test"); !errors.Is(err, ErrNotFound) {
		t.Fatal("accounts must go with their domain")
	}
	if a, _ := st.ListAliases(d.ID); len(a) != 0 {
		t.Fatal("aliases must go with their domain")
	}
	if _, err := st.CreateUser("eve@acme.test", "longenough1", false); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("account on deleted domain: %v", err)
	}
}

func TestOrganizationLimitsAndSuspension(t *testing.T) {
	st := newTestStore(t)
	st.Limits = Limits{MaxDomains: 1, MaxUsers: 1}
	org, _ := newOrg(t, st, "acme.test", true)

	if _, err := st.AddDomain(org.ID, "acme2.test", true); !errors.Is(err, ErrLimitReached) {
		t.Fatalf("domain limit: %v", err)
	}
	if _, err := st.CreateUser("a@acme.test", "longenough1", false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("b@acme.test", "longenough1", false); !errors.Is(err, ErrLimitReached) {
		t.Fatalf("user limit: %v", err)
	}

	org.Suspended = true
	if err := st.UpdateOrganization(org); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Authenticate("a@acme.test", "longenough1"); !errors.Is(err, ErrSuspended) {
		t.Fatalf("login while suspended: %v", err)
	}
	if st.IsLocalAddress("a@acme.test") {
		t.Fatal("suspended organization must not receive mail")
	}
}

func TestQuota(t *testing.T) {
	st := newTestStore(t)
	st.Limits = Limits{QuotaBytes: 100}
	newOrg(t, st, "acme.test", true)
	u, _ := st.CreateUser("a@acme.test", "longenough1", false)

	if err := st.AppendToFolder(u.ID, "INBOX", []byte(testMsg), nil); err != nil {
		t.Fatal(err) // 80 bytes fit
	}
	if st.OverQuota(u) {
		t.Fatal("not over quota yet")
	}
	if err := st.AppendToFolder(u.ID, "INBOX", []byte(testMsg), nil); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("append over quota: %v", err)
	}
	// inbound delivery was accepted at RCPT time, so it may overshoot once
	if err := st.DeliverInbound(u.ID, "INBOX", []byte(testMsg)); err != nil {
		t.Fatal(err)
	}
	if !st.OverQuota(u) {
		t.Fatal("should be over quota")
	}
	if err := st.SetUserQuota(u.ID, 1<<20); err != nil {
		t.Fatal(err)
	}
	u, _ = st.GetUserByID(u.ID)
	if st.OverQuota(u) || st.QuotaFor(u) != 1<<20 {
		t.Fatal("per-user quota must override the organization default")
	}
}

func TestSignUpAndPurge(t *testing.T) {
	st := newTestStore(t)
	u, d, err := st.SignUp("Acme", "Acme.TEST", "Jane", "longenough1", false)
	if err != nil {
		t.Fatal(err)
	}
	if u.Address != "jane@acme.test" || !u.IsAdmin || d.Verified() || d.VerifyToken == "" {
		t.Fatalf("sign-up: %+v %+v", u, d)
	}
	if _, _, err := st.SignUp("Evil", "acme.test", "x", "longenough1", false); !errors.Is(err, ErrExists) {
		t.Fatalf("second sign-up for the same domain: %v", err)
	}
	if _, _, err := st.SignUp("Bad", "bad.test", "jane", "short", false); err == nil {
		t.Fatal("weak password accepted")
	}
	if _, err := st.GetDomain("bad.test"); !errors.Is(err, ErrNotFound) {
		t.Fatal("failed sign-up must be rolled back")
	}

	// the operator's verified domains are never purged
	if n, err := st.PurgeUnverifiedDomains(time.Hour); err != nil || n != 0 {
		t.Fatalf("fresh domain purged: %d %v", n, err)
	}
	st.DB.Model(&Domain{}).Where("id = ?", d.ID).Update("created_at", time.Now().Add(-48*time.Hour))
	if n, err := st.PurgeUnverifiedDomains(time.Hour); err != nil || n != 1 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if _, err := st.GetOrganization(d.OrgID); !errors.Is(err, ErrNotFound) {
		t.Fatal("empty organization must be removed")
	}
	if _, err := st.ActiveDomain("example.com"); err != nil {
		t.Fatal("primary domain must survive the purge")
	}
}

func TestModSeqAndNotify(t *testing.T) {
	st := newTestStore(t)
	u, _ := st.CreateUser("bob", "longenough1", false)
	inbox, _ := st.GetMailbox(u.ID, "INBOX")
	changes, cancel := st.Subscribe(inbox.ID)
	defer cancel()

	if _, err := st.AppendMessage(inbox.ID, []byte(testMsg), nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changes:
	default:
		t.Fatal("append did not notify")
	}
	msgs, _ := st.ListMessageMeta(inbox.ID)
	first := msgs[0].ModSeq
	mb, _ := st.GetMailboxByID(inbox.ID)
	if first < 2 || mb.HighestModSeq != first {
		t.Fatalf("modseq %d, highest %d", first, mb.HighestModSeq)
	}

	add := func(f []string) []string { return append(f, FlagSeen) }
	res, err := st.UpdateFlags(msgs[0].ID, add, 0)
	if err != nil || !res.Applied || res.ModSeq <= first {
		t.Fatalf("flag update: %+v %v", res, err)
	}
	// unchanged flags keep the mod-sequence
	if again, _ := st.UpdateFlags(msgs[0].ID, add, 0); again.ModSeq != res.ModSeq {
		t.Fatal("no-op update changed the mod-sequence")
	}
	// UNCHANGEDSINCE older than the message's mod-sequence fails
	if stale, _ := st.UpdateFlags(msgs[0].ID, func([]string) []string { return nil }, first); stale.Applied {
		t.Fatal("conditional update applied despite a newer change")
	}

	<-changes // drain
	if err := st.DeleteMessages([]uint{msgs[0].ID}); err != nil {
		t.Fatal(err)
	}
	mb, _ = st.GetMailboxByID(inbox.ID)
	if mb.HighestModSeq <= res.ModSeq {
		t.Fatal("expunge must advance HIGHESTMODSEQ")
	}
	select {
	case <-changes:
	default:
		t.Fatal("delete did not notify")
	}
}

func TestAttachLegacyUsers(t *testing.T) {
	st := newTestStore(t)
	u, _ := st.CreateUser("bob", "longenough1", false)
	// an account from before multi-tenancy, on a domain that has no row yet
	st.DB.Exec("UPDATE users SET domain_id = 0")
	st.DB.Exec("INSERT INTO users (address, password_hash, domain_id) VALUES ('old@legacy.test', 'x', 0)")
	if err := st.migrate(); err != nil {
		t.Fatal(err)
	}
	u, _ = st.GetUserByID(u.ID)
	primary, _ := st.GetDomain("example.com")
	if u.DomainID != primary.ID {
		t.Fatalf("bob attached to %d, want %d", u.DomainID, primary.ID)
	}
	old, _ := st.GetUserByAddress("old@legacy.test")
	if d, err := st.ActiveDomain("legacy.test"); err != nil || old.DomainID != d.ID {
		t.Fatalf("legacy domain provisioned: %+v %v", d, err)
	}
}
