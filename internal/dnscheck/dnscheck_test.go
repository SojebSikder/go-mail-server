package dnscheck

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestCheck(t *testing.T) {
	dkim := "v=DKIM1; k=rsa; p=ABCDEF"
	recs := Expected(Domain{Name: "acme.test", VerifyRecord: "smail-verify=tok", DKIMSelector: "smail", DKIMRecord: dkim}, "mail.host.test")
	if len(recs) != 5 {
		t.Fatalf("expected 5 records, got %+v", recs)
	}

	txt := map[string][]string{
		"acme.test":                  {"smail-verify=tok", "v=spf1 include:_spf.google.com ~all"},
		"smail._domainkey.acme.test": {"v=DKIM1; k=rsa; p=ABC DEF"}, // split strings rejoin with a space
		"_dmarc.acme.test":           {"v=DMARC1; p=none"},
	}
	r := &Resolver{
		LookupTXT: func(_ context.Context, name string) ([]string, error) {
			if v, ok := txt[name]; ok {
				return v, nil
			}
			return nil, &net.DNSError{IsNotFound: true}
		},
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "MAIL.host.test.", Pref: 10}}, nil
		},
	}
	got := map[string]Record{}
	for _, rec := range r.Check(context.Background(), "mail.host.test", recs) {
		got[rec.Purpose] = rec
	}
	want := map[string]Status{"Ownership": OK, "MX": OK, "SPF": Wrong, "DKIM": OK, "DMARC": OK}
	for p, s := range want {
		if got[p].Status != s {
			t.Errorf("%s: %s (found %q), want %s", p, got[p].Status, got[p].Found, s)
		}
	}
	if got["SPF"].Found == "" {
		t.Error("a wrong record should report what was found")
	}

	txt["acme.test"] = []string{"v=spf1 a:mail.host.test ~all"}
	if ok, err := r.VerifyOwnership(context.Background(), "acme.test", "smail-verify=tok"); ok || err != nil {
		t.Fatalf("ownership without record: %v %v", ok, err)
	}
	r.LookupTXT = func(context.Context, string) ([]string, error) { return nil, errors.New("timeout") }
	if _, err := r.VerifyOwnership(context.Background(), "acme.test", "smail-verify=tok"); err == nil {
		t.Fatal("temporary DNS failure must be reported")
	}
}
