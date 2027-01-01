package smtpd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	netmail "net/mail"
	"strings"
	"time"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
	"golang.org/x/net/publicsuffix"

	"sojebsikder/go-smtp-server/internal/mailmsg"
)

// Verdict is what to do with an inbound message after authentication checks.
type Verdict int

const (
	Accept Verdict = iota
	Quarantine
	Reject
)

// AuthResult is the outcome of SPF, DKIM and DMARC checks.
type AuthResult struct {
	SPF        spf.Result
	MailFrom   string
	DKIMPass   []string // d= domains of valid signatures
	DKIMFailed bool
	FromDomain string
	DMARC      string // pass, fail, none, temperror
	Policy     dmarc.Policy
	Verdict    Verdict
}

// Checker authenticates inbound mail. Each lookup can be replaced in tests;
// a nil Checker skips all checks.
type Checker struct {
	SPF   func(ctx context.Context, ip net.IP, helo, sender string) (spf.Result, error)
	DKIM  func(raw []byte) ([]*dkim.Verification, error)
	DMARC func(domain string) (*dmarc.Record, error)
}

// NewDNSChecker returns a Checker that uses live DNS.
func NewDNSChecker() *Checker {
	return &Checker{
		SPF: func(ctx context.Context, ip net.IP, helo, sender string) (spf.Result, error) {
			return spf.CheckHostWithSender(ip, helo, sender, spf.WithContext(ctx))
		},
		DKIM: func(raw []byte) ([]*dkim.Verification, error) {
			return dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{MaxVerifications: 5})
		},
		DMARC: dmarc.Lookup,
	}
}

// Check runs SPF, DKIM and DMARC evaluation for an inbound message.
func (c *Checker) Check(ip net.IP, helo, mailFrom string, raw []byte) AuthResult {
	r := AuthResult{SPF: spf.None, DMARC: "none", MailFrom: mailFrom}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sender := mailFrom
	if sender == "" {
		sender = "postmaster@" + helo // RFC 7208 2.4
	}
	if res, err := c.SPF(ctx, ip, helo, sender); err == nil || res != "" {
		r.SPF = res
	}

	if vs, err := c.DKIM(raw); err == nil || len(vs) > 0 {
		for _, v := range vs {
			if v.Err == nil {
				r.DKIMPass = append(r.DKIMPass, strings.ToLower(v.Domain))
			} else {
				r.DKIMFailed = true
			}
		}
	}

	r.FromDomain = headerFromDomain(raw)
	if r.FromDomain == "" {
		return r
	}
	rec, err := c.DMARC(r.FromDomain)
	if errors.Is(err, dmarc.ErrNoPolicy) {
		if org := orgDomain(r.FromDomain); org != r.FromDomain {
			rec, err = c.DMARC(org)
			if err == nil && rec.SubdomainPolicy != "" {
				rec.Policy = rec.SubdomainPolicy
			}
		}
	}
	if err != nil {
		if dmarc.IsTempFail(err) {
			r.DMARC = "temperror"
		}
		return r
	}
	r.Policy = rec.Policy

	spfDomain := domainOf(sender)
	aligned := r.SPF == spf.Pass && aligns(spfDomain, r.FromDomain, rec.SPFAlignment == dmarc.AlignmentStrict)
	for _, d := range r.DKIMPass {
		if aligns(d, r.FromDomain, rec.DKIMAlignment == dmarc.AlignmentStrict) {
			aligned = true
		}
	}
	if aligned {
		r.DMARC = "pass"
		return r
	}
	r.DMARC = "fail"
	switch rec.Policy {
	case dmarc.PolicyReject:
		r.Verdict = Reject
	case dmarc.PolicyQuarantine:
		r.Verdict = Quarantine
	}
	return r
}

// Header formats an RFC 8601 Authentication-Results value.
func (r AuthResult) Header(hostname string) string {
	parts := []string{hostname}
	spfRes := string(r.SPF)
	if spfRes == "" {
		spfRes = "none"
	}
	parts = append(parts, fmt.Sprintf("spf=%s smtp.mailfrom=%s", spfRes, orNull(r.MailFrom)))
	switch {
	case len(r.DKIMPass) > 0:
		parts = append(parts, "dkim=pass header.d="+r.DKIMPass[0])
	case r.DKIMFailed:
		parts = append(parts, "dkim=fail")
	default:
		parts = append(parts, "dkim=none")
	}
	dm := "dmarc=" + r.DMARC
	if r.FromDomain != "" {
		dm += " header.from=" + r.FromDomain
	}
	return strings.Join(append(parts, dm), ";\r\n\t")
}

func orNull(s string) string {
	if s == "" {
		return "<>"
	}
	return s
}

func headerFromDomain(raw []byte) string {
	p := mailmsg.HeaderValue(raw, "From")
	if a, err := netmail.ParseAddress(p); err == nil {
		return domainOf(a.Address)
	}
	if i := strings.LastIndexByte(p, '@'); i >= 0 {
		d := p[i+1:]
		if j := strings.IndexAny(d, "> \t\"),;"); j >= 0 {
			d = d[:j]
		}
		return strings.ToLower(strings.TrimSpace(d))
	}
	return ""
}

func domainOf(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return strings.ToLower(addr[i+1:])
	}
	return strings.ToLower(addr)
}

func orgDomain(d string) string {
	if org, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return org
	}
	return d
}

func aligns(a, b string, strict bool) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if strict {
		return a == b
	}
	return orgDomain(a) == orgDomain(b)
}
