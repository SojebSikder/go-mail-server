// Package dnscheck computes the DNS records a hosted domain must publish
// and checks them live, including the TXT record proving domain ownership.
package dnscheck

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// Status of a record check.
type Status string

const (
	OK      Status = "ok"
	Missing Status = "missing"
	Wrong   Status = "wrong"
	Unknown Status = "unknown" // lookup failed temporarily
)

// Record is one DNS record a domain should publish.
type Record struct {
	Purpose  string // Ownership, MX, SPF, DKIM, DMARC
	Type     string // TXT or MX
	Name     string // fully qualified owner name
	Value    string
	Priority int // MX only
	Required bool
	Status   Status
	Found    string // what was published instead, for Wrong
}

// Domain describes a hosted domain for Expected.
type Domain struct {
	Name         string
	VerifyRecord string // "" once verified: the ownership record may be removed
	DKIMSelector string
	DKIMRecord   string // "" when no key exists yet
}

// Expected lists the records to publish for d, whose mail is handled by the
// server named hostname.
func Expected(d Domain, hostname string) []Record {
	var out []Record
	if d.VerifyRecord != "" {
		out = append(out, Record{Purpose: "Ownership", Type: "TXT", Name: d.Name, Value: d.VerifyRecord, Required: true})
	}
	out = append(out,
		Record{Purpose: "MX", Type: "MX", Name: d.Name, Value: hostname, Priority: 10, Required: true},
		Record{Purpose: "SPF", Type: "TXT", Name: d.Name, Value: "v=spf1 a:" + hostname + " ~all", Required: true},
	)
	if d.DKIMRecord != "" {
		out = append(out, Record{Purpose: "DKIM", Type: "TXT", Name: d.DKIMSelector + "._domainkey." + d.Name, Value: d.DKIMRecord, Required: true})
	}
	out = append(out, Record{Purpose: "DMARC", Type: "TXT", Name: "_dmarc." + d.Name,
		Value: "v=DMARC1; p=quarantine; rua=mailto:postmaster@" + d.Name})
	return out
}

// Resolver performs lookups; the fields can be replaced in tests.
type Resolver struct {
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	LookupMX  func(ctx context.Context, name string) ([]*net.MX, error)
}

// NewResolver uses the system resolver.
func NewResolver() *Resolver {
	return &Resolver{LookupTXT: net.DefaultResolver.LookupTXT, LookupMX: net.DefaultResolver.LookupMX}
}

// Check looks up every record and fills in Status and Found.
func (r *Resolver) Check(ctx context.Context, hostname string, records []Record) []Record {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out := make([]Record, len(records))
	for i, rec := range records {
		rec.Status, rec.Found = r.check(ctx, hostname, rec)
		out[i] = rec
	}
	return out
}

func (r *Resolver) check(ctx context.Context, hostname string, rec Record) (Status, string) {
	if rec.Type == "MX" {
		mxs, err := r.LookupMX(ctx, rec.Name)
		if err != nil {
			return lookupStatus(err), ""
		}
		var found []string
		for _, mx := range mxs {
			h := strings.ToLower(strings.TrimSuffix(mx.Host, "."))
			if h == strings.ToLower(hostname) {
				return OK, ""
			}
			found = append(found, h)
		}
		return Wrong, strings.Join(found, ", ")
	}

	txts, err := r.LookupTXT(ctx, rec.Name)
	if err != nil {
		return lookupStatus(err), ""
	}
	var prefix string
	switch rec.Purpose {
	case "SPF":
		prefix = "v=spf1"
	case "DKIM":
		prefix = "v=DKIM1"
	case "DMARC":
		prefix = "v=DMARC1"
	}
	for _, t := range txts {
		switch rec.Purpose {
		case "Ownership":
			if strings.TrimSpace(t) == rec.Value {
				return OK, ""
			}
			continue
		}
		if !strings.HasPrefix(strings.ToLower(t), strings.ToLower(prefix)) {
			continue
		}
		switch rec.Purpose {
		case "SPF":
			if spfAllows(t, hostname) {
				return OK, ""
			}
		case "DKIM":
			if tag(t, "p") == tag(rec.Value, "p") {
				return OK, ""
			}
		case "DMARC":
			return OK, ""
		}
		return Wrong, t
	}
	return Missing, ""
}

// spfAllows is a heuristic: the SPF record authorizes this server by name
// or through its MX.
func spfAllows(spf, hostname string) bool {
	for _, term := range strings.Fields(strings.ToLower(spf)) {
		term = strings.TrimLeft(term, "+")
		if term == "mx" || term == "a:"+strings.ToLower(hostname) || term == "include:"+strings.ToLower(hostname) {
			return true
		}
	}
	return false
}

// tag extracts a tag value from a "k=v; k2=v2" record, ignoring spaces.
func tag(rec, name string) string {
	for _, part := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(part, "=")
		if ok && strings.TrimSpace(k) == name {
			return strings.Join(strings.Fields(v), "")
		}
	}
	return ""
}

func lookupStatus(err error) Status {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return Missing
	}
	return Unknown
}

// VerifyOwnership reports whether domain publishes the verification TXT
// record.
func (r *Resolver) VerifyOwnership(ctx context.Context, domain, record string) (bool, error) {
	recs := r.Check(ctx, "", []Record{{Purpose: "Ownership", Type: "TXT", Name: domain, Value: record}})
	switch recs[0].Status {
	case OK:
		return true, nil
	case Unknown:
		return false, errors.New("DNS lookup failed, try again in a moment")
	}
	return false, nil
}
