// Package mailmsg parses and builds RFC 5322 / MIME messages.
package mailmsg

import (
	"bytes"
	"errors"
	"html"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	_ "github.com/emersion/go-message/charset" // register non-UTF-8 charsets
	"github.com/emersion/go-message/mail"
)

// Attachment describes one attached file of a parsed message.
type Attachment struct {
	Index       int
	Filename    string
	ContentType string
	Size        int
}

// Parsed is a structured view of a raw message.
type Parsed struct {
	Subject     string
	From        string
	To          string
	Cc          string
	MessageID   string
	References  string
	Date        time.Time
	TextBody    string
	HTMLBody    string // raw, UNSANITIZED html: never render without sanitizing
	Attachments []Attachment
}

const maxPartBytes = 10 << 20

// Parse decodes a raw message. It never fails: unparsable input is returned
// as a plain-text body so the user can still read it.
func Parse(raw []byte) *Parsed {
	p := &Parsed{Subject: "(no subject)"}
	mr, err := mail.CreateReader(bytes.NewReader(raw))
	if err != nil && mr == nil {
		p.TextBody = string(raw)
		return p
	}
	defer mr.Close()

	h := mr.Header
	if s, err := h.Subject(); err == nil && strings.TrimSpace(s) != "" {
		p.Subject = s
	}
	p.From = formatAddrs(h, "From")
	p.To = formatAddrs(h, "To")
	p.Cc = formatAddrs(h, "Cc")
	p.MessageID = h.Get("Message-Id")
	p.References = h.Get("References")
	if d, err := h.Date(); err == nil {
		p.Date = d
	}

	idx := 0
	for {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		switch ph := part.Header.(type) {
		case *mail.InlineHeader:
			ct, _, _ := ph.ContentType()
			body, _ := io.ReadAll(io.LimitReader(part.Body, maxPartBytes))
			switch {
			case ct == "text/html" && p.HTMLBody == "":
				p.HTMLBody = string(body)
			case (ct == "text/plain" || ct == "") && p.TextBody == "":
				p.TextBody = string(body)
			case strings.HasPrefix(ct, "text/"), ct == "message/delivery-status":
				// secondary text parts are ignored
			default:
				p.Attachments = append(p.Attachments, Attachment{Index: idx, ContentType: ct, Size: len(body), Filename: "inline"})
			}
		case *mail.AttachmentHeader:
			name, _ := ph.Filename()
			ct, _, _ := ph.ContentType()
			n, _ := io.Copy(io.Discard, io.LimitReader(part.Body, 1<<30))
			if name == "" {
				name = "attachment"
			}
			p.Attachments = append(p.Attachments, Attachment{Index: idx, Filename: name, ContentType: ct, Size: int(n)})
		}
		idx++
	}
	return p
}

// ErrNoSuchPart is returned by ExtractPart when the index is out of range.
var ErrNoSuchPart = errors.New("no such part")

// ExtractPart returns the decoded content of the idx-th leaf part, as numbered
// by Parse.
func ExtractPart(raw []byte, idx int) (filename, contentType string, data []byte, err error) {
	mr, err := mail.CreateReader(bytes.NewReader(raw))
	if err != nil && mr == nil {
		return "", "", nil, err
	}
	defer mr.Close()
	for i := 0; ; i++ {
		part, err := mr.NextPart()
		if err != nil {
			return "", "", nil, ErrNoSuchPart
		}
		if i != idx {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(part.Body, 1<<30))
		if err != nil {
			return "", "", nil, err
		}
		switch ph := part.Header.(type) {
		case *mail.AttachmentHeader:
			filename, _ = ph.Filename()
			contentType, _, _ = ph.ContentType()
		case *mail.InlineHeader:
			contentType, _, _ = ph.ContentType()
		}
		if filename == "" {
			filename = "attachment"
		}
		return filename, contentType, data, nil
	}
}

// Summary is the subset of a message cached in the database for list views.
type Summary struct {
	From    string
	Subject string
	Snippet string
}

var (
	tagRe   = regexp.MustCompile(`(?s)<(script|style|head)[^>]*>.*?</(script|style|head)>|<[^>]+>`)
	spaceRe = regexp.MustCompile(`\s+`)
)

// Summarize extracts sender, subject and a short text preview.
func Summarize(raw []byte) Summary {
	p := Parse(raw)
	text := p.TextBody
	if strings.TrimSpace(text) == "" && p.HTMLBody != "" {
		text = html.UnescapeString(tagRe.ReplaceAllString(p.HTMLBody, " "))
	}
	return Summary{
		From:    truncate(p.From, 255),
		Subject: truncate(p.Subject, 255),
		Snippet: truncate(strings.TrimSpace(spaceRe.ReplaceAllString(text, " ")), 160),
	}
}

func formatAddrs(h mail.Header, key string) string {
	addrs, err := h.AddressList(key)
	if err != nil || len(addrs) == 0 {
		return strings.TrimSpace(h.Get(key))
	}
	out := make([]string, len(addrs))
	for i, a := range addrs {
		if a.Name != "" {
			out[i] = a.Name + " <" + a.Address + ">"
		} else {
			out[i] = a.Address
		}
	}
	return strings.Join(out, ", ")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s + "…"
}
