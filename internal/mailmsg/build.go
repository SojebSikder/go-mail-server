package mailmsg

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"
)

// OutAttachment is a file attached to a composed message.
type OutAttachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// Outgoing describes a message composed in the web UI.
type Outgoing struct {
	From        *mail.Address
	To          []*mail.Address
	Cc          []*mail.Address
	Subject     string
	Text        string
	InReplyTo   string
	References  string
	Attachments []OutAttachment
}

// NewMessageID returns a globally unique Message-ID (with angle brackets).
func NewMessageID(hostname string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("<%s@%s>", hex.EncodeToString(b), hostname)
}

// Build renders an Outgoing message as RFC 5322 bytes. Header values go
// through go-message, which encodes them and rejects CR/LF injection.
func Build(o Outgoing, hostname string) ([]byte, error) {
	var h mail.Header
	h.SetDate(time.Now())
	h.SetAddressList("From", []*mail.Address{o.From})
	h.SetAddressList("To", o.To)
	if len(o.Cc) > 0 {
		h.SetAddressList("Cc", o.Cc)
	}
	h.SetSubject(oneLine(o.Subject))
	h.Set("Message-Id", NewMessageID(hostname))
	if o.InReplyTo != "" {
		h.Set("In-Reply-To", oneLine(o.InReplyTo))
	}
	if o.References != "" {
		h.Set("References", oneLine(o.References))
	}
	h.Set("MIME-Version", "1.0")

	text := strings.ReplaceAll(strings.ReplaceAll(o.Text, "\r\n", "\n"), "\n", "\r\n")

	var buf bytes.Buffer
	if len(o.Attachments) == 0 {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Content-Transfer-Encoding", "quoted-printable")
		w, err := mail.CreateSingleInlineWriter(&buf, h)
		if err != nil {
			return nil, err
		}
		if _, err := io.WriteString(w, text); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}

	mw, err := mail.CreateWriter(&buf, h)
	if err != nil {
		return nil, err
	}
	var th mail.InlineHeader
	th.Set("Content-Type", "text/plain; charset=utf-8")
	th.Set("Content-Transfer-Encoding", "quoted-printable")
	tw, err := mw.CreateSingleInline(th)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(tw, text); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	for _, a := range o.Attachments {
		var ah mail.AttachmentHeader
		ct := a.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		ah.Set("Content-Type", ct)
		ah.SetFilename(oneLine(a.Filename))
		ah.Set("Content-Transfer-Encoding", "base64")
		aw, err := mw.CreateAttachment(ah)
		if err != nil {
			return nil, err
		}
		if _, err := aw.Write(a.Data); err != nil {
			return nil, err
		}
		if err := aw.Close(); err != nil {
			return nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// PrependHeader adds "Key: value" at the top of a raw message, as required
// for trace fields such as Received and Authentication-Results.
func PrependHeader(raw []byte, key, value string) []byte {
	var b bytes.Buffer
	b.Grow(len(raw) + len(key) + len(value) + 4)
	b.WriteString(key)
	b.WriteString(": ")
	b.WriteString(value)
	b.WriteString("\r\n")
	b.Write(raw)
	return b.Bytes()
}

// EnsureSubmissionHeaders adds Date and Message-ID if the client omitted them
// (RFC 6409 section 8).
func EnsureSubmissionHeaders(raw []byte, hostname string) []byte {
	br := bufio.NewReader(bytes.NewReader(raw))
	h, err := textproto.ReadHeader(br)
	if err != nil {
		return raw
	}
	out := raw
	if !h.Has("Message-Id") {
		out = PrependHeader(out, "Message-ID", NewMessageID(hostname))
	}
	if !h.Has("Date") {
		out = PrependHeader(out, "Date", time.Now().Format(time.RFC1123Z))
	}
	return out
}

// HeaderValue returns the first value of a header field of a raw message.
func HeaderValue(raw []byte, key string) string {
	h, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return ""
	}
	return h.Get(key)
}

// NormalizeCRLF converts bare LF line endings to CRLF, as SMTP and DKIM expect.
func NormalizeCRLF(raw []byte) []byte {
	if !bytes.Contains(raw, []byte("\n")) {
		return raw
	}
	var b bytes.Buffer
	b.Grow(len(raw) + len(raw)/40)
	for i, c := range raw {
		if c == '\n' && (i == 0 || raw[i-1] != '\r') {
			b.WriteByte('\r')
		}
		b.WriteByte(c)
	}
	return b.Bytes()
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ").Replace(s)), " ")
}
