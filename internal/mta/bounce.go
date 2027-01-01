package mta

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"time"

	"sojebsikder/go-smtp-server/internal/mailmsg"
	"sojebsikder/go-smtp-server/internal/store"
)

const maxBouncedHeaderBytes = 64 << 10

var enhancedCodeRe = regexp.MustCompile(`\b[245]\.(\d{1,3})\.(\d{1,3})\b`)

// bounce delivers an RFC 3464 delivery status notification to a local sender.
// Bounces are never generated for the null sender (avoids mail loops).
func (a *Agent) bounce(sender, rcpt string, original []byte, cause error) {
	if sender == "" || !a.store.IsLocalAddress(sender) {
		a.log.Warn("not bouncing to non-local or null sender", "sender", sender, "rcpt", rcpt)
		return
	}
	msg := BuildDSN(store.DomainOf(sender), a.cfg.Hostname, sender, rcpt, original, cause, a.Now())
	if err := a.store.DeliverLocal(sender, msg); err != nil {
		a.log.Error("bounce delivery failed", "sender", sender, "err", err)
	}
}

// BuildDSN renders a multipart/report delivery status notification.
func BuildDSN(domain, hostname, sender, rcpt string, original []byte, cause error, now time.Time) []byte {
	boundary := "smail-dsn-" + strings.Trim(strings.Split(mailmsg.NewMessageID(hostname), "@")[0], "<")
	diag := strings.Join(strings.Fields(cause.Error()), " ")
	status := "5.0.0"
	if m := enhancedCodeRe.FindStringSubmatch(diag); m != nil {
		status = "5." + m[1] + "." + m[2] // a bounce is always a permanent (5.x.x) failure
	}

	var b bytes.Buffer
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\r\n", args...) }
	w("From: Mail Delivery System <MAILER-DAEMON@%s>", domain)
	w("To: <%s>", sender)
	w("Subject: Undelivered Mail Returned to Sender")
	w("Date: %s", now.Format(time.RFC1123Z))
	w("Message-ID: %s", mailmsg.NewMessageID(hostname))
	w("Auto-Submitted: auto-replied")
	w("MIME-Version: 1.0")
	w(`Content-Type: multipart/report; report-type=delivery-status; boundary="%s"`, boundary)
	w("")
	w("--%s", boundary)
	w("Content-Type: text/plain; charset=utf-8")
	w("")
	w("This is the mail system at host %s.", hostname)
	w("")
	w("Your message could not be delivered to the following recipient:")
	w("")
	w("    <%s>: %s", rcpt, diag)
	w("")
	w("--%s", boundary)
	w("Content-Type: message/delivery-status")
	w("")
	w("Reporting-MTA: dns; %s", hostname)
	w("Arrival-Date: %s", now.Format(time.RFC1123Z))
	w("")
	w("Final-Recipient: rfc822; %s", rcpt)
	w("Action: failed")
	w("Status: %s", status)
	w("Diagnostic-Code: smtp; %s", diag)
	w("")
	w("--%s", boundary)
	w("Content-Type: text/rfc822-headers")
	w("")
	b.Write(originalHeaders(original))
	w("")
	w("--%s--", boundary)
	return b.Bytes()
}

func originalHeaders(raw []byte) []byte {
	var out bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || out.Len() > maxBouncedHeaderBytes {
			break
		}
		out.WriteString(line)
		out.WriteString("\r\n")
	}
	return out.Bytes()
}
