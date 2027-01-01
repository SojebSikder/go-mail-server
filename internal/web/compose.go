package web

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	netmail "net/mail"
	"strconv"
	"strings"

	"sojebsikder/go-smtp-server/internal/mailmsg"
	"sojebsikder/go-smtp-server/internal/mta"
	"sojebsikder/go-smtp-server/internal/store"
)

type composeForm struct {
	To, Cc, Subject, Body string
	InReplyTo, References string
}

func (s *Server) handleCompose(w http.ResponseWriter, r *http.Request) {
	f := composeForm{To: r.URL.Query().Get("to")}
	if id, err := strconv.ParseUint(firstNonEmpty(r.URL.Query().Get("reply"), r.URL.Query().Get("forward")), 10, 64); err == nil {
		msg, _, err := s.store.GetUserMessage(currentUser(r).ID, uint(id))
		if err == nil {
			p := mailmsg.Parse(msg.Raw)
			if r.URL.Query().Get("reply") != "" {
				f = replyForm(p, msg.Raw, r.URL.Query().Get("all") == "1", currentUser(r).Address)
			} else {
				f = forwardForm(p)
			}
		}
	}
	s.renderCompose(w, r, http.StatusOK, f, "")
}

func (s *Server) renderCompose(w http.ResponseWriter, r *http.Request, status int, f composeForm, errMsg string) {
	data, err := s.baseData(r, "")
	if err != nil {
		s.serverError(w, err)
		return
	}
	data["Form"] = f
	data["Error"] = errMsg
	data["MaxSize"] = humanSize(s.cfg.MaxMessageBytes)
	s.render(w, status, "compose.html", data)
}

func (s *Server) handleSend(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxMessageBytes+maxFormBytes)
	if err := r.ParseMultipartForm(8 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		s.renderCompose(w, r, http.StatusRequestEntityTooLarge, composeForm{}, "Message is too large (limit "+humanSize(s.cfg.MaxMessageBytes)+").")
		return
	}
	f := composeForm{
		To: strings.TrimSpace(r.FormValue("to")), Cc: strings.TrimSpace(r.FormValue("cc")),
		Subject: r.FormValue("subject"), Body: r.FormValue("body"),
		InReplyTo: r.FormValue("in_reply_to"), References: r.FormValue("references"),
	}
	fail := func(msg string) { s.renderCompose(w, r, http.StatusBadRequest, f, msg) }

	to, err := parseAddrs(f.To)
	if err != nil || len(to) == 0 {
		fail("Enter at least one valid recipient in To.")
		return
	}
	cc, err := parseAddrs(f.Cc)
	if err != nil {
		fail("The Cc field contains an invalid address.")
		return
	}
	all := append(append([]*netmail.Address{}, to...), cc...)
	if len(all) > s.cfg.MaxRecipients {
		fail(fmt.Sprintf("Too many recipients (limit %d).", s.cfg.MaxRecipients))
		return
	}
	rcpts := make([]string, 0, len(all))
	for _, a := range all {
		addr := strings.ToLower(a.Address)
		if target := s.cfg.ResolveAlias(addr); s.store.IsLocalAddress(target) {
			if _, err := s.store.ResolveRecipient(target); err != nil {
				fail("No such user: " + addr)
				return
			}
		}
		rcpts = append(rcpts, addr)
	}

	var atts []mailmsg.OutAttachment
	var total int64
	if r.MultipartForm != nil {
		for _, fh := range r.MultipartForm.File["attachments"] {
			total += fh.Size
			if total > s.cfg.MaxMessageBytes*3/4 { // base64 adds ~33%
				fail("Attachments are too large (limit " + humanSize(s.cfg.MaxMessageBytes*3/4) + ").")
				return
			}
			file, err := fh.Open()
			if err != nil {
				s.serverError(w, err)
				return
			}
			data, err := io.ReadAll(file)
			file.Close()
			if err != nil {
				s.serverError(w, err)
				return
			}
			atts = append(atts, mailmsg.OutAttachment{Filename: fh.Filename, ContentType: fh.Header.Get("Content-Type"), Data: data})
		}
	}

	raw, err := mailmsg.Build(mailmsg.Outgoing{
		From: &netmail.Address{Address: u.Address}, To: to, Cc: cc,
		Subject: f.Subject, Text: f.Body, InReplyTo: f.InReplyTo, References: f.References,
		Attachments: atts,
	}, s.cfg.Hostname)
	if err != nil {
		fail("Could not build the message: " + err.Error())
		return
	}
	if err := s.mta.Submit(u, rcpts, raw); err != nil {
		switch {
		case errors.Is(err, store.ErrNotVerified):
			fail("Your domain is not verified yet, so it cannot send mail. Ask your administrator to verify it.")
		case errors.Is(err, store.ErrSuspended):
			fail("Your organization is suspended.")
		case errors.Is(err, mta.ErrSendLimit):
			fail(fmt.Sprintf("You reached the limit of %d external recipients per hour. Try again later.", s.cfg.SendLimitPerHour))
		default:
			s.log.Error("web submit failed", "user", u.Address, "err", err)
			fail("The message could not be sent. Please try again.")
		}
		return
	}
	s.log.Info("message sent from web", "user", u.Address, "rcpts", len(rcpts), "size", len(raw))
	http.Redirect(w, r, "/mail?msg=sent", http.StatusSeeOther)
}

func parseAddrs(s string) ([]*netmail.Address, error) {
	s = strings.Trim(strings.TrimSpace(s), ",;")
	if s == "" {
		return nil, nil
	}
	return netmail.ParseAddressList(strings.ReplaceAll(s, ";", ","))
}

func replyForm(p *mailmsg.Parsed, raw []byte, all bool, self string) composeForm {
	to := p.From
	if rt := mailmsg.HeaderValue(raw, "Reply-To"); rt != "" {
		to = rt
	}
	f := composeForm{To: to, Subject: prefixSubject("Re: ", p.Subject), InReplyTo: p.MessageID,
		References: strings.TrimSpace(p.References + " " + p.MessageID)}
	if all {
		var cc []string
		for _, list := range []string{p.To, p.Cc} {
			addrs, _ := parseAddrs(list)
			for _, a := range addrs {
				if !strings.EqualFold(a.Address, self) {
					cc = append(cc, a.String())
				}
			}
		}
		f.Cc = strings.Join(cc, ", ")
	}
	f.Body = fmt.Sprintf("\n\nOn %s, %s wrote:\n%s", p.Date.Format("Mon, Jan 2, 2006 at 15:04"), p.From, quote(p.TextBody))
	return f
}

func forwardForm(p *mailmsg.Parsed) composeForm {
	return composeForm{
		Subject: prefixSubject("Fwd: ", p.Subject),
		Body: fmt.Sprintf("\n\n---------- Forwarded message ----------\nFrom: %s\nDate: %s\nSubject: %s\nTo: %s\n\n%s",
			p.From, p.Date.Format("Mon, Jan 2, 2006 at 15:04"), p.Subject, p.To, p.TextBody),
	}
}

func prefixSubject(prefix, subj string) string {
	if strings.HasPrefix(strings.ToLower(subj), strings.ToLower(prefix)) {
		return subj
	}
	return prefix + subj
}

func quote(text string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = "> " + l
	}
	return strings.Join(lines, "\n")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
