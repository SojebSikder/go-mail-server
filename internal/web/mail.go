package web

import (
	"errors"
	"fmt"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"sojebsikder/go-smtp-server/internal/mailmsg"
	"sojebsikder/go-smtp-server/internal/store"
)

type folderView struct {
	Name   string
	Label  string
	Unseen int64
	Active bool
}

var folderLabels = map[string]string{"INBOX": "Inbox", "Sent": "Sent", "Drafts": "Drafts", "Junk": "Spam", "Trash": "Trash"}

// flash messages are looked up by code so arbitrary text is never reflected.
var flashes = map[string]string{
	"sent":           "Message sent.",
	"deleted":        "Message moved to Trash.",
	"purged":         "Message deleted permanently.",
	"moved":          "Message moved.",
	"password":       "Password changed.",
	"welcome":        "Your organization is ready. Publish the DNS records below, then verify the domain.",
	"domain-added":   "Domain added. Publish the DNS records below, then verify it.",
	"verified":       "Domain verified. It can now send and receive mail.",
	"domain-deleted": "Domain deleted.",
	"catchall":       "Catch-all address updated.",
	"alias-added":    "Alias created.",
	"alias-deleted":  "Alias deleted.",
	"user-added":     "Account created.",
	"user-deleted":   "Account deleted.",
	"user-password":  "Password reset. The account's sessions were signed out.",
	"user-admin":     "Admin rights updated.",
	"user-quota":     "Quota updated.",
}

func (s *Server) baseData(r *http.Request, active string) (map[string]any, error) {
	u := currentUser(r)
	mbs, err := s.store.ListMailboxes(u.ID)
	if err != nil {
		return nil, err
	}
	folders := make([]folderView, 0, len(mbs))
	for _, mb := range mbs {
		label := folderLabels[mb.Name]
		if label == "" {
			label = mb.Name
		}
		fv := folderView{Name: mb.Name, Label: label, Active: mb.Name == active}
		if mb.Name == "INBOX" || mb.Name == "Junk" {
			_, fv.Unseen, _ = s.store.MailboxCounts(mb.ID)
		}
		folders = append(folders, fv)
	}
	data := map[string]any{
		"User":    u.Address,
		"IsAdmin": u.IsAdmin,
		"Folders": folders,
		"Folder":  active,
		"Flash":   flashes[r.URL.Query().Get("msg")],
	}
	if d, _, err := s.store.UserDomain(u); err == nil && !d.Verified() {
		data["Unverified"] = d
	}
	return data, nil
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	folder := store.CanonicalMailboxName(r.URL.Query().Get("folder"))
	if folder == "" {
		folder = "INBOX"
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	page = max(page, 1)

	data, err := s.baseData(r, folder)
	if err != nil {
		s.serverError(w, err)
		return
	}

	var msgs []store.Message
	if query != "" {
		data["Folder"] = ""
		data["Query"] = query
		msgs, err = s.store.SearchMessages(u.ID, query, 200)
	} else {
		mb, gerr := s.store.GetMailbox(u.ID, folder)
		if gerr != nil {
			http.NotFound(w, r)
			return
		}
		msgs, err = s.store.ListMessagesPage(mb.ID, (page-1)*pageSize, pageSize+1)
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	if len(msgs) > pageSize && query == "" {
		msgs = msgs[:pageSize]
		data["NextPage"] = page + 1
	}
	if page > 1 {
		data["PrevPage"] = page - 1
	}
	data["Messages"] = msgs
	data["FolderLabel"] = folderLabels[folder]
	if data["FolderLabel"] == "" {
		data["FolderLabel"] = folder
	}
	s.render(w, http.StatusOK, "list.html", data)
}

func (s *Server) loadMessage(w http.ResponseWriter, r *http.Request) (*store.Message, *store.Mailbox, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return nil, nil, false
	}
	msg, mb, err := s.store.GetUserMessage(currentUser(r).ID, uint(id))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
		} else {
			s.serverError(w, err)
		}
		return nil, nil, false
	}
	return msg, mb, true
}

func (s *Server) handleMessage(w http.ResponseWriter, r *http.Request) {
	msg, mb, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	if !store.HasFlag(msg.Flags, store.FlagSeen) {
		_ = s.store.SetMessageFlags(msg.ID, append(store.ParseFlags(msg.Flags), store.FlagSeen))
	}
	data, err := s.baseData(r, mb.Name)
	if err != nil {
		s.serverError(w, err)
		return
	}
	p := mailmsg.Parse(msg.Raw)
	showImages := r.URL.Query().Get("images") == "1"
	if showImages {
		w.Header().Set("Content-Security-Policy", cspPolicy(true))
	}
	date := msg.InternalDate
	if !p.Date.IsZero() {
		date = p.Date
	}
	data["Title"] = p.Subject
	data["Msg"] = msg
	data["Parsed"] = p
	data["Date"] = date.Local().Format("Mon, Jan 2, 2006 at 15:04")
	data["ShowImages"] = showImages
	data["Starred"] = store.HasFlag(msg.Flags, store.FlagFlagged)
	if p.HTMLBody != "" {
		data["HTML"] = template.HTML(s.policy.Sanitize(p.HTMLBody)) //nolint:gosec // sanitized by bluemonday
	}
	data["AuthResults"] = mailmsg.HeaderValue(msg.Raw, "Authentication-Results")
	s.render(w, http.StatusOK, "message.html", data)
}

func (s *Server) handleRaw(w http.ResponseWriter, r *http.Request) {
	msg, _, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(msg.Raw)
}

func (s *Server) handlePart(w http.ResponseWriter, r *http.Request) {
	msg, _, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	idx, err := strconv.Atoi(r.PathValue("idx"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	name, _, data, err := mailmsg.ExtractPart(msg.Raw, idx)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// Always download, never render: attachments are untrusted content.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	msg, mb, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	u := currentUser(r)
	back := "/mail?folder=" + url.QueryEscape(mb.Name)
	if mb.Name == "Trash" || mb.Name == "Junk" {
		if err := s.store.DeleteMessages([]uint{msg.ID}); err != nil {
			s.serverError(w, err)
			return
		}
		http.Redirect(w, r, back+"&msg=purged", http.StatusSeeOther)
		return
	}
	trash, err := s.store.GetMailbox(u.ID, "Trash")
	if err == nil {
		err = s.store.MoveMessages([]uint{msg.ID}, trash.ID)
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, back+"&msg=deleted", http.StatusSeeOther)
}

func (s *Server) handleMove(w http.ResponseWriter, r *http.Request) {
	msg, mb, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	dest, err := s.store.GetMailbox(currentUser(r).ID, r.FormValue("folder"))
	if err != nil {
		http.Error(w, "Unknown folder", http.StatusBadRequest)
		return
	}
	if dest.ID != mb.ID {
		if err := s.store.MoveMessages([]uint{msg.ID}, dest.ID); err != nil {
			s.serverError(w, err)
			return
		}
	}
	http.Redirect(w, r, "/mail?folder="+url.QueryEscape(mb.Name)+"&msg=moved", http.StatusSeeOther)
}

func (s *Server) handleFlag(w http.ResponseWriter, r *http.Request) {
	msg, _, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	var flag string
	switch r.FormValue("flag") {
	case "seen":
		flag = store.FlagSeen
	case "flagged":
		flag = store.FlagFlagged
	default:
		http.Error(w, "Unknown flag", http.StatusBadRequest)
		return
	}
	flags := store.ParseFlags(msg.Flags)
	if store.HasFlag(msg.Flags, flag) {
		out := flags[:0]
		for _, f := range flags {
			if !strings.EqualFold(f, flag) {
				out = append(out, f)
			}
		}
		flags = out
	} else {
		flags = append(flags, flag)
	}
	if err := s.store.SetMessageFlags(msg.ID, flags); err != nil {
		s.serverError(w, err)
		return
	}
	if flag == store.FlagSeen {
		// marking unread returns to the list, otherwise viewing re-marks it
		mb, _ := s.store.GetMailboxByID(msg.MailboxID)
		name := "INBOX"
		if mb != nil {
			name = mb.Name
		}
		http.Redirect(w, r, "/mail?folder="+url.QueryEscape(name), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/mail/%d", msg.ID), http.StatusSeeOther)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	data, err := s.settingsData(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.render(w, http.StatusOK, "settings.html", data)
}

func (s *Server) settingsData(r *http.Request) (map[string]any, error) {
	data, err := s.baseData(r, "")
	if err != nil {
		return nil, err
	}
	u := currentUser(r)
	data["Used"], _ = s.store.UsageBytes(u.ID)
	data["Quota"] = s.store.QuotaFor(u)
	return data, nil
}

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	u := currentUser(r)
	fail := func(status int, msg string) {
		data, err := s.settingsData(r)
		if err != nil {
			s.serverError(w, err)
			return
		}
		data["Error"] = msg
		s.render(w, status, "settings.html", data)
	}
	if _, err := s.store.Authenticate(u.Address, r.FormValue("current")); err != nil {
		fail(http.StatusUnauthorized, "Current password is incorrect.")
		return
	}
	if r.FormValue("new") != r.FormValue("new2") {
		fail(http.StatusBadRequest, "New passwords do not match.")
		return
	}
	if err := s.store.SetPassword(u.Address, r.FormValue("new")); err != nil {
		if errors.Is(err, store.ErrInvalidInput) {
			fail(http.StatusBadRequest, strings.TrimPrefix(err.Error(), store.ErrInvalidInput.Error()+": "))
			return
		}
		s.serverError(w, err)
		return
	}
	// SetPassword revoked all sessions; start a fresh one for this browser.
	token, err := s.store.CreateSession(u.ID, sessionTTL)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.setSessionCookie(w, token)
	http.Redirect(w, r, "/settings?msg=password", http.StatusSeeOther)
}

// percent returns used/total as an integer percentage (0 when unlimited).
func percent(used, total int64) int {
	if total <= 0 {
		return 0
	}
	return int(min(used*100/total, 100))
}

func humanSize(n any) string {
	var v float64
	switch x := n.(type) {
	case int:
		v = float64(x)
	case uint32:
		v = float64(x)
	case int64:
		v = float64(x)
	}
	switch {
	case v >= 1<<30:
		return fmt.Sprintf("%.1f GB", v/(1<<30))
	case v >= 1<<20:
		return fmt.Sprintf("%.1f MB", v/(1<<20))
	case v >= 1<<10:
		return fmt.Sprintf("%.0f KB", v/(1<<10))
	}
	return fmt.Sprintf("%.0f B", v)
}

func shortDate(t time.Time) string {
	t = t.Local()
	now := time.Now()
	if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
		return t.Format("15:04")
	}
	if t.Year() == now.Year() {
		return t.Format("Jan 2")
	}
	return t.Format("2006-01-02")
}
