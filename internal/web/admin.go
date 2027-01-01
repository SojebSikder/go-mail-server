package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"sojebsikder/go-smtp-server/internal/dnscheck"
	"sojebsikder/go-smtp-server/internal/store"
)

// The admin panel lets organization admins manage their own domains,
// accounts and aliases. Every handler resolves the target object and checks
// that it belongs to the admin's organization before touching it.

// admin requires a signed-in organization admin.
func (s *Server) admin(next http.HandlerFunc) http.Handler {
	return s.auth(func(w http.ResponseWriter, r *http.Request) {
		if !currentUser(r).IsAdmin {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

func (s *Server) currentOrg(r *http.Request) (*store.Organization, error) {
	_, o, err := s.store.UserDomain(currentUser(r))
	return o, err
}

func pathID(r *http.Request, name string) (uint, bool) {
	id, err := strconv.ParseUint(r.PathValue(name), 10, 64)
	return uint(id), err == nil
}

// ownDomain loads the {id} domain if it belongs to the admin's organization.
func (s *Server) ownDomain(w http.ResponseWriter, r *http.Request) (*store.Domain, *store.Organization, bool) {
	org, err := s.currentOrg(r)
	if err != nil {
		s.serverError(w, err)
		return nil, nil, false
	}
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return nil, nil, false
	}
	d, err := s.store.GetDomainByID(id)
	if err != nil || d.OrgID != org.ID {
		http.NotFound(w, r)
		return nil, nil, false
	}
	return d, org, true
}

// ownUser loads the {id} account if it belongs to the admin's organization.
func (s *Server) ownUser(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	org, err := s.currentOrg(r)
	if err != nil {
		s.serverError(w, err)
		return nil, false
	}
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return nil, false
	}
	u, err := s.store.GetUserByID(id)
	if err != nil {
		http.NotFound(w, r)
		return nil, false
	}
	if _, o, err := s.store.UserDomain(u); err != nil || o.ID != org.ID {
		http.NotFound(w, r)
		return nil, false
	}
	return u, true
}

type domainRow struct {
	store.Domain
	Users int64
}

func (s *Server) handleDomains(w http.ResponseWriter, r *http.Request) {
	s.renderDomains(w, r, http.StatusOK, "", "")
}

func (s *Server) renderDomains(w http.ResponseWriter, r *http.Request, status int, errMsg, newDomain string) {
	data, err := s.baseData(r, "")
	if err != nil {
		s.serverError(w, err)
		return
	}
	org, err := s.currentOrg(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	doms, err := s.store.ListDomains(org.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	rows := make([]domainRow, len(doms))
	for i, d := range doms {
		rows[i].Domain = d
		rows[i].Users, _ = s.store.CountDomainUsers(d.ID)
	}
	data["Org"] = org
	data["Domains"] = rows
	data["Error"] = errMsg
	data["NewDomain"] = newDomain
	data["Section"] = "domains"
	s.render(w, status, "admin_domains.html", data)
}

func (s *Server) handleAddDomain(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	org, err := s.currentOrg(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	name := strings.TrimSpace(r.FormValue("domain"))
	d, err := s.store.AddDomain(org.ID, name, !s.cfg.DomainVerification)
	if err != nil {
		msg := userError(err)
		if msg == "" {
			s.serverError(w, err)
			return
		}
		s.renderDomains(w, r, http.StatusBadRequest, msg, name)
		return
	}
	s.log.Info("domain added", "domain", d.Name, "org", org.ID, "by", currentUser(r).Address)
	http.Redirect(w, r, fmt.Sprintf("/admin/domains/%d?msg=domain-added", d.ID), http.StatusSeeOther)
}

func (s *Server) handleDomain(w http.ResponseWriter, r *http.Request) {
	s.renderDomain(w, r, http.StatusOK, "")
}

func (s *Server) renderDomain(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	d, org, ok := s.ownDomain(w, r)
	if !ok {
		return
	}
	data, err := s.baseData(r, "")
	if err != nil {
		s.serverError(w, err)
		return
	}
	spec := dnscheck.Domain{Name: d.Name}
	if !d.Verified() {
		spec.VerifyRecord = d.VerifyRecord()
	}
	if signer, err := s.mta.SignerFor(d.Name); err == nil {
		spec.DKIMSelector = signer.Selector
		spec.DKIMRecord, _ = signer.PublicRecord()
	} else {
		s.log.Warn("DKIM key unavailable", "domain", d.Name, "err", err)
	}
	records := dnscheck.Expected(spec, s.cfg.Hostname)
	if r.URL.Query().Get("check") == "1" {
		records = s.DNS.Check(r.Context(), s.cfg.Hostname, records)
		data["Checked"] = true
	}
	aliases, err := s.store.ListAliases(d.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	users, err := s.store.ListOrgUsers(org.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	data["D"] = d
	data["Records"] = records
	data["Aliases"] = aliases
	data["Accounts"] = users
	data["Self"] = currentUser(r).DomainID == d.ID
	data["Error"] = errMsg
	data["Section"] = "domains"
	data["Title"] = d.Name
	if msg := r.URL.Query().Get("err"); msg == "not-verified" {
		data["Error"] = "The verification record was not found. DNS changes can take a while to propagate; try again later."
	} else if msg == "dns" {
		data["Error"] = "DNS lookup failed. Try again in a moment."
	}
	s.render(w, status, "admin_domain.html", data)
}

func (s *Server) handleVerifyDomain(w http.ResponseWriter, r *http.Request) {
	d, _, ok := s.ownDomain(w, r)
	if !ok {
		return
	}
	back := fmt.Sprintf("/admin/domains/%d", d.ID)
	if d.Verified() {
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	found, err := s.DNS.VerifyOwnership(r.Context(), d.Name, d.VerifyRecord())
	switch {
	case err != nil:
		http.Redirect(w, r, back+"?err=dns", http.StatusSeeOther)
		return
	case !found:
		http.Redirect(w, r, back+"?err=not-verified", http.StatusSeeOther)
		return
	}
	if err := s.store.MarkDomainVerified(d.ID); err != nil {
		s.serverError(w, err)
		return
	}
	s.log.Info("domain verified", "domain", d.Name, "by", currentUser(r).Address)
	http.Redirect(w, r, back+"?msg=verified", http.StatusSeeOther)
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	d, _, ok := s.ownDomain(w, r)
	if !ok {
		return
	}
	if currentUser(r).DomainID == d.ID {
		s.renderDomain(w, r, http.StatusBadRequest, "You cannot delete the domain of your own account.")
		return
	}
	if r.FormValue("confirm") != d.Name {
		s.renderDomain(w, r, http.StatusBadRequest, "Type the domain name to confirm deletion.")
		return
	}
	if err := s.store.DeleteDomain(d.ID); err != nil {
		s.serverError(w, err)
		return
	}
	s.log.Info("domain deleted", "domain", d.Name, "by", currentUser(r).Address)
	http.Redirect(w, r, "/admin/domains?msg=domain-deleted", http.StatusSeeOther)
}

func (s *Server) handleCatchAll(w http.ResponseWriter, r *http.Request) {
	d, _, ok := s.ownDomain(w, r)
	if !ok {
		return
	}
	if err := s.store.SetCatchAll(d.ID, strings.TrimSpace(r.FormValue("target"))); err != nil {
		if msg := userError(err); msg != "" {
			s.renderDomain(w, r, http.StatusBadRequest, msg)
			return
		}
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/domains/%d?msg=catchall", d.ID), http.StatusSeeOther)
}

func (s *Server) handleAddAlias(w http.ResponseWriter, r *http.Request) {
	d, _, ok := s.ownDomain(w, r)
	if !ok {
		return
	}
	local := strings.ToLower(strings.TrimSpace(r.FormValue("local")))
	if local == "" || strings.Contains(local, "@") {
		s.renderDomain(w, r, http.StatusBadRequest, "Enter the part before the @ for the alias.")
		return
	}
	if _, err := s.store.CreateAlias(local+"@"+d.Name, r.FormValue("target")); err != nil {
		if msg := userError(err); msg != "" {
			s.renderDomain(w, r, http.StatusBadRequest, msg)
			return
		}
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/domains/%d?msg=alias-added", d.ID), http.StatusSeeOther)
}

func (s *Server) handleDeleteAlias(w http.ResponseWriter, r *http.Request) {
	d, _, ok := s.ownDomain(w, r)
	if !ok {
		return
	}
	aid, ok := pathID(r, "aid")
	if !ok {
		http.NotFound(w, r)
		return
	}
	a, err := s.store.GetAlias(aid)
	if err != nil || a.DomainID != d.ID {
		http.NotFound(w, r)
		return
	}
	if err := s.store.DeleteAlias(a.ID); err != nil {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/domains/%d?msg=alias-deleted", d.ID), http.StatusSeeOther)
}

type userRow struct {
	store.User
	Used, Quota int64
	Self        bool
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	s.renderUsers(w, r, http.StatusOK, "", nil)
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, status int, errMsg string, form map[string]string) {
	data, err := s.baseData(r, "")
	if err != nil {
		s.serverError(w, err)
		return
	}
	org, err := s.currentOrg(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	users, err := s.store.ListOrgUsers(org.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	doms, err := s.store.ListDomains(org.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	rows := make([]userRow, len(users))
	for i, u := range users {
		rows[i] = userRow{User: u, Quota: s.store.QuotaFor(&u), Self: u.ID == currentUser(r).ID}
		rows[i].Used, _ = s.store.UsageBytes(u.ID)
	}
	data["Org"] = org
	data["Users"] = rows
	data["OrgDomains"] = doms
	data["Error"] = errMsg
	data["Form"] = form
	data["Section"] = "users"
	s.render(w, status, "admin_users.html", data)
}

func (s *Server) handleAddUser(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	org, err := s.currentOrg(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	form := map[string]string{"Local": strings.TrimSpace(r.FormValue("local")), "DomainID": r.FormValue("domain_id")}
	fail := func(msg string) { s.renderUsers(w, r, http.StatusBadRequest, msg, form) }

	did, err := strconv.ParseUint(form["DomainID"], 10, 64)
	if err != nil {
		fail("Choose a domain.")
		return
	}
	d, err := s.store.GetDomainByID(uint(did))
	if err != nil || d.OrgID != org.ID {
		fail("Choose a domain.")
		return
	}
	if form["Local"] == "" || strings.Contains(form["Local"], "@") {
		fail("Enter the part before the @ for the new address.")
		return
	}
	if r.FormValue("password") != r.FormValue("password2") {
		fail("Passwords do not match.")
		return
	}
	u, err := s.store.CreateUser(form["Local"]+"@"+d.Name, r.FormValue("password"), false)
	if err != nil {
		if msg := userError(err); msg != "" {
			fail(msg)
			return
		}
		s.serverError(w, err)
		return
	}
	if r.FormValue("admin") == "1" {
		if err := s.store.SetAdmin(u.ID, true); err != nil {
			s.serverError(w, err)
			return
		}
	}
	s.log.Info("account created", "user", u.Address, "by", currentUser(r).Address)
	http.Redirect(w, r, "/admin/users?msg=user-added", http.StatusSeeOther)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.ownUser(w, r)
	if !ok {
		return
	}
	if u.ID == currentUser(r).ID {
		s.renderUsers(w, r, http.StatusBadRequest, "You cannot delete your own account.", nil)
		return
	}
	if err := s.store.DeleteUser(u.Address); err != nil {
		s.serverError(w, err)
		return
	}
	s.log.Info("account deleted", "user", u.Address, "by", currentUser(r).Address)
	http.Redirect(w, r, "/admin/users?msg=user-deleted", http.StatusSeeOther)
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	u, ok := s.ownUser(w, r)
	if !ok {
		return
	}
	if err := s.store.SetPassword(u.Address, r.FormValue("password")); err != nil {
		if errors.Is(err, store.ErrInvalidInput) {
			s.renderUsers(w, r, http.StatusBadRequest, userError(err), nil)
			return
		}
		s.serverError(w, err)
		return
	}
	s.log.Info("password reset", "user", u.Address, "by", currentUser(r).Address)
	http.Redirect(w, r, "/admin/users?msg=user-password", http.StatusSeeOther)
}

func (s *Server) handleToggleAdmin(w http.ResponseWriter, r *http.Request) {
	u, ok := s.ownUser(w, r)
	if !ok {
		return
	}
	if u.ID == currentUser(r).ID {
		s.renderUsers(w, r, http.StatusBadRequest, "You cannot remove your own admin rights.", nil)
		return
	}
	if err := s.store.SetAdmin(u.ID, !u.IsAdmin); err != nil {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, "/admin/users?msg=user-admin", http.StatusSeeOther)
}

// handleSetQuota sets a per-account quota in MB. Admins may only lower it
// below the organization's plan quota, not raise it above.
func (s *Server) handleSetQuota(w http.ResponseWriter, r *http.Request) {
	u, ok := s.ownUser(w, r)
	if !ok {
		return
	}
	org, err := s.currentOrg(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	mb, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("quota_mb")), 10, 64)
	if err != nil || mb < 0 {
		s.renderUsers(w, r, http.StatusBadRequest, "Enter the quota in MB (0 for the plan default).", nil)
		return
	}
	bytes := mb << 20
	if org.QuotaBytes > 0 && bytes > org.QuotaBytes {
		s.renderUsers(w, r, http.StatusBadRequest, fmt.Sprintf("Your plan allows at most %s per account.", humanSize(org.QuotaBytes)), nil)
		return
	}
	if err := s.store.SetUserQuota(u.ID, bytes); err != nil {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, "/admin/users?msg=user-quota", http.StatusSeeOther)
}
