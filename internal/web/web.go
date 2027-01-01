// Package web serves the webmail UI.
package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/microcosm-cc/bluemonday"

	"sojebsikder/go-smtp-server/internal/config"
	"sojebsikder/go-smtp-server/internal/dnscheck"
	"sojebsikder/go-smtp-server/internal/mta"
	"sojebsikder/go-smtp-server/internal/ratelimit"
	"sojebsikder/go-smtp-server/internal/store"
)

//go:embed templates/*.html static/*.css
var contentFS embed.FS

const (
	sessionCookie = "smail_session"
	sessionTTL    = 7 * 24 * time.Hour
	pageSize      = 50
	maxFormBytes  = 1 << 20
)

type ctxKey struct{}

var pageTitles = map[string]string{
	"list.html": "Mail", "message.html": "Message", "compose.html": "Compose", "settings.html": "Settings",
	"admin_domains.html": "Domains", "admin_domain.html": "Domain", "admin_users.html": "Accounts",
	"signup.html": "Create your organization",
}

// Server is the webmail HTTP application.
type Server struct {
	cfg      *config.Config
	store    *store.Store
	mta      *mta.Agent
	log      *slog.Logger
	tmpl     *template.Template
	policy   *bluemonday.Policy
	failures *ratelimit.FailureLimiter
	signups  *ratelimit.FailureLimiter

	// DNS resolves records for domain verification (replaceable in tests).
	DNS *dnscheck.Resolver
}

// New creates the web application.
func New(cfg *config.Config, st *store.Store, agent *mta.Agent, log *slog.Logger) *Server {
	funcs := template.FuncMap{
		"humanSize": humanSize,
		"shortDate": shortDate,
		"hasFlag":   store.HasFlag,
		"percent":   percent,
		"mb":        func(b int64) int64 { return b >> 20 },
	}
	tmpl := template.Must(template.New("").Funcs(funcs).ParseFS(contentFS, "templates/*.html"))

	policy := bluemonday.UGCPolicy()
	policy.RequireNoReferrerOnLinks(true)
	policy.AddTargetBlankToFullyQualifiedLinks(true)

	return &Server{
		cfg: cfg, store: st, mta: agent, log: log.With("component", "web"),
		tmpl: tmpl, policy: policy,
		failures: ratelimit.NewFailureLimiter(10, 15*time.Minute),
		signups:  ratelimit.NewFailureLimiter(5, time.Hour),
		DNS:      dnscheck.NewResolver(),
	}
}

// Handler returns the full HTTP handler with middleware applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.Handle("GET /static/", http.FileServer(http.FS(contentFS)))
	mux.HandleFunc("GET /healthz", s.handleHealth)

	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("GET /register", s.handleRegisterPage)
	mux.HandleFunc("POST /register", s.handleRegister)
	mux.HandleFunc("GET /signup", s.handleSignupPage)
	mux.HandleFunc("POST /signup", s.handleSignup)
	mux.HandleFunc("POST /logout", s.handleLogout)

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/mail", http.StatusSeeOther) })
	mux.HandleFunc("GET /emails", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/mail", http.StatusMovedPermanently)
	})
	mux.Handle("GET /mail", s.auth(s.handleList))
	mux.Handle("GET /mail/{id}", s.auth(s.handleMessage))
	mux.Handle("GET /mail/{id}/raw", s.auth(s.handleRaw))
	mux.Handle("GET /mail/{id}/part/{idx}", s.auth(s.handlePart))
	mux.Handle("POST /mail/{id}/delete", s.auth(s.handleDelete))
	mux.Handle("POST /mail/{id}/move", s.auth(s.handleMove))
	mux.Handle("POST /mail/{id}/flag", s.auth(s.handleFlag))
	mux.Handle("GET /compose", s.auth(s.handleCompose))
	mux.Handle("POST /send", s.auth(s.handleSend))
	mux.Handle("GET /settings", s.auth(s.handleSettings))
	mux.Handle("POST /settings/password", s.auth(s.handlePassword))

	mux.Handle("GET /admin", s.admin(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/domains", http.StatusSeeOther)
	}))
	mux.Handle("GET /admin/domains", s.admin(s.handleDomains))
	mux.Handle("POST /admin/domains", s.admin(s.handleAddDomain))
	mux.Handle("GET /admin/domains/{id}", s.admin(s.handleDomain))
	mux.Handle("POST /admin/domains/{id}/verify", s.admin(s.handleVerifyDomain))
	mux.Handle("POST /admin/domains/{id}/delete", s.admin(s.handleDeleteDomain))
	mux.Handle("POST /admin/domains/{id}/catchall", s.admin(s.handleCatchAll))
	mux.Handle("POST /admin/domains/{id}/aliases", s.admin(s.handleAddAlias))
	mux.Handle("POST /admin/domains/{id}/aliases/{aid}/delete", s.admin(s.handleDeleteAlias))
	mux.Handle("GET /admin/users", s.admin(s.handleUsers))
	mux.Handle("POST /admin/users", s.admin(s.handleAddUser))
	mux.Handle("POST /admin/users/{id}/delete", s.admin(s.handleDeleteUser))
	mux.Handle("POST /admin/users/{id}/password", s.admin(s.handleResetPassword))
	mux.Handle("POST /admin/users/{id}/admin", s.admin(s.handleToggleAdmin))
	mux.Handle("POST /admin/users/{id}/quota", s.admin(s.handleSetQuota))

	csrf := http.NewCrossOriginProtection()
	if s.cfg.PublicURL != "" {
		_ = csrf.AddTrustedOrigin(strings.TrimRight(s.cfg.PublicURL, "/"))
	}
	return s.logRequests(securityHeaders(csrf.Handler(mux)))
}

// Run serves HTTP on ln until ctx is cancelled.
func (s *Server) Run(ctx context.Context, ln net.Listener) {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.log.Error("HTTP server stopped", "err", err)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// No JavaScript is used anywhere, so scripts are blocked outright.
		// Remote images are blocked unless the message view opts in.
		h.Set("Content-Security-Policy", cspPolicy(false))
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func cspPolicy(remoteImages bool) string {
	img := "'self' data: cid:"
	if remoteImages {
		img = "'self' data: https: http:"
	}
	return "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src " + img +
		"; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		next.ServeHTTP(rec, r)
		if r.URL.Path == "/healthz" || strings.HasPrefix(r.URL.Path, "/static/") {
			return
		}
		s.log.Debug("request", "method", r.Method, "path", r.URL.Path, "status", rec.status,
			"ip", s.clientIP(r), "duration", time.Since(start))
	})
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	return ratelimit.IP(r.RemoteAddr)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if err := s.store.Ping(); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte("ok"))
}

// auth requires a valid session and stores the user in the request context.
func (s *Server) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		u, err := s.store.SessionUser(c.Value)
		if err == nil {
			if _, o, derr := s.store.UserDomain(u); derr != nil || o.Suspended {
				err = store.ErrSuspended
			}
		}
		if err != nil {
			s.clearCookie(w)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	})
}

func currentUser(r *http.Request) *store.User {
	u, _ := r.Context().Value(ctxKey{}).(*store.User)
	return u
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/",
		MaxAge: int(sessionTTL.Seconds()), HttpOnly: true,
		Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) render(w http.ResponseWriter, status int, name string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	if _, ok := data["Title"]; !ok {
		data["Title"] = pageTitles[name]
	}
	data["Domain"] = s.cfg.Domain
	data["Hostname"] = s.cfg.Hostname
	data["RegistrationEnabled"] = s.registrationEnabled()
	data["SignupEnabled"] = s.cfg.SignupEnabled
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil {
		s.log.Error("template render failed", "template", name, "err", err)
	}
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "login.html", nil)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	ip := s.clientIP(r)
	username := strings.TrimSpace(r.FormValue("username"))
	if s.failures.Blocked(ip) {
		s.render(w, http.StatusTooManyRequests, "login.html", map[string]any{"Error": "Too many failed attempts. Try again in a few minutes.", "Username": username})
		return
	}
	u, err := s.store.Authenticate(username, r.FormValue("password"))
	if errors.Is(err, store.ErrSuspended) {
		s.render(w, http.StatusForbidden, "login.html", map[string]any{"Error": "This organization has been suspended. Contact the service operator.", "Username": username})
		return
	}
	if err != nil {
		s.failures.Fail(ip)
		s.log.Warn("web login failed", "ip", ip, "user", username)
		s.render(w, http.StatusUnauthorized, "login.html", map[string]any{"Error": "Invalid username or password.", "Username": username})
		return
	}
	s.failures.Reset(ip)
	token, err := s.store.CreateSession(u.ID, sessionTTL)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.setSessionCookie(w, token)
	http.Redirect(w, r, "/mail", http.StatusSeeOther)
}

// registrationEnabled reports whether personal sign-up on the primary
// domain is open.
func (s *Server) registrationEnabled() bool {
	return s.cfg.RegistrationEnabled && s.cfg.Domain != ""
}

func (s *Server) handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	if !s.registrationEnabled() {
		http.NotFound(w, r)
		return
	}
	s.render(w, http.StatusOK, "register.html", nil)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.registrationEnabled() {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	ip := s.clientIP(r)
	username := strings.TrimSpace(r.FormValue("username"))
	if s.failures.Blocked("register:" + ip) {
		s.render(w, http.StatusTooManyRequests, "register.html", map[string]any{"Error": "Too many sign-ups from your network. Try again later."})
		return
	}
	if r.FormValue("password") != r.FormValue("password2") {
		s.render(w, http.StatusBadRequest, "register.html", map[string]any{"Error": "Passwords do not match.", "Username": username})
		return
	}
	u, err := s.store.CreateUser(username, r.FormValue("password"), false)
	if err != nil {
		msg := "Could not create the account."
		switch {
		case errors.Is(err, store.ErrExists):
			msg = "That username is taken."
		case errors.Is(err, store.ErrInvalidInput):
			msg = strings.TrimPrefix(err.Error(), store.ErrInvalidInput.Error()+": ")
		default:
			s.log.Error("registration failed", "err", err)
		}
		s.render(w, http.StatusBadRequest, "register.html", map[string]any{"Error": msg, "Username": username})
		return
	}
	// count each successful sign-up against the IP to slow down mass registration
	s.failures.Fail("register:" + ip)
	s.log.Info("user registered", "user", u.Address, "ip", ip)
	http.Redirect(w, r, "/login?registered=1", http.StatusSeeOther)
}

func (s *Server) handleSignupPage(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.SignupEnabled {
		http.NotFound(w, r)
		return
	}
	s.render(w, http.StatusOK, "signup.html", nil)
}

// handleSignup creates an organization, its first domain and the admin
// account, then signs the new admin in and shows the DNS setup.
func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.SignupEnabled {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	ip := s.clientIP(r)
	form := map[string]any{
		"Company":   strings.TrimSpace(r.FormValue("company")),
		"NewDomain": strings.TrimSpace(r.FormValue("domain")),
		"Username":  strings.TrimSpace(r.FormValue("username")),
	}
	fail := func(status int, msg string) {
		form["Error"] = msg
		s.render(w, status, "signup.html", form)
	}
	if s.signups.Blocked(ip) {
		fail(http.StatusTooManyRequests, "Too many sign-ups from your network. Try again later.")
		return
	}
	if r.FormValue("password") != r.FormValue("password2") {
		fail(http.StatusBadRequest, "Passwords do not match.")
		return
	}
	u, d, err := s.store.SignUp(form["Company"].(string), form["NewDomain"].(string), form["Username"].(string),
		r.FormValue("password"), !s.cfg.DomainVerification)
	if err != nil {
		if msg := userError(err); msg != "" {
			fail(http.StatusBadRequest, msg)
			return
		}
		s.log.Error("sign-up failed", "err", err)
		fail(http.StatusInternalServerError, "Could not create the organization.")
		return
	}
	s.signups.Fail(ip)
	s.log.Info("organization signed up", "domain", d.Name, "admin", u.Address, "ip", ip)
	token, err := s.store.CreateSession(u.ID, sessionTTL)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.setSessionCookie(w, token)
	http.Redirect(w, r, fmt.Sprintf("/admin/domains/%d?msg=welcome", d.ID), http.StatusSeeOther)
}

// userError turns a validation error from the store into a message for the
// user, or "" for internal errors.
func userError(err error) string {
	for _, e := range []error{store.ErrInvalidInput, store.ErrExists, store.ErrLimitReached} {
		if errors.Is(err, e) {
			msg := strings.TrimPrefix(err.Error(), e.Error()+": ")
			if msg == e.Error() && e == store.ErrExists {
				return "That name is already taken."
			}
			return strings.ToUpper(msg[:1]) + msg[1:] + "."
		}
	}
	return ""
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = s.store.DeleteSession(c.Value)
	}
	s.clearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) serverError(w http.ResponseWriter, err error) {
	s.log.Error("internal error", "err", err)
	http.Error(w, "Internal server error", http.StatusInternalServerError)
}
