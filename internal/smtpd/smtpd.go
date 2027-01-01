// Package smtpd implements the inbound MX (port 25) and authenticated
// submission (ports 587/465) SMTP services.
package smtpd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	netmail "net/mail"
	"strings"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"sojebsikder/go-smtp-server/internal/config"
	"sojebsikder/go-smtp-server/internal/mailmsg"
	"sojebsikder/go-smtp-server/internal/mta"
	"sojebsikder/go-smtp-server/internal/ratelimit"
	"sojebsikder/go-smtp-server/internal/store"
)

// Mode selects the behaviour of a listener.
type Mode int

const (
	// Inbound accepts mail from the internet for local users only (port 25).
	Inbound Mode = iota
	// Submission requires authentication and relays anywhere (ports 587/465).
	Submission
)

func (m Mode) String() string {
	if m == Inbound {
		return "inbound"
	}
	return "submission"
}

// Service holds the shared dependencies of all SMTP listeners.
type Service struct {
	Cfg     *config.Config
	Store   *store.Store
	MTA     *mta.Agent
	Log     *slog.Logger
	Checker *Checker // nil disables SPF/DKIM/DMARC checks

	authFailures *ratelimit.FailureLimiter
}

// NewService creates the SMTP service.
func NewService(cfg *config.Config, st *store.Store, agent *mta.Agent, log *slog.Logger, checker *Checker) *Service {
	return &Service{Cfg: cfg, Store: st, MTA: agent, Log: log, Checker: checker,
		authFailures: ratelimit.NewFailureLimiter(10, 15*time.Minute)}
}

// NewServer builds a go-smtp server for the given mode.
func (s *Service) NewServer(mode Mode, tlsCfg *tls.Config) *smtp.Server {
	srv := smtp.NewServer(smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) {
		return &session{svc: s, mode: mode, conn: c, ip: ratelimit.IP(c.Conn().RemoteAddr())}, nil
	}))
	srv.Domain = s.Cfg.Hostname
	srv.ReadTimeout = 5 * time.Minute
	srv.WriteTimeout = time.Minute
	srv.MaxMessageBytes = s.Cfg.MaxMessageBytes
	srv.MaxRecipients = s.Cfg.MaxRecipients
	srv.TLSConfig = tlsCfg
	// Without a certificate we're in development mode; never in production.
	srv.AllowInsecureAuth = tlsCfg == nil
	srv.ErrorLog = slogAdapter{s.Log.With("component", "smtp", "mode", mode.String())}
	return srv
}

// Serve runs srv on ln until ctx is cancelled, then shuts down gracefully.
func Serve(ctx context.Context, srv *smtp.Server, ln net.Listener, log *slog.Logger) {
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			srv.Close()
		}
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, smtp.ErrServerClosed) && ctx.Err() == nil {
		log.Error("SMTP server stopped", "addr", ln.Addr().String(), "err", err)
	}
}

type session struct {
	svc  *Service
	mode Mode
	conn *smtp.Conn
	ip   string

	user  *store.User
	from  string
	rcpts []string
}

var (
	errRelayDenied    = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Relaying denied"}
	errNoMailbox      = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "Mailbox unavailable"}
	errBadAddress     = &smtp.SMTPError{Code: 553, EnhancedCode: smtp.EnhancedCode{5, 1, 3}, Message: "Invalid address"}
	errSenderMismatch = &smtp.SMTPError{Code: 553, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Sender address not owned by authenticated user"}
	errTooManyAuth    = &smtp.SMTPError{Code: 454, EnhancedCode: smtp.EnhancedCode{4, 7, 0}, Message: "Too many failed authentication attempts, try later"}
	errTempFailure    = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Temporary local error, try again later"}
	errDMARCReject    = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Message rejected due to DMARC policy of the sender domain"}
	errMailboxFull    = &smtp.SMTPError{Code: 452, EnhancedCode: smtp.EnhancedCode{4, 2, 2}, Message: "Mailbox full"}
	errNotVerified    = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Sender domain is not verified yet"}
	errSuspended      = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Account suspended"}
	errSendLimit      = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 7, 0}, Message: "Hourly sending limit reached, try again later"}
)

// submitError maps a refusal to send to an SMTP reply.
func submitError(err error) *smtp.SMTPError {
	switch {
	case errors.Is(err, store.ErrNotVerified):
		return errNotVerified
	case errors.Is(err, store.ErrSuspended):
		return errSuspended
	case errors.Is(err, mta.ErrSendLimit):
		return errSendLimit
	}
	return nil
}

func (s *session) AuthMechanisms() []string {
	if s.mode != Submission {
		return nil
	}
	return []string{sasl.Plain, "LOGIN"}
}

func (s *session) Auth(mech string) (sasl.Server, error) {
	if s.mode != Submission {
		return nil, smtp.ErrAuthUnsupported
	}
	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(identity, username, password string) error {
			if identity != "" && !strings.EqualFold(identity, username) {
				return smtp.ErrAuthFailed
			}
			return s.authenticate(username, password)
		}), nil
	case "LOGIN":
		return &loginServer{auth: s.authenticate}, nil
	}
	return nil, smtp.ErrAuthUnknownMechanism
}

func (s *session) authenticate(username, password string) error {
	if s.svc.authFailures.Blocked(s.ip) {
		return errTooManyAuth
	}
	u, err := s.svc.Store.Authenticate(username, password)
	if err != nil {
		s.svc.authFailures.Fail(s.ip)
		s.svc.Log.Warn("SMTP auth failed", "ip", s.ip, "user", username)
		if errors.Is(err, store.ErrAuthFailed) || errors.Is(err, store.ErrSuspended) {
			return smtp.ErrAuthFailed
		}
		return errTempFailure
	}
	s.svc.authFailures.Reset(s.ip)
	s.user = u
	return nil
}

func (s *session) Mail(from string, _ *smtp.MailOptions) error {
	from = strings.ToLower(strings.TrimSpace(from))
	if s.mode == Submission {
		if s.user == nil {
			return smtp.ErrAuthRequired
		}
		if from != s.user.Address {
			return errSenderMismatch
		}
		if err := s.svc.Store.SenderAllowed(s.user); err != nil {
			if se := submitError(err); se != nil {
				return se
			}
			return errTempFailure
		}
	} else if from != "" && !validAddress(from) {
		return errBadAddress
	}
	s.from = from
	return nil
}

func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	if s.mode == Submission && s.user == nil {
		return smtp.ErrAuthRequired
	}
	to = strings.ToLower(strings.TrimSpace(to))
	if !validAddress(to) {
		return errBadAddress
	}
	if target := s.svc.Cfg.ResolveAlias(to); s.svc.Store.IsLocalAddress(target) {
		u, err := s.svc.Store.ResolveRecipient(target)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errNoMailbox
			}
			return errTempFailure
		}
		if s.mode == Inbound && s.svc.Store.OverQuota(u) {
			return errMailboxFull
		}
	} else if s.mode == Inbound {
		return errRelayDenied
	}
	s.rcpts = append(s.rcpts, to)
	return nil
}

func (s *session) Data(r io.Reader) error {
	if len(s.rcpts) == 0 {
		return &smtp.SMTPError{Code: 503, EnhancedCode: smtp.EnhancedCode{5, 5, 1}, Message: "No valid recipients"}
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return err // includes smtp.ErrDataTooLarge
	}
	raw = mailmsg.NormalizeCRLF(raw)
	if s.mode == Submission {
		raw = mailmsg.EnsureSubmissionHeaders(raw, s.svc.Cfg.Hostname)
	}
	// trace header goes on top, after any header fix-ups
	raw = mailmsg.PrependHeader(raw, "Received", s.received())

	if s.mode == Submission {
		return s.submit(raw)
	}
	return s.deliverInbound(raw)
}

func (s *session) submit(raw []byte) error {
	// The header From must match the authenticated account too, otherwise a
	// user could send DKIM-signed mail in someone else's name.
	if addr, err := netmail.ParseAddress(mailmsg.HeaderValue(raw, "From")); err != nil || !strings.EqualFold(addr.Address, s.user.Address) {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "From header must be " + s.user.Address}
	}
	if err := s.svc.MTA.Submit(s.user, s.rcpts, raw); err != nil {
		if se := submitError(err); se != nil {
			return se
		}
		s.svc.Log.Error("submission failed", "user", s.user.Address, "err", err)
		return errTempFailure
	}
	s.svc.Log.Info("message submitted", "user", s.user.Address, "rcpts", len(s.rcpts), "size", len(raw))
	return nil
}

func (s *session) deliverInbound(raw []byte) error {
	folder := "INBOX"
	if s.svc.Checker != nil {
		res := s.svc.Checker.Check(net.ParseIP(s.ip), s.conn.Hostname(), s.from, raw)
		raw = mailmsg.PrependHeader(raw, "Authentication-Results", res.Header(s.svc.Cfg.Hostname))
		switch res.Verdict {
		case Reject:
			s.svc.Log.Warn("inbound rejected by DMARC", "ip", s.ip, "from", s.from, "header_from", res.FromDomain)
			return errDMARCReject
		case Quarantine:
			folder = "Junk"
		}
	}
	delivered := map[uint]bool{} // an alias and its target get one copy
	for _, rcpt := range s.rcpts {
		u, err := s.svc.Store.ResolveRecipient(s.svc.Cfg.ResolveAlias(rcpt))
		if err == nil && delivered[u.ID] {
			continue
		}
		if err == nil {
			err = s.svc.Store.DeliverInbound(u.ID, folder, raw)
			delivered[u.ID] = true
		}
		if err != nil {
			s.svc.Log.Error("local delivery failed", "rcpt", rcpt, "err", err)
			return errTempFailure
		}
	}
	s.svc.Log.Info("message received", "ip", s.ip, "from", s.from, "rcpts", len(s.rcpts), "folder", folder, "size", len(raw))
	return nil
}

func (s *session) received() string {
	proto := "ESMTP"
	if _, ok := s.conn.TLSConnectionState(); ok {
		proto += "S"
	}
	if s.user != nil {
		proto += "A"
	}
	helo := sanitizeToken(s.conn.Hostname())
	return fmt.Sprintf("from %s ([%s])\r\n\tby %s (smail) with %s;\r\n\t%s",
		helo, s.ip, s.svc.Cfg.Hostname, proto, time.Now().Format(time.RFC1123Z))
}

func (s *session) Reset() {
	s.from = ""
	s.rcpts = nil
}

func (s *session) Logout() error { return nil }

func validAddress(a string) bool {
	if len(a) > 254 || strings.ContainsAny(a, " \t\r\n<>()[],;:\"\\") {
		return false
	}
	at := strings.LastIndexByte(a, '@')
	return at > 0 && at < len(a)-1
}

func sanitizeToken(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x21 || r > 0x7e || r == '(' || r == ')' {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return "unknown"
	}
	if len(s) > 255 {
		s = s[:255]
	}
	return s
}

// loginServer implements the obsolete but still widely used AUTH LOGIN.
type loginServer struct {
	step int
	user string
	auth func(user, pass string) error
}

func (l *loginServer) Next(resp []byte) ([]byte, bool, error) {
	switch l.step {
	case 0:
		if len(resp) > 0 {
			l.user, l.step = string(resp), 2
			return []byte("Password:"), false, nil
		}
		l.step = 1
		return []byte("Username:"), false, nil
	case 1:
		l.user, l.step = string(resp), 2
		return []byte("Password:"), false, nil
	case 2:
		l.step = 3
		return nil, true, l.auth(l.user, string(resp))
	}
	return nil, true, sasl.ErrUnexpectedClientResponse
}

type slogAdapter struct{ l *slog.Logger }

func (a slogAdapter) Printf(format string, v ...any) { a.l.Debug(fmt.Sprintf(format, v...)) }
func (a slogAdapter) Println(v ...any)               { a.l.Debug(strings.TrimSpace(fmt.Sprintln(v...))) }
