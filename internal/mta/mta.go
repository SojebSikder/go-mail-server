// Package mta routes accepted mail: recipients on hosted domains are
// written to their INBOX, remote recipients go through a persistent retry
// queue. Outbound mail is DKIM-signed with the key of the sender's domain.
package mta

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"sync"
	"time"

	"sojebsikder/go-smtp-server/internal/config"
	"sojebsikder/go-smtp-server/internal/mailmsg"
	"sojebsikder/go-smtp-server/internal/ratelimit"
	"sojebsikder/go-smtp-server/internal/store"
)

// ErrSendLimit is returned when an account exceeds SEND_LIMIT_PER_HOUR.
var ErrSendLimit = errors.New("hourly sending limit reached")

// Retry schedule for temporary failures; the last step repeats until
// MaxQueueAge, after which the message is bounced.
var backoff = []time.Duration{
	time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute,
	time.Hour, 2 * time.Hour, 4 * time.Hour,
}

// MaxQueueAge is how long a message may stay queued (RFC 5321 suggests 4-5 days).
const MaxQueueAge = 5 * 24 * time.Hour

const (
	workerConcurrency = 8
	pollInterval      = 15 * time.Second
	claimDuration     = 30 * time.Minute
	sessionTimeout    = 10 * time.Minute
)

// Agent is the mail transfer agent.
type Agent struct {
	cfg   *config.Config
	store *store.Store
	log   *slog.Logger
	wake  chan struct{}

	fileDKIM  *DKIMSigner // DKIM_KEY_FILE, pinned to the primary domain
	dkimMu    sync.Mutex
	signers   map[string]*DKIMSigner
	sendLimit *ratelimit.FailureLimiter

	// Hooks overridable in tests.
	LookupMX   func(ctx context.Context, domain string) ([]*net.MX, error)
	LookupHost func(ctx context.Context, host string) ([]string, error)
	Dial       func(ctx context.Context, addr string) (net.Conn, error)
	RemotePort string
	Now        func() time.Time
}

// New creates the agent and loads the DKIM key if configured.
func New(cfg *config.Config, st *store.Store, log *slog.Logger) (*Agent, error) {
	a := &Agent{
		cfg: cfg, store: st, log: log, wake: make(chan struct{}, 1),
		signers:    map[string]*DKIMSigner{},
		sendLimit:  ratelimit.NewFailureLimiter(max(cfg.SendLimitPerHour, 1), time.Hour),
		LookupMX:   net.DefaultResolver.LookupMX,
		LookupHost: net.DefaultResolver.LookupHost,
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 30 * time.Second}
			return d.DialContext(ctx, "tcp", addr)
		},
		RemotePort: "25",
		Now:        time.Now,
	}
	if cfg.DKIMKeyFile != "" {
		if cfg.Domain == "" {
			return nil, errors.New("DKIM_KEY_FILE requires MAIL_DOMAIN")
		}
		s, err := LoadDKIMSigner(cfg.DKIMKeyFile, cfg.Domain, cfg.DKIMSelector)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// e.g. the compose default on a fresh install: use a generated key
			log.Warn("DKIM_KEY_FILE does not exist, using a generated key", "file", cfg.DKIMKeyFile, "domain", cfg.Domain)
		case err != nil:
			return nil, fmt.Errorf("DKIM: %w", err)
		default:
			a.fileDKIM = s
			log.Info("DKIM key file loaded", "domain", cfg.Domain, "selector", cfg.DKIMSelector)
		}
	}
	return a, nil
}

// SignerFor returns the DKIM signer of a hosted domain, generating and
// storing a key the first time it is needed.
func (a *Agent) SignerFor(domain string) (*DKIMSigner, error) {
	domain = strings.ToLower(domain)
	if a.fileDKIM != nil && domain == a.fileDKIM.Domain {
		return a.fileDKIM, nil
	}
	a.dkimMu.Lock()
	defer a.dkimMu.Unlock()
	d, err := a.store.GetDomain(domain)
	if err != nil {
		return nil, err
	}
	if s, ok := a.signers[domain]; ok && s.keyPEM == d.DKIMKey {
		return s, nil
	}
	if d.DKIMKey == "" {
		keyPEM, _, err := GenerateDKIMKeyPEM()
		if err != nil {
			return nil, err
		}
		if d.DKIMSelector == "" {
			d.DKIMSelector = a.cfg.DKIMSelector
		}
		d.DKIMKey = string(keyPEM)
		if err := a.store.SetDomainDKIM(d.ID, d.DKIMSelector, d.DKIMKey); err != nil {
			return nil, err
		}
		a.log.Info("generated DKIM key", "domain", domain, "selector", d.DKIMSelector)
	}
	s, err := ParseDKIMSigner([]byte(d.DKIMKey), domain, d.DKIMSelector)
	if err != nil {
		return nil, err
	}
	s.keyPEM = d.DKIMKey
	a.signers[domain] = s
	return s, nil
}

// Submit routes a message from an authenticated local user. A copy is saved
// to the sender's Sent folder. It fails with store.ErrNotVerified or
// store.ErrSuspended when the account may not send, and with ErrSendLimit
// when the hourly limit of external recipients is exhausted.
func (a *Agent) Submit(sender *store.User, rcpts []string, raw []byte) error {
	if err := a.store.SenderAllowed(sender); err != nil {
		return err
	}
	raw = mailmsg.NormalizeCRLF(raw)

	var remote []string
	for _, rcpt := range rcpts {
		if !a.store.IsLocalAddress(a.cfg.ResolveAlias(rcpt)) {
			remote = append(remote, rcpt)
		}
	}
	if limit := a.cfg.SendLimitPerHour; limit > 0 && len(remote) > 0 {
		if a.sendLimit.Count(sender.Address)+len(remote) > limit {
			a.log.Warn("send limit reached", "user", sender.Address, "limit", limit)
			return ErrSendLimit
		}
		for range remote {
			a.sendLimit.Fail(sender.Address)
		}
	}

	for _, rcpt := range rcpts {
		target := a.cfg.ResolveAlias(rcpt)
		if !a.store.IsLocalAddress(target) {
			continue
		}
		u, err := a.store.ResolveRecipient(target)
		if err == nil {
			err = a.store.AppendToFolder(u.ID, "INBOX", raw, nil)
		}
		switch {
		case err == nil:
		case errors.Is(err, store.ErrNotFound):
			a.bounce(sender.Address, rcpt, raw, permanent("5.1.1 mailbox does not exist"))
		case errors.Is(err, store.ErrQuotaExceeded):
			a.bounce(sender.Address, rcpt, raw, permanent("5.2.2 mailbox full"))
		default:
			return fmt.Errorf("local delivery to %s: %w", rcpt, err)
		}
	}

	if len(remote) > 0 {
		outbound := raw
		if s, err := a.SignerFor(store.DomainOf(sender.Address)); err != nil {
			a.log.Warn("no DKIM key, sending unsigned", "domain", store.DomainOf(sender.Address), "err", err)
		} else if outbound, err = s.Sign(raw); err != nil {
			return fmt.Errorf("DKIM sign: %w", err)
		}
		for _, rcpt := range remote {
			if err := a.store.Enqueue(sender.Address, rcpt, outbound); err != nil {
				return fmt.Errorf("enqueue %s: %w", rcpt, err)
			}
		}
		a.Wake()
	}

	if err := a.store.AppendToFolder(sender.ID, "Sent", raw, []string{store.FlagSeen}); err != nil {
		a.log.Error("saving Sent copy failed", "user", sender.Address, "err", err)
	}
	return nil
}

// Wake triggers an immediate queue run.
func (a *Agent) Wake() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// Run processes the outbound queue until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) {
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	var wg sync.WaitGroup
	sem := make(chan struct{}, workerConcurrency)
	for {
		a.processDue(ctx, sem, &wg)
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-t.C:
		case <-a.wake:
		}
	}
}

// RunOnce processes all currently due entries and waits for them (tests, CLI).
func (a *Agent) RunOnce(ctx context.Context) {
	var wg sync.WaitGroup
	a.processDue(ctx, make(chan struct{}, workerConcurrency), &wg)
	wg.Wait()
}

func (a *Agent) processDue(ctx context.Context, sem chan struct{}, wg *sync.WaitGroup) {
	items, err := a.store.DueQueued(a.Now(), 50)
	if err != nil {
		a.log.Error("queue read failed", "err", err)
		return
	}
	for _, q := range items {
		if err := a.store.ClaimQueued(q.ID, a.Now().Add(claimDuration)); err != nil {
			a.log.Error("queue claim failed", "id", q.ID, "err", err)
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Add(1)
		go func(q store.QueuedMessage) {
			defer wg.Done()
			defer func() { <-sem }()
			a.attempt(ctx, q)
		}(q)
	}
}

func (a *Agent) attempt(ctx context.Context, q store.QueuedMessage) {
	raw, err := a.store.GetQueuedRaw(q.ID)
	if err != nil {
		a.log.Error("queue load failed", "id", q.ID, "err", err)
		return
	}
	log := a.log.With("queue_id", q.ID, "from", q.Sender, "to", q.Recipient, "attempt", q.Attempts+1)

	err = a.DeliverRemote(ctx, q.Sender, q.Recipient, raw)
	if err == nil {
		log.Info("delivered")
		_ = a.store.DeleteQueued(q.ID)
		return
	}
	if ctx.Err() != nil {
		// shutting down: retry soon after restart, don't count the attempt
		_ = a.store.RescheduleQueued(q.ID, q.Attempts, a.Now(), q.LastError)
		return
	}

	attempts := q.Attempts + 1
	expired := a.Now().Sub(q.CreatedAt) > MaxQueueAge
	if IsPermanent(err) || expired {
		log.Warn("delivery failed permanently, bouncing", "err", err, "expired", expired)
		a.bounce(q.Sender, q.Recipient, raw, err)
		_ = a.store.DeleteQueued(q.ID)
		return
	}
	delay := backoff[min(attempts-1, len(backoff)-1)]
	log.Warn("delivery deferred", "err", err, "retry_in", delay)
	_ = a.store.RescheduleQueued(q.ID, attempts, a.Now().Add(delay), err.Error())
}

// permanentError marks failures that must not be retried.
type permanentError struct{ msg string }

func (e *permanentError) Error() string { return e.msg }

func permanent(format string, args ...any) error {
	return &permanentError{msg: fmt.Sprintf(format, args...)}
}

// IsPermanent reports whether err is a 5xx reply or otherwise final.
func IsPermanent(err error) bool {
	var pe *permanentError
	if errors.As(err, &pe) {
		return true
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		return te.Code >= 500 && te.Code < 600
	}
	return false
}

// DeliverRemote sends raw to rcpt's domain, trying each MX in preference order.
func (a *Agent) DeliverRemote(ctx context.Context, from, rcpt string, raw []byte) error {
	at := strings.LastIndexByte(rcpt, '@')
	if at < 0 {
		return permanent("5.1.3 invalid recipient address %q", rcpt)
	}
	hosts, err := a.mxHosts(ctx, rcpt[at+1:])
	if err != nil {
		return err
	}
	var lastErr error
	for _, host := range hosts {
		err := a.deliverToHost(ctx, host, from, rcpt, raw)
		if err == nil {
			return nil
		}
		if IsPermanent(err) {
			return fmt.Errorf("%s: %w", host, err)
		}
		lastErr = fmt.Errorf("%s: %w", host, err)
	}
	return lastErr
}

func (a *Agent) mxHosts(ctx context.Context, domain string) ([]string, error) {
	mxs, err := a.LookupMX(ctx, domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			// RFC 5321 5.1: no MX -> use the domain's A/AAAA ("implicit MX")
			if addrs, herr := a.LookupHost(ctx, domain); herr == nil && len(addrs) > 0 {
				return []string{domain}, nil
			}
			return nil, permanent("5.1.2 domain %s has no mail server", domain)
		}
		return nil, fmt.Errorf("MX lookup for %s: %w", domain, err)
	}
	if len(mxs) == 1 && (mxs[0].Host == "." || mxs[0].Host == "") {
		return nil, permanent("5.1.10 domain %s does not accept mail (null MX)", domain)
	}
	hosts := make([]string, 0, len(mxs))
	for _, mx := range mxs {
		if h := strings.TrimSuffix(mx.Host, "."); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return nil, permanent("5.1.2 domain %s has no usable MX", domain)
	}
	return hosts, nil
}

func (a *Agent) deliverToHost(ctx context.Context, host, from, rcpt string, raw []byte) error {
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	conn, err := a.Dial(dctx, net.JoinHostPort(host, a.RemotePort))
	cancel()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(sessionTimeout))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Hello(a.cfg.Hostname); err != nil {
		return err
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		// Opportunistic TLS (like Postfix's default "may" level): most MX
		// certificates don't match the MX name, so verification would make
		// delivery fail without adding security against an active attacker
		// in the absence of MTA-STS/DANE.
		tlsCfg := &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(rcpt); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_ = c.Quit()
	return nil
}
