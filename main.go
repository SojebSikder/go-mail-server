package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"sojebsikder/go-smtp-server/internal/config"
	"sojebsikder/go-smtp-server/internal/imapd"
	"sojebsikder/go-smtp-server/internal/mta"
	"sojebsikder/go-smtp-server/internal/ratelimit"
	"sojebsikder/go-smtp-server/internal/smtpd"
	"sojebsikder/go-smtp-server/internal/store"
	"sojebsikder/go-smtp-server/internal/web"
)

var version = "0.2.0"

func showUsage() {
	fmt.Print(`Usage:
  smail start [options]             Run all services
  smail help | version

Accounts (password from SMAIL_PASSWORD or stdin):
  smail useradd [--admin] <address> Create an account (--admin: organization admin)
  smail passwd <address>            Change an account's password
  smail userdel <address>           Delete an account and all its mail
  smail users                       List accounts
  smail admin <address> [--revoke]  Grant or revoke organization admin rights

Domains and organizations (tenants):
  smail domains                     List hosted domains
  smail domain-add <domain> [--org ID | --name ORGNAME]
                                    Add a verified domain (new organization by default)
  smail domain-verify <domain>      Mark a domain as verified without the DNS check
  smail domain-del <domain>         Delete a domain with its accounts and mail
  smail orgs                        List organizations with usage and limits
  smail org-set <id> [--name N] [--max-domains N] [--max-users N] [--quota BYTES]
                     [--suspend | --unsuspend]
  smail org-del <id>                Delete an organization with everything in it

Mail:
  smail queue                       Show the outbound delivery queue
  smail dkim-record [domain]        Print a domain's DKIM record (creates the key if needed)
  smail dkim-keygen <keyfile>       Generate a key file for DKIM_KEY_FILE (primary domain)
  smail healthcheck [URL]           Exit 0 if the web health endpoint is OK (for Docker)

Options for start (set a port to "" to disable that listener):
  --bind ADDR              Address to bind (default: all interfaces)
  --smtp-port PORT         Inbound MX SMTP (default 25)
  --submission-port PORT   Submission with STARTTLS + AUTH (default 587)
  --submissions-port PORT  Submission over implicit TLS, needs TLS cert (default 465)
  --imap-port PORT         IMAP with STARTTLS (default 143)
  --imaps-port PORT        IMAP over implicit TLS, needs TLS cert (default 993)
  --web-port PORT          Webmail HTTP (default 8080)

Configuration is read from environment variables and from a .env file in the
working directory (or the file named by ENV_FILE). Real environment variables
take precedence over .env. See .env.example and docs/DEPLOYMENT.md.
`)
}

func main() {
	if len(os.Args) < 2 {
		showUsage()
		return
	}
	envFile, envErr := config.LoadDotEnv()
	cfg := config.Load()
	logger := newLogger(cfg)
	slog.SetDefault(logger)
	if envErr != nil {
		fmt.Fprintln(os.Stderr, "error:", envErr)
		os.Exit(1)
	}
	if envFile != "" {
		logger.Debug("loaded environment file", "path", envFile)
	}

	var err error
	cmd, args := os.Args[1], os.Args[2:]
	if run, ok := adminCommands[cmd]; ok {
		err = withStore(cfg, func(st *store.Store) error { return run(cfg, st, args) })
		cmd = ""
	}
	switch cmd {
	case "":
	case "start":
		err = cmdStart(cfg, logger, args)
	case "dkim-keygen":
		if len(args) != 1 {
			err = errors.New("usage: smail dkim-keygen <keyfile>")
			break
		}
		var rec string
		if rec, err = mta.GenerateDKIMKey(args[0]); err == nil {
			domain := cfg.Domain
			if domain == "" {
				domain = "<your-domain>"
			}
			printDKIM(cfg.DKIMSelector, domain, rec)
		}
	case "healthcheck":
		url := "http://127.0.0.1:8080/healthz"
		if len(args) > 0 {
			url = args[0]
		}
		err = healthcheck(url)
	case "help", "-h", "--help":
		showUsage()
	case "version":
		fmt.Println("Smail version " + version)
	default:
		fmt.Fprintln(os.Stderr, "Unknown command:", cmd)
		fmt.Fprintln(os.Stderr, "Use 'smail help' to see available commands.")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func healthcheck(url string) error {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned %s", resp.Status)
	}
	return nil
}

func newLogger(cfg *config.Config) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.LogLevel))
	opts := &slog.HandlerOptions{Level: level}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func openStore(cfg *config.Config) (*store.Store, error) {
	st, err := store.Open(cfg.DBPath, cfg.Domain)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	st.DKIMSelector = cfg.DKIMSelector
	st.Limits = store.Limits{MaxDomains: cfg.OrgMaxDomains, MaxUsers: cfg.OrgMaxUsers, QuotaBytes: cfg.DefaultQuotaBytes}
	return st, nil
}

func withStore(cfg *config.Config, fn func(*store.Store) error) error {
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	return fn(st)
}

func addrAndPassword(args []string) (string, string, error) {
	if len(args) != 1 {
		return "", "", errors.New("expected exactly one address argument")
	}
	pw := os.Getenv("SMAIL_PASSWORD")
	if pw == "" {
		fmt.Fprint(os.Stderr, "Password: ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", "", errors.New("no password given (set SMAIL_PASSWORD or pipe it on stdin)")
		}
		pw = strings.TrimRight(line, "\r\n")
	}
	return args[0], pw, nil
}

type ports struct {
	bind, smtp, submission, submissions, imap, imaps, web string
}

func cmdStart(cfg *config.Config, log *slog.Logger, args []string) error {
	p := ports{smtp: "25", submission: "587", submissions: "465", imap: "143", imaps: "993", web: "8080"}
	fs := flag.NewFlagSet("start", flag.ExitOnError)
	fs.StringVar(&p.bind, "bind", "", "address to bind")
	fs.StringVar(&p.smtp, "smtp-port", p.smtp, "inbound SMTP port")
	fs.StringVar(&p.submission, "submission-port", p.submission, "submission (STARTTLS) port")
	fs.StringVar(&p.submissions, "submissions-port", p.submissions, "submission (implicit TLS) port")
	fs.StringVar(&p.imap, "imap-port", p.imap, "IMAP (STARTTLS) port")
	fs.StringVar(&p.imaps, "imaps-port", p.imaps, "IMAP (implicit TLS) port")
	fs.StringVar(&p.web, "web-port", p.web, "webmail HTTP port")
	if err := fs.Parse(args); err != nil {
		return err
	}

	log.Info("starting smail", "version", version, "primary_domain", cfg.Domain, "hostname", cfg.Hostname,
		"signup", cfg.SignupEnabled)

	tlsCfg, err := cfg.TLSConfig()
	if err != nil {
		return err
	}
	if tlsCfg == nil {
		log.Warn("TLS_CERT_FILE/TLS_KEY_FILE not set: running WITHOUT encryption, passwords are sent in clear text. Do not use in production.")
	}

	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	if doms, err := st.ListAllDomains(); err == nil && len(doms) == 0 && !cfg.SignupEnabled {
		log.Warn("no mail domains: set MAIL_DOMAIN, add one with 'smail domain-add', or enable SIGNUP_ENABLED")
	}

	agent, err := mta.New(cfg, st, log.With("component", "mta"))
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Bind everything first so a port conflict fails startup immediately.
	type service struct {
		name string
		ln   net.Listener
		run  func(net.Listener)
	}
	var services []service
	var listenErr error
	listen := func(name, port string, implicitTLS bool, run func(net.Listener)) {
		if port == "" || listenErr != nil {
			return
		}
		if implicitTLS && tlsCfg == nil {
			log.Info("skipping listener (no TLS certificate)", "service", name, "port", port)
			return
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(p.bind, port))
		if err != nil {
			listenErr = fmt.Errorf("%s: %w", name, err)
			return
		}
		ln = ratelimit.NewLimitListener(ln, 1000, 20)
		if implicitTLS {
			ln = tls.NewListener(ln, tlsCfg)
		}
		services = append(services, service{name, ln, run})
		log.Info("listening", "service", name, "addr", ln.Addr().String())
	}

	smtpSvc := smtpd.NewService(cfg, st, agent, log, smtpd.NewDNSChecker())
	imapBackend := imapd.NewBackend(st, cfg, log)
	webApp := web.New(cfg, st, agent, log)

	smtpServe := func(mode smtpd.Mode) func(net.Listener) {
		return func(ln net.Listener) { smtpd.Serve(ctx, smtpSvc.NewServer(mode, tlsCfg), ln, log) }
	}
	imapServe := func(ln net.Listener) { imapd.Serve(ctx, imapd.NewServer(imapBackend, tlsCfg), ln, log) }

	listen("smtp", p.smtp, false, smtpServe(smtpd.Inbound))
	listen("submission", p.submission, false, smtpServe(smtpd.Submission))
	listen("submissions", p.submissions, true, smtpServe(smtpd.Submission))
	listen("imap", p.imap, false, imapServe)
	listen("imaps", p.imaps, true, imapServe)
	listen("web", p.web, false, func(ln net.Listener) { webApp.Run(ctx, ln) })
	if listenErr != nil {
		for _, s := range services {
			s.ln.Close()
		}
		return listenErr
	}

	var wg sync.WaitGroup
	for _, s := range services {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.run(s.ln)
		}()
	}
	wg.Add(2)
	go func() { defer wg.Done(); agent.Run(ctx) }()
	go func() {
		defer wg.Done()
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := st.PurgeExpiredSessions(); err != nil {
					log.Warn("session purge failed", "err", err)
				}
				if cfg.DomainVerification {
					if n, err := st.PurgeUnverifiedDomains(cfg.UnverifiedDomainTTL); err != nil {
						log.Warn("unverified domain purge failed", "err", err)
					} else if n > 0 {
						log.Info("removed unverified domains", "count", n, "older_than", cfg.UnverifiedDomainTTL)
					}
				}
			}
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
	wg.Wait()
	log.Info("shutdown complete")
	return nil
}
