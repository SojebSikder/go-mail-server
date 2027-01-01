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
	"text/tabwriter"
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
  smail start [options]           Run all services
  smail useradd <address>         Create a user (password from SMAIL_PASSWORD or stdin)
  smail passwd <address>          Change a user's password (same password input)
  smail userdel <address>         Delete a user and all their mail
  smail users                     List users
  smail queue                     Show the outbound delivery queue
  smail dkim-keygen <keyfile>     Generate a DKIM key and print its DNS record
  smail dkim-record               Print the DNS record for DKIM_KEY_FILE
  smail healthcheck [URL]          Exit 0 if the web health endpoint is OK (for Docker)
  smail version
  smail help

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
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "start":
		err = cmdStart(cfg, logger, args)
	case "useradd":
		err = withStore(cfg, func(st *store.Store) error {
			addr, pw, err := addrAndPassword(args)
			if err != nil {
				return err
			}
			u, err := st.CreateUser(addr, pw, true)
			if err != nil {
				return err
			}
			fmt.Println("created", u.Address)
			return nil
		})
	case "passwd":
		err = withStore(cfg, func(st *store.Store) error {
			addr, pw, err := addrAndPassword(args)
			if err != nil {
				return err
			}
			if err := st.SetPassword(addr, pw); err != nil {
				return err
			}
			fmt.Println("password changed for", st.NormalizeAddress(addr))
			return nil
		})
	case "userdel":
		err = withStore(cfg, func(st *store.Store) error {
			if len(args) != 1 {
				return errors.New("usage: smail userdel <address>")
			}
			if err := st.DeleteUser(args[0]); err != nil {
				return err
			}
			fmt.Println("deleted", st.NormalizeAddress(args[0]))
			return nil
		})
	case "users":
		err = withStore(cfg, func(st *store.Store) error {
			users, err := st.ListUsers()
			if err != nil {
				return err
			}
			for _, u := range users {
				fmt.Printf("%s\t%s\n", u.Address, u.CreatedAt.Format(time.DateOnly))
			}
			return nil
		})
	case "queue":
		err = withStore(cfg, func(st *store.Store) error {
			q, err := st.ListQueued()
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tFROM\tTO\tATTEMPTS\tNEXT\tLAST ERROR")
			for _, m := range q {
				fmt.Fprintf(tw, "%d\t%s\t%s\t%d\t%s\t%s\n", m.ID, m.Sender, m.Recipient, m.Attempts,
					m.NextAttemptAt.Format(time.DateTime), m.LastError)
			}
			return tw.Flush()
		})
	case "dkim-keygen":
		if len(args) != 1 {
			err = errors.New("usage: smail dkim-keygen <keyfile>")
			break
		}
		var rec string
		if rec, err = mta.GenerateDKIMKey(args[0]); err == nil {
			printDKIM(cfg, rec)
		}
	case "dkim-record":
		if cfg.DKIMKeyFile == "" {
			err = errors.New("DKIM_KEY_FILE is not set")
			break
		}
		var s *mta.DKIMSigner
		if s, err = mta.LoadDKIMSigner(cfg.DKIMKeyFile, cfg.Domain, cfg.DKIMSelector); err == nil {
			var rec string
			if rec, err = s.PublicRecord(); err == nil {
				printDKIM(cfg, rec)
			}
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

func withStore(cfg *config.Config, fn func(*store.Store) error) error {
	st, err := store.Open(cfg.DBPath, cfg.Domain)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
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

func printDKIM(cfg *config.Config, rec string) {
	fmt.Printf("Publish this TXT record:\n\n  %s._domainkey.%s  IN TXT  \"%s\"\n\n", cfg.DKIMSelector, cfg.Domain, rec)
	fmt.Println("Long values must be split into 255-character strings by most DNS providers' UIs automatically.")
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

	log.Info("starting smail", "version", version, "domain", cfg.Domain, "hostname", cfg.Hostname)
	if cfg.Domain == "localhost" {
		log.Warn("MAIL_DOMAIN is not set; serving the 'localhost' domain only")
	}

	tlsCfg, err := cfg.TLSConfig()
	if err != nil {
		return err
	}
	if tlsCfg == nil {
		log.Warn("TLS_CERT_FILE/TLS_KEY_FILE not set: running WITHOUT encryption, passwords are sent in clear text. Do not use in production.")
	}

	st, err := store.Open(cfg.DBPath, cfg.Domain)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer st.Close()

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
			}
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
	wg.Wait()
	log.Info("shutdown complete")
	return nil
}
