# Smail

A self-hosted, multi-tenant mail server written in Go: SMTP (inbound MX and authenticated submission), IMAP, and a webmail UI in a single binary with an embedded SQLite database. Run it for your own domain, or as a SaaS where businesses sign up and host their company e-mail on their own domains.

## Features

- **Multi-tenant (SaaS)**: any number of organizations, each with its own domains, accounts, aliases, catch-all and limits, all served from one hostname. Businesses sign up from the web (`SIGNUP_ENABLED`), prove they own their domain with a DNS TXT record, and manage everything in an admin panel. Each domain gets its own DKIM key, generated automatically. Operators set per-organization limits (domains, accounts, mailbox quota), can suspend tenants, and an hourly sending limit per account protects the shared IP's reputation.
- **Inbound MX (port 25)**: accepts mail only for existing local users and aliases. Checks SPF, DKIM and DMARC, enforces the sender's DMARC policy (reject or Junk), and adds `Received` and `Authentication-Results` headers.
- **Submission (587 STARTTLS / 465 TLS)**: AUTH PLAIN/LOGIN. Senders can only use their own address (envelope and `From:` header). Messages are DKIM-signed and saved to Sent.
- **Reliable outbound delivery**: persistent queue with exponential backoff for 5 days, MX failover, implicit MX and null MX handling, opportunistic STARTTLS, and RFC 3464 bounce messages.
- **IMAP4rev1 (143 STARTTLS / 993 TLS)**: folders with special-use flags (Sent, Drafts, Junk, Trash), UIDs, flags, SEARCH, COPY, MOVE, APPEND. **IDLE push**: new mail, flag changes and expunges (from SMTP, the webmail or other IMAP sessions) are pushed instantly. **CONDSTORE** (RFC 7162) and ENABLE for fast flag resynchronization. Works with Thunderbird, Apple Mail, K-9 and other clients.
- **Webmail**: folders, unread state, stars, search, reply, reply-all and forward, attachments (send and download), spam/not-spam, Trash, password change and storage usage. Organization admins get an admin panel for domains (DNS records with live checks, verification), accounts (create, reset password, quota, admin rights) and aliases.
- **Security**: TLS with hot certificate reload, bcrypt passwords, brute-force lockout on SMTP, IMAP and web logins, per-IP connection limits, size limits and timeouts. The webmail has DB-backed sessions, CSRF protection, a strict CSP with no JavaScript, sanitized HTML mail, and remote images blocked by default.
- **Operations**: structured logs (`slog`, optional JSON), `/healthz`, graceful shutdown, admin CLI, automatic schema migration.

## Quick start (development)

```bash
cp .env.example .env          # then set MAIL_DOMAIN etc.
SMAIL_PASSWORD=devpassword1 go run . useradd alice
SMAIL_PASSWORD=devpassword1 go run . useradd bob
go run . start --smtp-port 2525 --submission-port 2587 --imap-port 2143
```

Open http://localhost:8080 and sign in as `alice`. Without a TLS certificate, smail logs a warning and allows plaintext logins. This mode is for development only.

To try the SaaS flow, start with `SIGNUP_ENABLED=true DOMAIN_VERIFICATION=false` and open http://localhost:8080/signup.

Send a test message through submission:

```bash
printf 'From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hi\r\n\r\nHello\r\n' > msg.txt
curl smtp://localhost:2587 --mail-from alice@example.com --mail-rcpt bob@example.com \
     --user alice:devpassword1 --upload-file msg.txt
```

## Production

1. [DNS setup](docs/DNS_SETUP.md): MX, PTR, SPF, DKIM, DMARC.
2. [Deployment guide](docs/DEPLOYMENT.md): TLS, Docker Compose, accounts, reverse proxy, backups, and the full configuration reference.

Configuration comes from a `.env` file (see [`.env.example`](.env.example)) or real environment variables, which take precedence.

## Commands

```text
smail start [options]             Run all services
smail useradd [--admin] <address> Create an account (password from SMAIL_PASSWORD or stdin)
smail passwd <address>            Change an account's password
smail userdel <address>           Delete an account and all its mail
smail users                       List accounts
smail admin <address> [--revoke]  Grant or revoke organization admin rights
smail domains                     List hosted domains
smail domain-add <domain> [--org ID | --name ORGNAME]   Add a verified domain
smail domain-verify <domain>      Mark a domain verified without the DNS check
smail domain-del <domain>         Delete a domain with its accounts and mail
smail orgs                        List organizations (tenants) with usage and limits
smail org-set <id> [--max-domains N] [--max-users N] [--quota BYTES] [--suspend|--unsuspend]
smail org-del <id>                Delete an organization with everything in it
smail queue                       Show the outbound delivery queue
smail dkim-record [domain]        Print a domain's DKIM record (creates the key if needed)
smail dkim-keygen <keyfile>       Generate a key file for DKIM_KEY_FILE
smail healthcheck [URL]           Exit 0 if the web health endpoint is OK
smail version | help

start options (set a port to "" to disable it):
  --bind ADDR              Address to bind (default: all interfaces)
  --smtp-port PORT         Inbound MX SMTP (default 25)
  --submission-port PORT   Submission with STARTTLS (default 587)
  --submissions-port PORT  Submission over implicit TLS (default 465, needs a cert)
  --imap-port PORT         IMAP with STARTTLS (default 143)
  --imaps-port PORT        IMAP over implicit TLS (default 993, needs a cert)
  --web-port PORT          Webmail HTTP (default 8080)
```

## Development

```bash
go test ./...
go vet ./...
```

Layout: `internal/smtpd` (SMTP services, SPF/DKIM/DMARC checks), `internal/mta` (routing, queue, per-domain DKIM signing, bounces), `internal/imapd` (IMAP backend, IDLE push, CONDSTORE), `internal/store` (SQLite models, tenants, migrations, change notifications), `internal/web` (webmail, sign-up, admin panel), `internal/dnscheck` (domain DNS records and verification), `internal/mailmsg` (MIME parsing and building).

## Limitations

- No content-based spam filtering. Inbound filtering is DMARC policy plus SPF/DKIM annotations, put rspamd in front if you need more.
- No billing: plans are the per-organization limits, set with `smail org-set`.
- Aliases forward only to accounts of the same organization (no external forwarding, which would need SRS).
- IMAP has no QRESYNC or UIDPLUS. SQLite makes it a single-node server; one instance comfortably serves many small organizations, not millions of mailboxes.
