# Smail

A self-hosted mail server written in Go: SMTP (inbound MX and authenticated submission), IMAP, and a webmail UI in a single binary with an embedded SQLite database.

## Features

- **Inbound MX (port 25)**: accepts mail only for existing local users and aliases. Checks SPF, DKIM and DMARC, enforces the sender's DMARC policy (reject or Junk), and adds `Received` and `Authentication-Results` headers.
- **Submission (587 STARTTLS / 465 TLS)**: AUTH PLAIN/LOGIN. Senders can only use their own address (envelope and `From:` header). Messages are DKIM-signed and saved to Sent.
- **Reliable outbound delivery**: persistent queue with exponential backoff for 5 days, MX failover, implicit MX and null MX handling, opportunistic STARTTLS, and RFC 3464 bounce messages.
- **IMAP4rev1 (143 STARTTLS / 993 TLS)**: folders with special-use flags (Sent, Drafts, Junk, Trash), UIDs, flags, SEARCH, COPY, MOVE, APPEND. Works with Thunderbird, Apple Mail, K-9 and other clients.
- **Webmail**: folders, unread state, stars, search, reply, reply-all and forward, attachments (send and download), spam/not-spam, Trash, and password change.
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
smail start [options]           Run all services
smail useradd <address>         Create a user (password from SMAIL_PASSWORD or stdin)
smail passwd <address>          Change a user's password
smail userdel <address>         Delete a user and all their mail
smail users                     List users
smail queue                     Show the outbound delivery queue
smail dkim-keygen <keyfile>     Generate a DKIM key and print its DNS record
smail dkim-record               Print the DNS record for DKIM_KEY_FILE
smail healthcheck [URL]         Exit 0 if the web health endpoint is OK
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

Layout: `internal/smtpd` (SMTP services, SPF/DKIM/DMARC checks), `internal/mta` (routing, queue, DKIM signing, bounces), `internal/imapd` (IMAP backend), `internal/store` (SQLite models and migrations), `internal/web` (webmail), `internal/mailmsg` (MIME parsing and building).

## Limitations

- One mail domain per instance.
- No content-based spam filtering. Inbound filtering is DMARC policy plus SPF/DKIM annotations, put rspamd in front if you need more.
- IMAP has no IDLE push or CONDSTORE. Clients poll for new mail.
