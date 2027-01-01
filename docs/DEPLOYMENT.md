# Production Deployment

This guide takes smail from zero to a public mail server running on `mail.example.com` (`203.0.113.10`), either for your own domain `example.com` or as a multi-tenant service hosting many companies' domains. Do the [DNS setup](DNS_SETUP.md) alongside it.

## 1. Pick a host

- Outbound TCP 25 must be allowed. Many clouds block it by default, so ask for it to be lifted or choose a provider that allows it.
- You must be able to set the **PTR** (reverse DNS) of the IP to `mail.example.com`.
- Check the IP isn't already on a blocklist (MXToolbox "Blacklist Check").
- Open inbound TCP 25, 465, 587, 143, 993 and 443 (for the webmail, through your reverse proxy).

## 2. TLS certificate

Get a certificate for `mail.example.com`, for example with certbot:

```bash
certbot certonly --standalone -d mail.example.com
```

The container runs as uid 65532 and can't read `/etc/letsencrypt/live` (root-only). Copy the files with a deploy hook that also runs on every renewal:

```bash
# /etc/letsencrypt/renewal-hooks/deploy/smail.sh
#!/bin/sh
install -o 65532 -g 65532 -m 0600 /etc/letsencrypt/live/mail.example.com/fullchain.pem /opt/smail/certs/fullchain.pem
install -o 65532 -g 65532 -m 0600 /etc/letsencrypt/live/mail.example.com/privkey.pem   /opt/smail/certs/privkey.pem
```

smail reloads the certificate from disk automatically (checked once a minute), so no restart is needed after renewal.

## 3. Configure and start

Create `.env` next to `docker-compose.yml` and set at least `MAIL_DOMAIN`, `MAIL_HOSTNAME`, `PUBLIC_URL` and `TRUST_PROXY=true`:

```bash
cp .env.example .env
$EDITOR .env
```

Compose passes `.env` to the container (`env_file`). The file paths (`DB_PATH`, `TLS_*`, `DKIM_KEY_FILE`) are fixed to container paths in `docker-compose.yml`. Then:

```bash
docker compose up -d
docker compose logs -f smail       # must NOT warn about "running WITHOUT encryption"
```

## 4. Domains, organizations and accounts

smail is multi-tenant: every **organization** (a customer business) owns one or more **domains**, and every account belongs to a domain. `MAIL_DOMAIN` is provisioned automatically as a verified domain in its own organization. All domains share one server: each points its MX at `MAIL_HOSTNAME`.

Create accounts from the CLI:

```bash
docker exec -it smail /app/smail useradd --admin admin     # prompts for the password
docker exec -e SMAIL_PASSWORD='...' smail /app/smail useradd alice
docker exec -it smail /app/smail passwd alice
docker exec smail /app/smail users
```

An organization **admin** (`--admin`, or `smail admin <address>`) sees an *Admin* section in the webmail to manage the organization's domains, accounts, aliases and catch-all. `ALIASES=postmaster:admin,abuse:admin,dmarc:admin` routes role addresses of the primary domain; customers create their own aliases in the admin panel.

### Hosting other businesses (SaaS)

- **Self-service:** set `SIGNUP_ENABLED=true`. At `/signup` a business enters its company name, domain and admin account. It then publishes the DNS records shown in the admin panel (ownership TXT, MX, SPF, DKIM, DMARC) and clicks *Verify*. Until then the domain can't send or receive mail, and unverified domains are deleted after `UNVERIFIED_DOMAIN_TTL`, so nobody can squat a name.
- **Operator-managed:** `smail domain-add acme.com --name "Acme Corp"` creates an organization with an already verified domain; then `smail useradd --admin jane@acme.com`.
- **Limits and plans:** new organizations get `ORG_MAX_DOMAINS`, `ORG_MAX_USERS` and `DEFAULT_QUOTA_BYTES`; change them per organization with `smail org-set <id> --max-users 50 --quota 10737418240`. Over-quota mailboxes refuse new mail with a temporary `452 4.2.2`, so senders retry.
- **Abuse:** `SEND_LIMIT_PER_HOUR` caps external recipients per account. `smail org-set <id> --suspend` blocks a tenant's logins and mail at once. Keep an eye on `smail queue` and bounces: one spamming tenant can get the shared IP blocklisted.

## 5. DKIM

Every domain gets its own 2048-bit DKIM key, generated on first use and stored in the database. The admin panel shows the record to publish; from the CLI:

```bash
docker exec smail /app/smail dkim-record example.com
```

To keep using a key file for the primary domain (e.g. one created with smail 0.2), set `DKIM_KEY_FILE`; it takes precedence for `MAIL_DOMAIN` only (the compose file points it at `/mail_data/dkim.pem`; if that file doesn't exist, the generated key is used). Create one with `smail dkim-keygen /mail_data/dkim.pem`.

## 6. Webmail behind HTTPS

Only expose port 8080 on localhost and terminate HTTPS in a reverse proxy. Caddy example:

```caddyfile
mail.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Set `PUBLIC_URL=https://mail.example.com` (enables `Secure` cookies) and `TRUST_PROXY=true` (so login rate limiting sees real client IPs). Only enable `TRUST_PROXY` when the port isn't reachable except through the proxy.

## 7. Mail clients

| Setting  | Value |
| -------- | ----- |
| Username | full address, e.g. `alice@example.com` |
| IMAP     | `mail.example.com`, 993 SSL/TLS (or 143 STARTTLS) |
| SMTP     | `mail.example.com`, 465 SSL/TLS (or 587 STARTTLS), normal password |

Messages sent over SMTP are saved to **Sent** automatically; turn off "Place a copy in Sent" in the client to avoid duplicates.

## 8. Operations

- **Backups**: everything lives in the `/mail_data` volume (SQLite DB with WAL files, DKIM key). For a consistent online copy: `sqlite3 emails.db ".backup backup.db"`, or stop the container and copy the volume.
- **Health**: `GET /healthz` (also used by the Docker `HEALTHCHECK`).
- **Logs**: JSON to stderr in the container (`LOG_FORMAT=json`, `LOG_LEVEL=info|debug`). Watch for `delivery deferred` and `bouncing` from the `mta` component.
- **Outbound queue**: `docker exec smail /app/smail queue`. Temporary failures are retried at 1m, 5m, 15m, 30m, 1h, 2h, then every 4h, and bounced to the sender after 5 days. Permanent (5xx) failures bounce immediately.
- **Upgrades**: the database schema migrates automatically on start, including data from smail 0.1 (the old `emails` table is kept as `emails_legacy_migrated`). Upgrading a single-domain install attaches every existing account to its domain (verified, in one organization per domain); grant admin rights afterwards with `smail admin <address>`. Take a backup first.
- **Backups** now also cover the per-domain DKIM keys, which live in the database: protect backups like the keys themselves.
- **Deliverability check**: send a message to the address shown on mail-tester.com and aim for 10/10.

## Configuration reference

Settings are read from environment variables and from a `.env` file in the working directory. Set `ENV_FILE=/path/to/file` to use another file. A missing default `.env` is ignored, but a missing `ENV_FILE` is an error. Variables already set in the environment always win over the file. `.env.example` lists every option.

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `MAIL_DOMAIN` | unset | Primary domain, provisioned automatically; bare user names are qualified with it (`ALLOWED_SENDER_DOMAIN` is accepted for compatibility) |
| `MAIL_HOSTNAME` | `mail.<domain>` | Public FQDN used in EHLO, banner and `Received`, and the MX target of every hosted domain; must match the PTR |
| `DB_PATH` | `emails.db` | SQLite database path |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | unset | PEM certificate and key; without them smail runs in insecure dev mode |
| `DKIM_KEY_FILE` | unset | Optional DKIM key file (PEM, RSA or Ed25519) for the primary domain; other domains use generated keys |
| `DKIM_SELECTOR` | `smail` | DKIM selector of new keys |
| `ALIASES` | unset | Static `from:to,...` aliases, e.g. `postmaster:admin` (bare names use `MAIL_DOMAIN`) |
| `SIGNUP_ENABLED` | `false` | Allow businesses to sign up with their own domain at `/signup` |
| `DOMAIN_VERIFICATION` | `true` | Require the ownership TXT record before a self-service domain exchanges mail |
| `UNVERIFIED_DOMAIN_TTL` | `168h` | Delete domains that stay unverified this long |
| `ORG_MAX_DOMAINS` | `10` | Default domain limit of new organizations (0 = unlimited) |
| `ORG_MAX_USERS` | `100` | Default account limit of new organizations (0 = unlimited) |
| `DEFAULT_QUOTA_BYTES` | `5368709120` | Default mailbox quota per account in new organizations (0 = unlimited) |
| `SEND_LIMIT_PER_HOUR` | `500` | External recipients one account may send to per hour (0 = unlimited) |
| `MAX_MESSAGE_BYTES` | `26214400` | Maximum message size (25 MiB) |
| `MAX_RECIPIENTS` | `100` | Maximum recipients per message |
| `REGISTRATION_ENABLED` | `false` | Allow personal sign-up on the primary domain in the webmail |
| `PUBLIC_URL` | unset | External webmail URL; `https://` enables Secure cookies |
| `TRUST_PROXY` | `false` | Use `X-Real-IP` / `X-Forwarded-For` for the client IP |
| `LOG_FORMAT` | `text` | `text` or `json` |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
