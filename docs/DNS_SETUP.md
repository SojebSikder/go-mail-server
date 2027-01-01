# DNS Setup Guide

This guide covers the DNS records needed to run smail on a public domain. With these records in place, other servers can deliver mail to you, your outgoing mail is less likely to land in spam, and other people have a harder time spoofing your domain.

Throughout this guide:

| Placeholder       | Meaning                                                        |
| ----------------- | -------------------------------------------------------------- |
| `example.com`     | Your mail domain (the value of `MAIL_DOMAIN`)                  |
| `mail.example.com`| Hostname of the machine running smail (`MAIL_HOSTNAME`)        |
| `203.0.113.10`    | Public IPv4 address of that machine                            |
| `2001:db8::10`    | Public IPv6 address of that machine (optional)                 |

> **Hosting several domains?** The server-level records (A/AAAA and PTR for `mail.example.com`) are set up once. Every hosted domain then needs its own MX, SPF, DKIM and DMARC records pointing at that hostname, and self-service domains an ownership TXT record (`smail-verify=…`). The admin panel (*Admin → Domains → a domain*) lists the exact values for each domain and can check them live; the sections below explain what each record does.

> **Check this first:** many cloud and residential providers (AWS, GCP, Azure, DigitalOcean, most ISPs) **block outbound port 25** by default. If it's blocked, smail can't deliver to external domains (the outbound queue in `internal/mta` dials the remote MX on port 25). Ask your provider to unblock it, or pick a host that allows SMTP.

---

## 1. Records overview

| Type   | Name                       | Value                                                        | Required |
| ------ | -------------------------- | ------------------------------------------------------------ | -------- |
| A      | `mail.example.com`         | `203.0.113.10`                                               | Yes      |
| AAAA   | `mail.example.com`         | `2001:db8::10`                                               | Only if the host has IPv6 |
| MX     | `example.com`              | `10 mail.example.com.`                                       | Yes      |
| PTR    | `203.0.113.10` (reverse)   | `mail.example.com.`                                          | Yes, for sending |
| TXT    | `example.com`              | `v=spf1 ip4:203.0.113.10 -all`                               | Yes      |
| TXT    | `_dmarc.example.com`       | `v=DMARC1; p=none; rua=mailto:dmarc@example.com`             | Yes      |
| TXT    | `<selector>._domainkey.example.com` | `v=DKIM1; k=rsa; p=<public key>`                    | Yes      |
| CAA    | `example.com`              | `0 issue "letsencrypt.org"`                                  | Optional |

---

## 2. A / AAAA: point a hostname at your server

```dns
mail.example.com.   3600  IN  A     203.0.113.10
mail.example.com.   3600  IN  AAAA  2001:db8::10
```

- The MX target **must** be a hostname with A or AAAA records. It can't be an IP or a CNAME.
- Only publish AAAA if smail is actually reachable over IPv6. Senders try IPv6 first, and a dead AAAA record causes delays and bounces.

## 3. MX: tell the world where to deliver your mail

```dns
example.com.   3600  IN  MX  10 mail.example.com.
```

- The number is the priority (lower is preferred). With a single server, any value works.
- Inbound mail reaches smail on **port 25** (see `docker-compose.yml`). Make sure your firewall allows inbound TCP 25.
- The port 25 listener only accepts mail for existing users (and `ALIASES`) of `MAIL_DOMAIN` (`Rcpt` in `internal/smtpd/smtpd.go`), so the domain in your MX record must match that env var.

## 4. PTR (reverse DNS)

Gmail, Outlook and most other large receivers reject or spam-folder mail from IPs without valid reverse DNS.

- You **can't** set a PTR record at your DNS registrar. Set it in your VPS or hosting provider's control panel, or ask their support.
- Set it to the hostname your server announces (see the next section), and make sure that hostname resolves back to the same IP. This is called *forward-confirmed reverse DNS* (FCrDNS).

```text
203.0.113.10       ->  PTR  ->  mail.example.com.
mail.example.com.  ->  A    ->  203.0.113.10   ✔ matches
```

## 5. HELO / EHLO name

When smail delivers to a remote server, it announces itself with `EHLO <MAIL_HOSTNAME>` (default `mail.<MAIL_DOMAIN>`, see `deliverToHost` in `internal/mta/mta.go`). The same name is used in the SMTP banner and `Received` headers. Receivers check that this name:

1. resolves (A/AAAA) to the sending IP, and
2. matches the PTR record.

So set `MAIL_HOSTNAME=mail.example.com`, give it an A record, and set the PTR of the server IP to `mail.example.com.`

## 6. SPF: authorize your server to send for your domain

```dns
example.com.   3600  IN  TXT  "v=spf1 ip4:203.0.113.10 ip6:2001:db8::10 -all"
```

- `ip4:` / `ip6:` list the addresses allowed to send mail as `@example.com`. You can use `mx` instead to mean "whatever my MX hosts resolve to".
- `-all` means everything else fails (strict). Use `~all` (softfail) while testing.
- Publish only **one** SPF record per domain. If another service also sends for you (newsletters, a helpdesk), merge it into the same record with `include:`.
- Keep the total number of DNS lookups (`include`, `a`, `mx`, `redirect`) at **10 or fewer**.

## 7. DKIM: cryptographically sign outgoing mail

smail signs every message it relays to remote servers with the key of the sender's domain. Keys are generated automatically and stored in the database; print the record to publish (also shown in the admin panel):

```bash
smail dkim-record example.com                   # Docker: docker exec smail /app/smail dkim-record example.com
```

For the primary domain you can instead pin a key file: `smail dkim-keygen /mail_data/dkim.pem`, then set `DKIM_KEY_FILE=/mail_data/dkim.pem` and restart.

```dns
smail._domainkey.example.com.  3600  IN  TXT  "v=DKIM1; k=rsa; p=MIIBIjANBgkqh...IDAQAB"
```

- `smail` is the *selector* (`DKIM_SELECTOR`, default `smail`). It has to match the `s=` tag in the signature header.
- Use 2048-bit keys. Some DNS panels need a long value split into several quoted strings.
- Keep the private key secret and out of git. `dkim-keygen` refuses to overwrite an existing file.

## 8. DMARC: tell receivers what to do with spoofed mail

```dns
_dmarc.example.com.  3600  IN  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@example.com; adkim=s; aspf=s"
```

A message passes DMARC if SPF **or** DKIM passes *and* is aligned with the `From:` domain. smail enforces that both the envelope `MAIL FROM` and the `From:` header equal the authenticated user's address, so with SPF and DKIM in place both alignments pass.

smail also **enforces** DMARC on inbound mail: messages failing the sender domain's policy are rejected (`p=reject`) or filed in Junk (`p=quarantine`), and every message gets an `Authentication-Results` header.

Roll out in stages:

1. `p=none`: monitor only. Read the aggregate reports sent to `rua` for a week or two.
2. `p=quarantine`: failing mail goes to spam. You can use `pct=25` to phase it in.
3. `p=reject`: failing mail is refused. This gives the strongest protection against spoofing.

If you don't send mail from a domain at all, lock it down completely:

```dns
parked.example.     IN  TXT  "v=spf1 -all"
_dmarc.parked.example. IN TXT "v=DMARC1; p=reject;"
```

## 9. CAA (optional)

Limits which certificate authorities can issue TLS certificates for your domain:

```dns
example.com.  3600  IN  CAA  0 issue "letsencrypt.org"
```

## 10. TLS and related records (MTA-STS, TLS-RPT)

With `TLS_CERT_FILE` / `TLS_KEY_FILE` set, smail offers STARTTLS on 25, 587 and 143, implicit TLS on 465 and 993, and refuses password logins over unencrypted connections. The certificate must be valid for `MAIL_HOSTNAME`; see [DEPLOYMENT.md](DEPLOYMENT.md) for Let's Encrypt.

Optional hardening once TLS works reliably:

```dns
_smtp._tls.example.com.  IN  TXT  "v=TLSRPTv1; rua=mailto:tlsrpt@example.com"
_mta-sts.example.com.    IN  TXT  "v=STSv1; id=20270101"
```

MTA-STS additionally needs a policy file served at `https://mta-sts.example.com/.well-known/mta-sts.txt`. Start with `mode: testing`, and only switch to `enforce` after the TLS-RPT reports are clean, since senders that honor an enforced policy refuse delivery when TLS fails.

---

## 11. Verify your setup

DNS changes can take anywhere from minutes to the record's TTL to propagate.

```bash
# Forward records
dig +short A    mail.example.com
dig +short MX   example.com

# Reverse DNS (must return your hostname)
dig +short -x 203.0.113.10

# SPF / DMARC / DKIM
dig +short TXT  example.com
dig +short TXT  _dmarc.example.com
dig +short TXT  smail._domainkey.example.com

# Inbound SMTP is reachable
nc -vz mail.example.com 25
```

On Windows, `nslookup -type=MX example.com` works for the same checks.

External tools:

- **mail-tester.com**: send a message to the address it gives you and get a deliverability score.
- **MXToolbox** (`mxtoolbox.com/SuperTool.aspx`): MX, SPF, DMARC, blacklist and reverse DNS checks.
- Gmail's **"Show original"**: shows SPF / DKIM / DMARC results for a message you sent.

## 12. Checklist

- [ ] Outbound port 25 is unblocked by the hosting provider
- [ ] Inbound TCP 25 is open in the firewall
- [ ] `MAIL_DOMAIN` matches the MX domain and `MAIL_HOSTNAME` matches the PTR
- [ ] A record for `mail.example.com`
- [ ] MX record for `example.com` pointing to `mail.example.com`
- [ ] PTR set at the hosting provider, with matching forward lookup
- [ ] Exactly one SPF TXT record
- [ ] DKIM key generated, `DKIM_KEY_FILE` set, TXT record published
- [ ] DMARC record, starting at `p=none`
- [ ] Server IP not on blacklists (check via MXToolbox)
- [ ] TLS certificate configured (the startup log must not warn about running without encryption)
