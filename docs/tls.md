# TLS certificates

nginx inside the stack terminates TLS, and certificates are managed from
*Administration → Certificates*. Three ways to get one, because deployments
differ:

| Mode | Use it when |
| --- | --- |
| **Automatic (ACME)** | The stack can reach a CA and either port 80 is open or the zone is hosted here. Renews by itself. |
| **Automatic via acme.sh** | Your DNS provider needs an API the built-in client does not speak. acme.sh ships over a hundred. |
| **Key and CSR here** | An internal or commercial CA signs for you. The private key never leaves this host. |
| **Key and certificate uploaded** | The certificate already exists somewhere else. |

## How it fits together

```
certificate volume (/etc/dnsmanager/tls)
    live/<name>/privkey.pem     0600, written by web/worker, read by nginx
    live/<name>/fullchain.pem
    live/<name>/request.key     key of an open CSR, while another pair is in use
    servers/<name>.conf         generated server block, one per usable certificate
    challenges/                 HTTP-01 webroot, served by nginx on port 80
    acme/                       ACME accounts, and the state of acme.sh per certificate
    reload.stamp                touched on change; nginx watches and reloads
```

The application never signals nginx directly — that would mean handing it the
docker socket. It writes files on a volume both already share, and the nginx
container reloads when the stamp changes. A generated block that fails
`nginx -t` is ignored rather than applied, so a bad certificate cannot take the
running server down. A key and a certificate that do not belong together get no
server block at all, because nginx would not start with them. The same goes for
keys it refuses, such as RSA below 2048 bits.

Generated blocks are **self-contained** and are rewritten on every container
start. nginx refuses to *start* on a block it cannot parse, and a block left
over from an older release is the likeliest source of one.

Plain HTTP starts redirecting to HTTPS only once a certificate is actually
usable — never before, so the page you request the certificate from cannot
lock you out. The redirect goes to `HTTPS_PORT`, the port HTTPS is published on.
Two paths always stay on plain HTTP: `/.well-known/acme-challenge/`
(otherwise renewals would break) and `/api/v2/health` (deployments gate on it
before any certificate exists).

## Automatic: Let's Encrypt and other ACME CAs

1. *Certificates → Add an account*: an email, the CA (Let's Encrypt, its
   staging endpoint, or any ACME directory URL), and the terms of service.
   Saving it registers it. **Test with staging** — production stops accepting
   orders after a handful of failures per week.
   CAs that need External Account Binding (ZeroSSL, Sectigo, most commercial
   ones) take a key identifier and an HMAC key here too.
2. *New certificate*: name it, list the domains, pick **Automatic (ACME)** and
   a challenge.
3. *Request certificate*. The request runs in the background worker; the
   certificate's page shows the state and, if it fails, the CA's own words.

An account belongs to one CA. After testing, choose the production CA in the
same account: saving registers it there.

| Challenge | Requires | Notes |
| --- | --- | --- |
| **HTTP-01** | Port 80 reachable from the internet for every name | Simplest. Cannot validate a wildcard. |
| **DNS-01** | The zone is hosted **here** | The TXT record is created in this installation's own PowerDNS — no plugin, no third-party credentials. The only way to get `*.example.com`. |

The DNS-01 path waits until *every* public nameserver of the zone answers with
the record (for at most ten minutes) before telling the CA to look. On a hidden primary that wait is the
whole point: the CA never queries us, so what matters is whether the
secondaries have transferred the zone yet.

Renewal runs daily, 30 days before expiry by default — which leaves two more
attempts if one fails. Each certificate is renewed in a task of its own, so one
that hangs does not hold up the others. Every attempt is on the certificate's
history page.

A certificate that nothing here renews — a manual one, or one with automatic
renewal switched off — gets an entry there when it is about to expire, once for
each expiry date.

## Automatic via acme.sh

acme.sh is in the image. Choose **Automatic via acme.sh**, name the CA
(`letsencrypt`, `letsencrypt_test`, `zerossl`…, or an `https` directory URL), and
enter an email address for the account there — ZeroSSL requires one. Then either
leave the DNS API empty (HTTP-01 through the same webroot) or name one:

```
DNS API:       dns_cf
Credentials:   CF_Token=…
               CF_Account_ID=…
```

Credentials are stored encrypted in the database and passed to acme.sh through
the environment, never on a command line — see the note on `SECRET_KEY` below.
acme.sh itself keeps the credentials it used in its own files on the certificate
volume, in clear text and readable for dnsmanager only. Treat that volume and its
backups as secret. Every certificate has a directory of its own there, so one
never uses the provider account of another; deleting the certificate deletes it.
Installations from before this was so are converted within six hours of the
upgrade, or at the next renewal.

Only variables the chosen plugin reads are accepted, plus `https_proxy` and the
like. Settings of acme.sh itself, for example `HTTPS_INSECURE` or `Le_ReloadCmd`,
are not: they can disable checks or run commands. If a stored one is dropped, the
log of the worker says so. `dns_nsd`, `dns_maradns` and `dns_lexicon` are refused,
because they work with programs or files on the same host.

*Renew now* renews at once. The daily run leaves RSA certificates to acme.sh's
own schedule: when acme.sh says "not due yet", nothing happens and it is asked
again the next day. ECDSA P-256 certificates are renewed by `renew this many
days before expiry` alone, because acme.sh issues that key type only when forced.

CAs that need External Account Binding can only be used with **Automatic
(ACME)**; ZeroSSL is the exception, acme.sh obtains the binding itself.

### The Opteamax plugins

acme.sh ships a DNS plugin for the Opteamax DNS API, `dns_opteamax`, as part of
the official project
([documentation](https://github.com/acmesh-official/acme.sh/wiki/dnsapi2#dns_opteamax)),
so it is in this image too:

```
DNS API:       dns_opteamax
Credentials:   OPTEAMAX_Token=oxt_…
```

For [certbot](https://certbot.eff.org/) there is
[certbot-dns-opteamax](https://github.com/plieven/certbot-dns-opteamax), from
version 3.0.0 on with API tokens.

By default both talk to the Opteamax DNS service. Other hosts can use them for
zones in this installation as well, with its address and an API token of
dnsmanager; see [the manual](manual/en/12-acme-clients.md) and
[api.md](api.md#acme-clients). The installation's own certificate needs no plugin
for a zone hosted here: use **Automatic (ACME)** with DNS-01.

## Key and CSR here

1. Create the certificate with mode **Key and CSR here**.
2. Fill in whatever subject fields your CA insists on and *Create key and CSR*.
3. Download the CSR, have it signed.
4. Paste or upload the certificate — including its intermediates.

The private key is generated on this host, written `0600`, and never
downloadable. That is the entire reason to use a CSR rather than accept a key
by mail.

To replace a certificate, create a new key and CSR on the same page. The current
key and certificate stay in use until the new certificate is installed.

## Key and certificate uploaded

Paste or upload both. Before anything is installed, the pair is checked:

- the certificate matches the key,
- nginx accepts the keys of the certificate and its chain (RSA from 2048 bits),
- it is not expired and not future-dated,
- it covers every name the certificate is configured for (wildcards count),
- the chain is reordered leaf-first and a self-signed root is dropped.

What is stored is written anew from the key and the certificates found; any other
text in the files is left out.

Each of those has been somebody's outage.

## Operating notes

- **Ports.** HTTP-01 needs `HTTP_PORT=80` published and reachable.
- **`SECRET_KEY` rotation** makes the stored acme.sh DNS credentials and the
  HMAC keys of ACME accounts unreadable — they must be entered again. Private
  keys are not affected: they are files, not database rows. See
  [deployment.md](deployment.md#secret_key) for everything a change touches.
- **Backups** must include the certificate volume, or renewals start from
  scratch after a restore (which is survivable: ACME accounts are registered
  again by themselves) and manually uploaded keys are
  gone (which is not).
- **Recovering by hand**: `docker compose exec web python manage.py tls_deploy`
  rewrites every server block and asks nginx to reload.

## API

| Method | Path |
| --- | --- |
| GET/POST | `/api/v2/tls/certificates` |
| GET/DELETE | `/api/v2/tls/certificates/{id}` |
| POST | `/api/v2/tls/certificates/{id}/issue` → 202; poll the certificate for its `state` |
| POST | `/api/v2/tls/certificates/{id}/csr` → returns the CSR |
| POST | `/api/v2/tls/certificates/{id}/upload` |
