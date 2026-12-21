# Deployment

dnsmanager ships as a Docker Compose stack. One host runs everything: the
application, its workers, PowerDNS as a hidden primary, and the two
PostgreSQL databases.

```
                       ┌───────────────────────────────────────────┐
   operators  ──443──▶ │ nginx ─▶ web (gunicorn) ─▶ db (app data)  │
   automation ──443──▶ │            │                              │
                       │            ├──▶ redis ──▶ worker, beat    │
                       │            │                              │
                       │            └──HTTP API──▶ pdns ──▶ pdns-db│
                       └──────────────────────────────┬────────────┘
   secondaries ◀── AXFR/NOTIFY on 53 ─────────────────┘
```

The PowerDNS API listens only on the internal compose network. Port 53 is
published so the public nameservers can transfer zones; nothing else is.

## Requirements

- A host with Docker and the compose plugin.
- Outbound access to a container registry (or a pull-through mirror).
- Inbound TCP/UDP 53 from your secondaries, and TCP 443 from your operators.
- A TLS certificate, terminated either by the bundled nginx or by a proxy in
  front of it.

## Quick start

```bash
git clone https://github.com/opteamax/dnsmanager.git dnsmanager
cd dnsmanager
cp .env.example .env      # fill in the secrets
docker compose up -d --build
```

The web container migrates the database, collects static files and seeds the
baseline data on every start; it is safe to restart at any time.

Create the first administrator by setting `BOOTSTRAP_ADMIN_USERNAME` and
`BOOTSTRAP_ADMIN_PASSWORD` in the environment for one start, then removing
them again. The account is only ever created, never updated, so a leftover
variable cannot silently reset a real password.
It is not created if there is a superuser already, or if the password is too
weak (12 characters at least). In that case `docker compose logs web` says why.
A frequent reason is a `$` in the password: Compose replaces what follows it, so
put the value in single quotes.

## Environment

Everything below is read from the environment (or `.env`). Secrets belong in
your secret store; the deployment automation renders them into `.env`.

### Django

| Variable | Default | Meaning |
| --- | --- | --- |
| `SECRET_KEY` | — | Required in production: 50+ random characters, see [below](#secret_key). |
| `DEBUG` | `false` | Never true on a reachable host. |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Comma-separated host names the app answers for. |
| `CSRF_TRUSTED_ORIGINS` | empty | `https://dnsmanager.example.com` — needed behind a proxy. |
| `SECURE_PROXY_SSL_HEADER` | `false` | `true` with the bundled nginx, which always sets `X-Forwarded-Proto` itself; `.env.example` has it on. |
| `TIME_ZONE` | `Europe/Berlin` | |
| `LANGUAGE_CODE` | `en` | `en` or `de`. Applies to background work and where neither the account nor the browser asks for another language. The language in an account (set by an administrator) wins over the browser's. Audit entries and change requests keep the language of whoever caused them. |
| `LOG_LEVEL` | `INFO` | |

#### SECRET_KEY

In production the application **does not start** unless `SECRET_KEY` has at
least 50 characters, at least 10 of them different, and is not a `change-me`
placeholder. Generate one with:

```bash
openssl rand -base64 64 | tr -d '\n/+='
```

An installation set up with a shorter key has to change it before it is
upgraded. Check while the old version is still running — this prints the
length and the number of different characters, not the key:

```bash
docker compose exec -T web python -c \
    'import os; k = os.environ["SECRET_KEY"]; print(len(k), len(set(k)))'
```

A new key has consequences, so write these values down first:

- The secrets stored encrypted in the database become unreadable and have to
  be entered again: DNS credentials of acme.sh certificates, API keys of
  remote nameservers in nameserver sets, the HMAC keys of ACME accounts, and
  the tokens, webhook URLs and signing keys of notification channels.
- Everybody is signed out, and JWTs issued by the API end.

- Second factors can no longer be checked. Those accounts cannot sign in until
  `manage.py reset_second_factor <user>` has been run for each; see
  [authentication.md](authentication.md).

Passwords, API tokens, DNS data and TLS private keys are not affected.

### Databases

| Variable | Meaning |
| --- | --- |
| `DATABASE_URL` | Application database (users, assignments, audit log). |
| `POSTGRES_DB` / `POSTGRES_USER` / `POSTGRES_PASSWORD` | Credentials for the bundled `db` container. |
| `PDNS_POSTGRES_DB` / `PDNS_POSTGRES_USER` / `PDNS_POSTGRES_PASSWORD` | PowerDNS' own database. Only PowerDNS talks to it. |

### PowerDNS

| Variable | Default | Meaning |
| --- | --- | --- |
| `PDNS_API_URL` | `http://pdns:8081` | Internal API address. |
| `PDNS_API_KEY` | — | Required. Shared between the app and the daemon. |
| `PDNS_SERVER_ID` | `localhost` | Server id in the API path. |
| `PDNS_DEFAULT_NAMESERVERS` | empty | NS records and SOA primary for new zones, comma-separated, trailing dots. |
| `PDNS_DEFAULT_SOA_MAIL` | empty | SOA contact, e.g. `hostmaster.example.com.` |
| `PDNS_ALSO_NOTIFY` | empty | Server-wide NOTIFY targets, comma-separated. Per-zone targets are set in the UI. |
| `PDNS_ALLOW_AXFR_IPS` | empty | Server-wide AXFR ACL. |
| `PDNS_ENABLE_LUA_RECORDS` | `no` | Must be `yes` before any zone's LUA opt-in has an effect. |
| `PDNS_DNS_BIND` / `PDNS_DNS_PORT` | `127.0.0.1` / `53` | Where port 53 is published. Set the bind to `0.0.0.0` on a real nameserver. |

### Notifications

Channels are set up in the interface, see [notifications.md](notifications.md).
Only the mail server is configured here. `web` (for test messages) and `worker`
both have to reach it.

| Variable | Default | Meaning |
| --- | --- | --- |
| `EMAIL_HOST` / `EMAIL_PORT` | empty / `587` | Mail server. Empty: no mail is sent. |
| `EMAIL_HOST_USER` / `EMAIL_HOST_PASSWORD` | empty | Empty: no sign-in. |
| `EMAIL_FROM` | empty | Sender address. Required for mail. |
| `EMAIL_USE_TLS` | `true` | STARTTLS. `false` sends in clear text. |
| `EMAIL_USE_SSL` | `false` | TLS from the first byte (port 465) instead of STARTTLS. |
| `PUBLIC_URL` | first entry of `CSRF_TRUSTED_ORIGINS` | Address of this installation, for links in messages. |

### TLS

| Variable | Default | Meaning |
| --- | --- | --- |
| `TLS_DIR` | `/etc/dnsmanager/tls` | Certificate volume, shared with nginx. |
| `ACME_SH_PATH` | `/opt/acme.sh/acme.sh` | acme.sh in the image. |
| `HTTP_BIND` / `HTTP_PORT` | `0.0.0.0` / `8080` | Publish `80` here for ACME HTTP-01. |
| `HTTPS_BIND` / `HTTPS_PORT` | `0.0.0.0` / `8443` | Publish `443` here in production. Plain HTTP redirects to this port. |
| `TRUSTED_PROXIES` | empty | Proxies in front of the bundled nginx, see [below](#behind-another-proxy). |
| `SECURE_COOKIES` | `true` | TLS-only cookies. `false` only for a deliberately plain-HTTP instance. |

#### Behind another proxy

A load balancer or proxy that terminates TLS and talks to the bundled nginx has
to be named, otherwise its headers are ignored — anybody could send them:

```
TRUSTED_PROXIES=192.0.2.10
CSRF_TRUSTED_ORIGINS=https://dnsmanager.example.com
```

Addresses and networks, comma-separated. From those, and only from those, nginx
takes the client address from `X-Forwarded-For` and the scheme from
`X-Forwarded-Proto`. The proxy has to append the address it sees to
`X-Forwarded-For`, set `X-Forwarded-Proto`, and pass `Host` on unchanged.

List the proxies alone, not the network your users are in. If the proxy runs on
the same host and connects to the published port, nginx sees the gateway
address of the compose network instead (`docker compose logs nginx` shows it).
In that case set `HTTP_BIND=127.0.0.1` and `HTTPS_BIND=127.0.0.1` as well, so
that nothing else can arrive from that address.

Without `TRUSTED_PROXIES` all users share the proxy's address, also for the
limit on failed sign-ins, and the callback URLs for OIDC and SAML begin with
`http://`.

### Security

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRUST_X_REAL_IP` | `true` | Client address from the `X-Real-IP` header the bundled nginx sets. |
| `THROTTLE_FAILURES_PER_USER` / `THROTTLE_FAILURES_PER_IP` | `10` / `50` | Failed sign-ins per 15 minutes before attempts are refused. |
| `EXTERNAL_ADOPT_LOCAL_USERS` | `false` | Let a first SSO/LDAP sign-in take over a local account of the same name. |

See also [SECURITY.md](../SECURITY.md).

Certificates themselves are managed in the interface — see [tls.md](tls.md).

### IPAM, authentication, other

See [ipam.md](ipam.md) and [authentication.md](authentication.md). The
remaining knobs (`REDIS_URL`, `HTTP_PORT`, `DEEPL_API_KEY`) are documented in
`.env.example`.

## Operating it

```bash
docker compose ps                       # what is running
docker compose logs -f web              # application log, including the audit trail
docker compose exec web python manage.py sync_zones     # reconcile with PowerDNS
docker compose exec web python manage.py load_theme theme.json --activate
docker compose exec web python manage.py createsuperuser
```

Zones created outside dnsmanager (a restore, a `pdnsutil` session) are picked
up by the periodic reconcile within 15 minutes, or immediately with
`sync_zones`.

### Backups

Script and restore commands are in the manual:
[Backup](manual/en/15-operation.md#backup) and
[Restore](manual/en/15-operation.md#restore). A backup consists of five parts,
which belong together:

| Part | Holds |
| --- | --- |
| Database `pdns` | The DNS data, zone metadata and the DNSSEC keys |
| Database `dnsmanager` | Accounts, assignments, history, approvals, settings |
| Volume `tls_data` | Certificates, their private keys, ACME accounts |
| Volume `media_data` | Logos |
| `.env` | All secrets. Without `SECRET_KEY`, stored credentials and second factors cannot be read |

Restore both databases from the same backup. If only one is restored, the zones
PowerDNS does not have are marked as missing, and zones dnsmanager does not know
appear without assignments.

A dump of the `pdns` database needs `--clean --if-exists`, and its restore
`ON_ERROR_STOP`, as in the manual: a new `pdns-db` already contains the empty
tables. A plain dump loads into them only in part and **loses the DNSSEC keys**.

## Upgrading

Read [CHANGELOG.md](../CHANGELOG.md) first, and take a [backup](#backups). Then:

```bash
git pull
docker compose pull --ignore-buildable
docker compose build --pull --no-cache
docker compose up -d
docker compose restart nginx pdns
```

`pull` fetches the current PostgreSQL, PowerDNS, Valkey and nginx.
`build --pull --no-cache` starts from the current base image and installs the
security updates Debian has published since the last build;
`up -d --build` alone reuses the cached layers and stays on the old packages.
Run these commands regularly, also without a new version of dnsmanager.

The restart makes nginx and PowerDNS read their mounted configuration, which
`git pull` may have changed. PowerDNS also gets new database connections; with the
old ones it would fail and restart by itself a little later. DNS is away for a second
or two; secondaries keep answering.

The stack keeps running until `up -d`. Migrations run when the web
container starts. nginx finds the new web container by itself; until it is ready,
requests are answered with 502.

### Using the published image

Instead of building, the stack can run the image from
`ghcr.io/opteamax/dnsmanager`. Create `docker-compose.override.yml` next to
`docker-compose.yml`; compose reads it by itself (`!reset` needs Docker Compose
2.24 or later):

```yaml
services:
  web:
    image: ghcr.io/opteamax/dnsmanager:latest
    build: !reset null
  worker:
    image: ghcr.io/opteamax/dnsmanager:latest
    build: !reset null
  beat:
    image: ghcr.io/opteamax/dnsmanager:latest
    build: !reset null
```

Installing and upgrading then need no build:

```bash
git pull
docker compose pull
docker compose up -d
docker compose restart nginx pdns
```

`git pull` is still necessary: the compose file and the configuration of nginx and
PowerDNS come from the checkout. `:latest` belongs to the `main` branch and is
rebuilt weekly. To stay on one release, check out its tag (`v1.0.0`) and use the
image of the same version (`:1.0.0`); that image is not rebuilt, so it gets
Debian's security updates only with the next release.

### From a version before 1.0.0

1. Check the length of `SECRET_KEY` as described [above](#secret_key).
2. Update the checkout, then move both databases from PostgreSQL 16 to 17:

   ```bash
   git pull
   sh docker/upgrade-postgres.sh
   docker compose up -d --build
   ```

PostgreSQL does not start on the data of another major version, so without the
second step the databases stay down; nothing is lost, run the script then. It
stops the stack, dumps each database with the old version, keeps the old volume
as a copy (`…_pg16`), restores into the new version and compares the row count
of every table. Both databases are down for that time; secondaries keep
answering from their copies of the zones. The script needs free disk space for
the copy and the dump. Settings changed by hand inside the old data directory
(`postgresql.conf`, `pg_hba.conf`) are not carried over.

Redis was replaced by Valkey, on a new volume. The service is still called
`redis` and `REDIS_URL` stays the same. Finished task results and failed
sign-in counters start empty; background tasks still queued at that moment are
lost, so upgrade when none are running.

When everything works, remove what is left over. The dumps contain password
hashes:

```bash
docker volume ls | grep -E '_pg16|redis_data'     # then: docker volume rm …
rm -r postgres-upgrade-*
```

#### Going back

The old data is untouched in the `…_pg16` volumes. To return to it — for
another attempt or for the old version — stop the stack and copy it back, for
each database that was converted (`app_db`, `pdns_db`; the prefix is the
compose project, by default the directory name):

```bash
docker compose down
docker run --rm -v dnsmanager_app_db_pg16:/from:ro -v dnsmanager_app_db:/to alpine \
    sh -c 'find /to -mindepth 1 -delete; cp -a /from/. /to/; rm -f /to/.upgraded'
docker volume rm dnsmanager_app_db_pg16
```

Then run the script again, or check out the previous version and start it.

## Under configuration management

Keep the deployment automation in your infrastructure repository, not here:
a role that clones this repository at a pinned ref (or pulls a published
image) onto the target host, renders `.env` from your secret store, and starts
the stack. Nothing in this repository depends on a particular automation
tool.
