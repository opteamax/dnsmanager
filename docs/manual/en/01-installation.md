# 1. Installation

dnsmanager runs as a set of Docker containers on one host. The set includes
PowerDNS, both databases and the web server, so nothing else has to be installed.

## Before you start

You need:

- a Linux host with Docker and the compose plugin (`docker compose version`
  has to work), `git` and `openssl`;
- outbound internet access, to download the images;
- a DNS name for the interface, in this manual `dnsmanager.example.com`, that
  points to the host;
- these inbound ports:

| Port | From | For |
| --- | --- | --- |
| 443/TCP | your users | the interface and the API |
| 80/TCP | everybody | only for certificates by HTTP validation; otherwise your users, for the redirect to HTTPS |
| 53/TCP and UDP | your secondary nameservers | zone transfers |

On many distributions a local resolver (`systemd-resolved`) already uses port 53
on `127.0.0.53`. That does not get in the way if you publish DNS on the host's
own address instead of on all addresses, as below.

## 1. Get the software and create the secrets

```bash
git clone https://github.com/opteamax/dnsmanager.git
cd dnsmanager
cp .env.example .env
chmod 600 .env
```

The example leaves all secrets empty, and the application does not start without
them. This fills them in with random values:

```bash
random() { openssl rand -base64 64 | tr -d '\n/+='; }
DB=$(random)
sed -i \
  -e "s|^SECRET_KEY=.*|SECRET_KEY=$(random)|" \
  -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$DB|" \
  -e "s|<POSTGRES_PASSWORD>|$DB|" \
  -e "s|^PDNS_POSTGRES_PASSWORD=.*|PDNS_POSTGRES_PASSWORD=$(random)|" \
  -e "s|^PDNS_API_KEY=.*|PDNS_API_KEY=$(random)|" .env
```

Run it only once. Keep a copy of `.env` in a safe place: without `SECRET_KEY`,
stored credentials and second factors cannot be read after a restore.

## 2. Adjust the settings

Open `.env` and set at least these:

| Setting | Value |
| --- | --- |
| `ALLOWED_HOSTS` | `dnsmanager.example.com,localhost`. Keep `localhost`; the first sign-in needs it |
| `CSRF_TRUSTED_ORIGINS` | `https://dnsmanager.example.com` |
| `HTTP_PORT`, `HTTPS_PORT` | `80` and `443`. The example has 8080 and 8443, for trying it out |
| `PDNS_DEFAULT_NAMESERVERS` | your public nameservers, comma-separated, each with a dot at the end |
| `PDNS_DEFAULT_SOA_MAIL` | contact address for zones, with a dot instead of the `@`: `hostmaster.example.com.` |
| `TIME_ZONE`, `LANGUAGE_CODE` | for example `Europe/Berlin` and `en` or `de` |

Add these lines at the end:

```
# Where DNS is published: an address of this host that the secondaries can reach
PDNS_DNS_BIND=203.0.113.5
# First administrator; remove both lines after the first sign-in
BOOTSTRAP_ADMIN_USERNAME=admin
BOOTSTRAP_ADMIN_PASSWORD=choose-a-long-password
```

Without `PDNS_DNS_BIND`, DNS answers only on `127.0.0.1` and no secondary can
reach it. `0.0.0.0` publishes it on all addresses.

If you enter a value yourself that contains `$`, `#`, a quote or a space, put it in
single quotes: `EMAIL_HOST_PASSWORD='pa$word #1'`. Otherwise a part of it is lost
without an error. Inside, write a single quote as `\'`.

All settings are listed in [deployment.md](../../deployment.md#environment).

## 3. Start

```bash
docker compose up -d --build
docker compose ps
curl http://localhost/api/v2/health
```

The first start takes a few minutes because the image is built. The last command
should answer `{"status": "ok", "powerdns": "ok"}`. With another `HTTP_PORT`,
add it to the address: `http://localhost:8080/…`.

## 4. Sign in for the first time

There is no certificate yet, and without HTTPS the interface refuses a sign-in
under its real name (*403 Forbidden*): its cookies are sent over encrypted
connections only. Browsers make an exception for `localhost`. So build an SSH
tunnel from your own computer to the host:

```bash
ssh -L 8080:localhost:80 you@dnsmanager.example.com
```

While it is open, go to <http://localhost:8080/> in Chrome, Edge or Firefox and
sign in with the account from `.env`.

![Sign-in page](../images/en/login.png)

Then remove the two `BOOTSTRAP_ADMIN_…` lines from `.env` and run
`docker compose up -d` again.

Without those settings you can create an administrator at any time:

```bash
docker compose exec web python manage.py createsuperuser
```

## 5. Set up HTTPS

Still in the tunnel, request a certificate under *Administration →
Certificates*. [Chapter 11](11-certificates.md) describes every step. As soon as
the certificate is there, open <https://dnsmanager.example.com/>; the tunnel is
no longer needed.

If another web server or load balancer already handles HTTPS for you, see
[Behind another proxy](../../deployment.md#behind-another-proxy).

## 6. What comes next

1. Set up your own second factor ([chapter 2](02-first-steps.md)).
2. Enter your public nameservers ([chapter 9](09-nameservers.md)). **Until this
   is done, no zone is visible to the public.**
3. Create users and groups ([chapter 13](13-administration.md)).
4. Create your first zone ([chapter 3](03-zones.md)) or import existing ones
   ([chapter 7](07-import-export.md)).
5. Set up backups ([chapter 15](15-operation.md)).
6. Decide who is [notified](13-administration.md#notifications) about waiting approvals
   and failed renewals.
