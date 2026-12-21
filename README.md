# dnsmanager

[![CI](https://github.com/opteamax/dnsmanager/actions/workflows/ci.yml/badge.svg)](https://github.com/opteamax/dnsmanager/actions/workflows/ci.yml)
[![Image](https://github.com/opteamax/dnsmanager/actions/workflows/image.yml/badge.svg)](https://github.com/opteamax/dnsmanager/actions/workflows/image.yml)

A web frontend and API for managing [PowerDNS](https://www.powerdns.com/)
authoritative zones — built for operators who run a hidden master and want
delegated, audited, group-scoped zone administration instead of shell access
to `pdnsutil`.

- **PowerDNS is the source of truth.** Every read and write goes through the
  pdns HTTP API; dnsmanager stores ownership, policy and history, never a
  second copy of your DNS data that can drift.
- **Nameserver sets** — the NS records, NOTIFY targets and transfer ACL a zone
  inherits, defined once and chosen at zone creation.
- **Guided record editor** for every record type PowerDNS supports — each type
  renders a form with named fields, validation and inline help instead of a
  single free-text "content" box.
- **Forward and reverse editors.** The PTR editor speaks IPv4, IPv6
  (`ip6.arpa`) and RFC 2317 classless delegation, and keeps an IPAM system in
  sync (NetBox out of the box).
- **Split horizon** — one name, different answers per client network, edited
  as rules rather than as Lua.
- **DNSSEC** — enable per zone, manage keys, hand DS records to the registrar,
  and walk through rollovers without touching the CLI.
- **Pluggable authentication** — local accounts with TOTP, OIDC (Entra ID,
  Keycloak, …), LDAP/AD and SAML. Authentication only says *who you are*;
  *what you may touch* comes from dnsmanager's own users, groups and per-zone
  assignments.
- **TLS is part of the stack** — nginx terminates it, and certificates come
  from Let's Encrypt (or any ACME CA), from acme.sh, or from your own CA via a
  CSR generated here. Renewal is scheduled; the web server reloads itself.
- **Notifications** by email, Matrix, Microsoft Teams or signed webhooks — waiting approvals,
  scheduled records, failing or expiring certificates.
- **Whitelabel by design** — colours, typography and logos are data, editable
  in the app, not baked into the source.

**User manual** with screenshots: [English](docs/manual/en/README.md) ·
[Deutsch](docs/manual/de/README.md). The technical reference is in [docs/](docs/).

![The records of a zone](docs/manual/images/en/zone.png)

## Quick start (development)

```bash
cp .env.example .env          # set every secret — the example leaves them empty
docker compose up --build     # app on http://localhost:8080
docker compose exec web python manage.py createsuperuser
```

The compose stack brings its own PowerDNS authoritative server (hidden
master) and PostgreSQL, so a fresh checkout is a complete, self-contained
environment.

## Deployment

dnsmanager ships as a Docker Compose stack — see
[docs/deployment.md](docs/deployment.md). A prebuilt image is published as
`ghcr.io/opteamax/dnsmanager` (`:latest`, and `:X.Y.Z` per release); it is
rebuilt weekly with current Debian packages and scanned daily with
[Trivy](https://trivy.dev), and only published when the scan finds no fixable
HIGH or CRITICAL vulnerability. The compose file builds the image locally by
default; [how to use the published one](docs/deployment.md#using-the-published-image).

## Development

```bash
cd app
pip install --require-hashes -r requirements.txt   # pinned, hashed
pip install -r requirements-dev.txt
ruff check .
DJANGO_SETTINGS_MODULE=config.settings.test pytest
```

The interface is in English and German. After changing a text, update
`locale/de/LC_MESSAGES/django.po` and, to see the result locally, compile it
(both need GNU gettext; the image build compiles it by itself):

```bash
python manage.py makemessages -l de --no-wrap --add-location file --no-obsolete --ignore '*/tests/*'
python manage.py compilemessages -l de
```

Dependencies are declared in `app/requirements.in` and compiled into
`app/requirements.txt`; the command is in the header of `requirements.in`.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## Licence

Apache-2.0 — see [LICENSE](LICENSE).
