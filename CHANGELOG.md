# Changelog

## 1.0.0 — first public release

dnsmanager: a web interface and API for PowerDNS authoritative zones — zones,
records, reverse DNS, split horizon, DNSSEC, nameserver sets, four-eyes
approval, pluggable authentication, IPAM sync and built-in TLS. See
[README.md](README.md) and [docs/](docs/).

### Scheduled records

- Records and split-horizon answers can have a validity window: a start, an end
  or a lifetime (`active_from`, `expires_at`, `valid_for`), in the interface and
  the API.
- A record can be replaced at a set time in a single write, a CNAME by another
  type included. Its TTL is lowered beforehand, so that caches let go on time.
- `PUT /zones/{id}/records/{record_id}` accepts `type`.
- New periodic task `records.apply_schedules`, every minute. The migrations only
  add a table, a column and room for longer audit actions.
- See [docs/records.md](docs/records.md#scheduled-records).

### Notifications

- Email, Matrix, Microsoft Teams and generic webhook channels report waiting
  approvals and their outcome, scheduled records, and certificates that fail to
  renew or run out. Off until a channel is set up.
- New settings `EMAIL_*` and `PUBLIC_URL`, and the periodic task
  `notifications.queue_due`, every minute.
- Webhooks post JSON and can be signed as Standard Webhooks describes.
- A scheduled start or end that cannot be carried out appears in the audit log
  after five failed attempts, and is still tried.
- See [docs/notifications.md](docs/notifications.md).

### Certificates for other hosts

- The published Opteamax DNS plugins for acme.sh and certbot (3.0.0 or later) work with
  zones hosted in this installation: the API answers `/api/v2/dns/domains/…`.
- New zone setting *Except ACME challenges from approval* (`acme_without_approval`), off by
  default: in zones with four-eyes approval, TXT records named `_acme-challenge` are
  written at once.

### Documentation

- User manual in English and German with screenshots, see
  [docs/manual](docs/manual/en/README.md).
- Corrected: split-horizon names in a signed zone are not answered by secondaries.

### Languages

- The interface, its messages and the errors of the v2 API are available in
  German. The browser decides, the language set in an account wins; that setting
  had no effect before.
- API clients that send `Accept-Language: de` get German error texts. Rely on
  the status code, not on the text.

### Upgrading from a version before 1.0.0

See [docs/deployment.md](docs/deployment.md#upgrading). In short:

- Upgrade with `git pull`, `docker compose pull --ignore-buildable`,
  `docker compose build --pull --no-cache`, `docker compose up -d` and
  `docker compose restart nginx pdns`. Without these options security updates of the
  base images are missed. The published
  image can be used instead of building.
- Earlier backups made with a plain `pg_dump` lose the DNSSEC keys when restored
  into a new installation. Use the scripts in chapter 15 of the manual.
- `SECRET_KEY` needs at least 50 characters, or the application does not start.
- PostgreSQL 16 → 17: run `sh docker/upgrade-postgres.sh` once.
- Redis is replaced by Valkey; `REDIS_URL` stays the same.
- The compatibility API with its own paths outside `/api/v2/` is gone. Move
  clients to `/api/v2/`. The acme.sh and certbot plugins are not affected.
- Zones an account may not see answer 404 in the API instead of 403, and checking
  the secondaries needs *manage*.
- A first SSO or LDAP sign-in no longer takes over a local account of the same
  name, unless `EXTERNAL_ADOPT_LOCAL_USERS=true`.
- Nameserver sets can only be read and changed through the API by DNS
  administrators.

- Sign-in:
  - `ldap://` now uses StartTLS. Set `LDAPTLS_CACERT` if the server's
    certificate is not trusted, or `LDAP_START_TLS=false` for clear text.
    `LDAP_SERVER_URI` may no longer mix `ldap://` and `ldaps://`.
  - SAML sign-in has to start at `/login/saml/`, not in the provider's portal.
  - Second factors are encrypted with `SECRET_KEY`. After changing the key, run
    `manage.py reset_second_factor <user>` for the accounts concerned.
  - Everybody with a second factor enters a code once more after the upgrade.
    Setting up, replacing or removing a factor ends tokens from `/auth/token`.
  - A sign-in refused because `OIDC_REQUIRED_GROUP` or its LDAP and SAML
    counterparts no longer apply ends the account's sessions and pauses its API
    tokens until the next successful sign-in.
  - `BOOTSTRAP_ADMIN_PASSWORD` has to pass the password rules. Put values that
    contain `$` or `#` in single quotes in `.env`.
- Intervals and switched-off periodic tasks set in the Django admin now survive a
  restart. The NetBox pull follows `NETBOX_POLL_INTERVAL` until it is given another
  schedule there. At the first start after the upgrade an interval in minutes is
  taken for the one from the variable, see [docs/ipam.md](docs/ipam.md).
- Approvals: pending imports, and pending requests for names that did not exist
  yet, can no longer be approved. Reject them and submit them again.
- Certificates, archive imports and rolling out a nameserver set run in the
  background. Their API calls answer 202; the object carries the progress.
- API v2: a call without `ttl` or `comment` keeps the existing one, an empty
  `comment` clears it. Invalid input is answered with 422 or 400, duplicates with
  409. `values` need the right JSON type: text as a string, not as a number.
- While the TTL of a record is lowered ahead of an expiry, lists, forms and the
  zone file export show the TTL that was asked for. API v2 has the one being served
  in `ttl_served`.
- Records: MD, MF, SIG, A6 and WKS are no longer offered, PowerDNS refuses them.
  Unicode names are converted to their `xn--` form. An ordinary record next to a
  hand-written LUA record of the same type is refused.
- `TRUSTED_PROXIES` has to name a load balancer in front of the bundled nginx,
  or its forwarded headers are ignored.
- acme.sh mode with ZeroSSL needs the CA account mail address.
- DNSSEC rollovers in progress are repaired, and their waiting time starts
  again.
- DNSSEC:
  - A zone can be unsigned 48 hours after its DS was recorded as gone. DNS
    administrators can skip the wait (`force=true`).
  - Activating a key that would then sign alone needs a confirmation (`force`).
  - `manage.py fix_nsec3_optout` lists zones signed with an unwanted opt-out flag,
    and corrects them with `--fix`.
- Certificates:
  - acme.sh keeps a configuration of its own for each certificate. Credentials
    may only have the names the chosen plugin uses; `dns_nsd`, `dns_maradns` and
    `dns_lexicon` are refused, because they run commands from their settings.
  - RSA keys below 2048 bits are refused, nginx does not start with them.
  - Certificates and rollovers are view-only in the Django admin.
- Nameserver sets: an API-managed server that still has zones of this installation
  can only be removed together with them (`delete_placed_zones`). The same goes for
  a new host in its API URL while no address is entered: enter the address first. Applying a set
  now also updates the primary addresses of zones that exist on the secondaries.
- `DELETE /zones/{id}` and `DELETE /nameserver-sets/{id}` answer 200 with
  `left_behind` when a secondary may still have a zone, otherwise 204 as before. A zone whose content cannot be exported
  first is not deleted.
- Imports are refused when the zone has changed since the comparison, always wait
  for approval in zones that need it, and an archive holds at most 200,000 records.
- With several NetBox objects for one address, neither side is written until it is
  clear which one is meant; they are listed with the conflicts.
- IPAM sync: names now really flow from NetBox to DNS. Check the conflicts page
  after the first run; where both sides differ, NetBox's name wins unless a
  newer DNS change is on record.

- The zone sync no longer deletes anything. A zone PowerDNS does not have is
  marked as missing and keeps its permissions; an administrator deletes it.
- Zones, assignments and change requests are view-only in the Django admin.
- Raw errors of PowerDNS and other systems are only shown to those who manage the
  zone or to DNS administrators.
- DS records need "manage" access, like NS and the other DNSSEC types.

### Stack

- Django 5.2 LTS; every Python dependency pinned with hashes.
- PowerDNS 5.0, PostgreSQL 17, Valkey 9.2, nginx 1.30.
- GitHub Actions: lint and tests on every pull request; image build, Trivy
  gate and publish to GHCR; weekly rebuild; daily scan of the published image.
