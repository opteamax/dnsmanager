# 15. Operation and troubleshooting

All commands are run in the directory of the installation.

## Everyday commands

```bash
docker compose ps                   # state of the containers
docker compose logs -f web          # messages of the application
docker compose logs --since 1h worker beat pdns
docker compose restart web          # restart one service
docker compose up -d                # apply changes to .env
```

| Service | Task |
| --- | --- |
| `nginx` | HTTPS, forwards to `web` |
| `web` | Interface and API |
| `worker` | Background work: certificates, imports, secondaries |
| `beat` | Clock for recurring work and scheduled records |
| `pdns` | PowerDNS |
| `db`, `pdns-db` | Databases of dnsmanager and of PowerDNS |
| `redis` | Queue for background work |

## Monitoring

```bash
curl -s https://dnsmanager.example.com/api/v2/health
```

answers `{"status": "ok", "powerdns": "ok"}`. **Check the text**, not only the
status code: if PowerDNS cannot be reached, the code stays 200, but `status` is
`degraded`.

Also monitor:

- that every public nameserver answers for an important zone, with the same serial
  (`dig SOA example.com @ns1.example.com`);
- that all containers are running, `beat` and `worker` included;
- the remaining time of the certificate, and free disk space.

## Backup

```bash
#!/bin/sh
# /usr/local/bin/dnsmanager-backup
set -e
umask 077
cd /opt/dnsmanager                       # directory of the installation
OUT=/var/backups/dnsmanager/$(date +%F)
mkdir -p "$OUT"
docker compose exec -T db      pg_dump -U dnsmanager --clean --if-exists dnsmanager > "$OUT/app.sql"
docker compose exec -T pdns-db pg_dump -U pdns       --clean --if-exists pdns       > "$OUT/pdns.sql"
docker compose exec -T web tar czf - -C /etc/dnsmanager/tls . > "$OUT/tls.tar.gz"
docker compose exec -T web tar czf - -C /app/mediafiles .     > "$OUT/media.tar.gz"
cp .env "$OUT/env"
```

Run it every night with cron and copy the result to another host. It contains all
keys and passwords, so protect it accordingly. Always keep the files of one night
together.

## Restore

On a new host, or after `docker compose down -v`, **which deletes all data**:

```bash
git clone https://github.com/opteamax/dnsmanager.git && cd dnsmanager
B=/var/backups/dnsmanager/2027-01-15
cp "$B/env" .env
docker compose build                     # not needed with the published image
docker compose up -d --wait db pdns-db
docker compose exec -T db      psql -q -v ON_ERROR_STOP=1 -U dnsmanager dnsmanager < "$B/app.sql"
docker compose exec -T pdns-db psql -q -v ON_ERROR_STOP=1 -U pdns       pdns       < "$B/pdns.sql"
docker compose run --rm -T --no-deps --entrypoint tar web xzf - -C /etc/dnsmanager/tls < "$B/tls.tar.gz"
docker compose run --rm -T --no-deps --entrypoint tar web xzf - -C /app/mediafiles     < "$B/media.tar.gz"
docker compose up -d
```

Use the same version of dnsmanager as at the time of the backup, and update
afterwards. If the address of the host has changed, adjust `PDNS_DNS_BIND`, the
nameserver sets and the secondaries.

After restoring an older state, serials can be lower than on the secondaries. They
then ignore the primary. Raise the serial in the SOA record of the zones concerned
above the value of the secondaries.

Practise this once before you need it.

## Upgrading

1. Read the [changelog](../../../CHANGELOG.md).
2. Make a backup.
3. Update:

   ```bash
   git pull
   docker compose pull --ignore-buildable
   docker compose build --pull --no-cache
   docker compose up -d
   docker compose restart nginx pdns
   ```

Do this regularly, also without a new version of dnsmanager: it brings the current
security updates for the operating system in the image, PowerDNS, the databases and
nginx. `docker compose up -d --build` alone does not. If you prefer the published
image to building, see
[deployment.md](../../deployment.md#using-the-published-image).

The interface is unavailable for a short time. The secondaries keep answering, so
your domains are not affected. For versions before 1.0.0, see
[deployment.md](../../deployment.md#from-a-version-before-100).

## Common problems

### Sign-in ends with "403 Forbidden"

The page was opened with `http://`. Use `https://`, or the
[SSH tunnel](01-installation.md#4-sign-in-for-the-first-time) as long as there is
no certificate. Behind a proxy of your own, check `CSRF_TRUSTED_ORIGINS` and
`TRUSTED_PROXIES`.

### "Bad Request (400)" on every page

The name in the address bar is missing from `ALLOWED_HOSTS` in `.env`.

### The `web` container keeps restarting

`docker compose logs web` names the reason. Often `SECRET_KEY` is too short, or
the password in `DATABASE_URL` differs from `POSTGRES_PASSWORD`.

### "port is already allocated" or "address already in use"

Another program uses the port. `ss -tulpn` shows which one. Change the port in
`.env`, for port 53 set `PDNS_DNS_BIND` to a single address of the host.

### A secondary has old data

1. Open the zone, **Secondaries → Query the secondaries**, and wait a minute.
2. Test from the secondary whether it may fetch the zone:

   ```bash
   dig AXFR example.com @203.0.113.5
   ```

| Result | Cause |
| --- | --- |
| Timeout | Firewall, or `PDNS_DNS_BIND` is not set |
| *Transfer failed* | Its address is missing under **Allow zone transfer from** |
| The zone is listed | The notification does not arrive: check the address in the nameserver set and `allow-notify-from` on the secondary. Then choose **Send NOTIFY** |

### A change is not visible

- Does it wait under **Approvals**?
- Is the old answer still in a cache? Ask a public nameserver of the zone
  directly: `dig @ns1.example.com www.example.com`. If the answer is right there,
  wait for the TTL.
- Is the secondary up to date? See above.

### A domain fails only for some people

Often DNSSEC. `dig example.com @9.9.9.9` answers `SERVFAIL`, but with `+cd` the
answer comes. The DS record at the registrar and the key do not match. The DNSSEC
page of the zone shows a warning and the right values.

### A scheduled record did not appear

Show the history below the records of the zone; it contains the reason. Then check
that `worker` and `beat` are running.

### A zone is missing in the list

You only see zones you have access to. Zones created outside dnsmanager appear
within 15 minutes, or at once with:

```bash
docker compose exec web python manage.py sync_zones
```

## Getting help

Please report bugs in the project on GitHub, with the version and the relevant
lines from the log. Remove passwords, tokens and names that are not meant to be
public first. Report security problems as described in
[SECURITY.md](../../../SECURITY.md), not publicly.
