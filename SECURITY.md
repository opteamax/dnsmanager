# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately**, through GitHub's
[private vulnerability reporting](../../security/advisories/new) for this
repository — not in a public issue.

Include what you can: the affected version or commit, how to reproduce it, and
what an attacker gains. You will get an acknowledgement within a few working
days, and a fix or a plan before anything is disclosed.

## Supported versions

Security fixes go into the latest release and `main`. The published image
`ghcr.io/opteamax/dnsmanager:latest` is rebuilt weekly with current Debian
packages, and scanned daily; it is only published when the scan finds no
fixable HIGH or CRITICAL vulnerability.

An installation gets these fixes only when it is upgraded, with the commands in
[docs/deployment.md](docs/deployment.md#upgrading); do that regularly, also
without a new release.

GitHub switches off the schedules for the rebuild and the scan after 60 days
without activity in the repository. They are kept alive by merging Dependabot's
weekly pull requests; in a quiet period the maintainers check them and enable the
*Image* workflow again on the *Actions* page. The date of its last run is
visible there to everybody.

## Hardening notes for operators

- Set every secret in `.env` yourself — the example file leaves them empty on
  purpose, and the application refuses a `SECRET_KEY` shorter than 50
  characters.
- Run the web container behind the bundled nginx (or another proxy that sets
  `X-Real-IP`). If nothing sets that header, set `TRUST_X_REAL_IP=false`.
- Keep the PowerDNS API port (8081) off every network but the stack's own;
  `docker-compose.yml` does not publish it.
- Prefer API tokens over passwords for scripts. A token can be limited to
  reading, given an end date and revoked on its own.
- The `web` and `worker` containers can write the nginx configuration volume
  (generated TLS server blocks) by design; treat them as part of the TLS
  trust boundary.
