#!/bin/sh
# Container entrypoint: wait for the database, migrate, collect static, run.
#
# Migrations run here rather than in a separate job because the stack is
# deployed as a single compose project on one host — there is no orchestrator
# to sequence an init container, and a second web replica waiting on the same
# advisory lock is harmless.
set -eu

# The certificate volume is shared with nginx (read-only) and the workers.
# Creating the layout here means the very first request for a certificate does
# not have to, and nginx finds the directories it includes from.
TLS_DIR="${TLS_DIR:-/etc/dnsmanager/tls}"
mkdir -p "$TLS_DIR/live" "$TLS_DIR/acme" "$TLS_DIR/servers" \
         "$TLS_DIR/challenges/.well-known/acme-challenge" 2>/dev/null || true
chmod 700 "$TLS_DIR/acme" 2>/dev/null || true

if [ "${DJANGO_SKIP_MIGRATE:-0}" != "1" ]; then
    echo "==> waiting for database"
    python - <<'PY'
import os, sys, time
import psycopg

dsn = os.environ.get("DATABASE_URL")
deadline = time.time() + int(os.environ.get("DB_WAIT_SECONDS", "60"))
last = None
while time.time() < deadline:
    try:
        with psycopg.connect(dsn, connect_timeout=3):
            sys.exit(0)
    except Exception as exc:  # noqa: BLE001 - any failure means "not ready yet"
        last = exc
        time.sleep(1)
print(f"database not reachable: {last}", file=sys.stderr)
sys.exit(1)
PY

    echo "==> migrate"
    python manage.py migrate --noinput

    echo "==> collectstatic"
    python manage.py collectstatic --noinput --clear >/dev/null

    # Seeds the record-type catalogue, the default theme and the built-in
    # permission levels. Idempotent — safe on every start.
    echo "==> seed baseline data"
    python manage.py seed_dnsmanager

    # Rewrite the generated TLS server blocks so they match this version of
    # the templates. nginx refuses to start on a block it cannot parse, and a
    # block written by an older release is the likeliest source of one.
    python manage.py tls_deploy
fi

exec "$@"
