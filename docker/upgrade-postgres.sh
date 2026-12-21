#!/bin/sh
# Move both databases of an existing installation to the PostgreSQL major
# version docker-compose.yml names.
#
# PostgreSQL does not start on a data directory written by another major
# version, so after such an upgrade the databases stay down until this has run.
# Run it from the directory docker-compose.yml is in:
#
#   sh docker/upgrade-postgres.sh [backup-directory]
#
# Per database: dump with the old version, keep the old volume as a copy
# (<volume>_pg<old>), start the new version on an empty volume, restore, and
# compare the row count of every table. The stack is stopped meanwhile; your
# secondaries keep answering. Databases already on the new version are skipped.
# An attempt that broke off half-way is recognised and reported, never taken
# for a finished one; docs/deployment.md says how to go back.
set -eu
umask 077

BACKUP=${1:-./postgres-upgrade-$(date +%Y%m%d-%H%M%S)}
PROJECT=$(docker compose config | sed -n 's/^name: //p')
TMP=dnsmanager-pg-upgrade-$$

fail() { echo "ERROR: $*" >&2; exit 1; }
cleanup() { docker rm -f "$TMP" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# Exact row count of every table: "schema.table=rows", one per line.
COUNTS="select format('%s.%s=%s', table_schema, table_name,
  (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I',
   table_schema, table_name), false, true, '')))[1]::text)
  from information_schema.tables where table_type = 'BASE TABLE'
  and table_schema not in ('pg_catalog', 'information_schema') order by 1"

# wait_ready <command prefix…>: over TCP on purpose — while the image
# initialises a new data directory it runs a temporary server that answers on
# the socket only.
wait_ready() {
    n=0
    until "$@" pg_isready -q -h 127.0.0.1 </dev/null; do
        n=$((n + 1)); [ "$n" -lt 120 ] || fail "PostgreSQL did not become ready"
        sleep 1
    done
}

upgrade() {
    service=$1 key=$2
    volume=$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" \
                                 --filter "label=com.docker.compose.volume=$key")
    [ -n "$volume" ] || { echo "$service: no volume yet, nothing to do"; return; }

    image=$(docker compose config --images "$service")
    # A copy without the marker is from an attempt that did not finish.
    for copy in $(docker volume ls -q | grep -E "^${volume}_pg[0-9]+\$" || true); do
        docker run --rm --entrypoint sh -v "$copy:/d:ro" "$image" -c 'test -e /d/.upgraded' \
            || fail "$service: an earlier attempt did not finish. The old data is in volume $copy; see 'Going back' in docs/deployment.md."
    done
    new=$(docker run --rm --entrypoint sh "$image" -c 'echo "$PG_MAJOR"')
    old=$(docker run --rm --entrypoint sh -v "$volume:/d:ro" "$image" \
              -c 'cat /d/PG_VERSION 2>/dev/null || true')
    [ -n "$old" ] || { echo "$service: empty volume, nothing to do"; return; }
    [ "$old" != "$new" ] || { echo "$service: already on PostgreSQL $new"; return; }
    [ "$old" -lt "$new" ] || fail "$service: data is from PostgreSQL $old, newer than $new"

    copy="${volume}_pg$old"
    if docker volume inspect "$copy" >/dev/null 2>&1; then
        fail "$service: volume $copy exists already, remove it first if you no longer need it"
    fi
    # As compose passes them to the container, defaults included.
    set -- $(docker compose run --rm --no-deps -T --entrypoint sh "$service" \
                 -c 'echo "$POSTGRES_USER $POSTGRES_DB"')
    user=$1 db=$2

    echo "$service: PostgreSQL $old -> $new (user $user, database $db)"
    docker compose --progress quiet stop

    echo "  dumping"
    docker run -d --name "$TMP" --network none -v "$volume:/var/lib/postgresql/data" \
        "postgres:$old-alpine" >/dev/null
    wait_ready docker exec "$TMP"
    docker exec "$TMP" pg_dump -Fc -U "$user" -d "$db" > "$BACKUP/$service.dump"
    # Other roles may own objects or hold grants; the main one exists already.
    docker exec "$TMP" pg_dumpall --roles-only -U "$user" > "$BACKUP/$service.roles.all"
    grep -vxF -e "CREATE ROLE $user;" -e "CREATE ROLE \"$user\";" \
        "$BACKUP/$service.roles.all" > "$BACKUP/$service.roles.sql"
    docker exec "$TMP" psql -XAtq -U "$user" -d "$db" -c "$COUNTS" > "$BACKUP/$service.before"
    [ -s "$BACKUP/$service.before" ] || fail "$service: no tables found, refusing to go on"
    docker exec -i "$TMP" pg_restore --list < "$BACKUP/$service.dump" >/dev/null
    docker stop -t 60 "$TMP" >/dev/null; docker rm "$TMP" >/dev/null

    echo "  keeping the old data as volume $copy"
    docker volume create "$copy" >/dev/null
    docker run --rm --entrypoint sh -v "$volume:/from:ro" -v "$copy:/to" "$image" \
        -c 'cp -a /from/. /to/ && test "$(cat /to/PG_VERSION)" = "$(cat /from/PG_VERSION)"'
    docker run --rm --entrypoint sh -v "$volume:/d" "$image" \
        -c 'find /d -mindepth 1 -delete'

    echo "  restoring"
    docker compose --progress quiet up -d --no-deps "$service"
    wait_ready docker compose exec -T "$service"
    docker compose exec -T "$service" psql -Xq -v ON_ERROR_STOP=1 -U "$user" -d "$db" \
        < "$BACKUP/$service.roles.sql" >/dev/null
    docker compose exec -T "$service" pg_restore --clean --if-exists --single-transaction \
        --exit-on-error -U "$user" -d "$db" < "$BACKUP/$service.dump"
    docker compose exec -T "$service" psql -Xq -U "$user" -d "$db" -c 'ANALYZE' </dev/null
    docker compose exec -T "$service" psql -XAtq -U "$user" -d "$db" -c "$COUNTS" \
        </dev/null > "$BACKUP/$service.after"
    cmp -s "$BACKUP/$service.before" "$BACKUP/$service.after" \
        || fail "$service: row counts differ, see $BACKUP/$service.before and .after; old data is in $copy"
    docker run --rm --entrypoint sh -v "$copy:/d" "$image" -c 'touch /d/.upgraded'
    echo "  done, $(wc -l < "$BACKUP/$service.after") tables verified"
}

[ -n "$PROJECT" ] || fail "run this where docker-compose.yml is"
mkdir -p "$BACKUP"
upgrade db app_db
upgrade pdns-db pdns_db
rmdir "$BACKUP" 2>/dev/null || echo "Dumps are in $BACKUP (they contain password hashes and DNS data)."
echo "Now start everything: docker compose up -d --build"
