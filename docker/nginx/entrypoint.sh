#!/bin/sh
# Starts nginx and reloads it when the application changes the certificates.
#
# The application cannot signal this container directly — that would mean
# handing it the docker socket — so it writes a stamp file on the volume both
# already share, and this loop notices.
set -eu

STAMP=/etc/dnsmanager/tls/reload.stamp

mkdir -p /etc/dnsmanager/tls/challenges/.well-known/acme-challenge \
         /etc/dnsmanager/tls/servers 2>/dev/null || true
# nginx is about to read everything as it is now. Compared by content: the shell
# here compares file times in whole seconds, and two changes can share one.
SEEN=$(cat "$STAMP" 2>/dev/null || true)

# What depends on this installation rather than on the release.
write_environment() {
    # The resolver of the container network; `valid` because Docker hands out
    # ten minutes, and that is how long an upgrade would answer 502.
    # gunicorn listens on IPv4 only.
    resolvers=$(awk '$1 == "nameserver" { print ($2 ~ /:/) ? "[" $2 "]" : $2 }' /etc/resolv.conf \
                | tr '\n' ' ')
    echo "resolver ${resolvers:-127.0.0.11 }valid=10s ipv6=off;"

    port=":${HTTPS_PORT:-443}"
    [ "$port" = ":443" ] && port=""
    echo "map \"\" \$dnsmanager_https_port { default \"$port\"; }"

    # Anybody can send X-Forwarded-* headers. They count only when the
    # connection itself comes from a proxy listed in TRUSTED_PROXIES.
    echo "geo \$realip_remote_addr \$dnsmanager_trusted_peer {"
    echo "    default 0;"
    for proxy in $TRUSTED; do echo "    $proxy 1;"; done
    echo "}"
    echo "map \$dnsmanager_trusted_peer:\$http_x_forwarded_proto \$dnsmanager_scheme {"
    echo "    default \$scheme;"
    echo "    1:https https;"
    echo "}"
    if [ -n "$TRUSTED" ]; then
        echo "real_ip_header X-Forwarded-For;"
        # From the right, the first address that is not one of the proxies: what
        # stands further left was sent by the client and proves nothing.
        echo "real_ip_recursive on;"
        for proxy in $TRUSTED; do echo "set_real_ip_from $proxy;"; done
    fi
}

case "${HTTPS_PORT:-}" in
    *[!0-9]*) echo "HTTPS_PORT is not a port number: $HTTPS_PORT" >&2; exit 1 ;;
esac
TRUSTED=$(echo "${TRUSTED_PROXIES:-}" | tr ',' ' ')
case "$TRUSTED" in
    *[!0-9a-fA-F.:/\ ]*)
        echo "TRUSTED_PROXIES takes addresses and networks only: $TRUSTED_PROXIES" >&2; exit 1 ;;
esac
write_environment > /etc/nginx/conf.d/00-environment.conf

watch_certificates() {
    while true; do
        sleep 10
        current=$(cat "$STAMP" 2>/dev/null || true)
        if [ -n "$current" ] && [ "$current" != "$SEEN" ]; then
            SEEN=$current
            if nginx -t >/dev/null 2>&1; then
                echo "certificates changed — reloading nginx"
                nginx -s reload
            else
                # A generated block that does not parse must not take the
                # running server down with it; keep serving the old config and
                # say what is wrong.
                echo "certificate change ignored — generated configuration is invalid:"
                nginx -t 2>&1 | sed 's/^/  /'
            fi
        fi
    done
}

watch_certificates &
exec nginx -g 'daemon off;'
