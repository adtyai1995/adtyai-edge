#!/usr/bin/env bash
set -euo pipefail

CONF_DIR="${EDGE_CONF_DIR:-/etc/nginx/adty-edge}"
SYNC_INTERVAL="${SYNC_INTERVAL:-60}"
ENABLE_IPV6="${ENABLE_IPV6:-auto}"

if ! [[ "${SYNC_INTERVAL}" =~ ^[0-9]+$ ]] || [ "${SYNC_INTERVAL}" -lt 1 ]; then
    echo "adty-edge: ERROR: SYNC_INTERVAL must be a positive integer (got '${SYNC_INTERVAL}')" >&2
    exit 1
fi

if [ -z "${ORIGIN_MANIFEST_URL:-}" ]; then
    echo "adty-edge: ERROR: ORIGIN_MANIFEST_URL is required" >&2
    exit 1
fi
if [ -z "${EDGE_TOKEN:-}" ]; then
    echo "adty-edge: ERROR: EDGE_TOKEN is required" >&2
    exit 1
fi

mkdir -p "${CONF_DIR}/sites" "${CONF_DIR}/certs" "${CONF_DIR}/http80-extra" /var/www/adty-acme /var/cache/nginx/adty-static /var/cache/nginx/adty-assets
chown -R nginx:nginx /var/cache/nginx/adty-static /var/cache/nginx/adty-assets

# Detect IPv6 availability safely (many budget VPS hosts disable IPv6 at kernel level).
USE_IPV6=0
case "${ENABLE_IPV6}" in
    1|true|yes)
        USE_IPV6=1
        ;;
    0|false|no)
        USE_IPV6=0
        ;;
    *)
        if [ -f /proc/net/if_inet6 ] && grep -q . /proc/net/if_inet6 2>/dev/null; then
            USE_IPV6=1
        fi
        ;;
esac

if [ "${USE_IPV6}" = "1" ]; then
    printf 'listen 443;\nlisten [::]:443;\n' > "${CONF_DIR}/listen-443.conf"
    printf 'listen 80 default_server;\nlisten [::]:80 default_server;\n' > "${CONF_DIR}/listen-80.conf"
    printf 'listen 80;\nlisten [::]:80;\n' > "${CONF_DIR}/listen-80-named.conf"
else
    printf 'listen 443;\n' > "${CONF_DIR}/listen-443.conf"
    printf 'listen 80 default_server;\n' > "${CONF_DIR}/listen-80.conf"
    printf 'listen 80;\n' > "${CONF_DIR}/listen-80-named.conf"
fi

# Bootstrap safe fail-closed placeholder snippets so nginx -t passes before first manifest sync.
if [ ! -f "${CONF_DIR}/stream-map.conf" ]; then
    cat > "${CONF_DIR}/stream-map.conf" <<'EOF'
# Bootstrap placeholder until first manifest sync succeeds.
map $ssl_preread_server_name $adty_cf_passthrough_target {
    default 127.0.0.1:8444;
}
map $ssl_preread_server_name $adty_edge_backend {
    default 127.0.0.1:8444;
}
EOF
fi

if [ ! -f "${CONF_DIR}/http80-hosts.conf" ]; then
    cat > "${CONF_DIR}/http80-hosts.conf" <<'EOF'
# Bootstrap placeholder until first manifest sync succeeds.
map $host $adty_http80_allowed {
    default 0;
}
EOF
fi

if [ ! -f "${CONF_DIR}/origin-upstream.conf" ]; then
    BOOTSTRAP_UPSTREAM="${ORIGIN_CONNECT_IP:-127.0.0.1}"
    cat > "${CONF_DIR}/origin-upstream.conf" <<EOF
# Bootstrap placeholder until first manifest sync succeeds.
upstream adty_origin {
    server ${BOOTSTRAP_UPSTREAM}:443 max_conns=200;
    keepalive 32;
}
EOF
fi

# Best-effort initial sync before starting Nginx so certificates are live immediately on boot.
if ! python3 /opt/adtyai-edge/sync-edge.py --no-reload; then
    echo "adty-edge: initial manifest sync failed; starting Nginx with fail-closed placeholder and retrying every ${SYNC_INTERVAL}s" >&2
fi

nginx -t
nginx -g "daemon off;" &
NGINX_PID=$!

# If edge-local apex redirect is configured, trigger one immediate sync after Nginx binds port 80
# so HTTP-01 certificate issuance can proceed right away instead of waiting for SYNC_INTERVAL.
if [ -n "${APEX_REDIRECT_HOST:-}" ]; then
    sleep 1
    if ! python3 /opt/adtyai-edge/sync-edge.py; then
        echo "adty-edge: post-boot apex sync failed; will retry on periodic sync" >&2
    fi
fi

cleanup() {
    echo "adty-edge: shutting down Nginx (pid ${NGINX_PID})..."
    kill -QUIT "${NGINX_PID}" 2>/dev/null || true
    wait "${NGINX_PID}" 2>/dev/null || true
    exit 0
}
trap cleanup SIGTERM SIGINT

ELAPSED=0
while true; do
    STEP=5
    REMAINING=$((SYNC_INTERVAL - ELAPSED))
    if [ "${REMAINING}" -lt "${STEP}" ] && [ "${REMAINING}" -gt 0 ]; then
        STEP="${REMAINING}"
    fi
    sleep "${STEP}" &
    wait $! 2>/dev/null || true

    if ! kill -0 "${NGINX_PID}" 2>/dev/null; then
        echo "adty-edge: Nginx master process exited unexpectedly" >&2
        wait "${NGINX_PID}" || true
        exit 1
    fi

    ELAPSED=$((ELAPSED + STEP))
    if [ "${ELAPSED}" -ge "${SYNC_INTERVAL}" ]; then
        ELAPSED=0
        if ! python3 /opt/adtyai-edge/sync-edge.py; then
            echo "adty-edge: periodic sync failed; keeping previous valid Nginx config" >&2
        fi
    fi
done
