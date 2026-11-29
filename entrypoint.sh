#!/usr/bin/env bash
set -euo pipefail

CONF_DIR="${EDGE_CONF_DIR:-/etc/nginx/adty-edge}"
SYNC_INTERVAL="${SYNC_INTERVAL:-60}"
ENABLE_IPV6="${ENABLE_IPV6:-auto}"

NGINX_PID=""
SYNC_PID=""
SLEEP_PID=""
STOPPING=0

pid_alive() {
    local pid="$1"
    if [ -z "${pid}" ] || ! kill -0 "${pid}" 2>/dev/null; then
        return 1
    fi
    if [ -r "/proc/${pid}/status" ] && grep -qE '^State:[[:space:]]+Z' "/proc/${pid}/status" 2>/dev/null; then
        return 1
    fi
    return 0
}

cleanup() {
    if [ "${STOPPING}" = "1" ]; then
        return
    fi
    STOPPING=1
    echo "adty-edge: received shutdown signal, stopping..."

    if [ -n "${SLEEP_PID}" ]; then
        kill "${SLEEP_PID}" 2>/dev/null || true
    fi

    if pid_alive "${SYNC_PID}"; then
        echo "adty-edge: stopping sync-edge.py (pid ${SYNC_PID})..."
        kill -TERM "${SYNC_PID}" 2>/dev/null || true
        local sync_waited=0
        while pid_alive "${SYNC_PID}" && [ "${sync_waited}" -lt 25 ]; do
            sleep 0.2 || true
            sync_waited=$((sync_waited + 1))
        done
        if pid_alive "${SYNC_PID}"; then
            kill -KILL "${SYNC_PID}" 2>/dev/null || true
        fi
    fi
    if [ -n "${SYNC_PID}" ]; then
        wait "${SYNC_PID}" 2>/dev/null || true
    fi

    if pid_alive "${NGINX_PID}"; then
        echo "adty-edge: shutting down Nginx (pid ${NGINX_PID})..."
        kill -QUIT "${NGINX_PID}" 2>/dev/null || true
        local nginx_waited=0
        while pid_alive "${NGINX_PID}" && [ "${nginx_waited}" -lt 100 ]; do
            sleep 0.2 || true
            nginx_waited=$((nginx_waited + 1))
        done
        if pid_alive "${NGINX_PID}"; then
            echo "adty-edge: Nginx still draining after 20s, sending SIGTERM..." >&2
            kill -TERM "${NGINX_PID}" 2>/dev/null || true
        fi
    fi
    if [ -n "${NGINX_PID}" ]; then
        wait "${NGINX_PID}" 2>/dev/null || true
    fi

    exit 0
}
trap cleanup SIGTERM SIGINT

run_sync() {
    python3 /opt/adtyai-edge/sync-edge.py "$@" &
    SYNC_PID=$!
    local rc=0
    wait "${SYNC_PID}" || rc=$?
    SYNC_PID=""
    return "${rc}"
}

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

mkdir -p "${CONF_DIR}/sites" "${CONF_DIR}/certs" /var/cache/nginx/adty-static /var/cache/nginx/adty-assets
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
else
    printf 'listen 443;\n' > "${CONF_DIR}/listen-443.conf"
    printf 'listen 80 default_server;\n' > "${CONF_DIR}/listen-80.conf"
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
    BOOTSTRAP_UPSTREAM="${BOOTSTRAP_UPSTREAM//[[:space:]]/}"
    if [ -z "${BOOTSTRAP_UPSTREAM}" ]; then
        BOOTSTRAP_UPSTREAM="127.0.0.1"
    fi
    BOOTSTRAP_UPSTREAM="${BOOTSTRAP_UPSTREAM#[}"
    BOOTSTRAP_UPSTREAM="${BOOTSTRAP_UPSTREAM%]}"
    if [[ "${BOOTSTRAP_UPSTREAM}" == *:* ]]; then
        BOOTSTRAP_UPSTREAM="[${BOOTSTRAP_UPSTREAM}]"
    fi
    cat > "${CONF_DIR}/origin-upstream.conf" <<EOF
# Bootstrap placeholder until first manifest sync succeeds.
upstream adty_origin {
    server ${BOOTSTRAP_UPSTREAM}:443 max_conns=200;
    keepalive 32;
}
EOF
fi

# Best-effort initial sync before starting Nginx so certificates are live immediately on boot.
if ! run_sync --no-reload; then
    echo "adty-edge: initial manifest sync failed; starting Nginx with fail-closed placeholder and retrying every ${SYNC_INTERVAL}s" >&2
fi

nginx -t
nginx -g "daemon off;" &
NGINX_PID=$!

ELAPSED=0
while true; do
    STEP=5
    REMAINING=$((SYNC_INTERVAL - ELAPSED))
    if [ "${REMAINING}" -lt "${STEP}" ] && [ "${REMAINING}" -gt 0 ]; then
        STEP="${REMAINING}"
    fi
    sleep "${STEP}" &
    SLEEP_PID=$!
    wait "${SLEEP_PID}" 2>/dev/null || true
    SLEEP_PID=""

    if ! pid_alive "${NGINX_PID}"; then
        echo "adty-edge: Nginx master process exited unexpectedly" >&2
        wait "${NGINX_PID}" || true
        exit 1
    fi

    ELAPSED=$((ELAPSED + STEP))
    if [ "${ELAPSED}" -ge "${SYNC_INTERVAL}" ]; then
        ELAPSED=0
        if ! run_sync; then
            echo "adty-edge: periodic sync failed; keeping previous valid Nginx config" >&2
        fi
    fi
done
