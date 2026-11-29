FROM nginx:1.28-bookworm

ENV EDGE_CONF_DIR=/etc/nginx/adty-edge \
    ORIGIN_CA_FILE=/etc/nginx/adty-edge/origin-ca-bundle.pem \
    NGINX_BIN=nginx \
    NGINX_CONF=/etc/nginx/nginx.conf \
    NGINX_RELOAD_CMD="nginx -s reload" \
    SYNC_INTERVAL=60 \
    CERT_RETENTION_DAYS=7 \
    ENABLE_IPV6=auto \
    PYTHONUNBUFFERED=1

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends python3 ca-certificates openssl; \
    rm -rf /var/lib/apt/lists/*; \
    mkdir -p /opt/adtyai-edge \
             /etc/nginx/adty-edge/sites \
             /etc/nginx/adty-edge/certs \
             /var/cache/nginx/adty-static \
             /var/cache/nginx/adty-assets; \
    chown -R nginx:nginx /var/cache/nginx/adty-static /var/cache/nginx/adty-assets

COPY certs/cloudflare-origin-ca-rsa.pem /etc/nginx/adty-edge/cloudflare-origin-ca-rsa.pem
COPY certs/cloudflare-origin-ca-ecc.pem /etc/nginx/adty-edge/cloudflare-origin-ca-ecc.pem
COPY nginx.conf /etc/nginx/nginx.conf
COPY origin-proxy-common.inc /etc/nginx/adty-edge/origin-proxy-common.inc
COPY origin-proxy.conf /etc/nginx/adty-edge/origin-proxy.conf
COPY sync-edge.py /opt/adtyai-edge/sync-edge.py
COPY entrypoint.sh /opt/adtyai-edge/entrypoint.sh

RUN set -eux; \
    sed -i 's/\r$//' \
        /etc/nginx/adty-edge/cloudflare-origin-ca-rsa.pem \
        /etc/nginx/adty-edge/cloudflare-origin-ca-ecc.pem \
        /etc/nginx/nginx.conf \
        /etc/nginx/adty-edge/origin-proxy-common.inc \
        /etc/nginx/adty-edge/origin-proxy.conf \
        /opt/adtyai-edge/sync-edge.py \
        /opt/adtyai-edge/entrypoint.sh; \
    grep -q "BEGIN CERTIFICATE" /etc/nginx/adty-edge/cloudflare-origin-ca-rsa.pem; \
    grep -q "BEGIN CERTIFICATE" /etc/nginx/adty-edge/cloudflare-origin-ca-ecc.pem; \
    cat /etc/ssl/certs/ca-certificates.crt \
        /etc/nginx/adty-edge/cloudflare-origin-ca-rsa.pem \
        /etc/nginx/adty-edge/cloudflare-origin-ca-ecc.pem \
        > /etc/nginx/adty-edge/origin-ca-bundle.pem; \
    chmod 0644 \
        /etc/nginx/adty-edge/cloudflare-origin-ca-rsa.pem \
        /etc/nginx/adty-edge/cloudflare-origin-ca-ecc.pem \
        /etc/nginx/adty-edge/origin-ca-bundle.pem \
        /etc/nginx/nginx.conf \
        /etc/nginx/adty-edge/origin-proxy-common.inc \
        /etc/nginx/adty-edge/origin-proxy.conf; \
    chmod 0755 /opt/adtyai-edge/sync-edge.py /opt/adtyai-edge/entrypoint.sh

EXPOSE 80 443

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python3", "-c", "import http.client, os, pathlib; pid = int(pathlib.Path('/run/nginx.pid').read_text().strip()); os.kill(pid, 0); conn = http.client.HTTPConnection('127.0.0.1', 8080, timeout=2); conn.request('GET', '/healthz'); resp = conn.getresponse(); body = resp.read().strip(); conn.close(); assert resp.status == 200 and body == b'ok', (resp.status, body)"]

ENTRYPOINT ["/opt/adtyai-edge/entrypoint.sh"]
