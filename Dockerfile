FROM nginx:1.28-bookworm@sha256:552e7481ca93ffccd046aa658dbbed22caefbc09c66fa7cd247cbb90b8a5c609

ENV EDGE_RO_DIR=/etc/nginx/adty-edge-ro \
    EDGE_CONF_DIR=/run/adty-edge \
    ORIGIN_CA_FILE=/etc/nginx/adty-edge-ro/origin-ca-bundle.pem \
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
    apt-get purge -y --auto-remove curl; \
    rm -rf /var/lib/apt/lists/*; \
    mkdir -p /opt/adtyai-edge \
             /etc/nginx/adty-edge-ro \
             /run/adty-edge \
             /licenses \
             /var/cache/nginx/adty-static \
             /var/cache/nginx/adty-assets \
             /var/cache/nginx/client_temp \
             /var/cache/nginx/proxy_temp \
             /var/cache/nginx/fastcgi_temp \
             /var/cache/nginx/uwsgi_temp \
             /var/cache/nginx/scgi_temp; \
    chown root:root /var/cache/nginx; \
    chmod 0755 /var/cache/nginx; \
    chown -R nginx:nginx \
             /var/cache/nginx/adty-static \
             /var/cache/nginx/adty-assets \
             /var/cache/nginx/client_temp \
             /var/cache/nginx/proxy_temp \
             /var/cache/nginx/fastcgi_temp \
             /var/cache/nginx/uwsgi_temp \
             /var/cache/nginx/scgi_temp

COPY certs/cloudflare-origin-ca-rsa.pem /etc/nginx/adty-edge-ro/cloudflare-origin-ca-rsa.pem
COPY certs/cloudflare-origin-ca-ecc.pem /etc/nginx/adty-edge-ro/cloudflare-origin-ca-ecc.pem
COPY nginx.conf /etc/nginx/nginx.conf
COPY origin-proxy-common.inc /etc/nginx/adty-edge-ro/origin-proxy-common.inc
COPY origin-proxy.conf /etc/nginx/adty-edge-ro/origin-proxy.conf
COPY origin-proxy-redirect-only.conf /etc/nginx/adty-edge-ro/origin-proxy-redirect-only.conf
COPY sync-edge.py /opt/adtyai-edge/sync-edge.py
COPY entrypoint.sh /opt/adtyai-edge/entrypoint.sh
COPY LICENSE /licenses/LICENSE

RUN set -eux; \
    sed -i 's/\r$//' \
        /etc/nginx/adty-edge-ro/cloudflare-origin-ca-rsa.pem \
        /etc/nginx/adty-edge-ro/cloudflare-origin-ca-ecc.pem \
        /etc/nginx/nginx.conf \
        /etc/nginx/adty-edge-ro/origin-proxy-common.inc \
        /etc/nginx/adty-edge-ro/origin-proxy.conf \
        /etc/nginx/adty-edge-ro/origin-proxy-redirect-only.conf \
        /opt/adtyai-edge/sync-edge.py \
        /opt/adtyai-edge/entrypoint.sh \
        /licenses/LICENSE; \
    grep -q "BEGIN CERTIFICATE" /etc/nginx/adty-edge-ro/cloudflare-origin-ca-rsa.pem; \
    grep -q "BEGIN CERTIFICATE" /etc/nginx/adty-edge-ro/cloudflare-origin-ca-ecc.pem; \
    cat /etc/ssl/certs/ca-certificates.crt \
        /etc/nginx/adty-edge-ro/cloudflare-origin-ca-rsa.pem \
        /etc/nginx/adty-edge-ro/cloudflare-origin-ca-ecc.pem \
        > /etc/nginx/adty-edge-ro/origin-ca-bundle.pem; \
    chmod 0644 \
        /etc/nginx/adty-edge-ro/cloudflare-origin-ca-rsa.pem \
        /etc/nginx/adty-edge-ro/cloudflare-origin-ca-ecc.pem \
        /etc/nginx/adty-edge-ro/origin-ca-bundle.pem \
        /etc/nginx/nginx.conf \
        /etc/nginx/adty-edge-ro/origin-proxy-common.inc \
        /etc/nginx/adty-edge-ro/origin-proxy.conf \
        /etc/nginx/adty-edge-ro/origin-proxy-redirect-only.conf \
        /licenses/LICENSE; \
    chmod 0755 /opt/adtyai-edge/sync-edge.py /opt/adtyai-edge/entrypoint.sh

EXPOSE 80 443

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python3", "-c", "import http.client, os, pathlib; pid = int(pathlib.Path('/run/nginx.pid').read_text().strip()); os.kill(pid, 0); conn = http.client.HTTPConnection('127.0.0.1', 8080, timeout=2); conn.request('GET', '/healthz'); resp = conn.getresponse(); body = resp.read().strip(); conn.close(); assert resp.status == 200 and body == b'ok', (resp.status, body)"]

ENTRYPOINT ["/opt/adtyai-edge/entrypoint.sh"]
