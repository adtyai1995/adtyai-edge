FROM nginx:1.26-bookworm

ENV EDGE_CONF_DIR=/etc/nginx/adty-edge \
    ORIGIN_CA_FILE=/etc/nginx/adty-edge/origin-ca-bundle.pem \
    NGINX_BIN=nginx \
    NGINX_RELOAD_CMD="nginx -s reload" \
    SYNC_INTERVAL=60 \
    CERT_RETENTION_DAYS=7 \
    ENABLE_IPV6=auto \
    PYTHONUNBUFFERED=1

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends python3 ca-certificates curl certbot openssl; \
    rm -rf /var/lib/apt/lists/*; \
    mkdir -p /opt/adtyai-edge \
             /etc/nginx/adty-edge/sites \
             /etc/nginx/adty-edge/certs \
             /etc/nginx/adty-edge/http80-extra \
             /var/www/adty-acme \
             /var/cache/nginx/adty-static \
             /var/cache/nginx/adty-assets; \
    curl -fsSL https://developers.cloudflare.com/ssl/static/origin_ca_rsa_root.pem \
         -o /etc/nginx/adty-edge/cloudflare-origin-ca.pem; \
    grep -q "BEGIN CERTIFICATE" /etc/nginx/adty-edge/cloudflare-origin-ca.pem; \
    cat /etc/ssl/certs/ca-certificates.crt \
        /etc/nginx/adty-edge/cloudflare-origin-ca.pem \
        > /etc/nginx/adty-edge/origin-ca-bundle.pem; \
    chmod 0644 /etc/nginx/adty-edge/cloudflare-origin-ca.pem \
               /etc/nginx/adty-edge/origin-ca-bundle.pem; \
    chown -R nginx:nginx /var/cache/nginx/adty-static /var/cache/nginx/adty-assets

COPY nginx.conf /etc/nginx/nginx.conf
COPY origin-proxy.conf /etc/nginx/adty-edge/origin-proxy.conf
COPY sync-edge.py /opt/adtyai-edge/sync-edge.py
COPY entrypoint.sh /opt/adtyai-edge/entrypoint.sh

RUN sed -i 's/\r$//' /opt/adtyai-edge/sync-edge.py /opt/adtyai-edge/entrypoint.sh /etc/nginx/nginx.conf /etc/nginx/adty-edge/origin-proxy.conf \
    && chmod 0755 /opt/adtyai-edge/sync-edge.py /opt/adtyai-edge/entrypoint.sh

EXPOSE 80 443

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD test -s /run/nginx.pid && kill -0 "$(cat /run/nginx.pid)"

ENTRYPOINT ["/opt/adtyai-edge/entrypoint.sh"]
