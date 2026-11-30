# Common upstream proxy directives shared by locations in origin-proxy.conf.
# Every server block sets $adty_origin_sni before including origin-proxy.conf.
proxy_pass https://adty_origin;
proxy_http_version 1.1;
proxy_set_header Host $host;
proxy_set_header CF-Connecting-IP $remote_addr;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header CF-IPCountry "";
proxy_set_header X-Forwarded-Proto https;
proxy_ssl_server_name on;
proxy_ssl_name $adty_origin_sni;
proxy_ssl_verify on;
proxy_ssl_trusted_certificate /etc/nginx/adty-edge-ro/origin-ca-bundle.pem;
proxy_ssl_verify_depth 3;
proxy_hide_header Alt-Svc;
