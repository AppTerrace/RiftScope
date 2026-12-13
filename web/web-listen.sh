#!/bin/sh
# How the web server listens, decided when the container starts.
#
# No certificate mounted: plain HTTP on port 80. TLS is then ended by a proxy
# in front of this server (Coolify, a load balancer), which is how the stack
# ships.
#
# A certificate mounted at /etc/riftscope/tls (fullchain.pem, privkey.pem;
# deploy/docker-compose.tls.yml does it): TLS 1.2 and 1.3 on port 443, and
# port 80 answers every request with a redirect to it.
#
# RS_TLS=required: no certificate is an error, not a fall back to plain HTTP.
#
# deploy/web-listen.sh (the offline and Coolify images) is the same file; change both.
set -eu

conf="${RS_NGINX_DIR:-/etc/nginx/riftscope}"
tls="${RS_TLS_DIR:-/etc/riftscope/tls}"
http="${RS_HTTP_LISTEN:-80}"
https="${RS_HTTPS_LISTEN:-443}"
cert="$tls/fullchain.pem"
key="$tls/privkey.pem"

mkdir -p "$conf"
rm -f "$conf/redirect.conf"

if [ -s "$cert" ] && [ -s "$key" ]; then
    cat > "$conf/listen.conf" <<CONF
listen $https ssl;
ssl_certificate $cert;
ssl_certificate_key $key;
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;
ssl_session_cache shared:riftscope:10m;
ssl_session_timeout 1d;
ssl_session_tickets off;
CONF
    cat > "$conf/redirect.conf" <<CONF
server {
    listen $http;
    server_name _;
    server_tokens off;
    return 308 https://\$host\$request_uri;
}
CONF
    echo "riftscope: TLS on port $https (certificate: $cert); port $http redirects to it"
elif [ "${RS_TLS:-}" = "required" ]; then
    echo "riftscope: RS_TLS=required, and there is no certificate at $cert with its key at $key" >&2
    exit 1
else
    echo "listen $http;" > "$conf/listen.conf"
    echo "riftscope: plain HTTP on port $http; TLS is ended by a proxy in front of this server"
fi
