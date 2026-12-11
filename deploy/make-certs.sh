#!/bin/sh
# Certificates for TLS inside the stack (deploy/docker-compose.tls.yml).
#
#   deploy/make-certs.sh internal [DIR]
#       A certificate authority of this installation's own and, signed by it,
#       the database's certificate (for the name "db"). The API, the scanner
#       and the callback listener check the database against that authority.
#       Run again to renew the database's certificate: the authority is kept.
#
#   deploy/make-certs.sh web HOSTNAME [DIR]
#       For a lab or an installation with no certificate authority to ask:
#       a certificate for the web server, signed by the same authority.
#       Browsers trust it only where DIR/internal/ca.crt has been installed
#       as trusted. Where your organization issues certificates, use one of
#       those instead: put it at DIR/fullchain.pem with its key at
#       DIR/privkey.pem.
#
# DIR defaults to deploy/tls beside this script. Keys are written readable by
# their owner only, and DIR is not tracked by git. Needs openssl.
set -eu

usage() {
    sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
what="${1:-}"
case "$what" in
    internal) dir="${2:-$here/tls}" ;;
    web)
        host="${2:-}"
        [ -n "$host" ] || usage
        dir="${3:-$here/tls}"
        ;;
    *) usage ;;
esac

DAYS_CA=3650
DAYS_LEAF=397
umask 077
mkdir -p "$dir/internal"

authority() {
    if [ ! -s "$dir/internal/ca.key" ] || [ ! -s "$dir/internal/ca.crt" ]; then
        openssl ecparam -name prime256v1 -genkey -noout -out "$dir/internal/ca.key"
        openssl req -x509 -new -key "$dir/internal/ca.key" -sha256 -days "$DAYS_CA" \
            -subj "/CN=RiftScope internal authority" \
            -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -out "$dir/internal/ca.crt"
        echo "made the authority: $dir/internal/ca.crt (valid $DAYS_CA days)"
    fi
    chmod 0644 "$dir/internal/ca.crt"
}

# leaf NAME KEY CERT: a certificate for NAME (a DNS name or an IP address).
leaf() {
    name="$1"
    key="$2"
    cert="$3"
    case "$name" in
        *[!0-9.]*) san="DNS:$name" ;;
        *) san="IP:$name" ;;
    esac
    request=$(mktemp)
    extensions=$(mktemp)
    trap 'rm -f "$request" "$extensions"' EXIT
    openssl ecparam -name prime256v1 -genkey -noout -out "$key"
    openssl req -new -key "$key" -subj "/CN=$name" -out "$request"
    printf '%s\n' \
        "basicConstraints=critical,CA:FALSE" \
        "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=serverAuth" \
        "subjectAltName=$san" > "$extensions"
    openssl x509 -req -in "$request" -sha256 -days "$DAYS_LEAF" \
        -CA "$dir/internal/ca.crt" -CAkey "$dir/internal/ca.key" -CAcreateserial \
        -extfile "$extensions" -out "$cert" 2>/dev/null
    chmod 0600 "$key"
    chmod 0644 "$cert"
}

authority
case "$what" in
    internal)
        leaf db "$dir/internal/db.key" "$dir/internal/db.crt"
        echo "made the database's certificate: $dir/internal/db.crt (valid $DAYS_LEAF days)"
        ;;
    web)
        leaf "$host" "$dir/privkey.pem" "$dir/web.crt"
        cat "$dir/web.crt" "$dir/internal/ca.crt" > "$dir/fullchain.pem"
        rm -f "$dir/web.crt"
        chmod 0644 "$dir/fullchain.pem"
        echo "made the web server's certificate for $host: $dir/fullchain.pem (valid $DAYS_LEAF days)"
        echo "browsers trust it only where $dir/internal/ca.crt is installed as trusted"
        ;;
esac
