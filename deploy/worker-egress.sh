#!/bin/sh
# Hold the scanner's container to its targets, below RiftScope.
#
#   deploy/worker-egress.sh allow 203.0.113.10 198.51.100.0/24   # these, and nothing else
#   deploy/worker-egress.sh show                                 # is the worker held? (exit 1: no)
#   deploy/worker-egress.sh off                                  # remove the rules
#
# RiftScope decides what a scan may reach in its own code: the built-in client
# and the scope proxy the engines are pointed at. Nuclei and ZAP are other
# people's programs, started with a proxy setting they are expected to honour.
# These rules do not depend on that: packets the container sends anywhere but
# the addresses named here are refused by the host, whoever sends them.
#
# What stays reachable without being named: the container's own Docker
# networks (the database, the api, MobSF) and answers to connections that are
# already open. Name resolution is done by Docker on the container's behalf
# and is not affected. Everything else must be listed: the targets' addresses
# and, if this worker checks for definition updates by itself, the Update
# Server's.
#
# The rules are for the address the container has now. Run `allow` again after
# anything that recreates the container (`docker compose up` after a change,
# an upgrade): a new container has a new address and is not held until then.
# `show` exits 1 when it is not, so it can be a check after a deploy. The rules
# do not survive a restart of Docker or of the host either.
#
# IPv4, and Docker's iptables rules (its DOCKER-USER chain), which is where
# Docker asks for rules like these to be put. Needs root. Traffic to the
# Docker host's own addresses does not pass that chain and is not covered.
set -eu

CHAIN=RIFTSCOPE-WORKER-EGRESS
CONTAINER=${RS_WORKER_CONTAINER:-riftscope-worker-1}

die() {
    echo "worker-egress: $*" >&2
    exit 2
}

addresses() {
    docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$CONTAINER" \
        || die "no container named $CONTAINER (set RS_WORKER_CONTAINER)"
}

subnets() {
    for network in $(docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' "$CONTAINER"); do
        docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$network"
    done
}

is_ipv4() {
    echo "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$'
}

unhook() {
    iptables -S DOCKER-USER 2>/dev/null | grep -- "-j $CHAIN\$" | sed 's/^-A /-D /' \
        | while read -r rule; do
            # shellcheck disable=SC2086  # the rule is words
            iptables $rule
        done
}

held() {
    # Every address the container has now is sent through the chain.
    found=0
    for ip in $(addresses); do
        iptables -C DOCKER-USER -s "$ip" -j "$CHAIN" 2>/dev/null || return 1
        found=1
    done
    [ "$found" = 1 ]
}

case "${1:-}" in
allow)
    shift
    [ $# -gt 0 ] || die "name at least one address or network the scanner may reach"
    for target in "$@"; do
        is_ipv4 "$target" || die "$target is not an IPv4 address or network (a.b.c.d or a.b.c.d/n)"
    done
    ips=$(addresses)
    [ -n "$(echo "$ips" | tr -d ' ')" ] || die "$CONTAINER has no address: is it running?"
    iptables -S DOCKER-USER >/dev/null 2>&1 || die "no DOCKER-USER chain: is Docker running with iptables?"
    unhook
    iptables -N "$CHAIN" 2>/dev/null || iptables -F "$CHAIN"
    iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for subnet in $(subnets); do
        if is_ipv4 "$subnet"; then iptables -A "$CHAIN" -d "$subnet" -j RETURN; fi
    done
    for target in "$@"; do
        iptables -A "$CHAIN" -d "$target" -j RETURN
    done
    iptables -A "$CHAIN" -j REJECT --reject-with icmp-admin-prohibited
    for ip in $ips; do
        iptables -I DOCKER-USER 1 -s "$ip" -j "$CHAIN"
    done
    echo "$CONTAINER ($(echo $ips)) may reach its own networks and: $*"
    ;;
off)
    unhook
    if iptables -S "$CHAIN" >/dev/null 2>&1; then
        iptables -F "$CHAIN"
        iptables -X "$CHAIN"
    fi
    echo "$CONTAINER is no longer held by these rules"
    ;;
show)
    if held; then
        echo "$CONTAINER ($(echo $(addresses))) is held to:"
        iptables -S "$CHAIN" | grep -- '-j RETURN' | grep -- ' -d ' | sed 's/.* -d \([^ ]*\) .*/  \1/'
    else
        echo "$CONTAINER is NOT held: run 'allow' (again, if the container was recreated)"
        exit 1
    fi
    ;;
*)
    sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
