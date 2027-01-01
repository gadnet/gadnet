#!/bin/sh
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

to_docker_path() {
    case "$1" in
        /[a-zA-Z]/*) printf '%s:%s' "$(printf '%s' "$1" | cut -c2 | tr 'a-z' 'A-Z')" "$(printf '%s' "$1" | cut -c3-)" ;;
        *) printf '%s' "$1" ;;
    esac
}

MSYS_NO_PATHCONV=1 docker run --rm --privileged \
    -v "$(to_docker_path "$ROOT/scripts"):/opt/gadnet/scripts:ro" \
    -v "$(to_docker_path "$ROOT/router/system"):/opt/gadnet/router/system:ro" \
    -v "$(to_docker_path "$ROOT/router/scripts"):/opt/gadnet/router/scripts:ro" \
    alpine:3.24 sh -c '
        attempt=1
        until apk add -q nftables jq bash iproute2 dnsmasq-dnssec-nftset >/dev/null; do
            [ "$attempt" -lt 3 ] || { echo "apk add failed after 3 attempts"; exit 99; }
            attempt=$((attempt + 1))
            sleep 2
        done
        sh /opt/gadnet/scripts/dev/nft-a2-checks.sh
    '
