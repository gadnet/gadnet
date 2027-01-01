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
    -v "$(to_docker_path "$ROOT/router/system/nftables"):/n:ro" \
    -v "$(to_docker_path "$ROOT/tests/fixtures/nft"):/f" \
    alpine:3.24 sh -c '
        apk add -q nftables >/dev/null 2>&1
        nft -f /n/gadnet.nft
        nft -f /f/inet_gadnet_with_rules.source.nft.txt
        nft -j list table inet gadnet > /f/inet_gadnet_with_rules.json
        nft list ruleset > /f/ruleset_with_rules.txt
        echo "fixtures regenerated"
    '
