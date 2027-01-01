#!/bin/sh
set -eu

DIR="${1:?usage: nft-container-check.sh <dir>}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIR_ABS="$(cd "$DIR" && pwd)"

to_docker_path() {
    case "$1" in
        /[a-zA-Z]/*) printf '%s:%s' "$(printf '%s' "$1" | cut -c2 | tr 'a-z' 'A-Z')" "$(printf '%s' "$1" | cut -c3-)" ;;
        *) printf '%s' "$1" ;;
    esac
}

MSYS_NO_PATHCONV=1 docker run --rm --privileged \
    -v "$(to_docker_path "$ROOT/scripts"):/s:ro" \
    -v "$(to_docker_path "$ROOT/router/system/nftables"):/n:ro" \
    -v "$(to_docker_path "$DIR_ABS"):/in:ro" \
    alpine:3.24 sh -c '
        apk add -q nftables >/dev/null 2>&1 || { echo "apk add nftables failed"; exit 99; }
        fail=0; n=0
        for f in /in/*.nft; do
            [ -e "$f" ] || continue
            n=$((n + 1))
            nft flush ruleset
            nft -f /n/gadnet.nft || { echo "SKELETON FAIL"; exit 98; }
            case "$f" in
                *.raw.nft) out=$(nft -f "$f" 2>&1) ;;
                *) out=$(sh /s/security/gadnet-priv.sh nft_apply < "$f" 2>&1) ;;
            esac
            if [ $? -eq 0 ]; then
                echo "OK   ${f#/in/}"
            else
                echo "FAIL ${f#/in/}"; printf "%s\n" "$out" | sed "s/^/     /" | head -20
                fail=$((fail + 1))
            fi
        done
        echo "checked $n file(s), $fail failure(s)"
        exit $fail
    '
