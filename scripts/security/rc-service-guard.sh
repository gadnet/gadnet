#!/bin/sh

set -eu

die() {
    printf 'rc-service-guard: %s\n' "$1" >&2
    exit 64
}

[ "$#" -ge 1 ] || die "missing service"
if [ "$1" = "--probe" ]; then
    [ "$#" -eq 1 ] || die "--probe takes no arguments"
    exit 0
fi

for RG_ARG in "$@"; do
    case "$RG_ARG" in
        "") die "empty argument" ;;
        */*) die "argument '$RG_ARG' is not allowed: a service is named, never a path" ;;
    esac
done

for RG_BIN in /sbin/rc-service /usr/sbin/rc-service /bin/rc-service; do
    if [ -x "$RG_BIN" ]; then
        exec "$RG_BIN" "$@"
    fi
done
die "rc-service is not installed"
