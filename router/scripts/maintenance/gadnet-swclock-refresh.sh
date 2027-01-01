#!/bin/sh

set -eu

SWCLOCK_FILE="${SWCLOCK_FILE:-/var/lib/misc/openrc-shutdowntime}"

if [ ! -f "$SWCLOCK_FILE" ]; then
    mkdir -p "$(dirname "$SWCLOCK_FILE")" 2>/dev/null || exit 0
    : > "$SWCLOCK_FILE" 2>/dev/null || exit 0
    exit 0
fi

now=$(date +%s 2>/dev/null) || exit 0
stored=$(date -r "$SWCLOCK_FILE" +%s 2>/dev/null) || exit 0

case "$now$stored" in
    *[!0-9]*) exit 0 ;;
esac

[ "$now" -gt "$stored" ] || exit 0

touch "$SWCLOCK_FILE" 2>/dev/null || exit 0
exit 0
