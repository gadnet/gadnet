#!/bin/sh

set -u

CHECKPOINT="${1:-unknown}"
LOG_DIR="${GADNET_SNAPSHOT_DIR:-/var/log/gadnet}"
FIRST_BOOT_MARKER="/etc/gadnet/.first-boot-completed"

case "$CHECKPOINT" in
    *[!A-Za-z0-9_-]*)
        logger -t iptables-snapshot -p daemon.warning \
            "refusing snapshot: invalid checkpoint name '$CHECKPOINT'"
        exit 2
        ;;
esac

case "$CHECKPOINT" in
    stage2-complete|admin-registered)
        _snapshot_after_first_boot=1
        ;;
    *)
        _snapshot_after_first_boot=0
        ;;
esac

if [ -f "$FIRST_BOOT_MARKER" ] && [ "$_snapshot_after_first_boot" -eq 0 ]; then
    exit 0
fi

mkdir -p "$LOG_DIR" 2>/dev/null || true

umask 077

TS=$(date '+%Y-%m-%dT%H:%M:%S%z')

OUTN="${LOG_DIR}/nft-${CHECKPOINT}.nft"
rm -f "$OUTN" 2>/dev/null
{
    echo "# checkpoint=${CHECKPOINT}"
    echo "# timestamp=${TS}"
    echo "# uptime=$(cut -d' ' -f1 /proc/uptime 2>/dev/null)"
    echo "# pid=$$"
    nft -a list ruleset 2>/dev/null || echo "# nft list ruleset failed: $?"
} > "$OUTN" 2>/dev/null
chmod 600 "$OUTN" 2>/dev/null || true
logger -t iptables-snapshot -p daemon.info \
    "snapshot written: checkpoint=${CHECKPOINT} nft=${OUTN}"

exit 0
