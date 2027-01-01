#!/bin/bash

set -u

LOG_DIR="/var/log/gadnet"
LOG_FILE="${LOG_DIR}/brlan-trace.log"
PIDFILE="/run/gadnet/brlan-trace.pid"
FIRST_BOOT_MARKER="/etc/gadnet/.first-boot-completed"
MAX_SECS="${BRLAN_TRACE_MAX_SECS:-600}"
INTERVAL="${BRLAN_TRACE_INTERVAL:-3}"

if [ -f "$FIRST_BOOT_MARKER" ]; then
    exit 0
fi

mkdir -p "$LOG_DIR" 2>/dev/null || true
mkdir -p "$(dirname "$PIDFILE")" 2>/dev/null || true

echo $$ > "$PIDFILE" 2>/dev/null || true

trap 'rm -f "$PIDFILE" 2>/dev/null || true; exit 0' INT TERM EXIT

_ts() { date '+%Y-%m-%dT%H:%M:%S%z'; }

_emit() {
    local label="$1"
    shift
    local out
    out=$("$@" 2>&1 | tr '\n' '|') || true
    printf '%s  %s: %s\n' "$(_ts)" "$label" "$out" >> "$LOG_FILE"
}

printf '%s  ==== brlan-trace START pid=%s interval=%ss max=%ss ====\n' \
    "$(_ts)" "$$" "$INTERVAL" "$MAX_SECS" >> "$LOG_FILE"

_start_sec=$(date +%s)

while :; do
    if [ -f "$FIRST_BOOT_MARKER" ]; then
        printf '%s  ==== brlan-trace STOP (first-boot-completed appeared) ====\n' \
            "$(_ts)" >> "$LOG_FILE"
        exit 0
    fi

    _now=$(date +%s)
    if [ "$(( _now - _start_sec ))" -ge "$MAX_SECS" ]; then
        printf '%s  ==== brlan-trace STOP (reached MAX_SECS=%s) ====\n' \
            "$(_ts)" "$MAX_SECS" >> "$LOG_FILE"
        exit 0
    fi

    _emit "link" ip -br link show
    _emit "addr" ip -br -4 addr show br-lan
    _emit "arp"  ip -4 neigh show dev br-lan
    _emit "fdb"  bridge fdb show br br-lan
    _emit "stp"  bridge -s link show

    sleep "$INTERVAL"
done
