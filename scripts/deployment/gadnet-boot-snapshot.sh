#!/bin/sh

set -u

SNAPSHOT_DIR="${GADNET_LIB_DIR:-/var/lib/gadnet}"
SNAPSHOT_LOG="${SNAPSHOT_DIR}/boot-diag.log"
FAT_DIR="/media/mmcblk0p1/.gadnet-logs"
FAT_LOG="${FAT_DIR}/BOOT_DIAG.txt"
FAT_TAIL_LINES="${BOOT_DIAG_FAT_TAIL_LINES:-200}"
MAX_LOG_BYTES="${BOOT_DIAG_MAX_BYTES:-262144}"

_bs_run() {
    _bs_timeout="$1"
    _bs_label="$2"
    shift 2
    printf '\n----- %s -----\n' "$_bs_label"
    if command -v "$1" >/dev/null 2>&1; then
        timeout --kill-after=5 "$_bs_timeout" "$@" 2>&1 || \
            printf '(command failed or timed out)\n'
    else
        printf '(%s not available)\n' "$1"
    fi
}

collect() {
    printf '===== GADNET boot snapshot =====\n'
    printf 'date:    %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo unknown)"
    printf 'uptime:  %s\n' "$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo unknown)"
    printf 'kernel:  %s\n' "$(uname -r 2>/dev/null || echo unknown)"
    printf 'model:   %s\n' "$(tr -d '\000' < /proc/device-tree/model 2>/dev/null || echo unknown)"

    printf '\n----- setup state -----\n'
    for _bs_f in /etc/gadnet/.setup-complete /etc/gadnet/.first-boot-pending \
                 /etc/gadnet/.stage1-failed /etc/gadnet/.first-boot-completed \
                 /etc/gadnet/.no-wan-at-firstboot; do
        [ -e "$_bs_f" ] && printf 'present: %s\n' "$_bs_f"
    done

    printf '\n----- resolved interface roles -----\n'
    if [ -r /etc/gadnet/network-interfaces.conf ]; then
        cat /etc/gadnet/network-interfaces.conf 2>/dev/null
    else
        printf '(no /etc/gadnet/network-interfaces.conf yet)\n'
    fi

    printf '\n----- interfaces present -----\n'
    for _bs_i in /sys/class/net/*; do
        [ -e "$_bs_i" ] || continue
        _bs_n="${_bs_i##*/}"
        printf '%-20s type=%-5s carrier=%-3s operstate=%s\n' \
            "$_bs_n" \
            "$(cat "$_bs_i/type" 2>/dev/null || echo '?')" \
            "$(cat "$_bs_i/carrier" 2>/dev/null || echo '?')" \
            "$(cat "$_bs_i/operstate" 2>/dev/null || echo '?')"
    done

    _bs_run 5 "power (vcgencmd get_throttled)" vcgencmd get_throttled

    _bs_run 10 "service status" rc-status -a
    _bs_run 10 "kernel ring buffer (tail)" dmesg
}

main() {
    mkdir -p "$SNAPSHOT_DIR" 2>/dev/null || return 0

    if [ -f "$SNAPSHOT_LOG" ]; then
        _bs_size=$(wc -c < "$SNAPSHOT_LOG" 2>/dev/null || echo 0)
        case "$_bs_size" in ''|*[!0-9]*) _bs_size=0 ;; esac
        if [ "$_bs_size" -gt "$MAX_LOG_BYTES" ]; then
            mv -f "$SNAPSHOT_LOG" "${SNAPSHOT_LOG}.prev" 2>/dev/null || true
        fi
    fi

    collect >> "$SNAPSHOT_LOG" 2>/dev/null || return 0

    [ "${BOOT_DIAG_FAT_MIRROR:-true}" = "true" ] || return 0
    [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ] || return 0
    [ -r /opt/gadnet/scripts/lib/fat-atomic.sh ] || return 0
    # shellcheck disable=SC1091
    . /opt/gadnet/scripts/lib/fat-rw-window.sh
    # shellcheck disable=SC1091
    . /opt/gadnet/scripts/lib/fat-atomic.sh

    fat_rw_begin 2>/dev/null || return 0
    mkdir -p "$FAT_DIR" 2>/dev/null || true
    tail -n "$FAT_TAIL_LINES" "$SNAPSHOT_LOG" 2>/dev/null \
        | fat_atomic_write "$FAT_LOG" 2>/dev/null || true
    fat_sync 2>/dev/null || true
    fat_rw_end 2>/dev/null || true
    return 0
}

main "$@"
exit 0
