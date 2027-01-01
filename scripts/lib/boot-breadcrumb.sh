#!/bin/sh

stage="${1:-unknown}"

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi
: "${FAT_BOOT_MOUNT:=/media/mmcblk0p1}"

_bc_fat_dir="$FAT_BOOT_MOUNT/.gadnet-logs"
_bc_run_dir="/run/gadnet"
_bc_ext4_dir="/var/lib/gadnet"

_bc_ts="$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null || echo unknown)"
_bc_bid="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"

_bc_sync() {
    if command -v timeout >/dev/null 2>&1; then
        timeout --kill-after=5 15 sync 2>/dev/null || true
    else
        sync 2>/dev/null || true
    fi
}

_bc_cap_log() {
    _bc_log="$1"
    [ -f "$_bc_log" ] || return 0
    _bc_size=$(wc -c < "$_bc_log" 2>/dev/null || echo 0)
    case "$_bc_size" in ''|*[!0-9]*) return 0 ;; esac
    if [ "$_bc_size" -gt 262144 ]; then
        tail -n 500 "$_bc_log" > "${_bc_log}.tmp.$$" 2>/dev/null && \
            mv -f "${_bc_log}.tmp.$$" "$_bc_log" 2>/dev/null
        rm -f "${_bc_log}.tmp.$$" 2>/dev/null
    fi
    return 0
}

_bc_write_dir() {
    _bc_dir="$1"
    _bc_do_sync="${2:-}"
    [ -d "$_bc_dir" ] || mkdir -p "$_bc_dir" 2>/dev/null || return 1
    [ -w "$_bc_dir" ] || return 1

    _bc_dest="$_bc_dir/boot-progress.txt"
    _bc_tmp="$_bc_dest.tmp.$$"
    {
        printf 'last_stage=%s\n' "$stage"
        printf 'ts=%s\n' "$_bc_ts"
        printf 'boot_id=%s\n' "$_bc_bid"
    } > "$_bc_tmp" 2>/dev/null || { rm -f "$_bc_tmp" 2>/dev/null; return 1; }

    [ "$_bc_do_sync" = "sync" ] && _bc_sync
    mv -f "$_bc_tmp" "$_bc_dest" 2>/dev/null || { rm -f "$_bc_tmp" 2>/dev/null; return 1; }

    printf '%s\t%s\t%s\n' "$_bc_ts" "$_bc_bid" "$stage" >> "$_bc_dir/boot-stages.log" 2>/dev/null || true
    _bc_cap_log "$_bc_dir/boot-stages.log"
    [ "$_bc_do_sync" = "sync" ] && _bc_sync
    return 0
}

_bc_write_fat() {
    _bc_write_dir "$_bc_fat_dir" sync
}

_bc_write_dir "$_bc_run_dir" || true

_bc_write_dir "$_bc_ext4_dir" sync || true

_bc_fat_ok=1
if [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ]; then
    # shellcheck source=/dev/null
    . /opt/gadnet/scripts/lib/fat-rw-window.sh
    with_fat_rw _bc_write_fat || _bc_fat_ok=0
else
    _bc_write_fat || _bc_fat_ok=0
fi

if [ "$_bc_fat_ok" -eq 0 ] && [ ! -f /run/gadnet/.bc-fat-warned ]; then
    mkdir -p /run/gadnet 2>/dev/null || true
    : > /run/gadnet/.bc-fat-warned 2>/dev/null || true
    _bc_msg="GADNET WARNING: boot evidence NOT persisted to SD FAT (read-only or failing card) - trail continues at /var/lib/gadnet/boot-stages.log"
    printf '%s\n' "$_bc_msg" > /dev/console 2>/dev/null || true
    printf '%s\n' "$_bc_msg" > /dev/tty1 2>/dev/null || true
    echo "boot-breadcrumb: $_bc_msg" > /dev/kmsg 2>/dev/null || true
    logger -t boot-breadcrumb -p daemon.warning -- "$_bc_msg" 2>/dev/null || true
fi
exit 0
