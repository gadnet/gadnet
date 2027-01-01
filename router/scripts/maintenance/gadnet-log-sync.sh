#!/bin/bash

set -euo pipefail

if [ "${1:-}" = "--setup-mode-only" ]; then
    if [ -f /etc/gadnet/.setup-complete ]; then
        exit 0
    fi
    shift
fi

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi

: "${FAT_BOOT_MOUNT:=/media/mmcblk0p1}"
: "${GADNET_LOG_SYNC_STATUS_DIR:=/run/gadnet-log-sync}"

_ls_outcome=failed
_ls_storage=unknown
_ls_rw_open=0

# shellcheck disable=SC2317
publish_log_sync_status() (
    local directory="$GADNET_LOG_SYNC_STATUS_DIR" now previous=0 temporary
    local version last_persistent
    [ ! -L "$directory" ] || return 1
    exec 9< "$directory" || return 1
    flock -x -w 1 9 || return 1
    now=$(date +%s) || return 1
    [[ "$now" =~ ^[1-9][0-9]{0,11}$ ]] || return 1
    if read -r version _ _ _ last_persistent < "$directory/status" &&
        [ "$version" = "1" ] && [[ "$last_persistent" =~ ^(0|[1-9][0-9]{0,11})$ ]] &&
        [ "$last_persistent" -le "$now" ]; then
        previous="$last_persistent"
    fi
    if [ "$_ls_outcome" = copied ] && [ "$_ls_storage" = persistent ]; then
        previous="$now"
    fi
    temporary=$(mktemp "$directory/.status.XXXXXX") || return 1
    if ! printf '1 %s %s %s %s\n' "$now" "$_ls_outcome" "$_ls_storage" "$previous" > "$temporary" ||
        ! chmod 0644 "$temporary" || ! mv -fT -- "$temporary" "$directory/status"; then
        rm -f -- "$temporary"
        return 1
    fi
)

# shellcheck disable=SC2317
finish_log_sync() {
    local result=$?
    if [ "$_ls_rw_open" = 1 ]; then
        fat_rw_end 2>/dev/null || true
    fi
    if [ "$result" -ne 0 ]; then
        _ls_outcome=failed
    fi
    mkdir -m 0755 -- "$GADNET_LOG_SYNC_STATUS_DIR" 2>/dev/null ||
        [ -d "$GADNET_LOG_SYNC_STATUS_DIR" ] || return 0
    publish_log_sync_status 2>/dev/null || true
}
trap finish_log_sync EXIT

log_sync() {
    local msg="$1"
    logger -t "gadnet-log-sync" "$msg" 2>/dev/null || true
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $msg" >&2
}

detect_log_dest() {
    if [ -n "${GADNET_PERSISTENT_LOGS:-}" ]; then
        echo "$GADNET_PERSISTENT_LOGS"
        return
    fi

    local lbu_media=""
    local candidates="/media/mmcblk0p1 /media/mmcblk1p1 /media/sda1 /media/sdb1 /run/media/mmcblk0p1 /mnt/d"
    
    for media in $candidates; do
        case "$media" in *\*) continue ;; esac
        [ -d "$media" ] || continue

        if command -v mountpoint >/dev/null 2>&1; then
            mountpoint -q "$media" || continue
        fi
        lbu_media="$media"
        break
    done

    if [ -z "$lbu_media" ]; then
        local default_sd="/media/mmcblk0p1"
        local default_dev="/dev/mmcblk0p1"
        if [ -b "$default_dev" ]; then
            log_sync "No active mount found - attempting to mount $default_dev -> $default_sd"
            mkdir -p "$default_sd" 2>/dev/null || true
            if mount -t vfat -o ro,noatime,uid=0,gid=0,fmask=0177,dmask=0077 "$default_dev" "$default_sd" 2>/dev/null; then
                log_sync "Successfully mounted $default_sd (ro; rw window opened per-write)"
                lbu_media="$default_sd"
            fi
        fi
    fi

    if [ -n "$lbu_media" ]; then
        echo "${lbu_media}/.gadnet-logs"
    else
        log_sync "WARN: No persistent media found! Falling back to volatile RAM storage."
        echo "/tmp/.gadnet-logs-volatile"
    fi
}

SOURCE="${GADNET_RAM_LOG_DIR:-/var/log/gadnet}"
DEST=$(detect_log_dest)

_LS_MP="${DEST%/.gadnet-logs}"

_ls_lbu_wait=0
while command -v pgrep >/dev/null 2>&1 && pgrep -x lbu >/dev/null 2>&1; do
    if [ "$_ls_lbu_wait" -ge "${LOG_SYNC_LBU_WAIT_SEC:-30}" ]; then
        logger -t "gadnet-log-sync" -p user.info \
            "lbu commit still running after ${_ls_lbu_wait}s - skipping this sync, the next run catches up" 2>/dev/null || true
        _ls_outcome=skipped
        exit 0
    fi
    sleep 1
    _ls_lbu_wait=$((_ls_lbu_wait + 1))
done
unset _ls_lbu_wait

if [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ] \
   && command -v mountpoint >/dev/null 2>&1 \
   && mountpoint -q "$_LS_MP" 2>/dev/null; then
    FAT_BOOT_MOUNT="$_LS_MP"
    # shellcheck source=/dev/null
    . /opt/gadnet/scripts/lib/fat-rw-window.sh
    if fat_rw_begin; then
        _ls_rw_open=1
    else
        log_sync "WARN: could not open FAT rw window on $_LS_MP — writes may fail"
    fi
fi

MAX_ROTATED_LOGS=10

if [ ! -d "$SOURCE" ]; then
    log_sync "ERROR: Source directory does not exist: $SOURCE"
    exit 1
fi

if ! mkdir -p "$DEST" 2>/dev/null; then
    log_sync "ERROR: Failed to create destination directory: $DEST"
    exit 1
fi
case "$(stat -f -c %T "$DEST" 2>/dev/null || true)" in
    msdos|vfat|ext2/ext3|ext4|btrfs|f2fs|xfs) _ls_storage=persistent ;;
    tmpfs|ramfs) _ls_storage=volatile ;;
esac

_ls_size() { stat -c %s "$1" 2>/dev/null || echo -1; }
_ls_mtime() { stat -c %Y "$1" 2>/dev/null || echo 0; }

_ls_is_prefix() {
    if [ "$3" -le 262144 ]; then
        cmp -s -n "$3" "$1" "$2"
        return $?
    fi
    python3 -I -S - "$1" "$2" "$3" <<'PY'
import sys

try:
    remaining = int(sys.argv[3])
    with open(sys.argv[1], "rb") as source, open(sys.argv[2], "rb") as destination:
        while remaining:
            size = min(remaining, 1024 * 1024)
            block = source.read(size)
            if len(block) != size or block != destination.read(size):
                raise SystemExit(1)
            remaining -= size
except (OSError, ValueError):
    raise SystemExit(1)
PY
}

sync_log_file() {
    local src="$1" dst="$2" ssize dsize
    [ -f "$src" ] || return 0
    ssize=$(_ls_size "$src")
    dsize=$(_ls_size "$dst")
    if [ "$dsize" -eq "$ssize" ] \
       && [ "$(_ls_mtime "$src")" -le $(( $(_ls_mtime "$dst") + 2 )) ]; then
        return 0
    fi
    if [ "$dsize" -gt 0 ] && [ "$ssize" -gt "$dsize" ] \
       && _ls_is_prefix "$src" "$dst" "$dsize"; then
        tail -c +"$((dsize + 1))" "$src" >> "$dst" 2>>"$_LS_ERR" || return 1
    else
        if ! cp "$src" "$dst.tmp.$$" 2>>"$_LS_ERR" \
           || ! mv -f "$dst.tmp.$$" "$dst" 2>>"$_LS_ERR"; then
            rm -f "$dst.tmp.$$" 2>/dev/null
            return 1
        fi
    fi
    touch -r "$src" "$dst" 2>/dev/null || true
}

sync_log_tree() {
    local src="$1" dst="$2"
    [ -d "$src" ] || return 0
    find "$src" -type f 2>/dev/null | {
        _rc=0
        while IFS= read -r _f; do
            _rel="${_f#"$src"/}"
            case "${_rel##*/}" in setup-pin-display.log) continue ;; esac
            case "$_rel" in */*) mkdir -p "$dst/${_rel%/*}" 2>>"$_LS_ERR" || true ;; esac
            sync_log_file "$_f" "$dst/$_rel" || _rc=1
        done
        exit "$_rc"
    }
}

_LS_ERR=$(mktemp 2>/dev/null || echo "/tmp/gadnet-log-sync-err.$$")
_log_first_line() {
    head -c 256 "$1" 2>/dev/null | tr '\n' ' ' | head -c 256
}

_ls_media_went_ro() {
    grep -q "Read-only file system" "$_LS_ERR" 2>/dev/null \
        && case "$(awk -v mp="$_LS_MP" '$2==mp{print $4; exit}' /proc/mounts 2>/dev/null)" in ro*) true ;; *) false ;; esac
}

if sync_log_tree "$SOURCE" "$DEST"; then
    log_sync "Logs synced successfully"
else
    if _ls_media_went_ro; then
        logger -t "gadnet-log-sync" -p user.info \
            "$_LS_MP went read-only during the sync (lbu commit?) - skipped, the next run catches up" 2>/dev/null || true
        _ls_outcome=skipped
        rm -f "$_LS_ERR"
        exit 0
    fi
    log_sync "ERROR: log sync failed: $(_log_first_line "$_LS_ERR")"
    rm -f "$_LS_ERR"
    exit 1
fi

_LS_AUX_FAILED=0
sync_log_file /var/log/messages "$DEST/messages" || _LS_AUX_FAILED=1

_root_upd="${UPDATE_ROOT_STAGING_DIR:-/var/lib/gadnet-update}/log"
if [ -d "$_root_upd" ]; then
    mkdir -p "$DEST/updates" 2>/dev/null || _LS_AUX_FAILED=1
    for _uf in "$_root_upd"/*.log; do
        [ -f "$_uf" ] || continue
        sync_log_file "$_uf" "$DEST/updates/$(basename "$_uf")" || _LS_AUX_FAILED=1
    done
fi

for _rot in 0 1 2 3; do
    sync_log_file "/var/log/messages.${_rot}" "$DEST/messages.${_rot}" || _LS_AUX_FAILED=1
done

if sync_log_tree "${GADNET_LOG_DIR:-/var/lib/gadnet/logs}" "$DEST"; then
    log_sync "GADNET service logs (stdout/stderr) synced successfully"
else
    _LS_AUX_FAILED=1
fi

for dnsmasq_log in /var/log/dnsmasq.log /var/log/dnsmasq-setup.log /var/log/dnsmasq-setup-dns.log; do
    if [ -f "$dnsmasq_log" ]; then
        mkdir -p "$DEST/dnsmasq"
        sync_log_file "$dnsmasq_log" "$DEST/dnsmasq/$(basename "$dnsmasq_log")" || _LS_AUX_FAILED=1
    fi
done

if [ -d "/var/log/redis" ]; then
    mkdir -p "$DEST/redis"
    sync_log_tree "/var/log/redis" "$DEST/redis" || _LS_AUX_FAILED=1
fi
if [ -f "/var/log/redis-startup.log" ]; then
    mkdir -p "$DEST/redis"
    sync_log_file "/var/log/redis-startup.log" "$DEST/redis/redis-startup.log" || _LS_AUX_FAILED=1
fi
if [ "$_LS_AUX_FAILED" -ne 0 ]; then
    if _ls_media_went_ro; then
        logger -t "gadnet-log-sync" -p user.info \
            "$_LS_MP went read-only during the sync (lbu commit?) - skipped, the next run catches up" 2>/dev/null || true
        _ls_outcome=skipped
        rm -f "$_LS_ERR"
        exit 0
    fi
    log_sync "ERROR: supplementary log sync failed: $(_log_first_line "$_LS_ERR")"
    rm -f "$_LS_ERR"
    exit 1
fi
rm -f "$_LS_ERR"

if [ -d "$DEST" ]; then
    find "$DEST" -name "*.log.[0-9]*" -type f -print0 2>/dev/null | \
        sort -zr | {
            _ls_rotated_count=0
            while IFS= read -r -d '' _ls_rotated; do
                _ls_rotated_count=$((_ls_rotated_count + 1))
                if [ "$_ls_rotated_count" -gt "$MAX_ROTATED_LOGS" ]; then
                    rm -f -- "$_ls_rotated"
                fi
            done
        } 2>/dev/null || true
fi

if sync 2>/dev/null; then
    _ls_outcome=copied
fi

_gadnet_serving=0
_gadnet_probe_reason=""
_openrc_marker="${GADNET_OPENRC_STARTED_MARKER:-/run/openrc/started/gadnet}"
if [ -e "$_openrc_marker" ]; then
    if command -v curl >/dev/null 2>&1; then
        _health_code=$(curl -sk -o /dev/null -w '%{http_code}' \
            --connect-timeout 2 --max-time 5 \
            "https://127.0.0.1:${GADNET_PORT:-8443}/readyz" 2>/dev/null) || _health_code=""
        if [ "$_health_code" = "200" ]; then
            _gadnet_serving=1
        else
            _gadnet_probe_reason="/readyz returned ${_health_code:-no-response}"
        fi
    else
        _gadnet_serving=1
    fi
else
    _gadnet_probe_reason="no OpenRC started marker for gadnet"
fi
if [ "$_gadnet_serving" = "1" ]; then
    if [ -x /opt/gadnet/scripts/lib/boot-breadcrumb.sh ]; then
        /opt/gadnet/scripts/lib/boot-breadcrumb.sh healthy 2>/dev/null || true
    fi
    rm -f "${FAT_BOOT_MOUNT}/.gadnet-logs/.full-boot-attempts" \
          "${FAT_BOOT_MOUNT}/.gadnet-logs/.full-boot-recovered" \
          "${FAT_BOOT_MOUNT}/.gadnet-logs/BOOT_LOOP_DETECTED.txt" \
          /var/lib/gadnet/.full-boot-attempts \
          /var/lib/gadnet/.full-boot-recovered 2>/dev/null || true
    sync 2>/dev/null || true
else
    log_sync "gadnet not serving (${_gadnet_probe_reason:-unknown}) - skipping healthy breadcrumb and boot-attempt counter clear"
fi

exit 0
