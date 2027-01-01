#!/bin/bash

log() {
    local level="$1"
    shift
    local message="$*"
    local timestamp
    printf -v timestamp '%(%Y-%m-%d %H:%M:%S %Z)T' -1

    if [[ -z "${message//[[:space:]]/}" ]]; then
        if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ]; then
            local caller_info="${BASH_SOURCE[2]:-unknown}:${BASH_LINENO[1]:-0}"
            local hex_msg=$(echo -n "$*" | od -A n -t x1)
            (
                flock -x 200
                echo "[$timestamp] [DEBUG] Skipped empty message. Level: $level. Caller: $caller_info. Hex: $hex_msg"
            ) 200>> "${FIRST_BOOT_LOG:-/var/log/gadnet/first-boot.log}"
        fi
        return 0
    fi

    message="${message#"${message%%[![:space:]]*}"}"
    message="${message%"${message##*[![:space:]]}"}"

    local context=""
    if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ] && [ -n "${BASH_SOURCE[2]}" ]; then
        local caller_file=$(basename "${BASH_SOURCE[2]:-unknown}")
        local caller_line="${BASH_LINENO[1]:-0}"
        local caller_func="${FUNCNAME[2]:-main}"
        context=" [$caller_file:$caller_line:$caller_func]"
    fi

    (
        flock -x 200
        echo "[$timestamp] [$level]$context $message"
    ) 200>> "${FIRST_BOOT_LOG:-/var/log/gadnet/first-boot.log}"

    if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ] || [ "$level" = "ERROR" ]; then
        if [ -t 2 ]; then
            echo "[$timestamp] [$level]$context $message" >&2
        fi
    fi

    if [ "$level" = "ERROR" ] || [ "$level" = "WARN" ]; then
        if [ "${FD9_SETUP_SUCCESS:-false}" = "true" ]; then
            { echo "[$timestamp] [$level]$context $message" >&9; } 2>/dev/null || true
        fi
        if [ -p "${BOOT_DISPLAY_FIFO:-/run/gadnet/boot-display.fifo}" ]; then
            _fifo_send "MSG:[$timestamp] [$level] $message" || true
        fi
    fi
}

info() {
    local message="$*"
    [[ -n "${message//[[:space:]]/}" ]] && log "INFO" "$@"
}

error() {
    local message="$*"
    [[ -n "${message//[[:space:]]/}" ]] && log "ERROR" "$@"
}

warn() {
    local message="$*"
    [[ -n "${message//[[:space:]]/}" ]] && log "WARN" "$@"
}

console_log() {
    log "INFO" "$@"
}

debug() {
    log "DEBUG" "$@"
}

log_separator() {
    local timestamp="$(date '+%Y-%m-%d %H:%M:%S %Z')"

    echo "[$timestamp]" >> "${FIRST_BOOT_LOG:-/var/log/gadnet/first-boot.log}"

    if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ]; then
        local caller="${BASH_SOURCE[1]:-unknown}:${BASH_LINENO[0]:-0}"
        echo "[$timestamp] [DEBUG] Visual separator from $caller" >> "${FIRST_BOOT_LOG:-/var/log/gadnet/first-boot.log}"
    fi
}

log_ok() {
    log "INFO" "$@"
}

log_info() {
    log "INFO" "$@"
}

log_error() {
    log "ERROR" "$@"
}

log_warning() {
    log "WARN" "$@"
}

SYNC_LOGS_CONSEC_FAIL=0
SYNC_LOGS_BEACON_WRITTEN=0
SYNC_LOGS_LAST_LOUD_TS=0

_resolve_writable_boot_media() {
    local mp

    # /boot is excluded — Alpine pins it ro per fstab and a `mkdir -p
    for mp in /media/* /mnt/* /run/media/* /media/usb; do
        [ -d "$mp" ] || continue
        if mountpoint -q "$mp" 2>/dev/null && [ -w "$mp" ]; then
            printf '%s\n' "$mp"
            return 0
        fi
    done

    mp="$(awk '$3 ~ /vfat|ext[234]/ && $1 ~ /^\/dev\/(mmcblk|sd|nvme|mmc)/ && $4 ~ /(^|,)rw(,|$)/ {print $2; exit}' /proc/mounts 2>/dev/null)"
    if [ -n "$mp" ] && [ -w "$mp" ]; then
        printf '%s\n' "$mp"
        return 0
    fi

    if [ -n "${BOOT_MEDIA:-}" ] && [ -d "${BOOT_MEDIA}" ] && [ -w "${BOOT_MEDIA}" ]; then
        printf '%s\n' "${BOOT_MEDIA}"
        return 0
    fi

    return 1
}

_self_mount_boot_media() {
    local dev mp errno

    mp="/media/mmcblk0p1"
    # Bail if something already lives there — don't stack mounts.
    if mountpoint -q "$mp" 2>/dev/null; then
        printf '%s\n' "$mp"
        return 0
    fi

    for dev in /dev/mmcblk0p1 /dev/sda1 /dev/sdb1; do
        [ -b "$dev" ] || continue
        mkdir -p "$mp" 2>/dev/null || true
        if timeout 5 mount -t vfat -o rw "$dev" "$mp" 2>/dev/null; then
            echo "sync_logs_immediate: self-mounted $dev rw at $mp" > /dev/kmsg 2>/dev/null || true
            printf '%s\n' "$mp"
            return 0
        fi
        errno=$?
        echo "sync_logs_immediate: self-mount $dev → $mp FAILED (rc=$errno)" > /dev/kmsg 2>/dev/null || true
        for cons in /dev/console /dev/ttyAMA0; do
            [ -w "$cons" ] 2>/dev/null && echo "sync_logs_immediate: self-mount $dev rc=$errno" > "$cons" 2>/dev/null
        done
    done
    return 1
}

sync_logs_immediate() {
    local context="${1:-unknown}"
    local mode="${2:-fast}"

    local boot_media
    boot_media="$(_resolve_writable_boot_media 2>/dev/null)" || boot_media=""

    if [ -z "$boot_media" ]; then
        boot_media="$(_self_mount_boot_media 2>/dev/null)" || boot_media=""
    fi

    if [ -z "$boot_media" ]; then
        local _reason="boot media unavailable - no writable rw FAT/ext mount of /dev/(mmc|sd|nvme)*"
        echo "sync_logs_immediate($context): $_reason" > /dev/kmsg 2>/dev/null || true
        for _cons in /dev/console /dev/ttyAMA0; do
            [ -w "$_cons" ] 2>/dev/null && echo "[$(date '+%H:%M:%S')] sync_logs_immediate($context) FAILED: $_reason" > "$_cons" 2>/dev/null
        done
        if [ -f "/var/log/gadnet/fbs1.log" ]; then
            tail -20 /var/log/gadnet/fbs1.log 2>/dev/null | while IFS= read -r line; do
                echo "gadnet-stage1: $line" > /dev/kmsg 2>/dev/null || true
            done
        fi
        SYNC_LOGS_CONSEC_FAIL=$((SYNC_LOGS_CONSEC_FAIL + 1))
        return 1
    fi

    local logs_dir="$boot_media/.gadnet-logs"
    if ! mkdir -p "$logs_dir" 2>/dev/null; then
        local _mkerr=$?
        echo "sync_logs_immediate($context): mkdir $logs_dir FAILED rc=$_mkerr (EROFS? ENOSPC?)" > /dev/kmsg 2>/dev/null || true
        for _cons in /dev/console /dev/ttyAMA0; do
            [ -w "$_cons" ] 2>/dev/null && echo "[$(date '+%H:%M:%S')] sync_logs_immediate($context): mkdir $logs_dir rc=$_mkerr" > "$_cons" 2>/dev/null
        done
        SYNC_LOGS_CONSEC_FAIL=$((SYNC_LOGS_CONSEC_FAIL + 1))
        return 1
    fi

    if [ "$SYNC_LOGS_BEACON_WRITTEN" -eq 0 ]; then
        {
            echo "STAGE1_LOG_SYNC_START"
            echo "boot_media=$boot_media"
            echo "first_context=$context"
            echo "first_ts=$(date '+%Y-%m-%d %H:%M:%S %Z')"
            echo "stage1_pid=$$"
            echo "host=$(hostname 2>/dev/null || echo unknown)"
        } > "$logs_dir/STAGE1_LOG_SYNC_START.txt" 2>/dev/null || true
        SYNC_LOGS_BEACON_WRITTEN=1
    fi

    if [ "$mode" = "fast" ] \
        && [ -n "${BACKGROUND_SYNC_PID:-}" ] \
        && kill -0 "$BACKGROUND_SYNC_PID" 2>/dev/null
    then
        echo "Last sync: $(date '+%Y-%m-%d %H:%M:%S %Z') | Context: $context | Mode: fast (worker pid=$BACKGROUND_SYNC_PID) | Host: $(hostname 2>/dev/null || echo unknown)" \
            > "$logs_dir/.last-sync" 2>/dev/null || true
        timeout 5 sync -- "$logs_dir/.last-sync" 2>/dev/null || true
        SYNC_LOGS_CONSEC_FAIL=0
        return 0
    fi

    local _frw_lib
    if ! command -v fat_rw_begin >/dev/null 2>&1; then
        for _frw_lib in "/opt/gadnet/scripts/lib/fat-rw-window.sh" \
                        "${GADNET_ROOT:-/opt/gadnet}/scripts/lib/fat-rw-window.sh"; do
            # shellcheck disable=SC1090
            [ -r "$_frw_lib" ] && . "$_frw_lib" 2>/dev/null && break
        done
    fi
    local _frw_joined=0
    if command -v fat_rw_begin >/dev/null 2>&1 && fat_rw_begin 2>/dev/null; then
        _frw_joined=1
    fi

    find "$logs_dir" -maxdepth 1 -name "*_20??????_??????.log" -mtime +1 -delete 2>/dev/null || true
    find "$logs_dir" -maxdepth 1 -name "sync_*.marker" -delete 2>/dev/null || true
    find "$logs_dir" -maxdepth 1 -name "*_latest.log" -delete 2>/dev/null || true

    local sync_success=0
    if [ -d "/var/log/gadnet" ]; then
        for logfile in /var/log/gadnet/*.log; do
            if [ -f "$logfile" ]; then
                local logbase="${logfile##*/}"; logbase="${logbase%.log}"
                local dest="$logs_dir/${logbase}.log"

                if [ -f "$dest" ]; then
                    local size=$(stat -c%s "$dest" 2>/dev/null || stat -f%z "$dest" 2>/dev/null || echo 0)
                    if [ "$size" -gt 1048576 ]; then
                        mv -f "$dest" "${dest}.1" 2>/dev/null || true
                    fi
                fi

                if cp -a "$logfile" "$dest" 2>/dev/null; then
                    sync_success=$((sync_success + 1))
                fi
            fi
        done
    fi

    for unbound_log in /var/log/unbound-control-setup.log \
                       /var/log/unbound-anchor-firstboot.log \
                       /var/log/unbound-checkconf-firstboot.log; do
        if [ -f "$unbound_log" ]; then
            local ub_basename="${unbound_log##*/}"
            if cp -a "$unbound_log" "$logs_dir/$ub_basename" 2>/dev/null; then
                sync_success=$((sync_success + 1))
            fi
        fi
    done

    local _fb_log _fb_base
    for _fb_log in "${FIRST_BOOT_LOG:-}" "${BOOT_SEQUENCE_LOG:-}" "${CONSOLE_LOG:-}"; do
        [ -n "$_fb_log" ] || continue
        case "$_fb_log" in
            /var/log/gadnet/*) continue ;;
        esac
        [ -f "$_fb_log" ] || continue
        _fb_base="${_fb_log##*/}"
        if cp -a "$_fb_log" "$logs_dir/$_fb_base" 2>/dev/null; then
            sync_success=$((sync_success + 1))
        fi
    done

    echo "Last sync: $(date '+%Y-%m-%d %H:%M:%S %Z') | Context: $context | Mode: full | Files: $sync_success | Host: $(hostname 2>/dev/null || echo unknown)" > "$logs_dir/.last-sync" 2>/dev/null || true

    timeout 5 sync -- "$logs_dir"/*.log "$logs_dir/.last-sync" 2>/dev/null || {
        echo "sync_logs_immediate($context): targeted sync timeout after 5s (continuing anyway)" > /dev/kmsg 2>/dev/null || true
    }

    if [ "${_frw_joined:-0}" -eq 1 ]; then
        fat_rw_end 2>/dev/null || true
    fi

    if [ $sync_success -gt 0 ]; then
        SYNC_LOGS_CONSEC_FAIL=0
        return 0
    else
        log "WARN" "No logs found to sync (context: $context)"
        echo "sync_logs_immediate($context): FAILED - no logs to sync" > /dev/kmsg 2>/dev/null || true
        SYNC_LOGS_CONSEC_FAIL=$((SYNC_LOGS_CONSEC_FAIL + 1))
        return 1
    fi
}

BACKGROUND_SYNC_PID=""

start_background_log_sync() {
    local interval="${1:-30}"

    if [ -n "$BACKGROUND_SYNC_PID" ] && kill -0 "$BACKGROUND_SYNC_PID" 2>/dev/null; then
        log "INFO" "Background log sync already running (PID: $BACKGROUND_SYNC_PID)"
        return 0
    fi

    mkdir -p /run/gadnet 2>/dev/null || true
    : > /run/gadnet/sync-fail-count 2>/dev/null || true

    local _logging_self="${BASH_SOURCE[0]:-/opt/gadnet/scripts/deployment/first-boot/lib/core/logging.sh}"

    local _worker_body
    _worker_body=$(cat <<WORKER_EOF
# Re-source the logging library so sync_logs_immediate is defined in
# this child. The library has no side effects on source (only function
# and counter definitions); see logging.sh top-of-file.
FIRST_BOOT_LOG="${FIRST_BOOT_LOG:-/var/log/gadnet/fbs1.log}"
export FIRST_BOOT_LOG
# shellcheck disable=SC1090
. "${_logging_self}" 2>/dev/null || true
while :; do
    sleep ${interval}
    if sync_logs_immediate periodic_sync 2>/dev/null; then
        : > /run/gadnet/sync-fail-count 2>/dev/null || true
    else
        _fails=\$(cat /run/gadnet/sync-fail-count 2>/dev/null || echo 0)
        _fails=\$((_fails + 1))
        echo "\$_fails" > /run/gadnet/sync-fail-count 2>/dev/null || true
        if [ "\$_fails" -ge 2 ]; then
            _now=\$(date +%s)
            _last=\$(cat /run/gadnet/sync-fail-last-loud 2>/dev/null || echo 0)
            if [ \$((_now - _last)) -ge 60 ]; then
                echo "\$_now" > /run/gadnet/sync-fail-last-loud 2>/dev/null || true
                _msg="[gadnet] background log sync FAILING (\${_fails} consecutive) - SD/boot media not writable"
                echo "\$_msg" > /dev/kmsg 2>/dev/null || true
                for _cons in /dev/console /dev/ttyAMA0; do
                    [ -w "\$_cons" ] 2>/dev/null && echo "[\$(date +%H:%M:%S)] \$_msg" > "\$_cons" 2>/dev/null
                done
            fi
        fi
    fi
done
WORKER_EOF
)

    if command -v setsid >/dev/null 2>&1; then
        setsid bash -c "$_worker_body" gadnet-bg-sync </dev/null >/dev/null 2>&1 &
    else
        ( exec bash -c "$_worker_body" gadnet-bg-sync </dev/null >/dev/null 2>&1 ) &
    fi
    BACKGROUND_SYNC_PID=$!

    log "INFO" "Started background log sync (PID: $BACKGROUND_SYNC_PID, interval: ${interval}s, argv0=gadnet-bg-sync)"
    echo "Background log sync started: PID=$BACKGROUND_SYNC_PID interval=${interval}s argv0=gadnet-bg-sync" > /dev/kmsg 2>/dev/null || true
}

stop_background_log_sync() {
    if [ -n "$BACKGROUND_SYNC_PID" ] && kill -0 "$BACKGROUND_SYNC_PID" 2>/dev/null; then
        kill "$BACKGROUND_SYNC_PID" 2>/dev/null || true
        wait "$BACKGROUND_SYNC_PID" 2>/dev/null || true
        log "INFO" "Stopped background log sync (PID: $BACKGROUND_SYNC_PID)" 2>/dev/null || true
        BACKGROUND_SYNC_PID=""
    fi
    return 0
}

sync_after_phase() {
    local stage="$1"
    local phase="$2"
    sync_logs_immediate "stage${stage}_phase${phase}_complete" "fast" || true
}

emergency_log() {
    local level="$1"
    shift
    local message="$*"
    local timestamp="$(date '+%Y-%m-%d %H:%M:%S')"
    local formatted="[EMERGENCY][$timestamp][$level] $message"

    echo "$formatted" > /dev/kmsg 2>/dev/null || true

    for console_dev in /dev/console /dev/tty0 /dev/ttyS0 /dev/ttyAMA0; do
        if [ -w "$console_dev" ] 2>/dev/null; then
            echo "$formatted" > "$console_dev" 2>/dev/null || true
            break
        fi
    done

    echo "$formatted" | wall 2>/dev/null || true

    log "$level" "$message" 2>/dev/null || true
}

fatal_error() {
    local message="${1:-Fatal error occurred}"
    emergency_log "FATAL" "$message"
    sync_logs_immediate "fatal_error" "full" || true
    error "FATAL ERROR: $message"
    exit 1
}

log_with_sync() {
    local level="$1"
    shift
    local message="$*"

    log "$level" "$message"

    if [ "$level" = "ERROR" ]; then
        sync_logs_immediate "error: $message" "full" || true
    fi
}
