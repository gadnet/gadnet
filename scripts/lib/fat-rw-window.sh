#!/bin/sh

: "${FAT_BOOT_MOUNT:=/media/mmcblk0p1}"
: "${FAT_RW_LOCKDIR:=/run/gadnet/fat-rw.lock}"
: "${FAT_RW_WINDOW_MAX_SEC:=120}"
: "${FAT_RW_QUIESCE_MAX_SEC:=3}"

_FRW_MUTEX="${FAT_RW_LOCKDIR}/mutex"
_FRW_COUNT="${FAT_RW_LOCKDIR}/count"
_FRW_OWNERS="${FAT_RW_LOCKDIR}/owners"
_FRW_OPENED="${FAT_RW_LOCKDIR}/opened_at"
_FRW_QUIESCED="/run/gadnet/fat-rw-quiesced"

: "${GADNET_STATE_DIR:=/var/lib/gadnet}"
_FRW_DEGRADED_MARK="/run/gadnet/fat-rw-degraded"
_FRW_FAIL_COUNT="${GADNET_STATE_DIR}/fat-rw-failures"
_FRW_LAST_ERR=""

_frw_warn() {
    if command -v log_warn >/dev/null 2>&1; then
        log_warn "$*"
    else
        echo "[fat-rw-window] WARN: $*" >&2
        logger -t fat-rw-window -p daemon.warning -- "$*" 2>/dev/null || true
    fi
}

_frw_info() {
    if command -v log_info >/dev/null 2>&1; then
        log_info "$*"
    else
        logger -t fat-rw-window -p daemon.info -- "$*" 2>/dev/null || true
    fi
}

_frw_now() {
    cut -d' ' -f1 /proc/uptime 2>/dev/null | cut -d. -f1 || echo 0
}

_frw_ensure_dirs() {
    mkdir -p "$FAT_RW_LOCKDIR" 2>/dev/null || true
}

_frw_lock() {
    _frw_ensure_dirs
    _frw_i=0
    while ! mkdir "$_FRW_MUTEX" 2>/dev/null; do
        _frw_i=$((_frw_i + 1))
        if [ "$_frw_i" -gt 200 ]; then
            _frw_h=$(cat "${_FRW_MUTEX}/pid" 2>/dev/null || echo "")
            if [ -n "$_frw_h" ] && ! kill -0 "$_frw_h" 2>/dev/null; then
                _frw_warn "breaking stale fat-rw mutex (dead holder $_frw_h)"
                rm -rf "$_FRW_MUTEX" 2>/dev/null || true
                continue
            fi
            _frw_warn "fat-rw mutex acquire timed out"
            return 1
        fi
        sleep 0.1 2>/dev/null || sleep 1
    done
    echo "$$" > "${_FRW_MUTEX}/pid" 2>/dev/null || true
    return 0
}

_frw_unlock() {
    rm -rf "$_FRW_MUTEX" 2>/dev/null || true
}

_frw_is_mounted_rw() {
    awk -v mp="$FAT_BOOT_MOUNT" '$2==mp{print $4}' /proc/mounts 2>/dev/null \
        | head -1 | grep -q '^rw'
}

_frw_classify_err() {
    case "$1" in
        *[Rr]ead-only*|*EROFS*|*"read only"*)     echo "read-only-media" ;;
        *dirty*|*"not clean"*|*"unclean"*)        echo "dirty-fat" ;;
        *[Bb]usy*|*EBUSY*)                        echo "busy" ;;
        *"bad option"*|*"not mounted"*|*EINVAL*)  echo "bad-option" ;;
        "")                                        echo "silent-ro" ;;
        *)                                         echo "unknown" ;;
    esac
}

_frw_record_rw_failure() {
    mkdir -p /run/gadnet "$GADNET_STATE_DIR" 2>/dev/null || true
    printf '%s class=%s uptime=%ss err=%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo '?')" \
        "$1" "$(_frw_now)" "${_FRW_LAST_ERR:-none}" \
        > "$_FRW_DEGRADED_MARK" 2>/dev/null || true
    _frw_fc=$(cat "$_FRW_FAIL_COUNT" 2>/dev/null || echo 0)
    case "$_frw_fc" in ''|*[!0-9]*) _frw_fc=0 ;; esac
    echo "$((_frw_fc + 1))" > "$_FRW_FAIL_COUNT" 2>/dev/null || true
}

_frw_record_rw_success() {
    rm -f "$_FRW_DEGRADED_MARK" 2>/dev/null || true
}

_frw_remount_rw() {
    _FRW_LAST_ERR=$(mount -o remount,rw,noatime "$FAT_BOOT_MOUNT" 2>&1)
    if [ -z "$_FRW_LAST_ERR" ] && _frw_is_mounted_rw; then
        _frw_record_rw_success
        return 0
    fi
    mount -o remount,ro,noatime "$FAT_BOOT_MOUNT" 2>/dev/null || true
    _FRW_LAST_ERR=$(mount -o remount,rw,noatime "$FAT_BOOT_MOUNT" 2>&1)
    if [ -z "$_FRW_LAST_ERR" ] && _frw_is_mounted_rw; then
        _frw_record_rw_success
        return 0
    fi
    _frw_cls=$(_frw_classify_err "$_FRW_LAST_ERR")
    _frw_warn "remount rw failed for $FAT_BOOT_MOUNT: ${_FRW_LAST_ERR:-still read-only} (class=$_frw_cls) — read-only-media/silent-ro means a failing or write-protected SD card; dirty-fat is repaired by boot-time fsck.vfat"
    _frw_record_rw_failure "$_frw_cls"
    return 1
}

_frw_remount_ro() {
    _frw_ro_try=0
    while [ "$_frw_ro_try" -lt 4 ]; do
        sync 2>/dev/null || true
        mount -o remount,ro,noatime "$FAT_BOOT_MOUNT" 2>/dev/null
        if ! _frw_is_mounted_rw; then
            return 0
        fi
        _frw_ro_try=$((_frw_ro_try + 1))
        sleep 0.3 2>/dev/null || true
    done
    return 1
}

fat_rw_begin() {
    if [ -e "$_FRW_QUIESCED" ]; then
        _frw_warn "begin: FAT quiesced for power-off — refusing new rw window"
        return 1
    fi
    if ! mountpoint -q "$FAT_BOOT_MOUNT" 2>/dev/null; then
        _frw_warn "begin: $FAT_BOOT_MOUNT not mounted — cannot open rw window"
        return 1
    fi
    _frw_lock || return 1
    _frw_cnt=$(cat "$_FRW_COUNT" 2>/dev/null || echo 0)
    case "$_frw_cnt" in ''|*[!0-9]*) _frw_cnt=0 ;; esac
    if [ "$_frw_cnt" -eq 0 ]; then
        if ! _frw_remount_rw; then
            _frw_unlock
            return 1
        fi
        _frw_now > "$_FRW_OPENED" 2>/dev/null || true
    fi
    echo "$((_frw_cnt + 1))" > "$_FRW_COUNT" 2>/dev/null || true
    echo "$$" >> "$_FRW_OWNERS" 2>/dev/null || true
    _frw_unlock
    return 0
}

fat_rw_end() {
    _frw_lock || return 1
    _frw_cnt=$(cat "$_FRW_COUNT" 2>/dev/null || echo 0)
    case "$_frw_cnt" in ''|*[!0-9]*) _frw_cnt=0 ;; esac
    if [ -f "$_FRW_OWNERS" ]; then
        awk -v p="$$" 'BEGIN{done=0} {if(!done && $0==p){done=1; next} print}' \
            "$_FRW_OWNERS" > "${_FRW_OWNERS}.tmp" 2>/dev/null \
            && mv -f "${_FRW_OWNERS}.tmp" "$_FRW_OWNERS" 2>/dev/null \
            || rm -f "${_FRW_OWNERS}.tmp" 2>/dev/null || true
    fi
    if [ "$_frw_cnt" -le 1 ]; then
        echo 0 > "$_FRW_COUNT" 2>/dev/null || true
        if pgrep -x lbu >/dev/null 2>&1; then
            _frw_info "end: lbu running — leaving media rw (lbu restores ro)"
        elif _frw_remount_ro; then
            rm -f "$_FRW_OPENED" 2>/dev/null || true
        else
            _frw_warn "end: remount ro failed (busy?) — leaving rw, watchdog will retry"
        fi
    else
        echo "$((_frw_cnt - 1))" > "$_FRW_COUNT" 2>/dev/null || true
    fi
    _frw_unlock
    return 0
}

with_fat_rw() {
    fat_rw_begin || return 1
    "$@"
    _frw_rc=$?
    fat_rw_end
    return "$_frw_rc"
}

fat_rw_writable_probe() {
    fat_rw_begin || return 1
    fat_rw_end
    return 0
}

fat_rw_degraded() {
    [ -f "$_FRW_DEGRADED_MARK" ]
}

fat_rw_force_ro_if_leaked() {
    _FRW_WATCHDOG_OUTCOME=idle
    [ -d "$FAT_RW_LOCKDIR" ] || return 0
    if ! _frw_lock; then
        _FRW_WATCHDOG_OUTCOME=lock_busy
        return 1
    fi
    _frw_op=$(cat "$_FRW_OPENED" 2>/dev/null || echo "")
    if [ -z "$_frw_op" ]; then
        _frw_unlock
        return 0
    fi
    [ "${#_frw_op}" -le 12 ] || _frw_op=invalid
    case "$_frw_op" in
        0?*|*[!0-9]*)
            _FRW_WATCHDOG_OUTCOME=unavailable
            _frw_unlock
            return 1
            ;;
    esac
    _frw_age=$(( $(_frw_now) - _frw_op ))
    if [ "$_frw_age" -lt "$FAT_RW_WINDOW_MAX_SEC" ]; then
        _FRW_WATCHDOG_OUTCOME=window_recent
        _frw_unlock
        return 0
    fi
    _frw_alive=0
    if [ -f "$_FRW_OWNERS" ]; then
        while IFS= read -r _frw_pid; do
            [ -n "$_frw_pid" ] || continue
            if kill -0 "$_frw_pid" 2>/dev/null; then
                _frw_alive=1
                break
            fi
        done < "$_FRW_OWNERS"
    fi
    if [ "$_frw_alive" -eq 1 ]; then
        _FRW_WATCHDOG_OUTCOME=writer_active
        _frw_unlock
        return 0
    fi
    _frw_warn "leaked rw window (age=${_frw_age}s, no live owner) — forcing $FAT_BOOT_MOUNT ro"
    if _frw_remount_ro; then
        _FRW_WATCHDOG_OUTCOME=closed
        : > "$_FRW_OWNERS" 2>/dev/null || true
        echo 0 > "$_FRW_COUNT" 2>/dev/null || true
        rm -f "$_FRW_OPENED" 2>/dev/null || true
    else
        _FRW_WATCHDOG_OUTCOME=retry
        _frw_warn "force-ro: remount failed (still busy) — keeping window state for next watchdog pass"
    fi
    _frw_unlock
    return 0
}

fat_rw_quiesce() {
    mkdir -p /run/gadnet 2>/dev/null || true
    : > "$_FRW_QUIESCED" 2>/dev/null || true

    _frw_qmax="${FAT_RW_QUIESCE_MAX_SEC:-3}"
    case "$_frw_qmax" in ''|*[!0-9]*) _frw_qmax=3 ;; esac
    _frw_qi=0
    while [ "$_frw_qi" -lt "$_frw_qmax" ]; do
        _frw_qc=$(cat "$_FRW_COUNT" 2>/dev/null || echo 0)
        case "$_frw_qc" in ''|*[!0-9]*) _frw_qc=0 ;; esac
        if [ "$_frw_qc" -eq 0 ]; then
            break
        fi
        sleep 1 2>/dev/null || true
        _frw_qi=$((_frw_qi + 1))
    done

    sync 2>/dev/null || true
    _frw_qc=$(cat "$_FRW_COUNT" 2>/dev/null || echo 0)
    case "$_frw_qc" in ''|*[!0-9]*) _frw_qc=0 ;; esac
    if [ "$_frw_qc" -eq 0 ]; then
        mount -o remount,ro,noatime "$FAT_BOOT_MOUNT" 2>/dev/null || true
        echo 0 > "$_FRW_COUNT" 2>/dev/null || true
        rm -f "$_FRW_OPENED" 2>/dev/null || true
    else
        _frw_warn "quiesce: FAT window still held after ${_frw_qmax}s — synced; leaving writer to restore ro"
    fi
    return 0
}
