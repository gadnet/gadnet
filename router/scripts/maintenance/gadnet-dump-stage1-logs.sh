#!/bin/bash

set -eu

SCRIPT_NAME="gadnet-dump-stage1-logs"
TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
INVOKER_UID="$(id -u 2>/dev/null || echo unknown)"

RSYNC_VFAT_FLAGS="-rt --size-only --no-perms --no-owner --no-group --no-links --omit-dir-times"
CP_VFAT_FLAGS="-r"

PROBE_TIMEOUT_SEC=10

FALLBACK_ROOT="/tmp"
USED_FALLBACK=0

say() {
    printf '[%s] %s\n' "$SCRIPT_NAME" "$1" >&2
    command -v logger >/dev/null 2>&1 && logger -t "$SCRIPT_NAME" "$1" || true
}

bail() {
    say "FATAL: $1"
    exit 1
}

snapshot() {
    local label="$1"
    shift
    {
        printf '\n=== %s ===\n' "$label"
        if command -v timeout >/dev/null 2>&1; then
            timeout "$PROBE_TIMEOUT_SEC" "$@" 2>&1 || printf '(probe failed or timed out: %s)\n' "$*"
        else
            "$@" 2>&1 || printf '(probe failed: %s)\n' "$*"
        fi
    } >> "$DEST/system-snapshot.txt"
}

dump_pidfile() {
    local label="$1"
    local path="$2"
    {
        printf '\n=== %s (%s) ===\n' "$label" "$path"
        if [ -f "$path" ]; then
            printf 'content: %s\n' "$(cat "$path" 2>/dev/null || echo '(unreadable)')"
            local pid
            pid="$(cat "$path" 2>/dev/null || true)"
            if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                printf 'live: YES\n'
                printf 'cmdline: %s\n' "$(tr '\0' ' ' </proc/"$pid"/cmdline 2>/dev/null || echo unknown)"
                printf 'status: %s\n' "$(grep -E '^(Pid|PPid|State|Tgid):' /proc/"$pid"/status 2>/dev/null | tr '\n' ' ' || echo unknown)"
            else
                printf 'live: NO (stale pidfile)\n'
            fi
        else
            printf 'absent\n'
        fi
    } >> "$DEST/lock-state.txt"
}

dump_lock_holders() {
    local label="$1"
    local lockfile="$2"
    {
        printf '\n=== %s (%s) ===\n' "$label" "$lockfile"
        if [ ! -e "$lockfile" ]; then
            printf 'absent\n'
            return 0
        fi
        if ! command -v fuser >/dev/null 2>&1; then
            printf '(fuser not available — install busybox or psmisc)\n'
            return 0
        fi
        local holders
        holders="$(fuser "$lockfile" 2>/dev/null || true)"
        holders="$(echo "$holders" | tr -s ' ')"
        printf 'holders: %s\n' "${holders:-none}"
        local hp
        for hp in $holders; do
            [ -d "/proc/$hp" ] || continue
            printf '  pid=%s cmdline=%s\n' "$hp" "$(tr '\0' ' ' </proc/"$hp"/cmdline 2>/dev/null || echo unknown)"
            printf '  pid=%s status=%s\n' "$hp" "$(grep -E '^(Pid|PPid|State):' /proc/"$hp"/status 2>/dev/null | tr '\n' ' ' || echo unknown)"
            printf '  pid=%s pgid=%s\n' "$hp" "$(cut -d' ' -f5 /proc/"$hp"/stat 2>/dev/null || echo unknown)"
        done
    } >> "$DEST/lock-state.txt"
}

BOOT_MEDIA="${BOOT_MEDIA:-}"
if [ -z "$BOOT_MEDIA" ]; then
    for candidate in /media/mmcblk0p1 /media/sda1 /media/sdb1 /media/usb /media/*; do
        case "$candidate" in *\*) continue ;; esac
        if [ -d "$candidate" ] && mountpoint -q "$candidate" 2>/dev/null; then
            BOOT_MEDIA="$candidate"
            break
        fi
    done
fi

if [ -z "$BOOT_MEDIA" ]; then
    say "no boot media mounted under /media — attempting /dev/mmcblk0p1 -> /media/mmcblk0p1"
    mkdir -p /media/mmcblk0p1 2>/dev/null || true
    _mount_err=""
    if _mount_err="$(mount -t vfat -o rw,noatime /dev/mmcblk0p1 /media/mmcblk0p1 2>&1)"; then
        BOOT_MEDIA="/media/mmcblk0p1"
        say "mounted /dev/mmcblk0p1 -> /media/mmcblk0p1 (rw)"
    else
        say "WARN: mount /dev/mmcblk0p1 failed: ${_mount_err:-(no error captured)}"
        say "  manual mount: mount -t vfat -o rw,noatime /dev/mmcblk0p1 /mnt && BOOT_MEDIA=/mnt bash $0"
    fi
fi

if [ -n "$BOOT_MEDIA" ]; then
    _mount_opts="$(awk -v m="$BOOT_MEDIA" '$2==m {print $4; exit}' /proc/mounts 2>/dev/null || echo "")"
    case ",$_mount_opts," in
        *,ro,*)
            say "$BOOT_MEDIA is mounted read-only — attempting remount rw"
            _remount_err=""
            if _remount_err="$(mount -o remount,rw "$BOOT_MEDIA" 2>&1)"; then
                say "  remounted $BOOT_MEDIA rw"
            else
                say "  WARN: remount rw failed: ${_remount_err:-(no error captured)}"
                say "  manually: doas mount -o remount,rw $BOOT_MEDIA && bash $0"
            fi
            ;;
    esac
fi

DEST=""
_mkdir_err=""

if [ -n "$BOOT_MEDIA" ]; then
    _sd_candidate="$BOOT_MEDIA/.gadnet-logs/manual-dump-$TIMESTAMP"
    if _mkdir_err="$(mkdir -p "$_sd_candidate" 2>&1)"; then
        DEST="$_sd_candidate"
    else
        say "WARN: mkdir -p '$_sd_candidate' failed: ${_mkdir_err:-(no error captured)}"
        if [ "$INVOKER_UID" != "0" ] && [ "$INVOKER_UID" != "unknown" ]; then
            say "  EACCES hint: re-run as 'doas bash $0' or 'su -c \"bash $0\"' (you are uid=$INVOKER_UID)"
        fi
    fi
fi

if [ -z "$DEST" ]; then
    _tmp_candidate="$FALLBACK_ROOT/gadnet-dump-$TIMESTAMP"
    if mkdir -p "$_tmp_candidate" 2>/dev/null; then
        DEST="$_tmp_candidate"
        USED_FALLBACK=1
        say "FALLBACK: SD-card dump path unavailable — writing to $DEST"
        say "          /tmp is RAM tmpfs. COPY OFF (scp / serial console) BEFORE NEXT REBOOT"
        say "          or this dump is lost."
    else
        bail "cannot create dump dir on SD (${_mkdir_err:-no SD path tried}) or in $FALLBACK_ROOT — escalate to root and retry"
    fi
fi

say "writing dump to: $DEST"

{
    printf 'created_by=%s\n' "$SCRIPT_NAME"
    printf 'timestamp=%s\n' "$TIMESTAMP"
    printf 'invoker_uid=%s\n' "$INVOKER_UID"
    printf 'invoker_pid=%s\n' "$$"
    printf 'hostname=%s\n' "$(hostname 2>/dev/null || echo unknown)"
    printf 'kernel=%s\n' "$(uname -srm 2>/dev/null || echo unknown)"
    printf 'used_fallback=%s\n' "$USED_FALLBACK"
    printf 'dest=%s\n' "$DEST"
} > "$DEST/MANUAL_DUMP_MARKER.txt" 2>/dev/null || true

copy_tree() {
    local src="$1"
    local sub="${2:-}"
    local tgt="$DEST${sub:+/$sub}"
    [ -e "$src" ] || return 0
    mkdir -p "$tgt" 2>/dev/null || return 0
    if command -v rsync >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        rsync $RSYNC_VFAT_FLAGS "$src/" "$tgt/" 2>/dev/null \
            || cp $CP_VFAT_FLAGS "$src"/* "$tgt/" 2>/dev/null \
            || true
    else
        # shellcheck disable=SC2086
        cp $CP_VFAT_FLAGS "$src"/* "$tgt/" 2>/dev/null || true
    fi
}

copy_file() {
    local src="$1"
    local sub="${2:-}"
    local tgt="$DEST${sub:+/$sub}"
    [ -f "$src" ] || return 0
    mkdir -p "$tgt" 2>/dev/null || return 0
    cp "$src" "$tgt/" 2>/dev/null || true
}

copy_tree /var/log/gadnet
copy_file /var/log/messages
copy_tree /tmp/.gadnet-logs tmp-breadcrumbs

for _fallback in /tmp/gadnet-fbs1.log /tmp/gadnet-fbs2.log \
                 /tmp/gadnet-boot-sequence.log; do
    [ -f "$_fallback" ] && copy_file "$_fallback" tmp-breadcrumbs
done

for marker in /tmp/.stage1-last-phase /tmp/.stage1-phase-*; do
    [ -f "$marker" ] && copy_file "$marker" tmp-breadcrumbs
done

: > "$DEST/system-snapshot.txt"
{
    printf 'GADNET manual log dump — captured %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null || echo unknown)"
    printf 'hostname=%s\n' "$(hostname 2>/dev/null || echo unknown)"
    printf 'uptime=%s\n' "$(cat /proc/uptime 2>/dev/null || echo unknown)"
    printf 'loadavg=%s\n' "$(cat /proc/loadavg 2>/dev/null || echo unknown)"
} >> "$DEST/system-snapshot.txt"

snapshot dmesg dmesg
snapshot 'ps -ef' ps -ef
snapshot mount mount
snapshot 'df -h' df -h
snapshot 'rc-status -a' rc-status -a
snapshot 'rc-update show boot' rc-update show boot
snapshot 'rc-update show default' rc-update show default
snapshot 'ls /run/gadnet' ls -la /run/gadnet
snapshot 'cat /proc/mounts' cat /proc/mounts

: > "$DEST/lock-state.txt"
dump_pidfile 'stage1 pidfile' /run/first-boot.pid
dump_pidfile 'stage2 pidfile' /run/first-boot-stage2.pid
dump_lock_holders 'stage1 flock' /var/run/gadnet-stage1.lock
dump_lock_holders 'stage2 flock' /var/run/gadnet-stage2.lock

{
    printf '\n=== STAGE 1 DUPLICATE-INVOCATION DUMPS (Round 4) ===\n'
    _dup_found=0
    for _dup in /var/log/gadnet/stage1-duplicate-invocation-*.log; do
        case "$_dup" in *\**) continue ;; esac
        [ -f "$_dup" ] || continue
        _dup_found=$((_dup_found + 1))
        printf '  %s (size=%s mtime=%s)\n' \
            "$_dup" \
            "$(stat -c%s "$_dup" 2>/dev/null || echo unknown)" \
            "$(stat -c%y "$_dup" 2>/dev/null || echo unknown)"
    done
    if [ "$_dup_found" = "0" ]; then
        printf '  (none — Stage 1 flock guard has not fired since last log rotation)\n'
    else
        printf '  copied to: %s/gadnet/stage1-duplicate-invocation-*.log\n' "$DEST"
    fi
} >> "$DEST/lock-state.txt"

sync 2>/dev/null || true

say "dump complete: $DEST"
if [ "$USED_FALLBACK" -eq 1 ]; then
    say "FALLBACK PATH: $DEST is RAM tmpfs — copy off NOW (e.g. scp, serial paste)"
    say "  example: tar -C $FALLBACK_ROOT -czf - gadnet-dump-$TIMESTAMP > /tmp/dump.tar.gz"
    say "  (or just cat \$DEST/lock-state.txt directly to the serial console)"
else
    say "to retrieve: power off RPi, pull SD, open $DEST on another machine"
fi
say "key file: $DEST/gadnet/fbs1.log (look for 'stage1 entry' forensics lines)"

_dup_visible=0
for _dup in "$DEST"/gadnet/stage1-duplicate-invocation-*.log; do
    case "$_dup" in *\**) continue ;; esac
    [ -f "$_dup" ] || continue
    _dup_visible=$((_dup_visible + 1))
    say "duplicate-invocation forensic dump: $_dup"
done
if [ "$_dup_visible" = "0" ]; then
    say "no Round-4 duplicate-invocation dumps in this snapshot"
fi

exit 0
