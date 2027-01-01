#!/bin/bash

set -e

info() {
    local msg="[LBU Wrapper] INFO: $*"
    echo "$msg" >&2
    logger -t lbu-wrapper "$msg" 2>/dev/null || true
}

warn() {
    local msg="[LBU Wrapper] WARN: $*"
    echo "$msg" >&2
    logger -t lbu-wrapper "$msg" 2>/dev/null || true
}

error() {
    local msg="[LBU Wrapper] ERROR: $*"
    echo "$msg" >&2
    logger -t lbu-wrapper "$msg" 2>/dev/null || true
}

debug() {
    if [ "${DEBUG:-0}" = "1" ] || [ "${DEBUG_LBU:-0}" = "1" ]; then
        local msg="[LBU Wrapper] DEBUG: $*"
        echo "$msg" >&2
        logger -t lbu-wrapper "$msg" 2>/dev/null || true
    fi
}

trap 'error "LBU wrapper failed at line $LINENO (exit code: $?)"' ERR

if [ -x /sbin/lbu ]; then
    LBU_BIN="/sbin/lbu"
elif [ -x /usr/sbin/lbu ]; then
    LBU_BIN="/usr/sbin/lbu"
elif [ -x /usr/bin/lbu ]; then
    LBU_BIN="/usr/bin/lbu"
else
    LBU_BIN="$(find /sbin /usr/sbin /usr/bin -name 'lbu' -type f 2>/dev/null | grep -v 'lbu-commit-wrapper' | head -1)"
    if [ -z "$LBU_BIN" ]; then
        error "Cannot find real lbu binary!"
        exit 1
    fi
fi

debug "LBU Wrapper started"
debug "Arguments: $*"
debug "LBU binary: $LBU_BIN"
debug "Hostname: $(hostname 2>/dev/null || echo 'unknown')"
debug "Working directory: $(pwd)"
debug "User: $(whoami 2>/dev/null || echo 'unknown')"

if [ "${DEBUG_LBU:-0}" = "1" ]; then
    debug "LBU_MEDIA=${LBU_MEDIA:-not set}"
    debug "DEFAULT_CIPHER=${DEFAULT_CIPHER:-not set}"
    debug "Available media:"
    if [ -d /media ]; then
        for _m in /media/*; do
            [ -e "$_m" ] || continue
            debug "  $_m"
        done
    else
        debug "  (cannot list /media)"
    fi
fi

if [ $# -eq 0 ]; then
    warn "LBU wrapper called without arguments"
    info "Passing to real lbu for usage information..."
    exec "$LBU_BIN"
fi

# Completed routers use the same staged, atomic commit as the application.
if [ "$#" -eq 2 ] && { [ "$1" = commit ] || [ "$1" = ci ]; } && [ "$2" = -d ] \
        && [ -f /etc/gadnet/.first-boot-completed ]; then
    if [ ! -x /opt/gadnet/scripts/security/gadnet-priv.sh ]; then
        error "Staged overlay commit helper missing; refusing destructive fallback"
        exit 1
    fi
    info "Using staged atomic overlay commit"
    exec /opt/gadnet/scripts/security/gadnet-priv.sh lbu_commit
fi

# One commit at a time, shared with gadnet-priv.sh lbu_commit (the API path):
case "${1:-}" in
    commit|ci)
        if [ "$(id -u)" = "0" ] && command -v flock >/dev/null 2>&1 \
                && [ ! -L /run/gadnet-priv ]; then
            [ -d /run/gadnet-priv ] || ( umask 077; mkdir -p /run/gadnet-priv ) 2>/dev/null
            if exec 7>>/run/gadnet-priv/lbu-commit.lock 2>/dev/null; then
                if flock -w 180 7; then
                    LBU_COMMIT_STARTED=$(sed 's/ .*//; s/\.//' /proc/uptime 2>/dev/null)
                else
                    error "lbu commit lock still held after 180 s - refusing concurrent commit"
                    exit 1
                fi
            fi
        fi
        ;;
esac

case "${1:-}" in
    commit|ci)
        if id -u gadnet >/dev/null 2>&1; then
            . /opt/gadnet/scripts/lib/lbu-store-lock.sh
            lbu_store_lock_acquire || { error "Cannot lock encrypted store for LBU"; exit 1; }
        fi
        ;;
esac

: "${LBU_APKOVL_SIG_SUFFIX:=.slhdsa.sig}"
: "${LBU_APKOVL_PUBKEY_BOOT_PATH:=/media/mmcblk0p1/gadnet/apkovl-pubkey.slhdsa.pem}"
: "${BACKUP_SLHDSA_PRIV_KEY_PATH:=/data/encrypted/backup-slhdsa-priv.pem}"
: "${BACKUP_SLHDSA_PUB_KEY_PATH:=/data/encrypted/backup-slhdsa-pub.pem}"

: "${LBU_APKOVL_PREV_SUFFIX:=.prev}"
: "${LBU_APKOVL_INTEGRITY_SUFFIX:=.integrity}"
if [ -r /opt/gadnet/scripts/lib/fat-atomic.sh ]; then
    # shellcheck source=/dev/null
    . /opt/gadnet/scripts/lib/fat-atomic.sh
else
    fat_sync() { sync 2>/dev/null || true; }
    fat_verify_targz() {
        [ -f "$1" ] || return 1
        gzip -t "$1" 2>/dev/null && tar -tzf "$1" >/dev/null 2>&1
    }
    fat_atomic_install() {
        _tmp="${2}.tmp.$$"
        cp "$1" "$_tmp" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null; return 1; }
        sync 2>/dev/null || true
        _s=$(stat -c%s "$1" 2>/dev/null || echo 0)
        _d=$(stat -c%s "$_tmp" 2>/dev/null || echo 0)
        [ "$_s" != "0" ] && [ "$_s" = "$_d" ] || { rm -f "$_tmp" 2>/dev/null; return 1; }
        mv -f "$_tmp" "$2" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null; return 1; }
        sync 2>/dev/null || true
    }
    fat_atomic_write() {
        _tmp="${1}.tmp.$$"
        cat > "$_tmp" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null; return 1; }
        sync 2>/dev/null || true
        mv -f "$_tmp" "$1" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null; return 1; }
        sync 2>/dev/null || true
    }
fi

: "${FAT_BOOT_MOUNT:=/media/mmcblk0p1}"
if [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ]; then
    # shellcheck source=/dev/null
    . /opt/gadnet/scripts/lib/fat-rw-window.sh
else
    fat_rw_begin() { mount -o remount,rw,noatime "$FAT_BOOT_MOUNT" 2>/dev/null; }
    fat_rw_end()   { sync 2>/dev/null || true; mount -o remount,ro,noatime "$FAT_BOOT_MOUNT" 2>/dev/null || true; }
fi

verify_and_protect_live_overlay() {
    _vpl_overlay="$1"
    _vpl_prev="${_vpl_overlay}${LBU_APKOVL_PREV_SUFFIX}"
    _vpl_integ="${_vpl_overlay}${LBU_APKOVL_INTEGRITY_SUFFIX}"

    if fat_verify_targz "$_vpl_overlay"; then
        if [ -f "$_vpl_integ" ]; then
            rm -f "$_vpl_integ" 2>/dev/null \
                && debug "Removed obsolete apkovl integrity sidecar: $_vpl_integ"
        fi
        _vpl_md5dir="$(dirname "$_vpl_overlay")/.lbu-backup"
        if command -v md5sum >/dev/null 2>&1 && [ -d "$_vpl_md5dir" ]; then
            _vpl_md5=$(md5sum "$_vpl_overlay" 2>/dev/null | awk '{print $1}')
            if [ -n "$_vpl_md5" ]; then
                printf '%s  %s\n' "$_vpl_md5" "$_vpl_overlay" \
                    | fat_atomic_write "${_vpl_md5dir}/overlay.md5" \
                    || warn "Failed to refresh overlay.md5: ${_vpl_md5dir}/overlay.md5"
            fi
        fi
        if fat_atomic_install "$_vpl_overlay" "$_vpl_prev"; then
            debug "Refreshed last-known-good overlay: $_vpl_prev"
        else
            warn "Failed to refresh last-known-good overlay: $_vpl_prev"
        fi
        return 0
    fi

    error "Live apkovl FAILED integrity check after commit: $_vpl_overlay"
    for _vpl_src in "$_vpl_prev" "$(dirname "$_vpl_overlay")/.lbu-backup/backup.apkovl.tar.gz"; do
        if [ ! -f "$_vpl_src" ] || ! fat_verify_targz "$_vpl_src"; then
            continue
        fi
        if fat_atomic_install "$_vpl_src" "$_vpl_overlay"; then
            error "Restored last-known-good overlay over torn live apkovl ($_vpl_src -> $_vpl_overlay)"
        else
            error "FAILED to restore last-known-good overlay — overlay-check will self-heal at boot"
        fi
        return 1
    done
    error "No valid last-known-good overlay to restore — overlay-check backup auto-promote is the remaining safety net"
    return 1
}

sign_overlay_slhdsa() {
    local overlay="$1"
    local sig="${overlay}${LBU_APKOVL_SIG_SUFFIX}"

    if [ ! -f "$overlay" ]; then
        warn "sign_overlay_slhdsa: overlay missing: $overlay"
        return 1
    fi
    if [ ! -f "$BACKUP_SLHDSA_PRIV_KEY_PATH" ]; then
        warn "sign_overlay_slhdsa: signing key missing ($BACKUP_SLHDSA_PRIV_KEY_PATH) — overlay will boot in unsigned mode"
        return 1
    fi
    if ! command -v openssl >/dev/null 2>&1; then
        warn "sign_overlay_slhdsa: openssl binary missing — skipping signature"
        return 1
    fi

    debug "Signing overlay with SLH-DSA-128s: $overlay -> $sig"
    if openssl pkeyutl -sign \
            -inkey "$BACKUP_SLHDSA_PRIV_KEY_PATH" \
            -rawin -in "$overlay" \
            -out "$sig" 2>/dev/null; then
        chmod 0444 "$sig" 2>/dev/null || true
        sync
        info "[OK] SLH-DSA signature written: $sig"
        return 0
    else
        warn "openssl pkeyutl -sign failed for $overlay"
        rm -f "$sig" 2>/dev/null
        return 1
    fi
}

refresh_apkovl_pubkey_mirror() {
    if [ ! -f "$BACKUP_SLHDSA_PUB_KEY_PATH" ]; then
        return 0
    fi
    local dir
    dir="$(dirname "$LBU_APKOVL_PUBKEY_BOOT_PATH")"
    if ! mkdir -p "$dir" 2>/dev/null; then
        return 0
    fi
    if [ ! -f "$LBU_APKOVL_PUBKEY_BOOT_PATH" ] || \
       ! cmp -s "$BACKUP_SLHDSA_PUB_KEY_PATH" "$LBU_APKOVL_PUBKEY_BOOT_PATH"; then
        if cp "$BACKUP_SLHDSA_PUB_KEY_PATH" "$LBU_APKOVL_PUBKEY_BOOT_PATH" 2>/dev/null; then
            chmod 0444 "$LBU_APKOVL_PUBKEY_BOOT_PATH" 2>/dev/null || true
            sync
            info "[OK] apkovl verifier pubkey refreshed on boot partition"
        else
            warn "Failed to refresh apkovl verifier pubkey on boot partition"
        fi
    fi
}

_canon_path() {
    readlink -f "$1" 2>/dev/null || printf '%s' "$1"
}

is_fat_boot_media() {
    [ "$(_canon_path "$1")" = "$(_canon_path "$FAT_BOOT_MOUNT")" ]
}

verify_media_accessible() {
    local media="$1"

    if [ ! -d "$media" ]; then
        return 1
    fi

    if is_fat_boot_media "$media"; then
        if ! command -v mountpoint >/dev/null 2>&1; then
            return 0
        fi
        if mountpoint -q "$media" 2>/dev/null; then
            return 0
        fi
        warn "  $media is the boot medium but is not currently mounted"
        return 1
    fi

    if command -v mountpoint >/dev/null 2>&1; then
        if ! mountpoint -q "$media" 2>/dev/null; then
            debug "  $media is not a mountpoint - refusing it as backup media"
            return 1
        fi
    elif [ ! -w "$media" ]; then
        return 1
    fi

    local test_file="$media/.lbu-write-test.$$"
    if echo "test" > "$test_file" 2>/dev/null; then
        rm -f "$test_file" 2>/dev/null
        return 0
    else
        return 1
    fi
}

copy_with_retry() {
    local src="$1"
    local dst="$2"
    local max_attempts=3
    local attempt=1

    while [ $attempt -le $max_attempts ]; do
        debug "[LBU Wrapper] Copy attempt $attempt/$max_attempts: $src -> $dst"

        if cp "$src" "$dst" 2>/dev/null; then
            local src_size=$(stat -c%s "$src" 2>/dev/null || echo "0")
            local dst_size=$(stat -c%s "$dst" 2>/dev/null || echo "0")

            if [ "$src_size" -eq "$dst_size" ] && [ "$src_size" -gt 0 ]; then
                debug "[LBU Wrapper] [OK]Copy verified: $dst_size bytes"
                return 0
            else
                warn "[LBU Wrapper] ⚠ Copy size mismatch (src=$src_size, dst=$dst_size)"
            fi
        fi

        attempt=$((attempt + 1))
        if [ $attempt -le $max_attempts ]; then
            sleep 0.5
            sync
        fi
    done

    error "[LBU Wrapper] ✗ Copy failed after $max_attempts attempts"
    return 1
}

cleanup_old_backups() {
    local backup_dir="$1"
    local max_age_days=7
    local min_keep=3

    if [ ! -d "$backup_dir" ]; then
        debug "[LBU Wrapper] Backup directory not found: $backup_dir"
        return 0
    fi

    debug "[LBU Wrapper] Cleanup: Checking backups in $backup_dir (max age: ${max_age_days} days, min keep: ${min_keep})"

    local old_backups=$(find "$backup_dir" -name "backup.apkovl.tar.gz.[0-9]*" -type f -mtime +${max_age_days} 2>/dev/null | sort)
    local old_count
    old_count=$(echo "$old_backups" | grep -c "backup.apkovl.tar.gz" 2>/dev/null) || old_count=0

    if [ "$old_count" -eq 0 ]; then
        debug "[LBU Wrapper] Cleanup: No old backups found (age >${max_age_days} days)"
        return 0
    fi

    local total_backups=$(find "$backup_dir" -name "backup.apkovl.tar.gz.[0-9]*" -type f 2>/dev/null | wc -l)
    debug "[LBU Wrapper] Cleanup: Found $old_count old backups, $total_backups total"

    local can_delete=$((total_backups - min_keep))
    if [ "$can_delete" -le 0 ]; then
        debug "[LBU Wrapper] Cleanup: Keeping all backups (total=$total_backups <= min_keep=$min_keep)"
        return 0
    fi

    local deleted=0
    echo "$old_backups" | while read -r backup_file; do
        if [ -z "$backup_file" ] || [ ! -f "$backup_file" ]; then
            continue
        fi

        if [ "$deleted" -ge "$can_delete" ]; then
            debug "[LBU Wrapper] Cleanup: Reached deletion limit ($deleted deleted)"
            break
        fi

        local age_days=$(find "$backup_file" -mtime +0 -printf '%T@\n' 2>/dev/null | awk '{printf "%.0f\n", (systime() - $1) / 86400}')
        debug "[LBU Wrapper] Cleanup: Deleting old backup (age: ${age_days} days): $(basename "$backup_file")"

        if rm -f "$backup_file" 2>/dev/null; then
            deleted=$((deleted + 1))
            info "[LBU Wrapper] Cleanup: Deleted old backup: $(basename "$backup_file")"
        else
            warn "[LBU Wrapper] Cleanup: Failed to delete: $(basename "$backup_file")"
        fi
    done

    if [ "$deleted" -gt 0 ]; then
        local freed_mb=$(df -m "$backup_dir" 2>/dev/null | awk 'NR==2 {print int($4)}')
        info "[LBU Wrapper] Cleanup: Removed $deleted old backup(s), ${freed_mb}MB available"
    fi

    return 0
}

debug "Searching for backup media..."
BACKUP_MEDIA=""
BACKUP_SKIPPED=false

for media in /media/*; do
    debug "Checking $media for existing .lbu-backup directory..."
    if [ -d "$media/.lbu-backup" ]; then
        debug "  Found .lbu-backup directory in $media"
        if verify_media_accessible "$media"; then
            BACKUP_MEDIA="$media"
            info "Found backup media: $BACKUP_MEDIA"
            break
        else
            warn "  $media has .lbu-backup but is not accessible/writable"
        fi
    fi
done

if [ -z "$BACKUP_MEDIA" ]; then
    debug "No existing .lbu-backup found, searching for writable media..."
    for media in /media/mmcblk0p1 /media/sda1 /media/sdb1 /media/usb /media/*; do
        debug "Checking if $media is writable..."
        if verify_media_accessible "$media"; then
            BACKUP_MEDIA="$media"
            debug "  $media is writable, creating .lbu-backup directory..."
            if mkdir -p "$BACKUP_MEDIA/.lbu-backup" 2>/dev/null; then
                info "Created backup directory on: $BACKUP_MEDIA"
                break
            else
                warn "  Failed to create .lbu-backup directory on $media"
            fi
        fi
    done
fi

if [ -z "$BACKUP_MEDIA" ]; then
    warn "No writable backup media found"
    debug "Searched paths: /media/mmcblk0p1, /media/sda1, /media/sdb1, /media/usb, /media/*"
else
    debug "Backup media selected: $BACKUP_MEDIA"
fi

PRE_COMMIT_OVERLAY_ID=""
if [ "${1:-}" = "commit" ]; then
    _pre_host=$(hostname 2>/dev/null || echo unknown)
    for _pre_cand in /media/*/"${_pre_host}".apkovl.tar.gz; do
        [ -e "$_pre_cand" ] || continue
        PRE_COMMIT_OVERLAY_ID="$(stat -c '%Y:%s' "$_pre_cand" 2>/dev/null || echo '')"
        debug "Pre-commit overlay fingerprint: $_pre_cand -> ${PRE_COMMIT_OVERLAY_ID:-unreadable}"
    done
fi

info "Executing: $LBU_BIN $*"
debug "Full command: $LBU_BIN $*"

case "${1:-}" in
    package|pkg|commit|ci)
        _lbu_workspace_lib=/opt/gadnet/scripts/lib/lbu-package-workspace.sh
        [ -r "$_lbu_workspace_lib" ] || _lbu_workspace_lib="$(dirname -- "$0")/lbu-package-workspace.sh"
        . "$_lbu_workspace_lib"
        LBU_OUTPUT=$(lbu_with_workspace "$LBU_BIN" "$@" 2>&1) && LBU_EXIT_CODE=0 || LBU_EXIT_CODE=$?
        ;;
    *) LBU_OUTPUT=$("$LBU_BIN" "$@" 2>&1) && LBU_EXIT_CODE=0 || LBU_EXIT_CODE=$? ;;
esac

if [ $LBU_EXIT_CODE -eq 0 ]; then
    LBU_SUCCESS=true
    info "LBU command completed successfully"
    debug "LBU output: $LBU_OUTPUT"
else
    LBU_SUCCESS=false
    error "LBU command failed with exit code $LBU_EXIT_CODE"
    error "LBU output: $LBU_OUTPUT"
fi

if [ "$1" = "commit" ]; then
    debug "Starting post-commit overlay protection and backup synchronization..."

    fat_rw_begin || warn "Could not open FAT rw window - overlay protection and backup writes may fail"
    trap 'fat_rw_end 2>/dev/null || true' EXIT

    if [ -n "$BACKUP_MEDIA" ] && ! verify_media_accessible "$BACKUP_MEDIA"; then
        warn "Backup media no longer accessible after lbu commit: $BACKUP_MEDIA"
        BACKUP_MEDIA=""
    fi
    if [ -z "$BACKUP_MEDIA" ]; then
        BACKUP_SKIPPED=true
        warn "No usable backup media - live overlay is still protected, but NO backup generation is written this round"
    fi

    HOSTNAME=$(hostname)
    debug "Hostname: $HOSTNAME"

    debug "Searching for overlay file: /media/*/${HOSTNAME}.apkovl.tar.gz"
    OVERLAY_FILE=""
    _newest_mtime=0
    for _cand in /media/*/"${HOSTNAME}".apkovl.tar.gz; do
        [ -e "$_cand" ] || continue
        _m=$(stat -c %Y "$_cand" 2>/dev/null || echo 0)
        if [ "$_m" -ge "$_newest_mtime" ]; then
            _newest_mtime=$_m
            OVERLAY_FILE=$_cand
        fi
    done

    if [ -n "$OVERLAY_FILE" ] && [ -f "$OVERLAY_FILE" ] && [ -n "$PRE_COMMIT_OVERLAY_ID" ]; then
        _post_commit_overlay_id="$(stat -c '%Y:%s' "$OVERLAY_FILE" 2>/dev/null || echo '')"
        if [ "$_post_commit_overlay_id" = "$PRE_COMMIT_OVERLAY_ID" ]; then
            LBU_SUCCESS=false
            error "lbu commit wrote NO new overlay (unchanged: $OVERLAY_FILE)"
            error "  fingerprint before and after: $PRE_COMMIT_OVERLAY_ID (mtime:size)"
            error "  lbu exit code was $LBU_EXIT_CODE - treating as failure anyway"
            error "  NOT signing and NOT rotating the backup: they would vouch for stale state"
            echo "gadnet-lbu: commit produced no new overlay - configuration NOT saved" \
                > /dev/kmsg 2>/dev/null || true
            OVERLAY_FILE=""
        fi
    fi

    if [ -n "$OVERLAY_FILE" ] && [ -f "$OVERLAY_FILE" ]; then
        info "Found overlay file: $OVERLAY_FILE"

        overlay_size=$(stat -c%s "$OVERLAY_FILE" 2>/dev/null || echo "unknown")
        debug "Overlay file size: $overlay_size bytes"

        verify_and_protect_live_overlay "$OVERLAY_FILE" || true

        if ! fat_verify_targz "$OVERLAY_FILE"; then
            error "Live overlay unusable and no good generation to restore — skipping backup sync"
            LBU_SUCCESS=false
        else
            OVERLAY_SIG_FILE="${OVERLAY_FILE}${LBU_APKOVL_SIG_SUFFIX}"
            OVERLAY_SIG_PRESENT=false
            if sign_overlay_slhdsa "$OVERLAY_FILE"; then
                OVERLAY_SIG_PRESENT=true
            fi
            refresh_apkovl_pubkey_mirror

            _prev_sig="${OVERLAY_FILE}${LBU_APKOVL_PREV_SUFFIX}${LBU_APKOVL_SIG_SUFFIX}"
            if [ "$OVERLAY_SIG_PRESENT" = "true" ] && \
               cmp -s "$OVERLAY_FILE" "${OVERLAY_FILE}${LBU_APKOVL_PREV_SUFFIX}" 2>/dev/null; then
                fat_atomic_install "$OVERLAY_SIG_FILE" "$_prev_sig" \
                    || warn "Failed to copy SLH-DSA sidecar to $_prev_sig"
            else
                rm -f "$_prev_sig" 2>/dev/null || true
            fi

            if [ -z "$BACKUP_MEDIA" ]; then
                warn "Skipping backup generation - overlay is verified and signed, but no usable backup medium is present"
            else
                BACKUP_FILE="$BACKUP_MEDIA/.lbu-backup/backup.apkovl.tar.gz"
                BACKUP_SIG_FILE="${BACKUP_FILE}${LBU_APKOVL_SIG_SUFFIX}"
                info "Syncing to backup: $BACKUP_FILE"
                debug "Source: $OVERLAY_FILE"
                debug "Destination: $BACKUP_FILE"

                if [ -f "$BACKUP_FILE" ]; then
                    if [ -f "$BACKUP_FILE.1" ]; then
                        fat_atomic_install "$BACKUP_FILE.1" "$BACKUP_FILE.2" \
                            || warn "Failed to rotate backup .1 -> .2"
                        if [ -f "$BACKUP_FILE.1${LBU_APKOVL_SIG_SUFFIX}" ]; then
                            fat_atomic_install "$BACKUP_FILE.1${LBU_APKOVL_SIG_SUFFIX}" \
                                "$BACKUP_FILE.2${LBU_APKOVL_SIG_SUFFIX}" || true
                        else
                            rm -f "$BACKUP_FILE.2${LBU_APKOVL_SIG_SUFFIX}" 2>/dev/null || true
                        fi
                    fi
                    fat_atomic_install "$BACKUP_FILE" "$BACKUP_FILE.1" \
                        || warn "Failed to rotate backup -> .1"
                    if [ -f "$BACKUP_SIG_FILE" ]; then
                        fat_atomic_install "$BACKUP_SIG_FILE" "$BACKUP_FILE.1${LBU_APKOVL_SIG_SUFFIX}" || true
                    else
                        rm -f "$BACKUP_FILE.1${LBU_APKOVL_SIG_SUFFIX}" 2>/dev/null || true
                    fi
                fi

                if fat_atomic_install "$OVERLAY_FILE" "$BACKUP_FILE"; then
                    info "[OK] Backup synchronized successfully"
                    debug "Backup file created: $BACKUP_FILE ($overlay_size bytes)"

                    if [ "$OVERLAY_SIG_PRESENT" = "true" ] && [ -f "$OVERLAY_SIG_FILE" ]; then
                        if fat_atomic_install "$OVERLAY_SIG_FILE" "$BACKUP_SIG_FILE"; then
                            debug "Backup SLH-DSA sidecar copied: $BACKUP_SIG_FILE"
                        else
                            warn "Failed to copy SLH-DSA sidecar to backup media"
                            rm -f "$BACKUP_SIG_FILE" 2>/dev/null
                            fat_sync
                        fi
                    elif [ -f "$BACKUP_SIG_FILE" ]; then
                        debug "Removing stale backup sidecar: $BACKUP_SIG_FILE"
                        rm -f "$BACKUP_SIG_FILE" 2>/dev/null
                        fat_sync
                    fi

                    debug "Running backup cleanup..."
                    cleanup_old_backups "$BACKUP_MEDIA/.lbu-backup"
                    fat_sync
                else
                    warn "Failed to sync backup (atomic install failed)"
                fi
            fi
        fi
    else
        if [ "$LBU_SUCCESS" = "true" ]; then
            warn "LBU commit succeeded but overlay file not found"
            debug "Expected file: /media/*/${HOSTNAME}.apkovl.tar.gz"
            debug "Available overlay files:"
            _found_overlay=false
            for _ovl in /media/*/*.apkovl.tar.gz; do
                [ -e "$_ovl" ] || continue
                debug "  $_ovl"
                _found_overlay=true
            done
            [ "$_found_overlay" = true ] || debug "  (no overlay files found)"
        fi
    fi

    # Manual backup fallback (if original commit failed)
    if [ "$LBU_SUCCESS" = "false" ] && [ -n "$BACKUP_MEDIA" ]; then
        info "Original commit failed, attempting manual backup..."
        BACKUP_FILE="$BACKUP_MEDIA/.lbu-backup/backup.apkovl.tar.gz"
        debug "Manual backup target: $BACKUP_FILE"

        if [ -f "/etc/apk/protected_paths.d/lbu.list" ]; then
            debug "Extracting include paths from /etc/apk/protected_paths.d/lbu.list"
            _lbu_list=$(mktemp 2>/dev/null || echo /tmp/.lbu-backup-list)
            _lbu_excl="${_lbu_list}.exclude"
            sed -n 's/^+//p' /etc/apk/protected_paths.d/lbu.list > "$_lbu_list"
            sed -n 's/^-//p' /etc/apk/protected_paths.d/lbu.list \
                | sed 's|^/*||' > "$_lbu_excl"

            include_count=$(wc -l < "$_lbu_list")
            debug "Creating tar archive with $include_count included paths"
            debug "Working directory: $(pwd), changing to / for tar"

            _lbu_gate_ok=true
            for _lbu_hook in /etc/lbu/pre-package.d/*; do
                [ -x "$_lbu_hook" ] || continue
                if ! "$_lbu_hook" >/dev/null 2>&1; then
                    _lbu_gate_ok=false
                    error "Manual backup refused by $(basename "$_lbu_hook")"
                fi
            done

            if [ "$_lbu_gate_ok" = true ] \
                && (cd / && tar -X "$_lbu_excl" -czf "${BACKUP_FILE}.new" -T "$_lbu_list" 2>/dev/null) \
                && gzip -t "${BACKUP_FILE}.new" 2>/dev/null \
                && mv -f "${BACKUP_FILE}.new" "$BACKUP_FILE"; then
                rm -f "$_lbu_excl"
                backup_size=$(stat -c%s "$BACKUP_FILE" 2>/dev/null || echo "unknown")
                info "[OK] Manual backup created: $BACKUP_FILE ($backup_size bytes)"

                rm -f "$_lbu_list"
                sync

                debug "Copying manual backup to standard location: $BACKUP_MEDIA/${HOSTNAME}.apkovl.tar.gz"
                copy_with_retry "$BACKUP_FILE" "$BACKUP_MEDIA/${HOSTNAME}.apkovl.tar.gz" || warn "Failed to copy manual backup to standard location"

                _fallback_overlay="$BACKUP_MEDIA/${HOSTNAME}.apkovl.tar.gz"
                if [ -f "$_fallback_overlay" ]; then
                    verify_and_protect_live_overlay "$_fallback_overlay" || true
                    sign_overlay_slhdsa "$_fallback_overlay" || true
                    refresh_apkovl_pubkey_mirror
                fi

                LBU_SUCCESS=true
            else
                error "Failed to create manual backup tar archive"
                rm -f "$_lbu_list" "$_lbu_excl" "${BACKUP_FILE}.new"
            fi
        else
            warn "Cannot create manual backup: /etc/apk/protected_paths.d/lbu.list not found"
        fi
    fi

    # Close the rw window opened at the top of this branch — media back to ro.
    trap - EXIT
    fat_rw_end 2>/dev/null || true
fi

debug "LBU wrapper execution completed"
debug "Final status: LBU_SUCCESS=$LBU_SUCCESS"

if [ "$LBU_SUCCESS" = "true" ]; then
    if [ -n "${LBU_COMMIT_STARTED:-}" ]; then
        printf '%s\n' "$LBU_COMMIT_STARTED" > /run/gadnet-priv/lbu-commit.last-ok-start 2>/dev/null || true
    fi
    if [ "$BACKUP_SKIPPED" = "true" ]; then
        warn "LBU wrapper completed WITH WARNINGS: overlay committed and protected, but no backup generation was written"
    else
        info "LBU wrapper completed successfully"
    fi
    exit 0
else
    error "LBU wrapper completed with errors"
    exit 1
fi
