#!/bin/bash

if [ "${0##*/}" = "finalization.sh" ]; then
    set -euo pipefail
fi

_fin_frw_available() {
    command -v fat_rw_begin >/dev/null 2>&1 && return 0
    local _lib
    for _lib in "/opt/gadnet/scripts/lib/fat-rw-window.sh" \
                "${GADNET_ROOT:-/opt/gadnet}/scripts/lib/fat-rw-window.sh"; do
        # shellcheck disable=SC1090
        [ -r "$_lib" ] && . "$_lib" 2>/dev/null && break
    done
    command -v fat_rw_begin >/dev/null 2>&1
}

_fin_boot_media_rw_begin() {
    _FIN_FRW_HELD=0
    if ! _fin_frw_available; then
        log "DEBUG" "  fat-rw-window helper unavailable - writing without a refcount"
        return 0
    fi
    if fat_rw_begin 2>/dev/null; then
        _FIN_FRW_HELD=1
    else
        log "WARN" "  Could not open a FAT rw window - boot-media writes may fail"
    fi
    return 0
}

_fin_boot_media_rw_end() {
    if [ "${_FIN_FRW_HELD:-0}" -eq 1 ]; then
        fat_rw_end 2>/dev/null || true
        _FIN_FRW_HELD=0
    fi
    return 0
}

validate_service_files_before_lbu() {
    log "INFO" "═══════════════════════════════════════════════════════"
    log "INFO" "VALIDATING SERVICE FILES BEFORE LBU COMMIT"
    log "INFO" "═══════════════════════════════════════════════════════"
    local failed=0

    log "INFO" "  [CHECK] Validating conf.d files can be sourced..."
    for conf in gadnet iptables-base iptables-zones redis; do
        local conf_file="/etc/conf.d/$conf"
        if [ -f "$conf_file" ]; then
            if grep -q "$(printf '\r')" "$conf_file" 2>/dev/null; then
                log "WARN" "    [CRLF] Found in conf.d/$conf - removing..."
                if tr -d '\r' < "$conf_file" > "${conf_file}.tmp" 2>/dev/null; then
                    mv "${conf_file}.tmp" "$conf_file"
                    chmod 644 "$conf_file"
                    log "INFO" "    [OK] CRLF removed from conf.d/$conf"
                else
                    log "ERROR" "    [FAIL] Could not remove CRLF from conf.d/$conf"
                    rm -f "${conf_file}.tmp" 2>/dev/null
                fi
            fi

            if ! ( . "$conf_file" ) 2>/dev/null; then
                log "ERROR" "    [FAIL] conf.d/$conf cannot be sourced!"
                log "ERROR" "    This will cause 'error loading conf.d' after reboot"
                ( . "$conf_file" ) 2>&1 | head -3 | while read -r line; do
                    log "ERROR" "      $line"
                done
                failed=1
            else
                log "INFO" "    [OK] conf.d/$conf"
            fi
        fi
    done

    log "INFO" "  [CHECK] Validating init.d scripts..."
    for init in gadnet redis iptables-base iptables-zones; do
        local init_file="/etc/init.d/$init"
        if [ -f "$init_file" ]; then
            if grep -q "$(printf '\r')" "$init_file" 2>/dev/null; then
                log "WARN" "    [CRLF] Found in init.d/$init - removing..."
                if tr -d '\r' < "$init_file" > "${init_file}.tmp" 2>/dev/null; then
                    mv "${init_file}.tmp" "$init_file"
                    chmod +x "$init_file"
                    chown root:root "$init_file"
                    log "INFO" "    [OK] CRLF removed from init.d/$init"
                else
                    log "ERROR" "    [FAIL] Could not remove CRLF from init.d/$init"
                    rm -f "${init_file}.tmp" 2>/dev/null
                fi
            fi

            if ! head -1 "$init_file" | grep -qE '^#!/s?bin/(openrc-run|sh|bash)'; then
                log "ERROR" "    [FAIL] init.d/$init - invalid shebang!"
                log "ERROR" "    Got: $(head -1 "$init_file")"
                failed=1
            else
                log "INFO" "    [OK] init.d/$init"
            fi
        else
            case "$init" in
                redis|gadnet)
                    log "ERROR" "    [MISSING] Critical: init.d/$init"
                    log "ERROR" "    This will cause 'Service needs non existent service' error"
                    failed=1
                    ;;
                *)
                    log "WARN" "    [SKIP] init.d/$init not found (optional)"
                    ;;
            esac
        fi
    done

    log "INFO" "  [CHECK] Verifying redis init script (critical)..."
    if [ -f "/etc/init.d/redis" ]; then
        if ! sh -n /etc/init.d/redis 2>/dev/null; then
            log "ERROR" "    [FAIL] Redis init script has syntax errors!"
            sh -n /etc/init.d/redis 2>&1 | head -3 | while read -r line; do
                log "ERROR" "      $line"
            done
            failed=1
        else
            log "INFO" "    [OK] Redis init script syntax valid"
        fi
    fi

    log "INFO" "═══════════════════════════════════════════════════════"
    if [ $failed -eq 0 ]; then
        log "INFO" "[OK] Service files validation PASSED - safe to commit LBU"
    else
        log "ERROR" "[FAIL] Service files validation FAILED!"
        log "ERROR" "Some services may not start after reboot."
        log "ERROR" "Please fix the errors above before proceeding."
    fi
    log "INFO" "═══════════════════════════════════════════════════════"

    return $failed
}

include_user_databases_in_lbu() {
    log "INFO" "═══════════════════════════════════════════════════════"
    log "INFO" "Including user/group databases in LBU overlay..."
    log "INFO" "═══════════════════════════════════════════════════════"

    local lbu_out
    log "INFO" "  Adding /etc/passwd to LBU..."
    if lbu_out=$(lbu include /etc/passwd 2>&1); then
        log "INFO" "  [OK] /etc/passwd included in LBU (user accounts will persist)"
        [ -n "$lbu_out" ] && log "DEBUG" "    LBU: $lbu_out"
    else
        log "ERROR" "CRITICAL: Failed to include /etc/passwd in LBU"
        log "ERROR" "LBU output: ${lbu_out:-<empty>}"
        log "ERROR" "gadnet user will NOT exist after reboot!"
        log "ERROR" "All permission checks will FAIL!"
        return 1
    fi

    log "INFO" "  Adding /etc/group to LBU..."
    if lbu_out=$(lbu include /etc/group 2>&1); then
        log "INFO" "  [OK] /etc/group included in LBU (groups will persist)"
        [ -n "$lbu_out" ] && log "DEBUG" "    LBU: $lbu_out"
    else
        log "ERROR" "CRITICAL: Failed to include /etc/group in LBU"
        log "ERROR" "LBU output: ${lbu_out:-<empty>}"
        log "ERROR" "gadnet group will NOT exist after reboot!"
        log "ERROR" "All permission checks will FAIL!"
        return 1
    fi

    log "INFO" "  Adding /etc/shadow to LBU..."
    if lbu_out=$(lbu include /etc/shadow 2>&1); then
        log "INFO" "  [OK] /etc/shadow included in LBU (passwords will persist)"
        [ -n "$lbu_out" ] && log "DEBUG" "    LBU: $lbu_out"
    else
        log "ERROR" "CRITICAL: Failed to include /etc/shadow in LBU"
        log "ERROR" "LBU output: ${lbu_out:-<empty>}"
        log "ERROR" "User passwords will NOT exist after reboot!"
        return 1
    fi

    local user_db_missing=0
    if ! grep -q "^+etc/passwd" /etc/apk/protected_paths.d/lbu.list 2>/dev/null; then
        log "WARN" "/etc/passwd not in LBU list after include - forcing manual add"
        echo "+etc/passwd" >> /etc/apk/protected_paths.d/lbu.list
        user_db_missing=1
    fi
    if ! grep -q "^+etc/group" /etc/apk/protected_paths.d/lbu.list 2>/dev/null; then
        log "WARN" "/etc/group not in LBU list after include - forcing manual add"
        echo "+etc/group" >> /etc/apk/protected_paths.d/lbu.list
        user_db_missing=1
    fi
    if ! grep -q "^+etc/shadow" /etc/apk/protected_paths.d/lbu.list 2>/dev/null; then
        log "WARN" "/etc/shadow not in LBU list after include - forcing manual add"
        echo "+etc/shadow" >> /etc/apk/protected_paths.d/lbu.list
        user_db_missing=1
    fi

    if ! grep -qxF "-etc/gadnet/ca/.keypass" /etc/apk/protected_paths.d/lbu.list 2>/dev/null; then
        log "INFO" "Excluding CA passphrase from LBU overlay (PKI-MED-11)"
        echo "-etc/gadnet/ca/.keypass" >> /etc/apk/protected_paths.d/lbu.list
    fi

    if [ "$user_db_missing" -eq 1 ]; then
        sort -u /etc/apk/protected_paths.d/lbu.list -o /etc/apk/protected_paths.d/lbu.list
        log "INFO" "Manually added missing user/group databases to LBU protected paths"
    fi

    log "INFO" "═══════════════════════════════════════════════════════"
    log "INFO" "User/group databases successfully added to LBU"
    log "INFO" "gadnet user WILL exist after reboot"
    log "INFO" "Permission tests in finalize_setup() can now proceed"
    log "INFO" "═══════════════════════════════════════════════════════"

    return 0
}

cleanup_overlay_before_lbu_commit() {
    log "INFO" "Cleaning up overlay to reduce LBU commit size..."

    if [ -d /opt/gadnet/scripts/node_modules ]; then
        local nm_size=$(du -sm /opt/gadnet/scripts/node_modules 2>/dev/null | awk '{print $1}')
        rm -rf /opt/gadnet/scripts/node_modules
        log "INFO" "  [REMOVED] node_modules (~${nm_size:-0}MB)"
    fi

    if [ -d /opt/gadnet/scripts/deployment/build-lib ]; then
        rm -rf /opt/gadnet/scripts/deployment/build-lib
        log "INFO" "  [REMOVED] build-lib/"
    fi

    if [ -d /opt/gadnet/scripts/deployment/.cache ]; then
        rm -rf /opt/gadnet/scripts/deployment/.cache
        log "INFO" "  [REMOVED] deployment .cache/"
    fi

    if [ -f /opt/gadnet/scripts/deployment/build-alpine-image.sh ]; then
        rm -f /opt/gadnet/scripts/deployment/build-alpine-image.sh
        log "INFO" "  [REMOVED] build-alpine-image.sh"
    fi

    find /opt/gadnet/api /opt/gadnet/scripts -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
    find /opt/gadnet/api /opt/gadnet/scripts -type f \( -name "*.pyc" -o -name "*.pyo" \) -delete 2>/dev/null || true
    log "INFO" "  [REMOVED] Python cache files under api/ and scripts/ (venv bytecode kept)"

    if [ -d /root/.cache/pip ]; then
        rm -rf /root/.cache/pip
        log "INFO" "  [REMOVED] pip cache"
    fi

    local size_after
    size_after=$(du -sm /opt/gadnet 2>/dev/null | awk '{print $1}')
    OPT_GADNET_SIZE_MB="${size_after:-}"
    log "INFO" "  /opt/gadnet size after cleanup: ${size_after:-unknown}MB"
}

finalize_stage1() {
    log "INFO" "Finalizing Stage 1..."

    log "INFO" "Committing configuration to Alpine LBU..."

    log "INFO" "Configuring LBU media and APK cache..."

    log "INFO" "Current mount status before boot partition mount:"
    local mount_status
    mount_status=$(findmnt | grep -E "mmcblk|TARGET" 2>&1 || true)
    if [ -n "$mount_status" ]; then
        echo "$mount_status" | while IFS= read -r line; do
            [ -n "$line" ] && log "INFO" "  $line"
        done
    else
        log "WARN" "  No mmcblk mount points found"
    fi
    log "INFO" "Available /media directories:"
    local media_dirs
    media_dirs=$(ls -la /media/ 2>&1 || true)
    if [ -n "$media_dirs" ]; then
        echo "$media_dirs" | while IFS= read -r line; do
            [ -n "$line" ] && log "INFO" "  $line"
        done
    else
        log "WARN" "  No /media directories found"
    fi

    _fin_boot_media_rw_begin

    if ! mount_boot_partition; then
        log "ERROR" "Failed to mount boot partition"
        log "ERROR" "Cannot configure APK cache without boot partition access"
        _fin_boot_media_rw_end
        return 1
    fi

    if [ -d "/media/cdrom" ]; then
        log "WARN" "Removing incorrect /media/cdrom directory"
        rm -rf /media/cdrom 2>/dev/null || true
    fi

    local lbu_media=""
    for media in ${BOOT_MEDIA_PATH:-/media/mmcblk0p1} /media/mmcblk1p1 /media/sda1 /media/sdb1; do
        log "INFO" "Checking media: $media"
        if check_media_space "$media"; then
            lbu_media="$media"
            log "INFO" "[OK] Selected boot media: $lbu_media"
            break
        else
            log "WARN" "Skipping $media (validation failed)"
        fi
    done

    if [ -z "$lbu_media" ]; then
        log "WARN" "No media passed initial checks, trying all available media..."
        for media in /media/*; do
            case "$media" in
                */usb*)
                    log "INFO" "Skipping $media (external USB storage, not boot media)"
                    continue
                    ;;
            esac

            if [ -d "$media" ]; then
                log "INFO" "Checking media: $media"
                if check_media_space "$media"; then
                    lbu_media="$media"
                    log "INFO" "[OK] Selected boot media (fallback): $lbu_media"
                    break
                else
                    log "WARN" "Skipping $media (validation failed)"
                fi
            fi
        done
    fi

    if [ -z "$lbu_media" ]; then
        log "ERROR" "No valid writable media found with sufficient space (100MB minimum required)"
        log "ERROR" "Cannot configure APK cache or LBU persistence"
        _fin_boot_media_rw_end
        return 1
    fi

    case "$lbu_media" in
        */usb*)
            log "ERROR" "═══════════════════════════════════════════════════════"
            log "ERROR" "CRITICAL: Selected media is /media/usb (external USB)"
            log "ERROR" "External USB cannot be used as boot media!"
            log "ERROR" "Boot media must be the SD card where Alpine image is located"
            log "ERROR" "═══════════════════════════════════════════════════════"

        if [ -n "$BOOT_MEDIA_PATH" ] && [ -d "$BOOT_MEDIA_PATH" ]; then
            log "WARN" "Forcing boot media to: $BOOT_MEDIA_PATH (from system.conf)"
            lbu_media="$BOOT_MEDIA_PATH"

            if ! check_media_space "$lbu_media"; then
                log "ERROR" "Forced boot media failed validation"
                _fin_boot_media_rw_end
                return 1
            fi
        else
            log "ERROR" "BOOT_MEDIA_PATH not available or not mounted"
            log "ERROR" "Cannot proceed - SD card (boot media) must be available"
            _fin_boot_media_rw_end
            return 1
        fi
            ;;
    esac

    log "INFO" "Boot media selected: $lbu_media"

    log "INFO" "Configuring APK cache on rootfs (not boot partition)..."
    local apk_cache_dir="/var/cache/apk"
    mkdir -p "$apk_cache_dir" 2>/dev/null || true
    rm -f /etc/apk/cache 2>/dev/null || true
    ln -sf "$apk_cache_dir" /etc/apk/cache
    log "INFO" "APK cache configured on rootfs: /etc/apk/cache -> $apk_cache_dir"

    log "INFO" "Adding APK cache to LBU overlay..."
    if lbu_out=$(lbu include /etc/apk/cache 2>&1); then
        log "INFO" "  [OK] APK cache symlink added to LBU"
        [ -n "$lbu_out" ] && log "DEBUG" "    LBU: $lbu_out"
    else
        log "WARN" "  lbu include /etc/apk/cache failed: ${lbu_out:-<empty>}"
        log "WARN" "  Adding to protected_paths manually..."
        echo "+etc/apk/cache" >> /etc/apk/protected_paths.d/lbu.list 2>/dev/null || true
        log "INFO" "  [OK] APK cache added to protected paths"
    fi

    if [ -L /etc/apk/cache ]; then
        local cache_target
        cache_target=$(readlink /etc/apk/cache) || true
        log "INFO" "  [OK] APK cache symlink verified: /etc/apk/cache -> $cache_target"
    else
        log "ERROR" "  [FAIL] APK cache symlink not found at /etc/apk/cache"
        log "ERROR" "  Packages will need to be re-downloaded after reboot"
    fi

    log "INFO" "Creating persistent storage directories on boot media..."

    if mkdir -p "${lbu_media}/.gadnet-logs" 2>/dev/null; then
        chmod 750 "${lbu_media}/.gadnet-logs"
        log "INFO" "  [OK] Created: ${lbu_media}/.gadnet-logs (persistent logs)"
    else
        log "WARN" "  ⚠ Failed to create ${lbu_media}/.gadnet-logs"
    fi

    if mkdir -p "${lbu_media}/.gadnet-keys-backup/master-keys" 2>/dev/null; then
        mkdir -p "${lbu_media}/.gadnet-keys-backup/config-backup" 2>/dev/null || true
        local _escrow_fstype
        _escrow_fstype=$(stat -f -c %T "${lbu_media}" 2>/dev/null) || _escrow_fstype="unknown"
        case "$_escrow_fstype" in
            msdos|vfat|exfat|unknown)
                log "INFO" "  [OK] Created: ${lbu_media}/.gadnet-keys-backup (key escrow; ${_escrow_fstype} carries no Unix modes - treat this directory as world-readable)"
                ;;
            *)
                chmod 700 "${lbu_media}/.gadnet-keys-backup"
                chmod 700 "${lbu_media}/.gadnet-keys-backup/master-keys"
                chmod 700 "${lbu_media}/.gadnet-keys-backup/config-backup"
                log "INFO" "  [OK] Created: ${lbu_media}/.gadnet-keys-backup (key escrow, mode 700)"
                ;;
        esac
    else
        log "WARN" "  ⚠ Failed to create ${lbu_media}/.gadnet-keys-backup"
    fi

    if mkdir -p "${lbu_media}/.lbu-backup" 2>/dev/null; then
        chmod 755 "${lbu_media}/.lbu-backup"
        log "INFO" "  [OK] Created: ${lbu_media}/.lbu-backup (LBU overlay backup)"
    fi

    _fin_boot_media_rw_end
    log "INFO" "[OK] Persistent storage directories created on boot media: $lbu_media"

    log "INFO" "Installing GADNET log sync script..."
    local sync_script_src="${GADNET_DEPLOYMENT_DIR}/maintenance/gadnet-log-sync.sh"
    local sync_script_dest="/usr/local/sbin/gadnet-log-sync.sh"

    mkdir -p /usr/local/sbin 2>/dev/null || true

    if [ -f "$sync_script_src" ]; then
        if cp "$sync_script_src" "$sync_script_dest" 2>/dev/null; then
            chmod +x "$sync_script_dest"
            log "INFO" "  [OK] Log sync script installed to $sync_script_dest"
            lbu_out=$(lbu include /usr/local/sbin/gadnet-log-sync.sh 2>&1) || log "DEBUG" "    log-sync script LBU: ${lbu_out:-skipped}"
        else
            log "WARN" "  Failed to copy log sync script"
        fi
    else
        log "WARN" "  Log sync script not found at $sync_script_src"
    fi

    log "INFO" "Installing GADNET LBU commit wrapper..."
    local lbu_commit_src="${GADNET_DEPLOYMENT_DIR}/maintenance/gadnet-lbu-commit.sh"
    local lbu_commit_dest="/usr/local/sbin/gadnet-lbu-commit.sh"
    if [ -f "$lbu_commit_src" ]; then
        if cp "$lbu_commit_src" "$lbu_commit_dest" 2>/dev/null; then
            chmod +x "$lbu_commit_dest"
            log "INFO" "  [OK] LBU commit wrapper installed to $lbu_commit_dest"
            lbu_out=$(lbu include /usr/local/sbin/gadnet-lbu-commit.sh 2>&1) || log "DEBUG" "    lbu-commit wrapper LBU: ${lbu_out:-skipped}"
        else
            log "WARN" "  Failed to copy LBU commit wrapper"
        fi
    else
        log "WARN" "  LBU commit wrapper not found at $lbu_commit_src"
    fi

    log "INFO" "Installing GADNET Redis off-device backup wrapper..."
    local redis_remote_src="${GADNET_DEPLOYMENT_DIR}/maintenance/gadnet-redis-backup-remote.sh"
    local redis_remote_dest="/usr/local/sbin/gadnet-redis-backup-remote.sh"
    if [ -f "$redis_remote_src" ]; then
        if cp "$redis_remote_src" "$redis_remote_dest" 2>/dev/null; then
            chmod +x "$redis_remote_dest"
            log "INFO" "  [OK] Redis off-device backup wrapper installed to $redis_remote_dest"
            lbu_out=$(lbu include /usr/local/sbin/gadnet-redis-backup-remote.sh 2>&1) || log "DEBUG" "    redis-backup-remote wrapper LBU: ${lbu_out:-skipped}"
        else
            log "WARN" "  Failed to copy Redis off-device backup wrapper"
        fi
    else
        log "WARN" "  Redis off-device backup wrapper not found at $redis_remote_src"
    fi

    log "INFO" "Installing GADNET apk update wrapper..."
    local apk_upd_src="${GADNET_DEPLOYMENT_DIR}/maintenance/gadnet-apk-update.sh"
    local apk_upd_dest="/usr/local/sbin/gadnet-apk-update.sh"
    if [ -f "$apk_upd_src" ]; then
        if cp "$apk_upd_src" "$apk_upd_dest" 2>/dev/null; then
            chmod +x "$apk_upd_dest"
            log "INFO" "  [OK] apk update wrapper installed to $apk_upd_dest"
            lbu_out=$(lbu include /usr/local/sbin/gadnet-apk-update.sh 2>&1) || log "DEBUG" "    apk-update wrapper LBU: ${lbu_out:-skipped}"
        else
            log "WARN" "  Failed to copy the apk update wrapper"
        fi
    else
        log "DEBUG" "  apk update wrapper not present in the deployment tree"
    fi

    log "INFO" "Installing GADNET Redis S3 backup wrapper..."
    local redis_s3_src="${GADNET_DEPLOYMENT_DIR}/maintenance/gadnet-redis-backup-s3.sh"
    local redis_s3_dest="/usr/local/sbin/gadnet-redis-backup-s3.sh"
    if [ -f "$redis_s3_src" ]; then
        if cp "$redis_s3_src" "$redis_s3_dest" 2>/dev/null; then
            chmod +x "$redis_s3_dest"
            log "INFO" "  [OK] Redis S3 backup wrapper installed to $redis_s3_dest"
            lbu_out=$(lbu include /usr/local/sbin/gadnet-redis-backup-s3.sh 2>&1) || log "DEBUG" "    redis-backup-s3 wrapper LBU: ${lbu_out:-skipped}"
        else
            log "WARN" "  Failed to copy Redis S3 backup wrapper"
        fi
    else
        log "WARN" "  Redis S3 backup wrapper not found at $redis_s3_src"
    fi

    for _wrapper in \
        "gadnet-backup-config-warn.sh:F4.5/BACKUP-LOW-01" \
        "gadnet-backup-restore-smoketest.sh:F4.7/BACKUP-LOW-02" \
        "gadnet-backup-restore.sh:BACKUP-RESTORE" \
        "gadnet-lbu-drift-check.sh:F4.8/BACKUP-LOW-03" \
        "gadnet-fat-rw-watchdog.sh:FAT-RW-WINDOW" \
        "gadnet-service-guard.sh:CONTINUITY-L2" \
        "gadnet-swclock-refresh.sh:D14-03/SWCLOCK-REWIND" \
        "gadnet-lbu-revert.sh:LBU-REVERT-RECOVERY" \
        "gadnet-key-escrow.sh:F4.9/BACKUP-CRIT-02"; do
        _src_name="${_wrapper%%:*}"
        _tag="${_wrapper##*:}"
        _src="${GADNET_DEPLOYMENT_DIR}/maintenance/${_src_name}"
        _dest="/usr/local/sbin/${_src_name}"
        if [ -f "$_src" ]; then
            if cp "$_src" "$_dest" 2>/dev/null; then
                chmod +x "$_dest"
                log "INFO" "  [OK] ${_src_name} installed (${_tag})"
                lbu_out=$(lbu include "$_dest" 2>&1) || log "DEBUG" "    ${_src_name} LBU: ${lbu_out:-skipped}"
            else
                log "WARN" "  Failed to copy ${_src_name} (${_tag})"
            fi
        else
            log "DEBUG" "  ${_src_name} not present at ${_src} (will be added when ${_tag} ships)"
        fi
    done
    unset _wrapper _src_name _tag _src _dest

    log "INFO" "Configuring cron job for log sync..."
    mkdir -p /etc/crontabs 2>/dev/null || true

    local _crontab_content=""
    [ -f /etc/crontabs/root ] && _crontab_content=$(cat /etc/crontabs/root)

    case "$_crontab_content" in
        *"gadnet-log-sync.sh"*)
            log "INFO" "  [OK] Cron job already configured"
            ;;
        *)
            echo "*/5 * * * * /usr/local/sbin/gadnet-log-sync.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for log sync (every 5 minutes)"
            ;;
    esac

    case "$_crontab_content" in
        *"gadnet-log-sync.sh --setup-mode-only"*)
            log "INFO" "  [OK] Setup-window log sync cron job already configured"
            ;;
        *)
            echo "* * * * * /usr/local/sbin/gadnet-log-sync.sh --setup-mode-only >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for setup-window log sync (every minute until admin exists)"
            ;;
    esac

    case "$_crontab_content" in
        *"gadnet-fat-rw-watchdog.sh"*)
            log "INFO" "  [OK] FAT rw-window watchdog cron job already configured"
            ;;
        *)
            echo "* * * * * /usr/local/sbin/gadnet-fat-rw-watchdog.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for FAT rw-window watchdog (every minute)"
            ;;
    esac

    case "$_crontab_content" in
        *"gadnet-service-guard.sh"*) log "INFO" "  [OK] Service guard cron job already configured" ;;
        *)
            echo "* * * * * /usr/local/sbin/gadnet-service-guard.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for service guard (every minute)"
            ;;
    esac
    case "$_crontab_content" in
        *"gadnet-dns-watchdog.sh"*) log "INFO" "  [OK] DNS watchdog cron job already configured" ;;
        *)
            echo "*/2 * * * * /bin/bash /opt/gadnet/scripts/network/gadnet-dns-watchdog.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for DNS watchdog (every 2 minutes)"
            ;;
    esac
    case "$_crontab_content" in
        *"gadnet-wan-failover.sh"*) log "INFO" "  [OK] WAN failover cron job already configured" ;;
        *)
            echo "* * * * * /bin/sh /opt/gadnet/scripts/network/gadnet-wan-failover.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for WAN failover (every minute)"
            ;;
    esac

    case "$_crontab_content" in
        *"gadnet-swclock-refresh.sh"*)
            log "INFO" "  [OK] swclock refresh cron job already configured"
            ;;
        *)
            echo "*/${SWCLOCK_REFRESH_INTERVAL_MINUTES:-10} * * * * /usr/local/sbin/gadnet-swclock-refresh.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for swclock refresh (every ${SWCLOCK_REFRESH_INTERVAL_MINUTES:-10} minutes)"
            ;;
    esac

    case "$_crontab_content" in
        *"gadnet-verify-zone-enforcement.sh"*)
            log "INFO" "  [OK] Zone enforcement verification cron job already configured"
            ;;
        *)
            mkdir -p /var/log/gadnet 2>/dev/null || true
            echo "17 * * * * /bin/sh /opt/gadnet/scripts/deployment/maintenance/gadnet-verify-zone-enforcement.sh >/var/log/gadnet/zone-enforcement.log 2>&1 || logger -t gadnet-zone-verify -p daemon.err 'Zero Trust enforcement gap detected - see /var/log/gadnet/zone-enforcement.log'" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for Zero Trust enforcement verification (hourly)"
            ;;
    esac

    _lbu_commit_hours="${LBU_PERIODIC_COMMIT_HOURS:-6}"
    case "$_lbu_commit_hours" in
        1|2|3|4|6|8|12|24) ;;
        *)
            log "WARN" "  LBU_PERIODIC_COMMIT_HOURS='${_lbu_commit_hours}' is not a divisor of 24 - falling back to 24"
            _lbu_commit_hours=24
            ;;
    esac
    if [ "$_lbu_commit_hours" -eq 24 ]; then
        _lbu_commit_spec="0 4 * * *"
    else
        _lbu_commit_spec="0 */${_lbu_commit_hours} * * *"
    fi
    case "$_crontab_content" in
        *"gadnet-lbu-commit.sh"*)
            log "INFO" "  [OK] LBU commit cron job already configured"
            ;;
        *)
            echo "${_lbu_commit_spec} /usr/local/sbin/gadnet-lbu-commit.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for LBU commit (every ${_lbu_commit_hours}h: '${_lbu_commit_spec}')"
            ;;
    esac

    case "$_crontab_content" in
        *"gadnet-redis-backup-remote.sh"*)
            log "INFO" "  [OK] Redis off-device backup cron job already configured"
            ;;
        *)
            echo "30 * * * * /usr/local/sbin/gadnet-redis-backup-remote.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for Redis off-device backup (hourly at :30)"
            ;;
    esac

    case "$_crontab_content" in
        *"gadnet-redis-backup-s3.sh"*)
            log "INFO" "  [OK] Redis S3 backup cron job already configured"
            ;;
        *)
            echo "15 5 * * * /usr/local/sbin/gadnet-redis-backup-s3.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for Redis S3 backup (daily at 05:15)"
            ;;
    esac

    case "$_crontab_content" in
        *"/usr/local/sbin/gadnet-backup --all"*)
            sed -i 's#/usr/local/sbin/gadnet-backup --all#/usr/local/bin/gadnet-backup --all#' /etc/crontabs/root
            log "INFO" "  [OK] On-device snapshot cron job repaired (/usr/local/bin/gadnet-backup)"
            ;;
        *"gadnet-backup --all"*)
            log "INFO" "  [OK] On-device snapshot cron job already configured"
            ;;
        *)
            echo "45 2 * * * /usr/local/bin/gadnet-backup --all >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for on-device snapshot (daily at 02:45)"
            ;;
    esac

    case "$_crontab_content" in
        *"gadnet-backup-config-warn.sh"*)
            log "INFO" "  [OK] Backup-config warn cron job already configured"
            ;;
        *)
            echo "0 6 * * * /usr/local/sbin/gadnet-backup-config-warn.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for backup-config warn (daily at 06:00)"
            ;;
    esac

    case "$_crontab_content" in
        *"gadnet-backup-restore-smoketest.sh"*)
            log "INFO" "  [OK] Backup restore smoketest cron job already configured"
            ;;
        *)
            echo "30 4 * * 0 /usr/local/sbin/gadnet-backup-restore-smoketest.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for backup restore smoketest (Sun 04:30)"
            ;;
    esac

    case "$_crontab_content" in
        *"gadnet-lbu-drift-check.sh"*)
            log "INFO" "  [OK] LBU drift detector cron job already configured"
            ;;
        *)
            echo "45 4 * * 0 /usr/local/sbin/gadnet-lbu-drift-check.sh >/dev/null 2>&1" >> /etc/crontabs/root
            log "INFO" "  [OK] Cron job added for LBU drift detector (Sun 04:45)"
            ;;
    esac

    lbu_out=$(lbu include /etc/crontabs/root 2>&1) || log "DEBUG" "    /etc/crontabs/root LBU: ${lbu_out:-skipped}"

    if command -v rc-update >/dev/null 2>&1; then
        rc-update add crond default 2>/dev/null || true
        log "INFO" "  [OK] Crond service enabled in default runlevel"
    fi

    mkdir -p /etc/gadnet/certs 2>/dev/null || true
    if [ ! -f /etc/gadnet/certs/.keep ]; then
        touch /etc/gadnet/certs/.keep
        log "INFO" "Created .keep marker in /etc/gadnet/certs"
    fi

    mkdir -p /etc/apk 2>/dev/null || true

    mkdir -p /etc/apk/protected_paths.d 2>/dev/null || true
    chmod 755 /etc/apk/protected_paths.d 2>/dev/null || true

    if [ ! -f /etc/apk/protected_paths.d/lbu.list ]; then
        touch /etc/apk/protected_paths.d/lbu.list
        chmod 644 /etc/apk/protected_paths.d/lbu.list
        log "INFO" "Created empty lbu.list file for LBU includes"
    fi

    for _upd_excl in \
        "-var/lib/gadnet/updates" \
        "-opt/gadnet/.api.new" \
        "-opt/gadnet/.api.prev" \
        "-var/lib/gadnet/backups" \
        "-var/lib/gadnet/history"; do
        if ! grep -qx "$_upd_excl" /etc/apk/protected_paths.d/lbu.list 2>/dev/null; then
            echo "$_upd_excl" >> /etc/apk/protected_paths.d/lbu.list
            log "INFO" "  LBU exclude: ${_upd_excl}"
        fi
    done

    log "INFO" "Configuring LBU media BEFORE lbu include operations..."
    mkdir -p /etc/lbu 2>/dev/null || true
    local media_name="${lbu_media##*/}"
    echo "LBU_MEDIA=${media_name}" > /etc/lbu/lbu.conf
    echo "BACKUP_LIMIT=${LBU_BACKUP_LIMIT:-2}" >> /etc/lbu/lbu.conf
    log "INFO" "[OK] LBU configured: LBU_MEDIA=${media_name}"

    if [ ! -f /etc/lbu/lbu.conf ]; then
        log "ERROR" "CRITICAL: /etc/lbu/lbu.conf was not created!"
        log "ERROR" "LBU commit will fail without configuration"
        return 1
    fi

    if ! grep -q "^LBU_MEDIA=" /etc/lbu/lbu.conf 2>/dev/null; then
        log "ERROR" "CRITICAL: LBU_MEDIA not set in /etc/lbu/lbu.conf!"
        log "ERROR" "Content of /etc/lbu/lbu.conf:"
        while IFS= read -r line; do
            log "ERROR" "  $line"
        done < /etc/lbu/lbu.conf
        return 1
    fi

    log "INFO" "LBU configuration verified:"
    while IFS= read -r line; do
        log "INFO" "  $line"
    done < /etc/lbu/lbu.conf

    log "INFO" "Copying system.conf to /etc/gadnet for persistence..."
    if [ -f /opt/gadnet/config/system.conf ]; then
        mkdir -p /etc/gadnet 2>/dev/null || true
        if cp /opt/gadnet/config/system.conf /etc/gadnet/system.conf 2>&1; then
            chmod 644 /etc/gadnet/system.conf
            log "INFO" "[OK]system.conf copied to /etc/gadnet for LBU persistence"
        else
            log "ERROR" "CRITICAL: Failed to copy system.conf to /etc/gadnet"
            log "ERROR" "Stage 2 will fail after reboot without this file!"
            return 1
        fi
    else
        log "ERROR" "CRITICAL: Source system.conf not found at /opt/gadnet/config/system.conf"
        return 1
    fi

    log "INFO" "Including critical system directories in LBU overlay..."

    local lbu_out
    local lbu_list="/etc/apk/protected_paths.d/lbu.list"

    log "INFO" "  Adding /etc/gadnet to LBU..."
    safe_lbu_add "/etc/gadnet" "true"
    log "INFO" "  [OK] /etc/gadnet added to LBU"

    log "INFO" "  Adding /etc/init.d to LBU..."
    safe_lbu_add "/etc/init.d" "true"
    log "INFO" "  [OK] /etc/init.d added to LBU"

    log "INFO" "  Adding /etc/machine-id to LBU..."
    safe_lbu_add "/etc/machine-id" "true"
    log "INFO" "  [OK] /etc/machine-id added to LBU"

    log "INFO" "  Adding /var/lib/gadnet to LBU..."
    safe_lbu_add "/var/lib/gadnet" "true"
    log "INFO" "  [OK] /var/lib/gadnet added to LBU"

    log "INFO" "  Adding /etc/unbound to LBU..."
    safe_lbu_add "/etc/unbound" "true"
    log "INFO" "  [OK] /etc/unbound added to LBU"

    log "INFO" "  Adding /var/lib/unbound to LBU..."
    safe_lbu_add "/var/lib/unbound" "true"
    log "INFO" "  [OK] /var/lib/unbound (DNSSEC anchor) added to LBU"

    log "INFO" "  Adding optional directories to LBU..."
    lbu_out=$(lbu include /etc/hostname 2>&1) || log "DEBUG" "    /etc/hostname: ${lbu_out:-skipped}"
    lbu_out=$(lbu include /etc/gadnet/certs 2>&1) || log "DEBUG" "    /etc/gadnet/certs: ${lbu_out:-skipped}"

    log "INFO" "Including /opt/gadnet in LBU for deployment files persistence..."
    mkdir -p /opt/gadnet 2>/dev/null || true
    safe_lbu_add "/opt/gadnet" "true"
    log "INFO" "  [OK] /opt/gadnet added to LBU"

    log "INFO" "Verifying system.conf for LBU persistence..."
    if [ -f /etc/gadnet/system.conf ]; then
        log "INFO" "[OK]system.conf found at /etc/gadnet/system.conf"
        log "INFO" "  This file will be persisted via LBU overlay"
        log "INFO" "  Stage 2 will load configuration from this file after reboot"

        local conf_validation_failed=0
        for var_check in REDIS_HOST REDIS_PORT ROUTER_IP ROUTER_SUBNET; do
            if ! grep -q "^export ${var_check}=" /etc/gadnet/system.conf 2>/dev/null; then
                log "ERROR" "system.conf is missing critical variable: $var_check"
                conf_validation_failed=1
            fi
        done

        if [ "$conf_validation_failed" -eq 1 ]; then
            log "ERROR" "system.conf validation failed - LBU will persist incomplete config!"
            log "ERROR" "Stage 2 will likely fail after reboot due to missing variables"
        else
            log "INFO" "[OK]system.conf validated - all critical variables present"
        fi
    else
        log "ERROR" "=========================================="
        log "ERROR" "CRITICAL: system.conf NOT FOUND in /etc/gadnet/"
        log "ERROR" "=========================================="
        log "ERROR" "LBU will commit but Stage 2 WILL FAIL after reboot!"
        log "ERROR" "Expected: /etc/gadnet/system.conf"
        log "ERROR" "This file should have been copied by user-setup.sh"
        log "ERROR" "Troubleshooting:"
        log "ERROR" "  1. Check if user-setup.sh ran successfully"
        log "ERROR" "  2. Verify source exists: /opt/gadnet/config/system.conf"
        log "ERROR" "  3. Check user-setup.sh log output above"
        log "ERROR" "=========================================="
    fi

    mkdir -p /var/lib/gadnet/logs 2>/dev/null || true
    if lbu_out=$(lbu include /var/lib/gadnet/logs 2>&1); then
        log "INFO" "Added GADNET logs directory to LBU includes"
        [ -n "$lbu_out" ] && log "DEBUG" "  LBU: $lbu_out"
    else
        log "DEBUG" "Could not add /var/lib/gadnet/logs to LBU: ${lbu_out:-<empty>}"
    fi

    mkdir -p /etc/zt-keys 2>/dev/null || true
    chmod 755 /etc/zt-keys
    if [ ! -f /etc/zt-keys/README ]; then
        cat > /etc/zt-keys/README << 'EOF'
GADNET Encryption Keys Directory
=================================
This directory stores master encryption keys for the GADNET system.
Keys are generated automatically by the application after Stage 2.

WARNING: DO NOT manually edit files in this directory!
Loss of encryption keys will result in inability to decrypt data.

Directory Contents:
- master.key: Master encryption key (generated in Stage 2)
- rotated/: Previous keys for decryption of old data
- kdf.salt: Key derivation salt

This README ensures the directory is included in Alpine LBU overlay.
EOF
        chmod 644 /etc/zt-keys/README
        log "INFO" "Created README in /etc/zt-keys for LBU inclusion"
    fi
    log "INFO" "  Adding /etc/zt-keys to LBU..."
    if ! safe_lbu_add "/etc/zt-keys" "true"; then
        log "ERROR" "Failed to add /etc/zt-keys to LBU - critical failure!"
        log "ERROR" "Encryption keys will NOT persist across reboots!"
        return 1
    fi
    log "INFO" "  [OK] /etc/zt-keys added to LBU"

    if [ -d /etc/hostapd ]; then
        log "INFO" "  Adding /etc/hostapd to LBU..."
        safe_lbu_add "/etc/hostapd" "false"
        log "INFO" "  [OK] /etc/hostapd added to LBU"
    else
        log "WARN" "/etc/hostapd directory not found - skipping LBU add"
    fi

    log "INFO" "  Adding Redis configuration to LBU..."
    safe_lbu_add "/etc/redis.conf" "false"
    log "INFO" "  [OK] Redis configuration added to LBU"

    mkdir -p /var/lib/redis 2>/dev/null || true
    safe_lbu_add "/var/lib/redis" "false"
    log "INFO" "  [OK] Redis data directory added to LBU"

    if [ -d /etc/dnsmasq.d ]; then
        log "INFO" "  Adding /etc/dnsmasq.d to LBU (BACKUP-MED-02)..."
        safe_lbu_add "/etc/dnsmasq.d" "false"
        log "INFO" "  [OK] /etc/dnsmasq.d added to LBU"
    else
        log "DEBUG" "  /etc/dnsmasq.d not present yet, skipping LBU include"
    fi

    if [ -f /etc/dnsmasq.conf ]; then
        log "INFO" "  Adding /etc/dnsmasq.conf to LBU (BACKUP-MED-02)..."
        safe_lbu_add "/etc/dnsmasq.conf" "false"
        log "INFO" "  [OK] /etc/dnsmasq.conf added to LBU"
    fi

    if [ -d /etc/dhcp ]; then
        log "INFO" "  Adding /etc/dhcp to LBU (BACKUP-MED-02 + zones)..."
        safe_lbu_add "/etc/dhcp" "true"
        log "INFO" "  [OK] /etc/dhcp added to LBU"
    fi

    log "INFO" "  Adding kernel module and sysctl configs to LBU..."
    safe_lbu_add "/etc/modules-load.d" "false"
    safe_lbu_add "/etc/sysctl.d" "false"
    log "INFO" "  [OK] Kernel module and sysctl configs added to LBU"

    log "INFO" "Including /etc/runlevels/ directory tree for persistence..."
    if ! safe_lbu_add "/etc/runlevels" "true"; then
        log "ERROR" "CRITICAL: safe_lbu_add failed for /etc/runlevels!"
        log "ERROR" "Runlevel symlinks will NOT persist across reboot!"
        return 1
    fi

    local lbu_list="/etc/apk/protected_paths.d/lbu.list"
    if ! grep -qF "+etc/runlevels" "$lbu_list" 2>/dev/null; then
        log "ERROR" "CRITICAL: /etc/runlevels not in lbu.list after safe_lbu_add!"
        log "ERROR" "Attempting emergency manual addition..."

        echo "+etc/runlevels" >> "$lbu_list" 2>/dev/null

        if ! grep -qF "+etc/runlevels" "$lbu_list" 2>/dev/null; then
            log "ERROR" "FATAL: Cannot add /etc/runlevels to lbu.list!"
            log "ERROR" "LBU persistence is broken - cannot continue"
            return 1
        else
            log "INFO" "[EMERGENCY FIX] +etc/runlevels manually added to lbu.list"
        fi
    else
        log "INFO" "  [VERIFIED] /etc/runlevels confirmed in lbu.list"
    fi
    log "INFO" "  [OK] /etc/runlevels/ added to LBU"

    local missing_symlinks=0
    if [ ! -L /etc/runlevels/boot/load-bridge-modules ]; then
        log "ERROR" "  [FAIL]Critical symlink missing: /etc/runlevels/boot/load-bridge-modules"
        missing_symlinks=$((missing_symlinks + 1))
    else
        log "INFO" "  [OK] Verified: load-bridge-modules symlink exists in boot runlevel"

        local symlink_path="/etc/runlevels/boot/load-bridge-modules"
        if [ -L "$symlink_path" ]; then
            local target_file
            target_file=$(readlink -f "$symlink_path") || true
            if [ -f "$target_file" ]; then
                if [ -x "$target_file" ]; then
                    log "INFO" "  [OK] Target file is executable: $target_file"
                else
                    log "ERROR" "  [FAIL]Target file NOT executable: $target_file"
                    chmod +x "$target_file" 2>/dev/null || true
                    log "INFO" "  ->Applied chmod +x to $target_file"
                fi
            else
                log "ERROR" "  [FAIL]Symlink target does not exist or is not a file: $target_file"
                missing_symlinks=$((missing_symlinks + 1))
            fi
        else
            log "ERROR" "  [FAIL]Symlink does not exist: $symlink_path"
            missing_symlinks=$((missing_symlinks + 1))
        fi
    fi

    if [ ! -L /etc/runlevels/default/first-boot-stage2 ]; then
        log "WARN" "  Symlink missing: /etc/runlevels/default/first-boot-stage2"
    else
        log "INFO" "  [OK] Verified: first-boot-stage2 symlink exists in default runlevel"
    fi

    if [ ! -L /etc/runlevels/default/gadnet ]; then
        log "WARN" "  Symlink missing: /etc/runlevels/default/gadnet (will be created later)"
    fi

    if [ $missing_symlinks -gt 0 ]; then
        log "ERROR" "Critical runlevel symlinks are missing - system may not boot correctly!"
        return 1
    fi

    log "INFO" "  Adding additional system directories to LBU..."
    lbu_out=$(lbu include /etc/udev/rules.d 2>&1) || log "DEBUG" "    /etc/udev/rules.d: ${lbu_out:-skipped}"

    mkdir -p /var/log/redis 2>/dev/null || true
    lbu_out=$(lbu include /var/log/redis 2>&1) || log "DEBUG" "    /var/log/redis: ${lbu_out:-skipped}"

    mkdir -p /etc/local.d 2>/dev/null || true
    if lbu_out=$(lbu include /etc/local.d 2>&1); then
        log "INFO" "  [OK] /etc/local.d/ added to LBU for emergency recovery scripts"
        [ -n "$lbu_out" ] && log "DEBUG" "    LBU: $lbu_out"
    else
        log "DEBUG" "    /etc/local.d: ${lbu_out:-skipped}"
    fi

    log "INFO" "Creating LBU configuration marker..."
    touch /etc/gadnet/.lbu-configured
    chmod 644 /etc/gadnet/.lbu-configured
    if lbu_out=$(lbu include /etc/gadnet/.lbu-configured 2>&1); then
        log "INFO" "  [OK] .lbu-configured marker created and added to LBU"
        [ -n "$lbu_out" ] && log "DEBUG" "    LBU: $lbu_out"
    else
        log "DEBUG" "  .lbu-configured marker: ${lbu_out:-skipped}"
    fi

    if [ -f "${lbu_media}/cmdline.txt" ]; then
        log "INFO" "Adding apkovl parameter to cmdline.txt (keeping SYS mode)..."
        _fin_boot_media_rw_begin

        if ! cp "${lbu_media}/cmdline.txt" "${lbu_media}/cmdline.txt.backup" 2>/dev/null; then
            log "WARN" "  Could not write ${lbu_media}/cmdline.txt.backup - boot media may be read-only"
        fi

        local cmdline
        cmdline=$(tr -d '\n' < "${lbu_media}/cmdline.txt" | sed 's/  */ /g' | sed 's/ $//') || true
        log "INFO" "  Original cmdline: $cmdline"

        if ! echo "$cmdline" | grep -q "root="; then
            log "WARN" "  cmdline.txt missing root= parameter - system may not boot!"
            log "WARN" "  Expected: root=/dev/mmcblk0p2 rootfstype=ext4"
        fi

        if ! echo "$cmdline" | grep -q "apkovl="; then
            cmdline="$cmdline apkovl=/media/${media_name}/gadnet.apkovl.tar.gz"
            log "INFO" "  Added apkovl parameter for LBU overlay"
        else
            log "INFO" "  apkovl parameter already present"
        fi

        cmdline=$(echo "$cmdline" | sed 's/  */ /g' | sed 's/^ //' | sed 's/ $//')

        log "INFO" "  Updated cmdline (SYS + overlay): $cmdline"

        if ! printf '%s' "$cmdline" > "${lbu_media}/cmdline.txt" 2>/dev/null; then
            log "ERROR" "Failed to write ${lbu_media}/cmdline.txt"
            log "ERROR" "  Without apkovl= the next boot ignores the overlay and re-runs Stage 1"
            log "ERROR" "  Boot media mount state:"
            grep " ${lbu_media} " /proc/mounts 2>/dev/null | while read -r _mnt_line; do
                log "ERROR" "    $_mnt_line"
            done
            log "ERROR" "  A read-only mount here means another writer closed the FAT rw window"
            _fin_boot_media_rw_end
            return 1
        fi
        _fin_boot_media_rw_end
        log "INFO" "[OK] cmdline.txt updated with apkovl parameter (SYS mode preserved)"
        log "INFO" "  System will boot from root partition and load LBU overlay"
    else
        log "INFO" "No cmdline.txt found (not Raspberry Pi or using different boot method)"
    fi

    if [ -f /etc/update-extlinux.conf ]; then
        log "INFO" "Configuring extlinux boot parameters for overlay loading..."

        if ! grep -q "apkovl=" /etc/update-extlinux.conf; then
            local current_opts
            current_opts=$(grep "^default_kernel_opts=" /etc/update-extlinux.conf | cut -d'"' -f2) || true
            sed -i "s/^default_kernel_opts=.*/default_kernel_opts=\"${current_opts} apkovl=\/media\/${media_name}\/gadnet.apkovl.tar.gz ovl_dev=\/dev\/${media_name}\"/" /etc/update-extlinux.conf

            update-extlinux 2>/dev/null || true
            log "INFO" "  Updated extlinux configuration with apkovl parameter"
        else
            log "INFO" "  apkovl parameter already present in extlinux config"
        fi
    fi

    if ! create_lbu_wrapper; then
        log "WARN" "Failed to create LBU wrapper, continuing without auto-sync"
    fi

    log "INFO" "Installing LBU pre-commit verification hook..."
    mkdir -p /etc/lbu/pre-package.d 2>/dev/null || true

    local hook_source="${GADNET_DEPLOYMENT_DIR}/lbu-hooks/99-verify-critical-files.sh"
    if [ -f "$hook_source" ]; then
        cp "$hook_source" /etc/lbu/pre-package.d/99-verify-critical-files.sh
        chmod +x /etc/lbu/pre-package.d/99-verify-critical-files.sh
        log "INFO" "  [OK] LBU pre-commit hook installed"
        log "INFO" "  ->Will verify critical files before each overlay commit"
    else
        log "INFO" "  Pre-commit hook not found in deployment files, creating basic version..."
        cat > /etc/lbu/pre-package.d/99-verify-critical-files.sh << 'HOOK_EOF'
#!/bin/sh
# Basic LBU pre-commit verification
if [ -f /etc/gadnet/.stage1-completed ]; then
    # Verify critical files exist
    for f in /etc/gadnet/config.env /etc/init.d/gadnet /etc/redis.conf; do
        if [ ! -e "$f" ]; then
            echo "ERROR: Critical file missing: $f" >&2
            exit 1
        fi
    done
fi
exit 0
HOOK_EOF
        chmod +x /etc/lbu/pre-package.d/99-verify-critical-files.sh
        log "INFO" "  [OK] Basic pre-commit hook created"
    fi

    if lbu_out=$(lbu include /etc/lbu 2>&1); then
        log "INFO" "  [OK] /etc/lbu (hook directory) added to LBU"
        [ -n "$lbu_out" ] && log "DEBUG" "    LBU: $lbu_out"
    else
        log "DEBUG" "  /etc/lbu: ${lbu_out:-skipped}"
    fi

    local hostname=$(hostname)
    log "INFO" "Creating overlay symlinks for hostname protection..."
    log "INFO" "  Current hostname: $hostname"

    if [ "$hostname" != "alpine" ]; then
        log "INFO" "  Creating symlink: alpine.apkovl.tar.gz ->${hostname}.apkovl.tar.gz"
        (cd "$lbu_media" && ln -sf "${hostname}.apkovl.tar.gz" "alpine.apkovl.tar.gz" 2>/dev/null) || true
    fi

    if [ "$hostname" != "localhost" ]; then
        log "INFO" "  Creating symlink: localhost.apkovl.tar.gz ->${hostname}.apkovl.tar.gz"
        (cd "$lbu_media" && ln -sf "${hostname}.apkovl.tar.gz" "localhost.apkovl.tar.gz" 2>/dev/null) || true
    fi

    if [ "$hostname" != "gadnet" ]; then
        log "INFO" "  Creating symlink: gadnet.apkovl.tar.gz ->${hostname}.apkovl.tar.gz"
        (cd "$lbu_media" && ln -sf "${hostname}.apkovl.tar.gz" "gadnet.apkovl.tar.gz" 2>/dev/null) || true
    fi

    local symlink_count=0
    for link in alpine localhost gadnet; do
        if [ -L "${lbu_media}/${link}.apkovl.tar.gz" ] || [ "$link" = "$hostname" ]; then
            symlink_count=$((symlink_count + 1))
        fi
    done
    log "INFO" "  [OK] Created/verified $symlink_count overlay access points"

    cleanup_overlay_before_lbu_commit

    log "INFO" "Cleaning /tmp before LBU commit..."
    local tmp_before=$(df -m /tmp 2>/dev/null | awk 'NR==2 {print int($4)}')
    rm -rf /tmp/apk.* /tmp/.apk.* /tmp/pip-* /tmp/__pycache__ 2>/dev/null || true
    find /tmp -name "*.log" -mmin +30 -delete 2>/dev/null || true
    local tmp_after=$(df -m /tmp 2>/dev/null | awk 'NR==2 {print int($4)}')
    log "INFO" "  /tmp: ${tmp_before:-?}MB -> ${tmp_after:-?}MB free (freed $((${tmp_after:-0} - ${tmp_before:-0}))MB)"

    if [ -d "${lbu_media}/cache" ]; then
        local cache_size=$(du -sm "${lbu_media}/cache" 2>/dev/null | awk '{print $1}')
        if [ "${cache_size:-0}" -gt 10 ]; then
            log "INFO" "Cleaning APK cache on boot media (${cache_size}MB)..."
            rm -rf "${lbu_media}/cache"/*
            log "INFO" "  [OK] Freed ~${cache_size}MB on boot media"
        fi
    fi

    log "INFO" "Validating disk space on boot media before LBU commit..."

    local overlay_estimate_mb
    overlay_estimate_mb=$(du -sm /etc/gadnet /var/lib/gadnet /etc/init.d /etc/runlevels /etc/zt-keys /etc/redis.conf /var/lib/redis 2>/dev/null | awk '{sum+=$1} END {print int(sum)}')
    if [ -n "${OPT_GADNET_SIZE_MB:-}" ]; then
        overlay_estimate_mb=$((overlay_estimate_mb + OPT_GADNET_SIZE_MB))
    else
        overlay_estimate_mb=$((overlay_estimate_mb + $(du -sm /opt/gadnet 2>/dev/null | awk '{print int($1)}')))
    fi
    local required_mb=$(( (overlay_estimate_mb * 2 / 3) + 50 ))
    log "INFO" "  Overlay estimate: ${overlay_estimate_mb}MB uncompressed, ${required_mb}MB required (with margin)"

    local available_mb=$(df -m "$lbu_media" 2>/dev/null | awk 'NR==2 {print int($4)}')

    if [ -z "$available_mb" ] || [ "$available_mb" -eq 0 ]; then
        log "ERROR" "Failed to determine available disk space on $lbu_media"
        log "ERROR" "Check: df -h $lbu_media"
        return 1
    fi

    if [ "$available_mb" -lt "$required_mb" ]; then
        log "ERROR" "INSUFFICIENT DISK SPACE on boot media: $lbu_media"
        log "ERROR" "  Available: ${available_mb}MB"
        log "ERROR" "  Required:  ${required_mb}MB"
        log "ERROR" "  Shortage:  $((required_mb - available_mb))MB"
        log_separator
        log "ERROR" "Cannot commit LBU overlay without sufficient space!"
        log "ERROR" "Please free up space on boot media or use larger SD card"
        log "ERROR" "Check: df -h $lbu_media"
        return 1
    fi

    log "INFO" "  [OK] Disk space validated: ${available_mb}MB available (${required_mb}MB required)"
    log "INFO" "  Margin: $((available_mb - required_mb))MB free after commit"

    local tmp_available_mb=$(df -m /tmp 2>/dev/null | awk 'NR==2 {print int($4)}')
    local tmp_total_mb=$(df -m /tmp 2>/dev/null | awk 'NR==2 {print int($2)}')
    log "INFO" "  /tmp: ${tmp_available_mb:-?}MB available of ${tmp_total_mb:-?}MB total (tmpfs)"
    if [ "${tmp_available_mb:-0}" -lt 200 ]; then
        log "WARN" "  /tmp has less than 200MB free - TMPDIR will be redirected to boot media"
    fi

    log "INFO" "Creating Stage 1 completion flag BEFORE LBU commit: $STAGE1_COMPLETED_FLAG"

    local flag_dir="$(dirname "$STAGE1_COMPLETED_FLAG")"
    if [ ! -d "$flag_dir" ]; then
        log "WARN" "Parent directory $flag_dir does not exist, creating..."
        mkdir -p "$flag_dir" 2>/dev/null || true
    fi

    if touch "$STAGE1_COMPLETED_FLAG" 2>/dev/null; then
        chmod 644 "$STAGE1_COMPLETED_FLAG"
        log "INFO" "  [OK] Stage 1 completion flag created successfully"

        log "INFO" "  Force-adding .stage1-completed to overlay using lbu add..."
        lbu add "$STAGE1_COMPLETED_FLAG" 2>/dev/null || true
        lbu add /etc/gadnet 2>/dev/null || true

        safe_lbu_add "$STAGE1_COMPLETED_FLAG" "true"

        log "INFO" "  [OK] .stage1-completed added to LBU (verification after commit)"
    else
        log "ERROR" "CRITICAL: Failed to create completion flag at $STAGE1_COMPLETED_FLAG"
        log "ERROR" "Stage 2 will not run after reboot!"
        return 1
    fi

    log "INFO" "Saving boot_id for restart verification..."
    local boot_id_file="/etc/gadnet/.stage1-boot-id"
    if cat /proc/sys/kernel/random/boot_id > "$boot_id_file" 2>/dev/null; then
        chmod 644 "$boot_id_file"
        log "INFO" "  [OK] Boot ID saved: $(cat "$boot_id_file")"
        lbu_out=$(lbu include "$boot_id_file" 2>&1) || log "DEBUG" "    boot_id LBU: ${lbu_out:-skipped}"
    else
        log "WARN" "Failed to save boot_id - restart verification will use fallback methods"
    fi

    log "INFO" "═══════════════════════════════════════════════════════"
    log "INFO" "PRE-COMMIT VALIDATION - Verifying critical configuration"
    log "INFO" "═══════════════════════════════════════════════════════"
    local precommit_errors=0

    log "INFO" "  [CHECK 1/2] Verifying server.key permissions..."
    if [ -f "/etc/gadnet/certs/server.key" ]; then
        local key_perms=$(stat -c %a "/etc/gadnet/certs/server.key" 2>/dev/null || echo "000")
        if [ "$key_perms" = "640" ]; then
            log "INFO" "    [OK] server.key has correct permissions: 640"
        else
            log "WARN" "    [WARN] server.key has incorrect permissions: $key_perms (expected 640)"
            log "WARN" "    [AUTO-FIX] Correcting permissions before commit (640 root:gadnet — 600 EACCESes the openssl subprocess)..."
            if chmod 640 "/etc/gadnet/certs/server.key" 2>&1; then
                chown root:gadnet "/etc/gadnet/certs/server.key" 2>/dev/null || true
                log "INFO" "    [OK] Permissions corrected to 640"
            else
                log "ERROR" "    [FAIL] Failed to correct permissions"
                precommit_errors=$((precommit_errors + 1))
            fi
        fi
    else
        log "ERROR" "    [FAIL] server.key not found at /etc/gadnet/certs/server.key"
        precommit_errors=$((precommit_errors + 1))
    fi

    log "INFO" "  [CHECK 2/2] Verifying service files are executable..."
    local exec_errors=0
    for service in gadnet redis; do
        if [ -f "/etc/init.d/$service" ]; then
            if [ ! -x "/etc/init.d/$service" ]; then
                log "WARN" "    [WARN] $service not executable, fixing..."
                if chmod +x "/etc/init.d/$service" 2>&1; then
                    log "INFO" "    [OK] Made $service executable"
                else
                    log "ERROR" "    [FAIL] Failed to make $service executable"
                    exec_errors=$((exec_errors + 1))
                fi
            fi
        fi
    done
    if [ $exec_errors -eq 0 ]; then
        log "INFO" "    [OK] All service files are executable"
    else
        log "ERROR" "    [FAIL] $exec_errors service files could not be made executable"
        precommit_errors=$((precommit_errors + 1))
    fi

    if [ $precommit_errors -eq 0 ]; then
        log "INFO" "  [OK] Pre-commit validation passed - ready for LBU commit"
    else
        log "ERROR" "  [FAIL] Pre-commit validation found $precommit_errors errors"
        log "ERROR" "  Configuration may be incomplete in overlay"
    fi
    log "INFO" "═══════════════════════════════════════════════════════"

    if [ -f "$lbu_list" ]; then
        sort -u "$lbu_list" -o "$lbu_list"
        log "INFO" "Deduplicated lbu.list entries before commit"
        log "INFO" "LBU list contains $(wc -l < "$lbu_list") paths"
    fi

    log "INFO" "═══════════════════════════════════════════════════════"
    log "INFO" "PRE-COMMIT LBU.LIST VERIFICATION"
    log "INFO" "═══════════════════════════════════════════════════════"

    if [ ! -f "$lbu_list" ]; then
        log "ERROR" "CRITICAL: $lbu_list does not exist!"
        log "ERROR" "Creating emergency lbu.list with critical paths..."
        touch "$lbu_list"
    fi

    local list_size=$(wc -l < "$lbu_list" 2>/dev/null || echo 0)
    if [ "$list_size" -lt 5 ]; then
        log "ERROR" "CRITICAL: lbu.list has only $list_size entries (minimum 5 required)"
        log "ERROR" "Contents of lbu.list:"
        head -20 "$lbu_list" 2>/dev/null | while IFS= read -r line; do
            log "ERROR" "  $line"
        done
        log "ERROR" "Attempting emergency repair of lbu.list..."
    fi

    local required_paths="etc/gadnet etc/init.d var/lib/gadnet etc/zt-keys etc/gadnet/.stage1-completed"
    local missing_count=0
    local repair_needed=0

    for path in $required_paths; do
        if ! grep -q "^+${path}$" "$lbu_list" 2>/dev/null; then
            log "ERROR" "MISSING in lbu.list: +$path"
            missing_count=$((missing_count + 1))
        fi
    done

    if [ $missing_count -gt 0 ]; then
        log "ERROR" "CRITICAL: $missing_count required paths missing from lbu.list"
        log "ERROR" "Attempting EMERGENCY REPAIR of lbu.list..."
        repair_needed=1

        for path in etc/gadnet etc/init.d var/lib/gadnet etc/zt-keys etc/gadnet/.stage1-completed \
                    opt/gadnet etc/hostapd etc/redis.conf var/lib/redis etc/modules-load.d \
                    etc/sysctl.d etc/runlevels etc/passwd etc/group etc/shadow etc/lbu; do
            if [ -e "/$path" ] || [ "$path" = "etc/gadnet/.stage1-completed" ]; then
                if ! grep -q "^+${path}$" "$lbu_list" 2>/dev/null; then
                    echo "+$path" >> "$lbu_list"
                    log "INFO" "  [EMERGENCY] Added: +$path"
                fi
            fi
        done

        sort -u "$lbu_list" -o "$lbu_list"
        local new_size=$(wc -l < "$lbu_list" 2>/dev/null || echo 0)
        log "INFO" "Emergency repair complete: lbu.list now has $new_size entries"
    else
        log "INFO" "[OK] All $missing_count required paths present in lbu.list"
    fi

    local session_exclude="-var/lib/gadnet/encrypted/session"
    if ! grep -qF "$session_exclude" "$lbu_list" 2>/dev/null; then
        echo "$session_exclude" >> "$lbu_list"
        log "INFO" "  [OK] Excluded var/lib/gadnet/encrypted/session from LBU (ephemeral session tokens)"
    fi

    local venv_exclude="-opt/gadnet/venv"
    if ! grep -qxF "$venv_exclude" "$lbu_list" 2>/dev/null; then
        echo "$venv_exclude" >> "$lbu_list"
        log "INFO" "  [OK] Excluded opt/gadnet/venv from LBU (lives on the ext4 root; not updated at runtime)"
    fi

    local device_cache_exclude="-var/lib/gadnet/encrypted/device-cache"
    if ! grep -qF "$device_cache_exclude" "$lbu_list" 2>/dev/null; then
        echo "$device_cache_exclude" >> "$lbu_list"
        log "INFO" "  [OK] Excluded var/lib/gadnet/encrypted/device-cache from LBU (rebuildable device fingerprint cache)"
    fi

    list_size=$(wc -l < "$lbu_list" 2>/dev/null || echo 0)
    if [ "$list_size" -lt 5 ]; then
        log "ERROR" "CRITICAL: lbu.list still has only $list_size entries after repair!"
        log "ERROR" "LBU commit will likely produce empty overlay!"
    else
        log "INFO" "[OK] lbu.list verification passed ($list_size entries)"
    fi

    if ! validate_service_files_before_lbu; then
        log "ERROR" "Service files validation failed - LBU commit may produce broken overlay"
        log "ERROR" "Continuing anyway but services may fail after reboot"
    fi

    log "INFO" "Applying restrictive permissions to /etc/zt-keys..."
    if [ -d /etc/zt-keys ]; then
        chmod 750 /etc/zt-keys 2>/dev/null || true
        log "INFO" "  [OK] Set chmod 750 on /etc/zt-keys"
    fi
    if [ -f /etc/zt-keys/README ]; then
        chmod 644 /etc/zt-keys/README 2>/dev/null || true
        log "INFO" "  [OK] Set chmod 644 on /etc/zt-keys/README"
    fi

    log "INFO" "Includes staged for the single Stage 1 commit in prepare_restart()"

    log "INFO" "Stage 1 completion flag created and staged for the overlay"

    touch /tmp/.stage1-needs-restart
    chmod 644 /tmp/.stage1-needs-restart
    log "INFO" "Created restart-detection flag in tmpfs"

    rm -f "$STAGE1_IN_PROGRESS_FLAG"

    log "INFO" "Stage 1 completed successfully"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Stage 1 completed successfully"

    return 0
}
