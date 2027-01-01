#!/bin/bash

set -euo pipefail

_commit_lbu_inline_fallback() {
    local boot_media="$1"
    local lbu_list="/etc/apk/protected_paths.d/lbu.list"
    local overlay
    overlay="${boot_media}/$(hostname 2>/dev/null || echo gadnet).apkovl.tar.gz"

    if [ ! -f "$lbu_list" ]; then
        log "ERROR" "lbu.list missing ($lbu_list); cannot inline-rebuild overlay"
        return 1
    fi

    local list_tmp
    list_tmp="$(mktemp 2>/dev/null || echo /tmp/.lbu-inline-list)"
    sed -n 's/^+//p' "$lbu_list" > "$list_tmp"

    local staged="${overlay}.tmp.$$"
    if (cd / && tar --ignore-failed-read -czf "$staged" -T "$list_tmp" 2>/dev/null) \
        && gzip -t "$staged" 2>/dev/null && tar -tzf "$staged" >/dev/null 2>&1; then
        mv -f "$staged" "$overlay" 2>/dev/null && sync
        rm -f "$list_tmp" 2>/dev/null || true
        log "INFO" "[OK] Overlay rebuilt inline with --ignore-failed-read"
        return 0
    fi

    rm -f "$staged" "$list_tmp" 2>/dev/null || true
    log "ERROR" "Inline overlay rebuild failed"
    return 1
}

_commit_lbu_resilient() {
    local boot_media="$1"
    local attempts=3
    local i=1

    while [ "$i" -le "$attempts" ]; do
        log "INFO" "LBU commit attempt ${i}/${attempts}..."
        if timeout --kill-after=15 60 lbu commit -d 2>&1; then
            log "INFO" "[OK] LBU commit succeeded (attempt ${i})"
            return 0
        fi
        log "WARN" "LBU commit attempt ${i} failed (likely a file removed mid-tar); re-walking after settle"
        sync 2>/dev/null || true
        sleep 3
        i=$((i + 1))
    done

    local wrapper="/usr/local/sbin/lbu-commit-wrapper.sh"
    if [ -x "$wrapper" ]; then
        log "WARN" "Falling back to LBU wrapper (--ignore-failed-read tolerant commit)..."
        if timeout --kill-after=15 90 "$wrapper" commit -d 2>&1; then
            mount -o remount,rw,noatime "$boot_media" 2>/dev/null || true
            log "INFO" "[OK] LBU commit succeeded via wrapper fallback"
            return 0
        fi
        mount -o remount,rw,noatime "$boot_media" 2>/dev/null || true
        log "ERROR" "LBU wrapper fallback also failed"
    else
        log "WARN" "LBU wrapper not found at $wrapper; attempting inline --ignore-failed-read rebuild"
        if _commit_lbu_inline_fallback "$boot_media"; then
            return 0
        fi
    fi

    return 1
}

commit_final_lbu_overlay() {
    local boot_media="${BOOT_MEDIA_PATH:-/media/mmcblk0p1}"
    log "INFO" "Committing final configuration to Alpine LBU..."

    safe_lbu_include "/etc/gadnet" "true" || return 1
    safe_lbu_include "/etc/init.d" "true" || return 1
    safe_lbu_include "/etc/runlevels" "true" || return 1
    safe_lbu_include "/var/lib/gadnet" "true" || return 1
    safe_lbu_include "/etc/gadnet/certs" "true" || return 1

    local lbu_list="/etc/apk/protected_paths.d/lbu.list"
    if grep -q "^+etc/zt-keys" "$lbu_list" 2>/dev/null; then
        log "INFO" "/etc/zt-keys already in LBU (from Stage 1), skipping re-include"
        log "INFO" "  This avoids redundant permission changes and race conditions"
    else
        log "INFO" "/etc/zt-keys not in LBU yet, including now..."

        local original_perms="750"

        if [ -d /etc/zt-keys ]; then
            original_perms=$(stat -c %a /etc/zt-keys 2>/dev/null || echo "750")
            log "INFO" "  /etc/zt-keys exists with permissions: $original_perms"
        else
            mkdir -p /etc/zt-keys 2>/dev/null || true
            log "INFO" "  Created /etc/zt-keys (will use default permissions: 750)"
        fi

        chmod 755 /etc/zt-keys || {
            log "ERROR" "Failed to set temporary permissions on /etc/zt-keys"
            return 1
        }

        if ! lbu include /etc/zt-keys 2>&1; then
            log "ERROR" "Failed to include /etc/zt-keys in LBU"
            chmod "$original_perms" /etc/zt-keys 2>/dev/null || true
            return 1
        fi

        log "INFO" "  [OK] Included /etc/zt-keys in LBU (permissions will be restored after commit)"
    fi

    safe_lbu_include "/etc/redis.conf" "true" || return 1
    safe_lbu_include "/var/lib/redis" "true" || return 1

    safe_lbu_include "/etc/modules-load.d" "false"
    safe_lbu_include "/etc/sysctl.d" "false"
    safe_lbu_include "/etc/udev/rules.d" "false"

    mkdir -p /var/log/redis 2>/dev/null || true
    safe_lbu_include "/var/log/redis" "false"

    local _lbu_list="/etc/apk/protected_paths.d/lbu.list"
    local _excl
    for _excl in "-var/lib/gadnet/encrypted/session" "-var/lib/gadnet/encrypted/device-cache" "-var/lib/gadnet/encrypted/general/csrf_token_*"; do
        if ! grep -qF "$_excl" "$_lbu_list" 2>/dev/null; then
            echo "$_excl" >> "$_lbu_list"
            log "INFO" "  [OK] Excluded ${_excl#-} from LBU (rebuildable high-churn bucket)"
        fi
    done

    log "INFO" "Clearing Redis cache to prevent encryption mismatch..."
    if command -v redis-cli >/dev/null 2>&1; then
        local redis_password=""
        if [ -f /etc/gadnet/config.env ]; then
            redis_password=$(grep "^REDIS_PASSWORD=" /etc/gadnet/config.env | cut -d= -f2- | tr -d "'\"") || true
        fi
        if [ -n "$redis_password" ]; then
            export REDISCLI_AUTH="$redis_password"
        fi
        local cursor=0
        while true; do
            local result
            result=$(redis-cli SCAN "$cursor" MATCH "cache_meta:*" COUNT 100 2>/dev/null) || break
            cursor="${result%%$'\n'*}"
            local keys=""
            case "$result" in
                *$'\n'*) keys="${result#*$'\n'}" ;;
            esac
            if [ -n "$keys" ]; then
                echo "$keys" | xargs -r redis-cli DEL 2>/dev/null || true
            fi
            [ "$cursor" = "0" ] && break
        done
        cursor=0
        while true; do
            local result
            result=$(redis-cli SCAN "$cursor" MATCH "cache:*" COUNT 100 2>/dev/null) || break
            cursor="${result%%$'\n'*}"
            local keys=""
            case "$result" in
                *$'\n'*) keys="${result#*$'\n'}" ;;
            esac
            if [ -n "$keys" ]; then
                echo "$keys" | xargs -r redis-cli DEL 2>/dev/null || true
            fi
            [ "$cursor" = "0" ] && break
        done
        log "INFO" "  [OK] Redis cache cleared (using SCAN)"
    else
        log "WARN" "  redis-cli not available, skipping cache clear"
    fi

    local _old_tmpdir="${TMPDIR:-}"
    export TMPDIR="${boot_media}/.lbu-tmp"
    mkdir -p "$TMPDIR" 2>/dev/null && chmod 700 "$TMPDIR"
    log "INFO" "TMPDIR redirected to $TMPDIR for Stage 2 LBU commit"

    log "INFO" "Committing LBU overlay (this may take 5-10 seconds)..."
    if ! _commit_lbu_resilient "$boot_media"; then
        log "ERROR" "LBU commit failed or timed out"
        log "ERROR" "Configuration may not persist after reboot"
        rm -rf "${boot_media}/.lbu-tmp" 2>/dev/null || true
        if [ -n "$_old_tmpdir" ]; then export TMPDIR="$_old_tmpdir"; else unset TMPDIR; fi
        if [ -d /etc/zt-keys ]; then
            chmod 750 /etc/zt-keys 2>/dev/null || true
        fi
        return 1
    fi

    rm -rf "${boot_media}/.lbu-tmp" 2>/dev/null || true
    if [ -n "$_old_tmpdir" ]; then export TMPDIR="$_old_tmpdir"; else unset TMPDIR; fi

    log "INFO" "[OK] LBU commit completed successfully"

    log "INFO" "Restoring restrictive permissions to /etc/zt-keys..."
    if [ -d /etc/zt-keys ]; then
        chmod 750 /etc/zt-keys 2>/dev/null || true
        log "INFO" "  [OK] Restored chmod 750 on /etc/zt-keys"

        find /etc/zt-keys -type f -exec chmod 640 {} + 2>/dev/null || true
        log "INFO" "  [OK] Set chmod 640 on all key files in /etc/zt-keys"
    fi

    if ! verify_lbu_overlay_contents; then
        log "ERROR" "LBU overlay verification failed"
        log "ERROR" "Critical files may not persist after reboot"
        return 1
    fi

    if ! backup_encryption_keys; then
        log "ERROR" "Encryption key backup failed"
        log "ERROR" "Keys are in LBU overlay but not in physical backup"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Key backup failed - keys in LBU only"
    fi

    if ! backup_essential_config; then
        log "WARN" "Essential config backup failed - config is in LBU only"
    fi

    return 0
}

verify_system_ready() {
    log "INFO" "Performing final system readiness checks..."
    local system_ready=true

    if [ ! -f "${FIRST_BOOT_COMPLETED_FLAG:-/etc/gadnet/.first-boot-completed}" ]; then
        log "ERROR" "First-boot completion flag missing after creation"
        system_ready=false
    fi

    local boot_media="${BOOT_MEDIA_PATH:-/media/mmcblk0p1}"
    local overlay_file="${boot_media}/gadnet.apkovl.tar.gz"
    if [ ! -f "$overlay_file" ]; then
        log "ERROR" "LBU overlay file not found: $overlay_file"
        system_ready=false
    fi

    if ! rc-service gadnet status >/dev/null 2>&1; then
        log "WARN" "GADNET service not running (may be starting)"
    fi

    if [ "$system_ready" = "false" ]; then
        log "ERROR" "System readiness checks failed"
        return 1
    fi

    log "INFO" "[OK] System readiness verified"
    return 0
}

display_success_message() {
    log "INFO" "Stage 2 completed successfully"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] First-Boot Setup Complete!"

    local router_ip_default="192.168.1.1"
    local router_ip="$router_ip_default"
    if [ -f "/etc/gadnet/system.conf" ]; then
        # shellcheck source=/dev/null
        if source "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" && load_system_conf_file /etc/gadnet/system.conf; then
            router_ip="${ROUTER_IP:-$router_ip_default}"
        fi
    fi

    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] ══════════════════════════════════════"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] GADNET is ready!"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Access URL: https://${router_ip}"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] ══════════════════════════════════════"
}

finalize_stage2() {
    log "INFO" "Finalizing Stage 2..."

    aggregate_service_logs

    report_service_status

    log "INFO" "Adding bridge-interfaces to default runlevel (first-boot complete)..."
    if rc-update add bridge-interfaces default 2>&1; then
        if [ -L "/etc/runlevels/default/bridge-interfaces" ]; then
            log "INFO" "  [OK] bridge-interfaces added to default runlevel"
        else
            log "WARN" "  [WARN] rc-update succeeded but symlink missing, creating manually..."
            ln -sf "/etc/init.d/bridge-interfaces" "/etc/runlevels/default/bridge-interfaces" 2>/dev/null || true
        fi
    else
        log "WARN" "  [WARN] rc-update failed (may already exist), verifying..."
        if [ -L "/etc/runlevels/default/bridge-interfaces" ]; then
            log "INFO" "  [OK] bridge-interfaces already in default runlevel"
        else
            log "WARN" "  [WARN] Creating symlink manually..."
            ln -sf "/etc/init.d/bridge-interfaces" "/etc/runlevels/default/bridge-interfaces" 2>/dev/null || true
        fi
    fi

    rm -f "${STAGE2_IN_PROGRESS_FLAG:-/etc/gadnet/.stage2-in-progress}"
    log "INFO" "Removed stage2-in-progress flag"

    rm -f "${STAGE1_COMPLETED_FLAG:-/etc/gadnet/.stage1-completed}"
    log "INFO" "Removed stage1-completed flag (pre-commit, persists in overlay)"

    if rc-update del first-boot-stage2 default 2>/dev/null; then
        log "INFO" "Removed first-boot-stage2 from default runlevel"
    else
        log "INFO" "first-boot-stage2 not in default runlevel (already removed)"
    fi

    rm -f /var/lib/gadnet/.stage2-attempted 2>/dev/null || true
    log "INFO" "Removed Stage 2 attempt flag (first-boot complete)"

    date -Iseconds > "${FIRST_BOOT_COMPLETED_FLAG:-/etc/gadnet/.first-boot-completed}"
    chmod 644 "${FIRST_BOOT_COMPLETED_FLAG:-/etc/gadnet/.first-boot-completed}"
    log "INFO" "Created first-boot completion flag: ${FIRST_BOOT_COMPLETED_FLAG:-/etc/gadnet/.first-boot-completed}"

    if ! commit_final_lbu_overlay; then
        log "ERROR" "Failed to commit final LBU overlay"
        rm -f "${FIRST_BOOT_COMPLETED_FLAG:-/etc/gadnet/.first-boot-completed}"
        log "INFO" "Removed .first-boot-completed marker after commit failure (re-run will recreate)"
        return 1
    fi

    if command -v write_provisioned_tombstone >/dev/null 2>&1; then
        write_provisioned_tombstone || true
    fi

    if ! verify_system_ready; then
        log "ERROR" "System readiness verification failed"
        return 1
    fi

    display_success_message

    return 0
}
