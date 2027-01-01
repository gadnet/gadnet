#!/bin/bash

set -euo pipefail

recover_service_files() {
    log "INFO" "Checking and recovering service files (init.d)..."
    local deployment_dir="${GADNET_HOME:-/opt/gadnet}/scripts/deployment"
    local recovered=0
    local failed=0

    for init in gadnet redis iptables-base iptables-zones; do
        local src="$deployment_dir/init.d/$init"
        local dst="/etc/init.d/$init"

        if [ -f "$dst" ]; then
            if grep -q "$(printf '\r')" "$dst" 2>/dev/null; then
                log "WARN" "  [CRLF] Found in init.d/$init - removing..."
                if tr -d '\r' < "$dst" > "${dst}.tmp" 2>/dev/null; then
                    mv "${dst}.tmp" "$dst"
                    chmod +x "$dst"
                    chown root:root "$dst"
                    log "INFO" "  [OK] CRLF removed from init.d/$init"
                    recovered=$((recovered + 1))
                fi
            fi

            if ! head -1 "$dst" | grep -qE '^#!/s?bin/(openrc-run|sh|bash)'; then
                log "WARN" "  [INVALID] init.d/$init has invalid shebang - recovering"
                if [ -f "$src" ]; then
                    cp "$src" "$dst" 2>/dev/null
                    tr -d '\r' < "$dst" > "${dst}.tmp" 2>/dev/null && mv "${dst}.tmp" "$dst"
                    chmod +x "$dst"
                    chown root:root "$dst"
                    log "INFO" "  [OK] Recovered init.d/$init from source"
                    recovered=$((recovered + 1))
                fi
            fi
        elif [ "$init" = "redis" ]; then
            log "ERROR" "  [MISSING] Critical: init.d/redis"
            log "ERROR" "  This was supposed to be created by lib/apps/redis.sh in Stage 1"
            failed=$((failed + 1))
        fi
    done

    if [ $recovered -gt 0 ]; then
        log "INFO" "  [RECOVERY] Fixed $recovered service files"
    fi
    if [ $failed -gt 0 ]; then
        log "ERROR" "  [FAILED] Could not recover $failed service files"
        return 1
    fi

    return 0
}

recover_runlevel_persistence() {
    log "INFO" "Checking /etc/runlevels LBU persistence..."
    local lbu_list="/etc/apk/protected_paths.d/lbu.list"
    local needs_commit=false

    if ! grep -qF "+etc/runlevels" "$lbu_list" 2>/dev/null; then
        log "WARN" "/etc/runlevels NOT in lbu.list - fixing..."

        echo "+etc/runlevels" >> "$lbu_list" 2>/dev/null

        lbu include /etc/runlevels 2>/dev/null || true

        needs_commit=true
        log "INFO" "  [FIX] Added /etc/runlevels to lbu.list"
    else
        log "INFO" "  [OK] /etc/runlevels already in lbu.list"
    fi

    local critical_symlinks="boot/load-bridge-modules boot/overlay-check default/gadnet default/redis"
    local missing_symlinks=0

    for symlink in $critical_symlinks; do
        [ -z "$symlink" ] && continue
        local full_path="/etc/runlevels/$symlink"
        local service_name="${symlink##*/}"
        local runlevel="${symlink%%/*}"

        if [ ! -L "$full_path" ]; then
            log "WARN" "  Missing symlink: $full_path"

            if [ -f "/etc/init.d/$service_name" ]; then
                if rc-update add "$service_name" "$runlevel" 2>/dev/null; then
                    log "INFO" "  [FIX] Recreated symlink for $service_name"
                    needs_commit=true
                else
                    log "ERROR" "  [FAIL] Could not recreate symlink for $service_name"
                    missing_symlinks=$((missing_symlinks + 1))
                fi
            else
                log "WARN" "  [SKIP] Service file missing: /etc/init.d/$service_name"
            fi
        fi
    done

    if [ "$needs_commit" = true ]; then
        log "INFO" "Committing runlevel fixes to LBU overlay..."
        if lbu commit -d 2>/dev/null; then
            log "INFO" "  [OK] LBU committed with runlevel fixes"
        else
            log "WARN" "  [WARN] LBU commit failed - fixes may not persist"
        fi
    fi

    if [ $missing_symlinks -gt 0 ]; then
        log "ERROR" "$missing_symlinks critical symlinks could not be recovered"
        return 1
    fi

    return 0
}

_stage1_overlay_has_config() {
    local listing rc=1
    listing=$(mktemp 2>/dev/null) || listing="/tmp/stage1-overlay-list.$$"
    if timeout 30 tar -tzf "$1" > "$listing" 2>/dev/null \
       && grep -q "etc/gadnet/" "$listing"; then
        rc=0
    fi
    rm -f "$listing"
    return "$rc"
}

validate_stage1() {
    log "INFO" "=========================================="
    log "INFO" "FAZA 1: Validating Stage 1 Completion"
    log "INFO" "=========================================="

    log "INFO" "Step 1/7: Checking Stage 1 completion flag..."
    if [ ! -f "$STAGE1_COMPLETED_FLAG" ]; then
        log "ERROR" "Stage 1 completion flag not found: $STAGE1_COMPLETED_FLAG"
        log "ERROR" "  This indicates Stage 1 did not complete successfully"
        log "ERROR" "  Cannot proceed with Stage 2"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]Stage 1 not completed"
        return 1
    fi
    log "INFO" "  [OK] Stage 1 completion flag exists"

    log "INFO" "Step 2/7: Checking critical files from Stage 1..."
    local missing_files=()
    local files_checked=0

    for entry in "${STAGE1_CRITICAL_FILES_METADATA[@]}"; do
        local file="${entry%%:*}"
        local phase=$(echo "$entry" | cut -d: -f2)
        local purpose=$(echo "$entry" | cut -d: -f3-)

        files_checked=$((files_checked + 1))

        if [ ! -e "$file" ]; then
            missing_files+=("$entry")
            log "ERROR" "  [MISSING] $file"
            log "ERROR" "    Created in: $phase"
            log "ERROR" "    Purpose: $purpose"
        fi
    done

    log "INFO" "  Checked $files_checked critical files"

    if [ ${#missing_files[@]} -gt 0 ]; then
        log "WARN" "════════════════════════════════════════════════════════════"
        log "WARN" "Missing ${#missing_files[@]} critical files - attempting recovery"
        log "WARN" "════════════════════════════════════════════════════════════"

        local current_hostname=$(hostname)
        log "INFO" "Current hostname: $current_hostname"

        if ! mount_boot_partition; then
            log "ERROR" "Failed to mount boot partition for overlay recovery"
            log "ERROR" "Recovery cannot proceed without boot media access"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]Overlay recovery failed - no boot media"
            return 1
        fi

        local overlay_found=false
        local overlay_file=""
        local boot_media="/media/mmcblk0p1"

        if [ -f "${boot_media}/${current_hostname}.apkovl.tar.gz" ]; then
            overlay_file="${boot_media}/${current_hostname}.apkovl.tar.gz"
            log "INFO" "Found overlay for current hostname: $overlay_file"
            overlay_found=true
        elif [ "$current_hostname" = "alpine" ] && [ -f "${boot_media}/gadnet.apkovl.tar.gz" ]; then
            overlay_file="${boot_media}/gadnet.apkovl.tar.gz"
            log "WARN" "Hostname mismatch detected - using gadnet overlay"
            overlay_found=true
        else
            for media in /media/mmcblk0p1 /media/sda1 /media/usb; do
                [ -d "$media" ] || continue
                for f in "$media"/*.apkovl.tar.gz; do
                    [ -f "$f" ] || continue
                    overlay_file="$f"
                    log "WARN" "Using first available overlay: $overlay_file"
                    overlay_found=true
                    break
                done
                [ "$overlay_found" = true ] && break
            done
        fi

        if [ "$overlay_found" = false ] || [ -z "$overlay_file" ]; then
            log "ERROR" "════════════════════════════════════════════════════════════"
            log "ERROR" "CRITICAL: No overlay file found on boot media"
            log "ERROR" "════════════════════════════════════════════════════════════"
            log "ERROR" "Recovery options:"
            log "ERROR" "  1. Verify LBU overlay was created in Stage 1"
            log "ERROR" "  2. Check boot media: ls -la ${boot_media}/*.apkovl.tar.gz"
            log "ERROR" "  3. Re-run Stage 1 to recreate configuration"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]No overlay found for recovery"
            return 1
        fi

        log "INFO" "Verifying overlay integrity..."
        if ! timeout 30 tar -tzf "$overlay_file" >/dev/null 2>&1; then
            log "ERROR" "Overlay file is corrupted or tar verification timed out: $overlay_file"
            log "ERROR" "  Cannot safely extract corrupted overlay"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]Corrupted overlay file"
            return 1
        fi
        log "INFO" "  [OK] Overlay integrity verified"

        log "INFO" "Extracting overlay manually: $overlay_file"
        if timeout 60 tar -xzf "$overlay_file" -C / 2>&1; then
            log "INFO" "  [OK] Manual overlay extraction successful"

            if [ -f /etc/hostname ]; then
                hostname -F /etc/hostname
                log "INFO" "  Hostname updated to: $(hostname)"
            fi

            if [ "$(hostname)" != "$current_hostname" ]; then
                local new_hostname=$(hostname)
                (cd "$(dirname "$overlay_file")" && \
                 ln -sf "$(basename "$overlay_file")" "${current_hostname}.apkovl.tar.gz" 2>/dev/null) || true
                log "INFO" "  Created symlink for future boots: ${current_hostname}.apkovl.tar.gz"
            fi

            local media_dir=$(dirname "$overlay_file")
            local overlay_name=$(basename "$overlay_file")
            for default_host in alpine localhost; do
                if [ ! -e "${media_dir}/${default_host}.apkovl.tar.gz" ]; then
                    (cd "$media_dir" && ln -sf "$overlay_name" "${default_host}.apkovl.tar.gz" 2>/dev/null) || true
                    log "INFO" "  Created fallback symlink: ${default_host}.apkovl.tar.gz -> $overlay_name"
                fi
            done

            log "INFO" "Re-checking missing files after overlay recovery..."
            local still_missing=()
            for entry in "${missing_files[@]}"; do
                local file="${entry%%:*}"
                if [ ! -e "$file" ]; then
                    still_missing+=("$entry")
                fi
            done

            if [ ${#still_missing[@]} -eq 0 ]; then
                log "INFO" "  [OK] All critical files restored successfully"
                missing_files=()
            else
                log "ERROR" "  [FAIL] ${#still_missing[@]} files still missing after recovery"
                for entry in "${still_missing[@]}"; do
                    local file="${entry%%:*}"
                    local phase=$(echo "$entry" | cut -d: -f2)
                    log "ERROR" "    Still missing: $file (from $phase)"
                done
                console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]Overlay recovery incomplete"
                return 1
            fi
        else
            log "ERROR" "Failed to extract overlay file or extraction timed out"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]Overlay extraction failed"
            return 1
        fi
    else
        log "INFO" "  [OK] All critical files present"
    fi

    log "INFO" "Step 3/7: Recovering any corrupted service files..."
    if ! recover_service_files; then
        log "WARN" "  Service file recovery encountered errors"
        log "WARN" "  Some services may fail to start - continuing anyway"
    fi

    log "INFO" "Step 4/7: Checking runlevel persistence..."
    if ! recover_runlevel_persistence; then
        log "WARN" "  Runlevel persistence recovery encountered errors"
        log "WARN" "  Some services may not auto-start - continuing anyway"
    fi

    log "INFO" "Step 5/7: Validating file permissions and executables..."
    local permission_errors=0

    local key_file="/etc/gadnet/certs/server.key"
    if [ -f "$key_file" ]; then
        local current_perms=$(stat -c %a "$key_file" 2>/dev/null || echo "000")
        if [ "$current_perms" != "640" ]; then
            log "WARN" "  [AUTO-FIX] Correcting server.key permissions: $current_perms -> 640"
            if chmod 640 "$key_file" 2>&1; then
                log "INFO" "  [OK] server.key permissions corrected successfully"
            else
                log "ERROR" "  [FAIL] Failed to correct server.key permissions"
                permission_errors=$((permission_errors + 1))
            fi
        else
            log "INFO" "  [OK] server.key exists with correct permissions (640)"
        fi
    else
        log "ERROR" "  server.key file not found: $key_file"
        permission_errors=$((permission_errors + 1))
    fi

    for service in gadnet iptables-base iptables-zones redis; do
        if [ -f "/etc/init.d/$service" ]; then
            if ! validate_file_executable "/etc/init.d/$service" "$service init script"; then
                permission_errors=$((permission_errors + 1))
            fi
        fi
    done

    if [ $permission_errors -eq 0 ]; then
        log "INFO" "  [OK] File permissions validated"
    else
        log "WARN" "  Found $permission_errors permission issues (warnings only)"
    fi

    log "INFO" "Step 5.5/7: Validating gadnet utility commands..."
    local utility_errors=0

    for util_spec in "gadnet-wifi:/opt/gadnet/scripts/maintenance/show-wifi-credentials.sh" \
                      "gadnet-backup:/opt/gadnet/scripts/maintenance/gadnet-backup.sh" \
                      "gadnet-dump:/opt/gadnet/scripts/deployment/maintenance/gadnet-dump-stage1-logs.sh"; do
        local util_cmd="${util_spec%%:*}"
        local target="${util_spec##*:}"
        local cmd_path="/usr/local/bin/$util_cmd"

        if [ ! -f "$cmd_path" ] && [ ! -L "$cmd_path" ]; then
            log "WARN" "  [MISSING] $util_cmd not found at $cmd_path"

            if [ -f "$target" ]; then
                log "WARN" "  [AUTO-FIX] Creating wrapper for $util_cmd..."
                cat > "$cmd_path" << WRAPPEREOF
#!/bin/sh
exec $target "\$@"
WRAPPEREOF
                chmod +x "$cmd_path"

                if lbu include "$cmd_path" 2>/dev/null; then
                    log "INFO" "  [OK] Created and persisted $util_cmd wrapper"
                else
                    log "WARN" "  [PARTIAL] Created $util_cmd but LBU include failed"
                    utility_errors=$((utility_errors + 1))
                fi
            else
                log "ERROR" "  [FAIL] Cannot create $util_cmd - target script missing: $target"
                utility_errors=$((utility_errors + 1))
            fi
        else
            log "INFO" "  [OK] $util_cmd available"
        fi
    done

    if [ $utility_errors -gt 0 ]; then
        log "WARN" "  $utility_errors utility command issues detected"
    fi

    log "INFO" "Step 4/7: Validating OpenRC service registration..."
    local service_errors=0
    local services_to_fix=()

    for service_spec in "${STAGE1_CRITICAL_SERVICES[@]}"; do
        local service="${service_spec%%:*}"
        local runlevel="${service_spec##*:}"

        if ! validate_service_registered "$service" "$runlevel"; then
            service_errors=$((service_errors + 1))
            services_to_fix+=("$service:$runlevel")
        fi
    done

    if [ $service_errors -gt 0 ]; then
        log "WARN" "  Found $service_errors service registration issues - attempting auto-recovery..."

        local recovery_success=0
        local recovery_failed=0

        for service_spec in "${services_to_fix[@]}"; do
            local service="${service_spec%%:*}"
            local runlevel="${service_spec##*:}"

            log "WARN" "  [AUTO-FIX] Re-registering service: $service in $runlevel runlevel"

            if rc-update add "$service" "$runlevel" 2>&1; then
                if [ -L "/etc/runlevels/$runlevel/$service" ]; then
                    log "INFO" "  [OK] Successfully re-registered $service"
                    recovery_success=$((recovery_success + 1))
                else
                    log "WARN" "  [PARTIAL] rc-update succeeded but symlink missing, creating manually..."
                    if ln -sf "/etc/init.d/$service" "/etc/runlevels/$runlevel/$service" 2>&1; then
                        log "INFO" "  [OK] Manual symlink created for $service"
                        recovery_success=$((recovery_success + 1))
                    else
                        log "ERROR" "  [FAIL] Failed to create symlink for $service"
                        recovery_failed=$((recovery_failed + 1))
                    fi
                fi
            else
                log "ERROR" "  [FAIL] Failed to re-register $service"
                recovery_failed=$((recovery_failed + 1))
            fi
        done

        log "INFO" "  Recovery results: $recovery_success succeeded, $recovery_failed failed"
        if [ $recovery_failed -eq 0 ]; then
            log "INFO" "  [OK] All service registration issues resolved"
        else
            log "ERROR" "  [FAIL] $recovery_failed services still not properly registered"
            log "ERROR" "  Services may not start automatically on next boot"
        fi
    else
        log "INFO" "  [OK] All services registered with OpenRC"
    fi

    log "INFO" "Step 5/7: Verifying LBU overlay committed..."
    if command -v lbu >/dev/null 2>&1; then
        local hostname=$(hostname)
        local overlay_path="/media/mmcblk0p1/${hostname}.apkovl.tar.gz"

        if [ -f "$overlay_path" ]; then
            log "INFO" "  [OK] LBU overlay exists: $overlay_path"

            if command -v overlay_verified_this_boot >/dev/null 2>&1 && \
               overlay_verified_this_boot "$overlay_path"; then
                log "INFO" "  [OK] Overlay listing verified by overlay-check this boot (skipping re-read)"
            elif _stage1_overlay_has_config "$overlay_path"; then
                log "INFO" "  [OK] Overlay contains critical configuration"
            else
                log "WARN" "  [WARN] Overlay may be incomplete or corrupted"
            fi
        else
            log "WARN" "  [WARN] LBU overlay file not found: $overlay_path"
            log "WARN" "  Configuration may not persist on next reboot"
        fi
    else
        log "WARN" "  [WARN] lbu command not available - cannot verify overlay"
    fi

    log "INFO" "Step 6/7: Verifying kernel modules..."
    if [ ! -d /proc/sys/net/bridge ]; then
        log "ERROR" "  [ERROR] /proc/sys/net/bridge NOT available!"
        log "ERROR" "  br_netfilter module did not load - attempting emergency load..."

        if modprobe br_netfilter 2>&1; then
            sleep 1
            if [ -d /proc/sys/net/bridge ]; then
                log "INFO" "  [OK] br_netfilter loaded via emergency procedure"
            else
                log "ERROR" "  [FAIL] Emergency load failed - bridge networking may not work"
                return 1
            fi
        else
            log "ERROR" "  [FAIL] Failed to load br_netfilter module"
            return 1
        fi
    else
        log "INFO" "  [OK] br_netfilter module loaded"
    fi

    log "INFO" "Step 7/7: Checking Alpine packages in /etc/apk/world..."
    if [ -f /etc/apk/world ]; then
        local missing_packages=()
        for pkg in "${STAGE1_REQUIRED_PACKAGES[@]}"; do
            local pkg_name="${pkg%%@*}"
            if ! grep -qE "^${pkg_name}([<>=~].*)?$" /etc/apk/world 2>/dev/null; then
                missing_packages+=("$pkg")
            fi
        done

        if [ ${#missing_packages[@]} -gt 0 ]; then
            log "WARN" "  [WARN] ${#missing_packages[@]} required packages not in world file:"
            for pkg in "${missing_packages[@]}"; do
                log "WARN" "    - $pkg"
            done
            log "WARN" "  These packages may not persist after 'apk upgrade'"
        else
            log "INFO" "  [OK] All required packages in world file"
        fi
    else
        log "WARN" "  [WARN] /etc/apk/world not found"
    fi

    log "INFO" "Verifying root partition expansion..."
    local _expand_threshold="${EXPAND_MIN_THRESHOLD_PCT:-90}"
    local _root_disk="${ROOT_DISK:-/dev/mmcblk0}" _root_part
    case "$_root_disk" in
        *[0-9]) _root_part="${_root_disk}p2" ;;
        *) _root_part="${_root_disk}2" ;;
    esac

    local _fs_kb _disk_bytes _part_start _available_kb _pct
    _fs_kb=$(df -k / 2>/dev/null | awk 'NR == 2 {print $2}')
    _disk_bytes=$(blockdev --getsize64 "$_root_disk" 2>/dev/null) || _disk_bytes=""
    _part_start=""
    if [ -r "/sys/class/block/${_root_part##*/}/start" ]; then
        read -r _part_start < "/sys/class/block/${_root_part##*/}/start" || _part_start=""
    fi
    if [ -n "$_fs_kb" ] && [ -n "$_disk_bytes" ] && [ -n "$_part_start" ] &&
        [ "$_disk_bytes" -gt "$((_part_start * 512))" ]; then
        _available_kb=$(( (_disk_bytes - _part_start * 512) / 1024 ))
        _pct=$(( _fs_kb * 100 / _available_kb ))
        if [ "$_pct" -lt "$_expand_threshold" ]; then
            log "WARN" "  [WARN] Root filesystem uses only ${_pct}% of the space after the boot partition"
            log "WARN" "  Filesystem: $((_fs_kb / 1024)) MB / Available: $((_available_kb / 1024)) MB"
        else
            log "INFO" "  [OK] Root filesystem uses ${_pct}% of the space after the boot partition"
        fi
    else
        log "WARN" "  [WARN] Could not measure root filesystem expansion on $_root_disk"
    fi

    log "INFO" "=========================================="
    log "INFO" "[OK] Stage 1 Validation Complete"
    log "INFO" "=========================================="
    log "INFO" "Summary:"
    log "INFO" "  • Stage 1 completion flag: OK"
    log "INFO" "  • Critical files ($files_checked total): OK"
    log "INFO" "  • File permissions: $([ $permission_errors -eq 0 ] && echo 'OK' || echo "$permission_errors warnings")"
    log "INFO" "  • OpenRC services: $([ $service_errors -eq 0 ] && echo 'OK' || echo "$service_errors errors")"
    log "INFO" "  • Kernel modules: OK"
    log "INFO" "=========================================="

    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Stage 1 validation complete"
    return 0
}
