#!/bin/bash

export GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"
export GADNET_DEPLOYMENT_DIR="${GADNET_DEPLOYMENT_DIR:-/opt/gadnet/scripts/deployment}"

CR=$(printf '\r')

remove_crlf_verified() {
    local file="$1"
    local name="$(basename "$file")"

    if grep -q "$CR" "$file" 2>/dev/null; then
        log "INFO" "    Removing CRLF from $name..."

        if sed -i 's/\r$//' "$file" 2>/dev/null; then
            if grep -q "$CR" "$file" 2>/dev/null; then
                log "WARN" "    sed failed to remove all CRLF, trying tr..."
                if tr -d '\r' < "$file" > "${file}.tmp" 2>/dev/null; then
                    mv "${file}.tmp" "$file"
                else
                    log "ERROR" "    [FAIL] tr fallback failed for: $name"
                    rm -f "${file}.tmp" 2>/dev/null
                    return 1
                fi
            fi
        else
            log "WARN" "    sed -i failed, trying tr..."
            if tr -d '\r' < "$file" > "${file}.tmp" 2>/dev/null; then
                mv "${file}.tmp" "$file"
            else
                log "ERROR" "    [FAIL] Both sed and tr failed for: $name"
                rm -f "${file}.tmp" 2>/dev/null
                return 1
            fi
        fi

        if grep -q "$CR" "$file" 2>/dev/null; then
            log "ERROR" "    [FAIL] CRLF still present after removal: $name"
            return 1
        fi

        log "INFO" "    [OK] CRLF removed: $name"
    fi

    return 0
}

create_stage2_service() {
    log "INFO" "[TARGET] Creating first-boot-stage2 service for post-restart operations..."

    local init_script_src="${GADNET_HOME}/scripts/deployment/init.d/first-boot-stage2"

    if [ ! -f "$init_script_src" ]; then
        error "first-boot-stage2 init script not found at $init_script_src"
        return 1
    fi

    log "INFO" "Copying first-boot-stage2 service from $init_script_src..."
    if ! cp "$init_script_src" /etc/init.d/first-boot-stage2; then
        error "Failed to copy first-boot-stage2 service"
        return 1
    fi

    remove_crlf_verified /etc/init.d/first-boot-stage2 || true

    if chmod +x /etc/init.d/first-boot-stage2; then
        info "  [OK] first-boot-stage2 service created"
    else
        error "Failed to make first-boot-stage2 service executable"
        return 1
    fi

    log "INFO" "Creating tmpfs restart detection flag..."
    if touch /tmp/.stage1-needs-restart; then
        info "  [OK] Restart detection flag created: /tmp/.stage1-needs-restart"
        info "  -> This flag will disappear after restart"
        info "  -> Stage 2 service will verify restart by checking this flag"
    else
        error "Failed to create tmpfs restart detection flag"
        error "Stage 2 may not be able to verify restart occurred"
        return 1
    fi

    log "INFO" "Enabling first-boot-stage2 service for next boot..."
    local rc_output=$(rc-update add first-boot-stage2 default 2>&1)
    local rc_exit=$?
    [ -n "$rc_output" ] && echo "$rc_output" >> "${FIRST_BOOT_LOG:-/var/log/gadnet/first-boot.log}"
    if [ $rc_exit -eq 0 ]; then
        info "  [OK] first-boot-stage2 service enabled in default runlevel"

        log "INFO" "[OK] Stage 2 service ready for post-restart execution"
        info "  -> Will run after system restart"
        info "  -> Creates network bridges"
        info "  -> Starts all services"
        info "  -> Validates system health"
        info "  -> Self-removes after successful completion"
    else
        error "Failed to enable first-boot-stage2 in default runlevel"
        error "Stage 2 will NOT run automatically after restart!"
        return 1
    fi

    return 0
}

install_service_files() {
    log "INFO" "Installing OpenRC service files..."

    local deployment_dir="${GADNET_DEPLOYMENT_DIR:-$GADNET_DEPLOYMENT_DIR_DEFAULT}"

    if [ -z "$GADNET_DEPLOYMENT_DIR" ]; then
        log "WARN" "GADNET_DEPLOYMENT_DIR not set, using hardcoded default"
        log "WARN" "  Default: $GADNET_DEPLOYMENT_DIR_DEFAULT"
    fi

    local init_d_source="${deployment_dir}/init.d"
    local init_d_dest="/etc/init.d"

    log "INFO" "  Source directory: $init_d_source"
    log "INFO" "  Destination directory: $init_d_dest"

    if [ ! -d "$init_d_source" ]; then
        log "ERROR" "Service files source directory not found: $init_d_source"
        log "ERROR" "GADNET_DEPLOYMENT_DIR = $GADNET_DEPLOYMENT_DIR"
        log "ERROR" "Please verify alpine-zero-trust-install.sh completed successfully"
        return 1
    fi

    local source_file_count=$(find "$init_d_source" -maxdepth 1 -type f | wc -l)
    if [ "$source_file_count" -eq 0 ]; then
        log "ERROR" "Source directory is empty: $init_d_source"
        return 1
    fi
    log "INFO" "  Found $source_file_count service file(s) in source directory"

    if ! mkdir -p "$init_d_dest" 2>&1; then
        log "ERROR" "Failed to create destination directory: $init_d_dest"
        log "ERROR" "Check filesystem permissions and disk space"
        return 1
    fi

    if [ ! -w "$init_d_dest" ]; then
        log "ERROR" "Destination directory is not writable: $init_d_dest"
        log "ERROR" "Filesystem may be read-only or permission denied"
        mount | grep "on / "
        return 1
    fi

    local file_count=0
    for service_file in "$init_d_source"/*; do
        if [ "$(basename "$service_file")" = "bridge-interfaces" ]; then
            log "INFO" "  Skipping bridge-interfaces (will be installed in Stage 2)"
            continue
        fi

        if [ "$(basename "$service_file")" = "wifi-control" ]; then
            log "INFO" "  Skipping wifi-control (consolidated into gadnet service)"
            continue
        fi

        if [ -f "$service_file" ]; then
            local service_name=$(basename "$service_file")
            log "INFO" "  Installing service: $service_name"

            if [ ! -r "$service_file" ]; then
                log "ERROR" "    [FAIL]Source file not readable: $service_file"
                ls -la "$service_file" 2>&1
                return 1
            fi

            local cp_output
            cp_output=$(cp "$service_file" "$init_d_dest/$service_name" 2>&1)
            local cp_exit=$?

            if [ $cp_exit -ne 0 ]; then
                log "ERROR" "    [FAIL]Copy failed for: $service_name (exit code: $cp_exit)"
                log "ERROR" "    Error: $cp_output"
                log "ERROR" "    Source: $service_file"
                log "ERROR" "    Destination: $init_d_dest/$service_name"
                df -h /
                return 1
            fi

            if ! remove_crlf_verified "$init_d_dest/$service_name"; then
                log "ERROR" "    [FAIL] CRLF removal failed for init.d/$service_name"
                return 1
            fi

            if ! chown root:root "$init_d_dest/$service_name" 2>&1; then
                log "ERROR" "    [FAIL]Failed to set ownership to root:root: $service_name"
                ls -la "$init_d_dest/$service_name" 2>&1
                return 1
            fi

            if ! chmod 755 "$init_d_dest/$service_name" 2>&1; then
                log "ERROR" "    [FAIL]Failed to set permissions to 755: $service_name"
                ls -la "$init_d_dest/$service_name" 2>&1
                return 1
            fi

            if [ ! -f "$init_d_dest/$service_name" ]; then
                log "ERROR" "    [FAIL]File not found after copy: $init_d_dest/$service_name"
                return 1
            fi

            if [ ! -x "$init_d_dest/$service_name" ]; then
                log "ERROR" "    [FAIL]File not executable: $init_d_dest/$service_name"
                ls -la "$init_d_dest/$service_name" 2>&1
                return 1
            fi

            local actual_owner=$(stat -c '%U:%G' "$init_d_dest/$service_name" 2>/dev/null)
            local actual_perms=$(stat -c '%a' "$init_d_dest/$service_name" 2>/dev/null)

            if [ "$actual_owner" != "root:root" ]; then
                log "ERROR" "    [FAIL]Incorrect ownership: $actual_owner (expected root:root)"
                ls -la "$init_d_dest/$service_name" 2>&1
                return 1
            fi

            if [ "$actual_perms" != "755" ]; then
                log "ERROR" "    [FAIL]Incorrect permissions: $actual_perms (expected 755)"
                ls -la "$init_d_dest/$service_name" 2>&1
                return 1
            fi

            log "INFO" "    [OK] Installed with correct ownership and permissions: /etc/init.d/$service_name"
            file_count=$((file_count + 1))
        fi
    done

    if [ $file_count -eq 0 ]; then
        log "ERROR" "No service files were installed!"
        return 1
    fi

    log "INFO" "[OK] Installed $file_count service file(s)"

    local modules_conf_source="${deployment_dir}/modules-load.d/bridge-netfilter.conf"
    local modules_conf_dest="/etc/modules-load.d/bridge-netfilter.conf"

    if [ -f "$modules_conf_source" ]; then
        log "INFO" "Installing bridge netfilter module configuration..."

        if ! mkdir -p "$(dirname "$modules_conf_dest")" 2>&1; then
            log "ERROR" "  [FAIL]Failed to create directory: $(dirname "$modules_conf_dest")"
            return 1
        fi

        local cp_output
        cp_output=$(cp "$modules_conf_source" "$modules_conf_dest" 2>&1)
        local cp_exit=$?

        if [ $cp_exit -ne 0 ]; then
            log "ERROR" "  [FAIL]Failed to install modules configuration (exit code: $cp_exit)"
            log "ERROR" "  Error: $cp_output"
            log "ERROR" "  Source: $modules_conf_source"
            log "ERROR" "  Destination: $modules_conf_dest"
            return 1
        fi

        log "INFO" "  [OK] Installed: $modules_conf_dest"

        local module_check_failed=false
        if ! grep -q "br_netfilter" "$modules_conf_dest" 2>/dev/null; then
            log "ERROR" "  [FAIL]bridge-netfilter.conf missing br_netfilter module!"
            module_check_failed=true
        fi
        if ! grep -q "^bridge$" "$modules_conf_dest" 2>/dev/null; then
            log "WARN" "  ⚠ bridge-netfilter.conf missing bridge module"
        fi

        if [ "$module_check_failed" = "true" ]; then
            log "ERROR" "CRITICAL: bridge-netfilter.conf is incomplete!"
            log "ERROR" "br_netfilter module MUST be loaded for networking to work"
            cat "$modules_conf_dest" 2>&1
            return 1
        fi

        log "INFO" "  [OK] Verified bridge-netfilter.conf contains required modules"
    else
        log "WARN" "Bridge netfilter module configuration not found: $modules_conf_source"
        log "WARN" "Expected location: $modules_conf_source"
    fi

    return 0
}

enable_overlay_check_early() {
    log "INFO" "Enabling overlay-check and mount-boot-media services early..."
    log "INFO" "  This prevents dependency resolution errors in later phases"

    local deployment_dir="${GADNET_DEPLOYMENT_DIR:-$GADNET_DEPLOYMENT_DIR_DEFAULT}"
    local init_d_source="${deployment_dir}/init.d"

    if [ ! -f "/etc/init.d/overlay-check" ]; then
        if [ -f "$init_d_source/overlay-check" ]; then
            log "INFO" "Installing overlay-check service file..."
            cp "$init_d_source/overlay-check" /etc/init.d/overlay-check || {
                log "ERROR" "Failed to copy overlay-check service"
                return 1
            }
            chmod 755 /etc/init.d/overlay-check
            chown root:root /etc/init.d/overlay-check
            log "INFO" "  [OK]overlay-check service file installed"
        else
            log "ERROR" "overlay-check service not found at $init_d_source/overlay-check"
            return 1
        fi
    else
        log "INFO" "overlay-check service already installed"
    fi

    if [ ! -f "/etc/init.d/mount-boot-media" ]; then
        if [ -f "$init_d_source/mount-boot-media" ]; then
            log "INFO" "Installing mount-boot-media service file..."
            cp "$init_d_source/mount-boot-media" /etc/init.d/mount-boot-media || {
                log "ERROR" "Failed to copy mount-boot-media service"
                return 1
            }
            chmod 755 /etc/init.d/mount-boot-media
            chown root:root /etc/init.d/mount-boot-media
            log "INFO" "  [OK]mount-boot-media service file installed"
        else
            log "ERROR" "mount-boot-media service not found at $init_d_source/mount-boot-media"
            return 1
        fi
    else
        log "INFO" "mount-boot-media service already installed"
    fi

    log "INFO" "Enabling overlay-check service in boot runlevel..."
    if [ -f /etc/init.d/overlay-check ]; then
        local rc_output=$(rc-update add overlay-check boot 2>&1)
        local rc_exit=$?

        if [ $rc_exit -eq 0 ]; then
            log "INFO" "[OK]overlay-check enabled in boot runlevel"
            log "INFO" "  ->Provides 'overlay-loaded' dependency for other services"
        else
            log "ERROR" "Failed to enable overlay-check service"
            log "ERROR" "  rc-update output: $rc_output"
            return 1
        fi
    else
        log "ERROR" "overlay-check service not found at /etc/init.d/overlay-check"
        return 1
    fi

    log "INFO" "Enabling mount-boot-media service in boot runlevel..."
    if [ -f /etc/init.d/mount-boot-media ]; then
        local rc_output=$(rc-update add mount-boot-media boot 2>&1)
        local rc_exit=$?

        if [ $rc_exit -eq 0 ]; then
            log "INFO" "[OK]mount-boot-media enabled in boot runlevel"
            log "INFO" "  ->Runs before overlay-check (dependency)"
        else
            log "ERROR" "Failed to enable mount-boot-media service"
            log "ERROR" "  rc-update output: $rc_output"
            return 1
        fi
    else
        log "ERROR" "mount-boot-media service not found at /etc/init.d/mount-boot-media"
        return 1
    fi

    if [ -L /etc/runlevels/boot/overlay-check ]; then
        log "INFO" "[OK] Verified: /etc/runlevels/boot/overlay-check symlink exists"
    else
        log "ERROR" "CRITICAL: /etc/runlevels/boot/overlay-check symlink MISSING!"
        return 1
    fi

    if [ -L /etc/runlevels/boot/mount-boot-media ]; then
        log "INFO" "[OK] Verified: /etc/runlevels/boot/mount-boot-media symlink exists"
    else
        log "ERROR" "CRITICAL: /etc/runlevels/boot/mount-boot-media symlink MISSING!"
        return 1
    fi

    log "INFO" "[OK]overlay-check and mount-boot-media enabled early"
    log "INFO" "  Services requiring 'overlay-loaded' can now be enabled without errors"

    return 0
}

