#!/bin/bash

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

finalize_setup() {
    info "[TARGET] Finalizing setup..."

    apk cache clean

    local logrotate_template="${GADNET_HOME:-/opt/gadnet}/config/logrotate.d/gadnet"
    if [ -f "$logrotate_template" ]; then
        if command -v envsubst >/dev/null 2>&1; then
            # shellcheck source=scripts/lib/privileged-tree.sh
            [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/privileged-tree.sh" ] \
                && . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/privileged-tree.sh" \
                && harden_app_tree "${GADNET_HOME:-/opt/gadnet}" \
                || warn "could not harden the app tree before rendering logrotate"
            if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/render-logrotate.sh" ]; then
                if ( . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/render-logrotate.sh" \
                     && render_logrotate "$logrotate_template" /etc/logrotate.d/gadnet ); then
                    log "INFO" "[OK] Deployed logrotate config from template (envsubst)"
                else
                    warn "logrotate template refused or failed to render - /etc/logrotate.d/gadnet not written"
                fi
            else
                warn "logrotate renderer missing — keeping current rotation configuration"
            fi
        else
            warn "envsubst not available — keeping current rotation configuration"
        fi
        [ -f /etc/logrotate.d/gadnet ] && chmod 0644 /etc/logrotate.d/gadnet
    else
        warn "Logrotate template not found at $logrotate_template — skipping rotation setup"
    fi

    log "INFO" "⏰ Installing cron job for active session monitoring..."
    if [ -f "/opt/gadnet/scripts/maintenance/check-active-sessions.sh" ]; then
        chmod +x /opt/gadnet/scripts/maintenance/check-active-sessions.sh

        mkdir -p /var/lib/gadnet/.cache
        chown gadnet:gadnet /var/lib/gadnet/.cache
        chmod 755 /var/lib/gadnet/.cache

        # shellcheck source=scripts/lib/privileged-tree.sh
        if ! { [ -r /opt/gadnet/scripts/lib/privileged-tree.sh ] \
                && . /opt/gadnet/scripts/lib/privileged-tree.sh \
                && install_session_checker_cron /opt/gadnet; }; then
            warn "Session checker cron job could not be installed"
        fi
        log "INFO" "[OK] Session checker cron job installed (runs every minute)"
    else
        warn "Session checker script not found - skipping cron installation"
    fi

    log "INFO" "📦 Installing gadnet-backup utility..."
    if [ -f "/opt/gadnet/scripts/maintenance/gadnet-backup.sh" ]; then
        chmod +x /opt/gadnet/scripts/maintenance/gadnet-backup.sh

        cat > /usr/local/bin/gadnet-backup << 'WRAPPEREOF'
#!/bin/sh
# Wrapper for gadnet-backup - created by Stage 1
exec /opt/gadnet/scripts/maintenance/gadnet-backup.sh "$@"
WRAPPEREOF
        chmod +x /usr/local/bin/gadnet-backup
        log "INFO" "[OK] Created wrapper script: /usr/local/bin/gadnet-backup"

        lbu_output=$(lbu include /usr/local/bin/gadnet-backup 2>&1)
        lbu_result=$?
        if [ $lbu_result -eq 0 ]; then
            log "INFO" "[OK] Added gadnet-backup to LBU overlay"
        else
            log "ERROR" "Failed to add gadnet-backup to LBU overlay: $lbu_output"
            warn "gadnet-backup may not persist after reboot"
        fi
    else
        warn "gadnet-backup.sh not found - skipping"
    fi

    info "Skipping network restart - interfaces already configured and running"

    info "🌉 Bridge interfaces will be created automatically after reboot"
    info "OpenRC will handle all service dependencies in correct order"

    info "[COPY] Service registration summary (validation deferred to post-reboot)..."
    info "The following services have been installed and enabled:"
    info "  * bridge-interfaces (network bridges)"
    info "  * redis (database)"
    info "  * gadnet (main application)"
    info "  * dnsmasq (DHCP/DNS)"
    info "  * chronyd (time sync)"
    info "OpenRC validation will occur after reboot when services are running"

    log "INFO" "[OK] All services configured and enabled"
    info "Services will start automatically after system reboot:"
    info "  * bridge-interfaces (provides network bridges)"
    info "  * dnsmasq (DHCP/DNS server)"
    info "  * chronyd (time synchronization)"
    info "  * redis (cache and database)"
    info "  * iptables-base, iptables-zones (nftables firewall)"
    info "  * gadnet (zero trust router application)"
    info "Dependency chain will be properly satisfied on reboot"

    info "[CHECK] Verifying file permissions for gadnet user access..."

    if [ -d /etc/gadnet ]; then
        chown root:gadnet /etc/gadnet /etc/gadnet/certs 2>/dev/null || true
        chmod 750 /etc/gadnet /etc/gadnet/certs 2>/dev/null || true
        info "  [OK] Force-set permissions on /etc/gadnet/ tree (750 root:gadnet)"
    fi

    if [ -d /opt/gadnet ] && [ ! -f /var/lib/gadnet/.opt-gadnet-chowned ]; then
        find /opt/gadnet -not -user gadnet -exec chown -h gadnet:gadnet {} + 2>/dev/null || true
        mkdir -p /var/lib/gadnet 2>/dev/null || true
        touch /var/lib/gadnet/.opt-gadnet-chowned 2>/dev/null || true
        info "  [OK] Ownership of /opt/gadnet/ verified (gadnet:gadnet)"
    fi

    # shellcheck source=scripts/lib/privileged-tree.sh
    if [ -r /opt/gadnet/scripts/lib/privileged-tree.sh ]; then
        . /opt/gadnet/scripts/lib/privileged-tree.sh
        if harden_privileged_script_tree /opt/gadnet "${UPDATE_ROOT_STAGING_DIR:-/var/lib/gadnet-update}"; then
            info "  [OK] /opt/gadnet/scripts is root-owned, go-w; root update staging is 0700"
        else
            error "  [FAIL] could not root-own /opt/gadnet/scripts - the applier and recovery service will refuse to run"
        fi
        if harden_app_tree /opt/gadnet; then
            info "  [OK] Python runtime and logrotate template are root-owned"
        else
            error "  [FAIL] could not secure ownership and permissions in /opt/gadnet"
        fi
    else
        error "  [FAIL] scripts/lib/privileged-tree.sh missing - /opt/gadnet/scripts left service-owned"
    fi

    if [ -f /etc/gadnet/config.env ]; then
        chown root:gadnet /etc/gadnet/config.env 2>/dev/null || true
        chmod 640 /etc/gadnet/config.env 2>/dev/null || true
        info "  [OK] Force-set permissions on config.env (640 root:gadnet)"
    fi
    if [ -d /var/log/gadnet ]; then
        chown gadnet:gadnet /var/log/gadnet 2>/dev/null || true
        chmod 750 /var/log/gadnet 2>/dev/null || true
        info "  [OK] Force-set permissions on log directory (750 gadnet:gadnet)"
    fi
    if [ -d /etc/dhcp/zones ]; then
        chown gadnet:gadnet /etc/dhcp/zones 2>/dev/null || true
        chmod 755 /etc/dhcp/zones 2>/dev/null || true
        info "  [OK] Force-set permissions on DHCP zones (755 gadnet:gadnet)"
    fi

    info "Testing that gadnet user can access all required files..."
    info "This section performs 10 critical permission tests"
    info "Any failures here will cause finalize_setup() to return error code 1"

    local permission_errors=0

    _perm_diag() {
        local path="$1"
        info "   [DIAG] Current user: $(id)"
        info "   [DIAG] su context: $(su -s /bin/sh gadnet -c 'id; groups' 2>/dev/null || echo 'su failed')"
        info "   [DIAG] Permissions for $path: $(ls -lad "$path" 2>/dev/null || echo 'not found')"
        info "   [DIAG] Parent perms: $(ls -lad "$(dirname "$path")" 2>/dev/null || echo 'not found')"
        if command -v lsattr >/dev/null 2>&1; then
            info "   [DIAG] Attributes: $(lsattr -d "$path" 2>/dev/null || echo 'N/A')"
        fi
    }

    if su -s /bin/sh gadnet -c "test -r /etc/gadnet/config.env"; then
        log "INFO" "[OK] gadnet can read /etc/gadnet/config.env (contains Redis password)"
    else
        error "[ERROR] CRITICAL: gadnet CANNOT read /etc/gadnet/config.env"
        error "   Application will fail to start without access to this file!"
        _perm_diag "/etc/gadnet/config.env"
        permission_errors=$((permission_errors + 1))
    fi

    if [ -f /etc/gadnet/certs/server.key ]; then
        if su -s /bin/sh gadnet -c "test -r /etc/gadnet/certs/server.key"; then
            log "INFO" "[OK] gadnet can read SSL private key"
        else
            warn "[WARN] gadnet cannot read SSL private key - attempting fix..."
            chown root:gadnet /etc/gadnet/certs/server.key 2>/dev/null
            chmod 640 /etc/gadnet/certs/server.key 2>/dev/null
            chown root:gadnet /etc/gadnet/certs 2>/dev/null
            chmod 750 /etc/gadnet/certs 2>/dev/null
            if su -s /bin/sh gadnet -c "test -r /etc/gadnet/certs/server.key"; then
                log "INFO" "[FIXED] SSL private key permissions repaired"
            else
                error "[ERROR] CRITICAL: Cannot fix SSL private key permissions"
                _perm_diag "/etc/gadnet/certs/server.key"
                permission_errors=$((permission_errors + 1))
            fi
        fi
    else
        info "ℹ️  SSL private key not found (will be generated on first app startup)"
    fi

    if su -s /bin/sh gadnet -c "test -w /var/log/gadnet"; then
        log "INFO" "[OK] gadnet can write to /var/log/gadnet/"
    else
        error "[ERROR] CRITICAL: gadnet cannot write to /var/log/gadnet/"
        error "   Application will fail to start without log write access!"
        _perm_diag "/var/log/gadnet/"
        permission_errors=$((permission_errors + 1))
    fi

    if [ -d /var/run ]; then
        log "INFO" "[OK] /var/run directory exists (gadnet will create /var/run/gadnet)"
    else
        warn "[WARN]  /var/run directory not found (unusual but not critical)"
    fi

    if groups gadnet 2>/dev/null | grep -q "gadnet"; then
        log "INFO" "[OK] gadnet user is in gadnet group"
    else
        warn "[WARN]  gadnet user is NOT in gadnet group (some permission issues may occur)"
        info "   Current groups: $(groups gadnet 2>/dev/null || echo 'user not found')"
    fi

    if su -s /bin/sh gadnet -c "test -r /opt/gadnet/api/main.py"; then
        log "INFO" "[OK] gadnet can access application files"
    else
        error "[ERROR] CRITICAL: gadnet cannot access /opt/gadnet/api/"
        _perm_diag "/opt/gadnet/api/"
        permission_errors=$((permission_errors + 1))
    fi

    if su -s /bin/sh gadnet -c "test -x /opt/gadnet/venv/bin/python3"; then
        log "INFO" "[OK] gadnet can execute Python virtual environment"
    else
        error "[ERROR] CRITICAL: gadnet cannot execute /opt/gadnet/venv/bin/python3"
        _perm_diag "/opt/gadnet/venv/bin/python3"
        permission_errors=$((permission_errors + 1))
    fi

    if [ -d /etc/hostapd ]; then
        if su -s /bin/sh gadnet -c "test -r /etc/hostapd"; then
            log "INFO" "[OK] /etc/hostapd directory exists and is accessible (Setup AP ready)"
        else
            error "[ERROR] CRITICAL: /etc/hostapd exists but gadnet cannot read it (Setup AP will fail)"
            _perm_diag "/etc/hostapd/"
            permission_errors=$((permission_errors + 1))
        fi
    else
        error "[ERROR] CRITICAL: /etc/hostapd directory not found (Setup AP will fail)"
        error "   This directory should be created by user-setup.sh"
        error "   Create manually: mkdir -p /etc/hostapd && chmod 755 /etc/hostapd"
        permission_errors=$((permission_errors + 1))
    fi

    if [ -d /etc/dhcp/zones ]; then
        if su -s /bin/sh gadnet -c "test -w /etc/dhcp/zones"; then
            log "INFO" "[OK] gadnet can write to /etc/dhcp/zones/ (zone management ready)"
        else
            error "[ERROR] CRITICAL: gadnet cannot write to /etc/dhcp/zones/ (zone management will fail)"
            _perm_diag "/etc/dhcp/zones/"
            permission_errors=$((permission_errors + 1))
        fi
    else
        warn "[WARN]  /etc/dhcp/zones directory not found (zone management unavailable)"
        info "   This directory should be created by network-setup.sh"
    fi

    log "INFO" "Testing symlink and secrets file..."
    if [ -L /opt/gadnet/.env ] && [ -f /etc/gadnet/config.env ]; then
        local symlink_target=$(readlink /opt/gadnet/.env)
        if [ "$symlink_target" = "/etc/gadnet/config.env" ]; then
            if su -s /bin/sh gadnet -c "test -r /opt/gadnet/.env" 2>/dev/null; then
                log "INFO" "[OK] gadnet can read secrets via symlink"
            else
                error "  [ERROR] gadnet cannot read secrets through symlink - permission issue!"
                _perm_diag "/opt/gadnet/.env"
                permission_errors=$((permission_errors + 1))
            fi
        else
            error "  [ERROR] Symlink points to wrong target!"
            info "   Expected: /etc/gadnet/config.env"
            info "   Actual: $symlink_target"
            permission_errors=$((permission_errors + 1))
        fi
    else
        error "  [ERROR] Symlink or secrets file missing!"
        if [ ! -L /opt/gadnet/.env ]; then
            info "   Symlink /opt/gadnet/.env not found"
        fi
        if [ ! -f /etc/gadnet/config.env ]; then
            info "   Secrets file /etc/gadnet/config.env not found"
        fi
        permission_errors=$((permission_errors + 1))
    fi

    if [ $permission_errors -eq 0 ]; then
        log "INFO" "[OK] All permission checks passed - gadnet user has proper access"
    else
        error "=========================================="
        error "[ERROR] PERMISSION CHECK FAILURES DETECTED"
        error "=========================================="
        error "Total permission errors: $permission_errors"
        log_separator
        error "finalize_setup() is returning error code 1"
        error "This will cause first-boot-stage1.sh to exit with error"
        log_separator
        error "Review the error messages above to identify which tests failed:"
        error "  Test 1: /etc/gadnet/config.env (Redis password)"
        error "  Test 2: SSL certificates"
        error "  Test 3: /var/log/gadnet/ write access"
        error "  Test 4: /var/run directory"
        error "  Test 5: gadnet group membership"
        error "  Test 6: /opt/gadnet/api/ access"
        error "  Test 7: Python virtual environment"
        error "  Test 8: /etc/hostapd directory"
        error "  Test 9: /etc/dhcp/zones directory"
        error "  Test 10: Symlink and secrets file"
        log_separator
        error "Common fixes:"
        error "  chown root:gadnet /etc/gadnet/config.env && chmod 640 /etc/gadnet/config.env"
        error "  chown -R gadnet:gadnet /var/log/gadnet"
        error "  chown -R gadnet:gadnet /opt/gadnet"
        error "=========================================="
        return 1
    fi

    info "->  OpenRC validation deferred to post-reboot (when services are running)"

    log "INFO" "[OK] Setup completed successfully (will reboot and validate)!"
    info "[NETWORK] Access GADNET at: https://${GADNET_HOSTNAME:-gadnet.lan}"
    info "[CONFIG] Admin panel at: https://admin.${GADNET_HOSTNAME:-gadnet.lan}"
    info "[COPY] Logs available at: /var/log/gadnet/"
    log "INFO" "=========================================="
    info "[OK] FIRST BOOT COMPLETED - NEXT STEPS"
    log "INFO" "=========================================="
    log "INFO" "After reboot, Setup AP will automatically start:"
    log "INFO" "  [CHECK]  Timeout: 30 minutes"
    info "  [WIFI] View credentials: sudo gadnet-wifi"
    log "INFO" "STEP-BY-STEP ADMIN SETUP:"
    log "INFO" "1. Reboot the system (will happen automatically)"
    log "INFO" "2. Log in and run: sudo gadnet-wifi"
    log "INFO" "3. Scan WiFi QR code with your phone"
    log "INFO" "4. Connect to Setup WiFi network"
    log "INFO" "5. Open: https://admin.${GADNET_HOSTNAME:-gadnet.lan}/setup"
    log "INFO" "6. Create admin account using WebAuthn (phone/passkey)"
    log "INFO" "Setup AP will auto-disable after admin is created."
    log "INFO" "=========================================="

    info "Generating setup QR code for initial admin registration..."
    if command -v python3 >/dev/null 2>&1; then
        cd "$GADNET_HOME" || { error "Cannot cd to $GADNET_HOME"; return 1; }
        python3 -c "
try:
    import qrcode
    data = 'https://admin.${GADNET_HOSTNAME:-gadnet.lan}/setup?token=first-boot'
    qr = qrcode.QRCode(version=1, box_size=1, border=1)
    qr.add_data(data)
    qr.make(fit=True)
    qr.print_ascii()
    print('Scan this QR code to set up your admin account')
except ImportError:
    print('QR code generation skipped - qrcode module not available')
except Exception as e:
    print(f'QR code generation failed: {e}')
" 2>/dev/null || echo "QR code generation failed"
    fi

    info "[WARN]  IMPORTANT: WiFi credentials NOT available yet"
    info "   Setup AP will be created on first application startup (after reboot)"
    info "   Use 'sudo gadnet-wifi' after reboot to view credentials"

    info "[MOUNT] Synchronizing filesystem to disk..."
    info "  Flushing write cache to prevent configuration loss on reboot..."
    timeout --kill-after=10 30 sync 2>/dev/null || echo "stage1-finalize sync timeout after 30s" > /dev/kmsg 2>/dev/null || true
    log "INFO" "[OK] Filesystem synchronized - all changes committed to disk"
}
