#!/bin/bash

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

setup_users_and_directories() {
    info "[CONFIG] Setting up users and directories..."

    if ! getent group gadnet > /dev/null 2>&1; then
        addgroup -S gadnet
        info "Created group: gadnet"
    fi

    if ! getent passwd gadnet > /dev/null 2>&1; then
        adduser -S -D -G gadnet -h "$GADNET_HOME" -s /bin/sh gadnet
        info "Created user: gadnet"
    fi

    local _split_user
    for _split_user in gadnet-worker gadnet-enforcer gadnet-browser-gateway; do
        if ! getent passwd "$_split_user" > /dev/null 2>&1; then
            adduser -S -D -H -G gadnet -h "$GADNET_HOME" -s /sbin/nologin "$_split_user"
            info "Created user: $_split_user (group: gadnet)"
        fi
    done

    if ! id gadnet >/dev/null 2>&1; then
        error "[ERROR] Failed to create gadnet user - CRITICAL ERROR"
        return 1
    fi

    local _fleet_key="${UPDATE_FLEET_KEY_PATH:-/etc/gadnet/fleet-attestation.key}"
    if [ -f "$_fleet_key" ]; then
        if chown root:gadnet "$_fleet_key" && chmod 640 "$_fleet_key"; then
            info "Fleet attestation key ownership set: root:gadnet 640 ($_fleet_key)"
        else
            error "[ERROR] Could not set root:gadnet 640 on $_fleet_key - device identity will not be issued"
        fi
    fi

    if ! groups gadnet 2>/dev/null | grep -q '\bgadnet\b'; then
        log "INFO" "WARN: gadnet user not in gadnet group - fixing..."
        usermod -a -G gadnet gadnet
        if groups gadnet 2>/dev/null | grep -q '\bgadnet\b'; then
            info "[OK] Added gadnet user to gadnet group"
        else
            error "[ERROR] Failed to add gadnet user to gadnet group"
            return 1
        fi
    else
        info "[OK] gadnet user correctly configured in gadnet group"
    fi

    log "INFO" "Configuring doas for gadnet user..."

    local doas_source="$GADNET_HOME/scripts/deployment/doas.conf"

    if [ ! -f "$doas_source" ]; then
        error "CRITICAL: doas.conf source file not found at $doas_source"
        error "Cannot configure privilege escalation for gadnet user"
        return 1
    fi

    cp "$doas_source" /etc/doas.conf
    chmod 600 /etc/doas.conf
    chown root:root /etc/doas.conf
    info "[OK] doas configured for gadnet user (from deployment/doas.conf)"
    info "   gadnet can execute: network commands, iptables, hostapd, dnsmasq, etc."

    info "[CHECK] Installing and testing doas configuration..."

    if ! command -v doas >/dev/null 2>&1; then
        log "INFO" "Installing doas package..."
        command -v ensure_apk_index >/dev/null 2>&1 && ensure_apk_index || true
        apk add --no-cache doas

        if ! command -v doas >/dev/null 2>&1; then
            error "[ERROR] Failed to install doas package"
            return 1
        fi

        info "[OK] Doas package installed successfully"
    else
        info "[OK] Doas package already installed"
    fi

    if [ -f /usr/bin/doas ]; then
        chmod u+s /usr/bin/doas
        info "[OK] Set doas setuid bit (allows gadnet user to execute privileged commands)"
    else
        error "[ERROR] doas binary not found at /usr/bin/doas"
        return 1
    fi

    if ! doas -C /etc/doas.conf 2>/dev/null; then
        error "[ERROR] /etc/doas.conf syntax check failed! Check with: doas -C /etc/doas.conf"
        return 1
    fi
    info "[OK] doas configuration syntax is valid"

    local doas_test_passed=false
    local retry_count=0
    local max_retries=3

    while [ $retry_count -lt $max_retries ]; do
        if su gadnet -s /bin/sh -c 'doas /bin/ls /etc/hostname' >/dev/null 2>&1; then
            doas_test_passed=true
            break
        fi
        retry_count=$((retry_count + 1))
        if [ $retry_count -lt $max_retries ]; then
            sleep 1
        fi
    done

    if [ "$doas_test_passed" = true ]; then
        info "[OK] doas execution test passed (gadnet can execute commands)"
    else
        warn "[WARN] doas execution test failed after $max_retries attempts - verify: su gadnet -s /bin/sh -c 'doas /bin/ls /etc'"
    fi

    local directories=(
        "/var/log/gadnet"
        "/var/lib/gadnet"
        "/var/lib/gadnet/backups"
        "/var/lib/gadnet/hostapd-backups"
        "/var/lib/gadnet/logs"
        "/etc/gadnet"
        "/etc/gadnet/certs"
    )

    for dir in "${directories[@]}"; do
        mkdir -p "$dir"
        chown gadnet:gadnet "$dir"
        case "$dir" in
            /var/log/gadnet|/var/lib/gadnet)
                chmod 2770 "$dir"
                ;;
            *)
                chmod 750 "$dir"
                ;;
        esac
    done

    mkdir -p /var/lib/gadnet/encrypted
    chown gadnet:gadnet /var/lib/gadnet/encrypted
    chmod 2770 /var/lib/gadnet/encrypted
    mkdir -p /var/lib/gadnet/history/ai-usage
    chown gadnet:gadnet /var/lib/gadnet/history /var/lib/gadnet/history/ai-usage
    chmod 2770 /var/lib/gadnet/history /var/lib/gadnet/history/ai-usage
    info "All required directories created with correct ownership"

    local source_system_conf="$GADNET_HOME/config/system.conf"
    if [ ! -f "$source_system_conf" ]; then
        source_system_conf="/opt/gadnet/config/system.conf"
    fi

    if [ -f "$source_system_conf" ]; then
        info "[COPY] Copying system.conf to /etc/gadnet/..."

        if ! cp "$source_system_conf" /etc/gadnet/system.conf; then
            error "[ERROR] CRITICAL: Failed to copy system.conf to /etc/gadnet/"
            error "   Source: $source_system_conf"
            error "   Destination: /etc/gadnet/system.conf"
            fatal_error "system.conf copy operation failed - cannot proceed"
        fi

        chown root:gadnet /etc/gadnet/system.conf
        chmod 644 /etc/gadnet/system.conf

        if [ ! -f /etc/gadnet/system.conf ]; then
            error "[ERROR] CRITICAL: system.conf missing after copy!"
            error "   Copy command succeeded but file doesn't exist"
            fatal_error "system.conf verification failed - file missing"
        fi

        if [ ! -r /etc/gadnet/system.conf ]; then
            error "[ERROR] CRITICAL: system.conf exists but is not readable!"
            error "   Permissions: $(stat -c %A /etc/gadnet/system.conf 2>/dev/null)"
            fatal_error "system.conf verification failed - not readable"
        fi

        log "INFO" "Verifying system.conf contains critical variables..."
        local verification_failed=0
        local missing_vars=""

        for var_name in REDIS_HOST REDIS_PORT REDIS_DATABASE ROUTER_IP ROUTER_SUBNET; do
            if ! grep -E -q "^(export )?${var_name}=" /etc/gadnet/system.conf 2>/dev/null; then
                verification_failed=1
                missing_vars="$missing_vars $var_name"
            fi
        done

        if [ "$verification_failed" -eq 1 ]; then
            error "[ERROR] CRITICAL: system.conf is missing required variables:"
            error "   Missing: $missing_vars"
            error "   File: /etc/gadnet/system.conf"
            error "   This will cause services to fail after reboot"
            fatal_error "system.conf validation failed - missing variables"
        fi

        info "[OK] system.conf copied and validated successfully"
        info "  Source: $source_system_conf"
        info "  Destination: /etc/gadnet/system.conf"
        info "  Permissions: 644 (root:gadnet)"
        info "  Contains: REDIS_*, ROUTER_IP, ROUTER_SUBNET, network configuration"
        info "  Status: Ready for LBU persistence and Stage 2 usage"
    else
        error "[ERROR] CRITICAL: system.conf NOT FOUND at $source_system_conf"
        error "   This will cause bridge-interfaces to fail after reboot"
        error "   ROUTER_IP will be empty, br-lan will not get an IP address"
        fatal_error "system.conf missing - cannot proceed"
    fi

    mkdir -p /etc/hostapd
    chown root:root /etc/hostapd
    chmod 755 /etc/hostapd
    for _hc in /etc/hostapd/*.conf; do
        [ -f "$_hc" ] || continue
        chown root:root "$_hc" 2>/dev/null || true
        chmod 600 "$_hc" 2>/dev/null || true
    done
    unset _hc
    info "System configuration directories created (/etc/hostapd)"

    mkdir -p /etc/dhcp/zones
    chown gadnet:gadnet /etc/dhcp/zones
    chmod 755 /etc/dhcp/zones
    info "Created /etc/dhcp/zones directory for dynamic zone configuration"

    info "Root password left empty - will be set through admin panel during initial setup"
    info "Root can login via console/keyboard, SSH root login is disabled"

    echo "# Root password not set - awaiting configuration via admin panel" > /etc/gadnet/root_password_status.txt
    echo "# Initial boot: $(date)" >> /etc/gadnet/root_password_status.txt
    chmod 600 /etc/gadnet/root_password_status.txt
    chown root:root /etc/gadnet/root_password_status.txt

    if ! getent passwd admin > /dev/null 2>&1; then
        adduser -D -s /bin/bash -G wheel admin
        local admin_password
        admin_password=$(openssl rand -base64 16)
        if [ -z "$admin_password" ]; then
            error "[ERROR] CRITICAL: Failed to generate admin password (openssl rand) - aborting admin account creation"
            return 1
        fi
        echo "admin:$admin_password" | chpasswd

        local admin_key=$(openssl rand -hex 32)
        echo "$admin_password" | ADMIN_ENC_KEY="$admin_key" openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -a -salt -pass env:ADMIN_ENC_KEY > /etc/gadnet/admin.enc 2>/dev/null || true
        echo "$admin_key" > /etc/gadnet/admin.key
        chmod 400 /etc/gadnet/admin.enc /etc/gadnet/admin.key
        chown root:root /etc/gadnet/admin.enc /etc/gadnet/admin.key

        chattr +i /etc/gadnet/admin.key 2>/dev/null || warn "Could not set immutable flag (chattr +i) on admin.key"
        info "Admin encryption key secured with immutable flag"

        unset admin_password admin_key

        info "Admin user created with secure encrypted password storage"
        log "INFO" "Admin account created - password encrypted and stored securely"
    fi

    chown -R gadnet:gadnet "$GADNET_HOME"
    chmod 750 "$GADNET_HOME"

    local _pycache="${PYTHON_PYCACHE_PREFIX:-/var/cache/gadnet/pycache}"
    if [ -d "$_pycache" ]; then
        chown -R gadnet:gadnet "$_pycache" 2>/dev/null || true
        log "INFO" "[OK] Bytecode cache $_pycache owned by gadnet:gadnet"
    fi

    local _apps="${CLIENT_APPS_DIR:-/var/lib/gadnet/updates/client-apps}"
    if [ -d "$_apps" ] && [ ! -L "$_apps" ]; then
        chown -R gadnet:gadnet "$_apps" 2>/dev/null || true
        local _staging="${UPDATE_STAGING_DIR:-/var/lib/gadnet/updates}"
        case "$_apps" in
            "$_staging"/*) [ -L "$_staging" ] || chown gadnet:gadnet "$_staging" 2>/dev/null || true ;;
        esac
        log "INFO" "[OK] Baked client apps $_apps owned by gadnet:gadnet"
    fi

    if [ -r "$GADNET_HOME/scripts/lib/update-state.sh" ]; then
        # shellcheck source=scripts/lib/update-state.sh
        . "$GADNET_HOME/scripts/lib/update-state.sh"
        ust_prepare_service_staging "${UPDATE_STAGING_DIR:-/var/lib/gadnet/updates}" gadnet gadnet \
            || warn "Update download directory could not be prepared"
    fi

    if [ -d /root ]; then
        chmod 700 /root
        chown root:root /root
        info "Root home directory secured (chmod 700)"
    fi

    log "INFO" "[OK] Users and directories setup completed"
}
