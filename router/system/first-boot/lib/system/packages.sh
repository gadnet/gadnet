#!/bin/bash

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

ensure_apk_index() {
    if [ "${_APK_INDEX_REFRESHED:-0}" = "1" ]; then
        return 0
    fi
    log "📦 Refreshing apk index before fallback package install..."
    if apk update; then
        _APK_INDEX_REFRESHED=1
        return 0
    fi
    warn "apk update failed - fallback install will use the baked index"
    return 1
}

update_package_repository() {
    if [ "${FIRSTBOOT_APK_UPGRADE:-false}" != "true" ]; then
        log "INFO" "[SKIP] apk update - packages baked at image build (FIRSTBOOT_APK_UPGRADE=false)"
        return 0
    fi
    if [ -f /run/gadnet/.https-probe-failed ]; then
        warn "[SKIP] apk update - HTTPS connectivity probe failed earlier (no WAN?)"
        return 0
    fi
    log "📦 Updating package repository..."
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] 📦 Updating Alpine package repository (this may take 30-60 seconds)..."
    apk update && _APK_INDEX_REFRESHED=1
}

upgrade_existing_packages() {
    if [ "${FIRSTBOOT_APK_UPGRADE:-false}" != "true" ]; then
        log "INFO" "[SKIP] apk upgrade - packages baked at image build (FIRSTBOOT_APK_UPGRADE=false)"
        return 0
    fi
    if [ -f /run/gadnet/.https-probe-failed ]; then
        warn "[SKIP] apk upgrade - HTTPS connectivity probe failed earlier (no WAN?)"
        return 0
    fi
    log "INFO" "⬆️ Upgrading existing packages to latest versions..."
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] ⬆️ Upgrading existing packages (this may take 1-2 minutes)..."
    apk upgrade --ignore redis
}

install_critical_packages() {
    log "🔍 Validating Alpine packages installation..."
    info "Checking for required packages: python3, redis, dnsmasq, iptables, iproute2, hostapd..."
    CRITICAL_APK_PACKAGES=(
        "python3" "redis@edge-community" "dnsmasq-dnssec-nftset" "dnsmasq-utils" "iptables" "nftables" "openssh"
        "bash" "curl" "openssl" "bridge-utils" "iproute2" "iproute2-tc" "net-tools" "chrony" "busybox-openrc"
        "nano" "htop" "sudo" "doas" "hostapd" "iw" "logrotate" "wireless-regdb"
        "dosfstools" "alpine-conf"
    )

    if ! validate_packages "apk" "${CRITICAL_APK_PACKAGES[@]}"; then
        warn "⚠️  Some Alpine packages are missing (expected on first boot)"
        info "📦 Attempting to install missing packages..."

        local missing_packages=()
        for pkg in "${CRITICAL_APK_PACKAGES[@]}"; do
            local pkg_name="${pkg%%@*}"
            if ! apk info -e "$pkg_name" >/dev/null 2>&1; then
                missing_packages+=("$pkg")
            fi
        done

        if [ ${#missing_packages[@]} -gt 0 ]; then
            log "📥 Installing ${#missing_packages[@]} missing packages: ${missing_packages[*]}"
            info "This may take a few minutes on first boot..."
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] 📥 Installing ${#missing_packages[@]} packages (this may take 5-10 minutes)..."
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Packages: ${missing_packages[*]}"

            ensure_apk_index || true
            if apk add --no-cache "${missing_packages[@]}"; then
                log "INFO" "[OK] Successfully installed missing packages"
            else
                warn "Standard install failed, retrying with --force-broken-world..."
                if apk add --no-cache --force-broken-world "${missing_packages[@]}"; then
                    log "INFO" "[OK] Installed packages (with force-broken-world fallback)"
                else
                    error "❌ Failed to install packages: ${missing_packages[*]}"
                    error "Check network connectivity and Alpine repository configuration"
                    console_log "[GADNET ERROR] Failed to install packages: ${missing_packages[*]}"
                    console_log "[GADNET ERROR] Check network connectivity and Alpine repository configuration"
                    console_log "[GADNET ERROR] See logs: /var/log/gadnet/first-boot.log"
                    exit 1
                fi
            fi
        fi

        info "🔍 Re-validating package installation..."
        if ! validate_packages "apk" "${CRITICAL_APK_PACKAGES[@]}"; then
            error "CRITICAL: Package validation still failing after installation attempt"
            error "Some packages could not be installed properly"
            console_log "[GADNET CRITICAL] Package validation still failing after installation attempt"
            console_log "[GADNET CRITICAL] Some packages could not be installed properly"
            console_log "[GADNET CRITICAL] See logs: /var/log/gadnet/first-boot.log"
            exit 1
        fi

        log "INFO" "[OK] All missing packages installed and verified successfully"
    else
        log "INFO" "[OK] All Alpine packages verified - already installed during image build"
    fi
}

verify_critical_binaries() {
    log "🔍 Verifying critical binaries are accessible..."
    info "Checking network commands: ip, tc, iptables, dnsmasq, hostapd..."

    local critical_binaries=(python3 redis-server redis-cli dnsmasq iptables nft ip tc ifconfig route netstat doas ssh chronyd syslogd hostapd)
    local missing_binaries=()

    for binary in "${critical_binaries[@]}"; do
        if ! command -v "$binary" >/dev/null 2>&1; then
            error "❌ Binary not found in PATH: $binary"
            missing_binaries+=("$binary")
        fi
    done

    if [ ${#missing_binaries[@]} -gt 0 ]; then
        error "CRITICAL: ${#missing_binaries[@]} required binaries not found in PATH"
        error "Missing binaries: ${missing_binaries[*]}"
        log_separator
        error "This should not happen after package installation!"
        error "Possible causes:"
        error "  1. Package installation failed silently"
        error "  2. Binary installed in non-standard location"
        error "  3. PATH environment variable issue"
        console_log "[GADNET CRITICAL] ${#missing_binaries[@]} required binaries not found in PATH"
        console_log "[GADNET CRITICAL] Missing: ${missing_binaries[*]}"
        console_log "[GADNET CRITICAL] See logs: /var/log/gadnet/first-boot.log"
        exit 1
    fi

    log "INFO" "[OK] All ${#critical_binaries[@]} critical binaries verified and accessible"
    info "Network commands ready: ip ✓, tc ✓, iptables ✓, dnsmasq ✓, hostapd ✓"
}

setup_security_updates_cron() {
    log "🔄 Setting up periodic system updates..."

    local log_dir="/var/log/gadnet"
    local apk_script="/usr/local/sbin/gadnet-apk-update.sh"
    local entry="/opt/gadnet/scripts/service/gadnet-update-apply.sh"
    local crontab="/etc/crontabs/root"

    mkdir -p "$log_dir"

    if [ -f "${GADNET_HOME:-/opt/gadnet}/scripts/deployment/maintenance/gadnet-apk-update.sh" ]; then
        cp "${GADNET_HOME:-/opt/gadnet}/scripts/deployment/maintenance/gadnet-apk-update.sh" \
           "$apk_script"
        chmod 755 "$apk_script"
        log "INFO" "[OK] Installed ${apk_script}"
    else
        log "WARN" "gadnet-apk-update.sh not found in the deployment tree"
    fi

    [ -f "$entry" ] && chmod 755 "$entry"

    if [ -f /etc/periodic/daily/gadnet-security-update ]; then
        rm -f /etc/periodic/daily/gadnet-security-update
        log "INFO" "Removed the legacy unguarded daily security-update job"
    fi

    if [ -f "$crontab" ] && ! grep -q "gadnet-update-apply.sh window" "$crontab"; then
        echo "10 3 * * * ${entry} window >/dev/null 2>&1" >> "$crontab"
        log "INFO" "[OK] Scheduled the update window at 03:10"
    fi

    log "INFO" "[OK] Periodic system updates configured"
}

