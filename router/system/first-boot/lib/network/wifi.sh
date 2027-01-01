#!/bin/bash

if [ "${0##*/}" = "wifi.sh" ]; then
    set -euo pipefail
fi

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

detect_wifi_interface() {
    log "📡 Detecting wlan0 interface and loading WiFi drivers..."
    info "  wlan0 will be managed by wifi-control service after reboot"

    if [ -d "/sys/class/net/wlan0" ]; then
        log "INFO" "[OK] wlan0 detected - ensuring WiFi drivers are loaded..."

        log "INFO" "Loading WiFi drivers..."
        local wifi_modules="brcmfmac cfg80211"
        for module in $wifi_modules; do
            if ! [ -d "/sys/module/$module" ]; then
                info "  Loading kernel module: $module"
                modprobe "$module" 2>&1 || warn "  Failed to load $module (may not be needed)"
            else
                info "  Module $module already loaded"
            fi
        done

        log "INFO" "[OK] WiFi drivers loaded successfully"
        info "  wlan0 will be brought UP by wifi-control service after reboot"
        info "  This avoids timing conflicts between first-boot and wifi-control"
    else
        info "ℹ️  wlan0 not found - WiFi hardware not detected"
        info "  This is normal if:"
        info "    - Running in VM/container"
        info "    - No WiFi adapter connected"
        info "    - WiFi drivers not loaded yet"
        info "  Setup AP will not be available without WiFi hardware"
    fi
}

install_wifi_credentials_tool() {
    log "📱 Installing WiFi credentials display tool..."

    if [ -f "/opt/gadnet/scripts/maintenance/show-wifi-credentials.sh" ]; then
        chmod +x /opt/gadnet/scripts/maintenance/show-wifi-credentials.sh
        info "  [OK] show-wifi-credentials.sh made executable"
    else
        warn "  show-wifi-credentials.sh not found - skipping"
    fi

    if [ -f "/opt/gadnet/scripts/maintenance/show-wifi-credentials.sh" ]; then
        ln -sf /opt/gadnet/scripts/maintenance/show-wifi-credentials.sh /usr/local/bin/gadnet-wifi
        chmod +x /usr/local/bin/gadnet-wifi
        info "  [OK] Created symlink: /usr/local/bin/gadnet-wifi"

        if lbu include /usr/local/bin/gadnet-wifi 2>/dev/null; then
            info "  [OK] Added gadnet-wifi to LBU overlay"
        fi
    fi

    mkdir -p /etc/profile.d
    cat > /etc/profile.d/gadnet-aliases.sh << 'ALIASEOF'
# GADNET Convenience Aliases
# Automatically loaded for all users

# WiFi credentials display
alias show-wifi='sudo gadnet-wifi'
alias wifi-password='sudo gadnet-wifi'
alias gadnet-password='sudo gadnet-wifi'

# Quick system status
alias gadnet-status='sudo rc-status'
alias gadnet-logs='sudo tail -f /var/log/gadnet/*.log'

# Network info
alias gadnet-network='ip addr show | grep -E "(^[0-9]:|inet )"'
ALIASEOF

    chmod 644 /etc/profile.d/gadnet-aliases.sh
    info "  [OK] Created aliases: show-wifi, wifi-password, gadnet-password"

    log "INFO" "[OK] WiFi credentials display tool installed"
    info "Usage: sudo gadnet-wifi"
}

