#!/bin/bash

set -euo pipefail

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

info() {
    log "INFO: $*"
}

warn() {
    log "WARN: $*"
}

error() {
    log "ERROR: $*"
}

generate_udev_rules() {
    local udev_rules_file="/etc/udev/rules.d/70-persistent-net.rules"
    local network_config="/etc/gadnet/network-interfaces.conf"

    info "Generating persistent network interface naming rules..."

    if [ ! -f "$network_config" ]; then
        error "Network configuration not found: $network_config"
        error "Cannot generate udev rules without interface detection"
        return 1
    fi

    command -v load_role_conf >/dev/null 2>&1 ||
        . "$(dirname "${BASH_SOURCE[0]}")/load-system-conf.sh"
    load_role_conf "$network_config"

    if [ -z "${WAN_IFACE:-}" ]; then
        error "WAN_IFACE not defined in $network_config"
        return 1
    fi

    info "Detected interfaces:"
    info "  WAN: $WAN_IFACE"
    info "  LAN: ${LAN_INTERFACES:-none}"
    info "  WiFi: ${WIFI_IFACE:-none}"

    mkdir -p "$(dirname "$udev_rules_file")"

    local temp_rules
    temp_rules=$(mktemp) || {
        error "Failed to create temporary file"
        return 1
    }

    cat > "$temp_rules" << 'EOF'
# Persistent network interface naming rules
# Generated automatically by GADNET first-boot setup
#
# This file assigns stable interface names based on MAC addresses
# to prevent eth0/eth1 from swapping when devices are plugged in different order
#
# WARNING: Do not edit manually - will be regenerated on first boot
# Generated:
EOF
    echo "# $(date -Iseconds)" >> "$temp_rules"
    echo "" >> "$temp_rules"

    get_mac_address() {
        local iface="$1"
        local mac=""

        if [ -f "/sys/class/net/$iface/address" ]; then
            mac=$(cat "/sys/class/net/$iface/address" 2>/dev/null || true)
        elif command -v ip >/dev/null 2>&1; then
            mac=$(ip link show "$iface" 2>/dev/null | grep -o 'link/ether [^ ]*' | awk '{print $2}' || true)
        fi

        if echo "$mac" | grep -qE '^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$'; then
            echo "$mac"
        else
            return 1
        fi
    }

    info "Generating udev rule for WAN interface: $WAN_IFACE → wan0"

    local wan_mac
    if wan_mac=$(get_mac_address "$WAN_IFACE"); then
        cat >> "$temp_rules" << EOF
# WAN interface (primary uplink)
# Original: $WAN_IFACE, MAC: $wan_mac
SUBSYSTEM=="net", ACTION=="add", KERNEL!="*.*", ATTR{address}=="$wan_mac", NAME="wan0"

EOF
        info "  ✓ WAN rule added: $wan_mac → wan0"
    else
        warn "  ✗ Could not get MAC address for WAN interface $WAN_IFACE"
        warn "    WAN interface will use kernel-assigned name (may change)"
    fi

    if [ -n "${LAN_INTERFACES:-}" ]; then
        info "Generating udev rules for LAN interfaces: $LAN_INTERFACES"

        local lan_index=0
        for lan_iface in $LAN_INTERFACES; do
            local lan_mac
            if lan_mac=$(get_mac_address "$lan_iface"); then
                cat >> "$temp_rules" << EOF
# LAN interface #$lan_index
# Original: $lan_iface, MAC: $lan_mac
SUBSYSTEM=="net", ACTION=="add", KERNEL!="*.*", ATTR{address}=="$lan_mac", NAME="lan$lan_index"

EOF
                info "  ✓ LAN rule added: $lan_mac → lan$lan_index"
                lan_index=$((lan_index + 1))
            else
                warn "  ✗ Could not get MAC address for LAN interface $lan_iface"
            fi
        done
    else
        info "No LAN interfaces detected"
    fi

    if [ -n "${WIFI_IFACE:-}" ] && [ "$WIFI_IFACE" != "none" ]; then
        info "Generating udev rule for WiFi interface: $WIFI_IFACE → wlan0"

        local wifi_mac
        if wifi_mac=$(get_mac_address "$WIFI_IFACE"); then
            cat >> "$temp_rules" << EOF
# WiFi interface (access point)
# Original: $WIFI_IFACE, MAC: $wifi_mac
SUBSYSTEM=="net", ACTION=="add", KERNEL!="*.*", ATTR{address}=="$wifi_mac", NAME="wlan0"

EOF
            info "  ✓ WiFi rule added: $wifi_mac → wlan0"
        else
            warn "  ✗ Could not get MAC address for WiFi interface $WIFI_IFACE"
        fi
    else
        info "No WiFi interface detected"
    fi

    if mv "$temp_rules" "$udev_rules_file"; then
        chmod 644 "$udev_rules_file"
        chown root:root "$udev_rules_file"
        info "✅ Udev rules generated successfully: $udev_rules_file"

        info "Generated rules:"
        while IFS= read -r line; do
            if [[ "$line" =~ ^SUBSYSTEM ]]; then
                info "  $line"
            fi
        done < "$udev_rules_file"

        return 0
    else
        error "Failed to move udev rules to $udev_rules_file"
        rm -f "$temp_rules"
        return 1
    fi
}

apply_udev_rules() {
    info "Applying udev rules..."

    if command -v udevadm >/dev/null 2>&1; then
        udevadm control --reload-rules 2>/dev/null || warn "udevadm reload-rules failed (expected during first boot)"
        info "  ✓ Udev rules reloaded"

        udevadm trigger --subsystem-match=net 2>/dev/null || warn "udevadm trigger failed (expected during first boot)"
        info "  ✓ Network subsystem triggered"

        udevadm settle --timeout=5 2>/dev/null || warn "udevadm settle timed out (expected during first boot)"
        info "  ✓ Udev settled"

        info "⚠️  NOTE: udevadm trigger may rename interfaces NOW (live rename)"
        info "     This is the --apply-now path. From Stage 1, prefer the default"
        info "     (no live trigger), which lets the next reboot enumerate devices"
        info "     through the new rules without racing in-flight services."
    else
        warn "udevadm not found - rules will be applied on next boot"
    fi
}

main() {
    local apply_now=0
    for arg in "$@"; do
        case "$arg" in
            --apply-now) apply_now=1 ;;
            *) ;;
        esac
    done

    info "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    info "Persistent Network Interface Naming Setup"
    info "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if generate_udev_rules; then
        info "✅ Udev rules generation completed successfully"

        if [ "$apply_now" -eq 1 ]; then
            info "--apply-now: applying rules live (may rename interfaces immediately)"
            apply_udev_rules
        else
            info "Rules written but NOT applied live — will take effect on next boot."
            info "  Avoids mid-boot interface rename race against Stage 1 services."
            info "  Operator override: bash $0 --apply-now"
        fi

        info "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        info "✅ Persistent interface naming configured"
        info "   Interface names will be stable after next reboot"
        info "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        return 0
    else
        error "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        error "❌ Failed to generate udev rules"
        error "   Interfaces will use kernel-assigned names (may change)"
        error "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        return 1
    fi
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
