#!/bin/sh

case "$0" in
    *network-validation.sh)
        echo "This script should be sourced, not executed directly"
        exit 1
        ;;
esac

if ! type log >/dev/null 2>&1; then
    if [ -n "${GADNET_HOME:-}" ] && [ -f "$GADNET_HOME/scripts/lib/common.sh" ]; then
        COMMON_LIB="$GADNET_HOME/scripts/lib/common.sh"
    elif [ -f "/opt/gadnet/scripts/lib/common.sh" ]; then
        COMMON_LIB="/opt/gadnet/scripts/lib/common.sh"
    elif [ -f "/app/alpine/scripts/lib/common.sh" ]; then
        COMMON_LIB="/app/alpine/scripts/lib/common.sh"
    else
        echo "ERROR: Cannot find common.sh library in any standard location" >&2
        return 1
    fi
    . "$COMMON_LIB"
fi

if [ -z "${WAN_INTERFACE:-}" ] || [ -z "${LAN_INTERFACE:-}" ]; then
    if [ -r /etc/gadnet/network-interfaces.conf ]; then
        if ! command -v load_role_conf >/dev/null 2>&1 &&
            [ -r /opt/gadnet/scripts/lib/load-system-conf.sh ]; then
            . /opt/gadnet/scripts/lib/load-system-conf.sh
        fi
        load_role_conf /etc/gadnet/network-interfaces.conf || true
        WAN_INTERFACE="${WAN_INTERFACE:-${WAN_IFACE:-}}"
        for _nv_lan in ${LAN_INTERFACES:-}; do
            LAN_INTERFACE="${LAN_INTERFACE:-$_nv_lan}"
            break
        done
        unset _nv_lan
    fi
fi
WAN_INTERFACE="${WAN_INTERFACE:-}"
LAN_INTERFACE="${LAN_INTERFACE:-}"
BASE_BRIDGE="${BASE_BRIDGE:-br0}"
EXPECTED_BRIDGES="br-lan br-isolation br-trusted br-iot"

NETWORK_VALIDATION_ERRORS=0
NETWORK_VALIDATION_WARNINGS=0

check_network_interfaces() {
    local result=0

    echo "Checking network interfaces..."

    local links
    links=$(ip link show)

    if printf '%s\n' "$links" | grep -q "state UP"; then
        log_ok "Network interfaces are up"
        printf '%s\n' "$links" | grep "state UP" | while read -r line; do
            local iface=$(echo "$line" | awk -F': ' '{print $2}' | tr -d ':')
            [ -n "$iface" ] && log_info "  - $iface is UP"
        done
    else
        log_warning "No network interfaces are UP"
        NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
        result=1
    fi

    return $result
}

check_wan_interface() {
    local result=0

    echo "Checking WAN interface ($WAN_INTERFACE)..."

    if ip link show "$WAN_INTERFACE" >/dev/null 2>&1; then
        log_ok "WAN interface $WAN_INTERFACE exists"

        if ip link show "$WAN_INTERFACE" | grep -q "state UP"; then
            log_ok "WAN interface $WAN_INTERFACE is UP"

            local ip_addr=$(ip addr show "$WAN_INTERFACE" 2>/dev/null | grep "inet " | head -1 | awk '{print $2}')
            if [ -n "$ip_addr" ]; then
                log_ok "WAN interface has IP: $ip_addr"
            else
                log_warning "WAN interface has no IP address"
                NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
            fi
        else
            log_error "WAN interface $WAN_INTERFACE is DOWN"
            log_info "  Fix: ip link set $WAN_INTERFACE up"
            result=1
        fi
    else
        log_error "WAN interface $WAN_INTERFACE does not exist"
        result=1
    fi

    return $result
}

check_lan_interface() {
    local result=0

    echo "Checking LAN interface ($LAN_INTERFACE)..."

    if ip link show "$LAN_INTERFACE" >/dev/null 2>&1; then
        log_ok "LAN interface $LAN_INTERFACE exists"

        if ip link show "$LAN_INTERFACE" | grep -q "state UP"; then
            log_ok "LAN interface $LAN_INTERFACE is UP"
        else
            log_warning "LAN interface $LAN_INTERFACE is DOWN"
            log_info "  This is OK if using bridges"
            NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
        fi
    else
        log_warning "LAN interface $LAN_INTERFACE does not exist"
        log_info "  This is OK if system has only one network interface"
        NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
    fi

    return $result
}

check_bridge_interfaces() {
    local result=0
    local bridges_found=0

    echo "Checking bridge interfaces..."

    for bridge in $EXPECTED_BRIDGES; do
        if ip link show "$bridge" >/dev/null 2>&1; then
            log_ok "Bridge $bridge exists"

            if ip link show "$bridge" | grep -q "<[^>]*UP[^>]*>"; then
                log_info "  Bridge $bridge is UP"
            else
                log_warning "  Bridge $bridge is DOWN"
                NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
            fi

            local ip_addr=$(ip addr show "$bridge" 2>/dev/null | grep "inet " | head -1 | awk '{print $2}')
            if [ -n "$ip_addr" ]; then
                log_info "  Bridge $bridge has IP: $ip_addr"
            fi

            bridges_found=$((bridges_found + 1))
        else
            log_warning "Bridge $bridge does not exist"
            log_info "  Will be created when zone is configured"
        fi
    done

    if [ $bridges_found -eq 0 ]; then
        log_warning "No bridge interfaces found"
        log_info "  Bridges will be created during zone configuration"
        NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
    else
        log_ok "Found $bridges_found bridge interface(s)"
    fi

    return $result
}

check_vlan_support() {
    local result=0

    echo "Checking VLAN support..."

    if lsmod 2>/dev/null | grep -q "8021q"; then
        log_ok "VLAN kernel module (8021q) is loaded"
    else
        log_warning "VLAN kernel module (8021q) is not loaded"
        log_info "  Fix: modprobe 8021q && echo '8021q' >> /etc/modules"
        NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
        result=1
    fi

    local vlan_count=$(ip link show | grep -c "@${WAN_INTERFACE}:" || echo "0")
    if [ "$vlan_count" -gt 0 ]; then
        log_ok "Found $vlan_count VLAN interface(s)"
        ip link show | grep "@${WAN_INTERFACE}:" | while read -r line; do
            local vlan_if=$(echo "$line" | awk -F': ' '{print $2}' | cut -d'@' -f1)
            [ -n "$vlan_if" ] && log_info "  - $vlan_if"
        done
    else
        log_info "No VLAN interfaces configured yet"
    fi

    return $result
}

auto_fix_wireless() {
    local max_wait=15
    local check_interval=2
    local elapsed=0
    local fixed=false

    echo "Auto-fixing wireless configuration..." >&2

    if ! lsmod 2>/dev/null | grep -q "cfg80211"; then
        echo "  Loading cfg80211 module..." >&2
        if modprobe cfg80211 2>/dev/null; then
            echo "  ✓ cfg80211 module loaded" >&2
            sleep 1
        else
            echo "  ⚠ Failed to load cfg80211 module" >&2
        fi
    fi

    if ! lsmod 2>/dev/null | grep -q "brcmfmac"; then
        echo "  Loading brcmfmac module (Raspberry Pi WiFi)..." >&2
        if modprobe brcmfmac 2>/dev/null; then
            echo "  ✓ brcmfmac module loaded" >&2
            sleep 2
        else
            echo "  ⚠ Failed to load brcmfmac module" >&2
        fi
    fi

    if command -v rfkill >/dev/null 2>&1; then
        if rfkill list wifi 2>/dev/null | grep -q "blocked: yes"; then
            echo "  Unblocking WiFi via rfkill..." >&2
            rfkill unblock wifi 2>/dev/null
            rfkill unblock all 2>/dev/null
            sleep 1
            echo "  ✓ WiFi unblocked" >&2
        fi
    fi

    echo "  Waiting for wireless interface to appear..." >&2
    while [ $elapsed -lt $max_wait ]; do
        for _path in /sys/class/net/*; do
            [ -e "$_path" ] || continue
            iface=${_path##*/}
            if [ -d "/sys/class/net/$iface/wireless" ] || [ -d "/sys/class/net/$iface/phy80211" ]; then
                echo "  ✓ Wireless interface found: $iface" >&2
                fixed=true
                break 2
            fi
        done

        sleep $check_interval
        elapsed=$((elapsed + check_interval))
        echo "  Still waiting... ($elapsed/${max_wait}s)" >&2
    done

    if [ "$fixed" = true ]; then
        echo "  ✓ Wireless auto-fix successful" >&2
        return 0
    fi

    echo "  ⚠ No wireless interface found after auto-fix" >&2
    echo "" >&2
    echo "Diagnostics:" >&2

    if [ -d "/lib/firmware/brcm" ]; then
        local fw_count=0
        for _fw in /lib/firmware/brcm/*.bin; do
            [ -e "$_fw" ] && fw_count=$((fw_count + 1))
        done
        if [ "$fw_count" -gt 0 ]; then
            echo "  ✓ Found $fw_count firmware files in /lib/firmware/brcm/" >&2
        else
            echo "  ✗ No firmware files in /lib/firmware/brcm/" >&2
            echo "    Fix: apk add linux-firmware-brcm" >&2
        fi
    else
        echo "  ✗ Firmware directory /lib/firmware/brcm/ not found" >&2
        echo "    Fix: apk add linux-firmware-brcm linux-firmware-cypress" >&2
    fi

    if [ -d "/sys/class/net" ]; then
        echo "  ✓ Network subsystem available" >&2
    fi

    if lsmod 2>/dev/null | grep -q "cfg80211"; then
        echo "  ✓ cfg80211 module loaded" >&2
    else
        echo "  ✗ cfg80211 module not loaded" >&2
    fi

    if lsmod 2>/dev/null | grep -q "brcmfmac"; then
        echo "  ✓ brcmfmac module loaded" >&2
    else
        echo "  ✗ brcmfmac module not loaded or not compatible" >&2
    fi

    echo "" >&2
    echo "Possible causes:" >&2
    echo "  1. WiFi disabled in /boot/config.txt (dtoverlay=disable-wifi)" >&2
    echo "  2. Hardware not supported or not detected" >&2
    echo "  3. Missing kernel modules or firmware" >&2
    echo "  4. USB WiFi adapter not compatible" >&2
    echo "" >&2

    return 1
}

check_wireless_interface() {
    local result=0
    local wifi_found=false
    local skip_autofix="${1:-false}"

    echo "Checking wireless interface..."

    if [ "$skip_autofix" != "true" ]; then
        echo "Attempting to auto-fix wireless configuration first..."
        if auto_fix_wireless 2>&1 | sed 's/^/  /'; then
            echo "Auto-fix completed successfully"
        else
            echo "Auto-fix completed with warnings"
        fi
        echo ""
    fi

    for _path in /sys/class/net/*; do
        [ -e "$_path" ] || continue
        iface=${_path##*/}
        if [ -d "/sys/class/net/$iface/wireless" ] || [ -d "/sys/class/net/$iface/phy80211" ]; then
            wifi_found=true
            log_ok "Wireless interface found: $iface"

            if ip link show "$iface" | grep -q "state UP"; then
                log_ok "  Interface $iface is UP"
            else
                log_info "  Interface $iface is DOWN"
            fi

            if command -v rfkill >/dev/null 2>&1; then
                if rfkill list wifi 2>/dev/null | grep -q "Soft blocked: yes"; then
                    log_warning "  WiFi is soft blocked on $iface"
                    log_info "    Fix: rfkill unblock wifi"
                    NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
                    result=1
                fi

                if rfkill list wifi 2>/dev/null | grep -q "Hard blocked: yes"; then
                    log_error "  WiFi is hard blocked on $iface"
                    log_info "    Fix: Check hardware switch or BIOS"
                    result=1
                fi
            fi

            if pgrep -f "hostapd.*$iface" >/dev/null 2>&1; then
                log_ok "  hostapd is running on $iface"
            else
                log_info "  hostapd not running on $iface"
            fi

            break
        fi
    done

    if [ "$wifi_found" = false ]; then
        log_warning "No wireless interface found - AP mode will not be available"
        log_info "  This is OK if you don't need WiFi access point functionality"
        NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
    fi

    return $result
}

check_ip_forwarding() {
    local result=0

    echo "Checking IP forwarding..."

    local ipv4_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null)
    if [ "$ipv4_forward" = "1" ]; then
        log_ok "IPv4 forwarding is enabled"
    else
        log_error "IPv4 forwarding is disabled"
        log_info "  Fix: sysctl -w net.ipv4.ip_forward=1"
        log_info "  Permanent: echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf"
        result=1
    fi

    local ipv6_forward=$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null)
    if [ "$ipv6_forward" = "1" ]; then
        log_ok "IPv6 forwarding is enabled"
    else
        log_warning "IPv6 forwarding is disabled"
        log_info "  Fix: sysctl -w net.ipv6.conf.all.forwarding=1"
        NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
    fi

    return $result
}

check_firewall_nft() {
    local result=0 _c
    if ! command -v nft >/dev/null 2>&1; then
        log_error "nft not installed"
        log_info "  Fix: apk add nftables"
        return 1
    fi
    log_ok "nft is installed"
    if ! nft list tables >/dev/null 2>&1; then
        log_error "Cannot access nftables (permission issue?)"
        return 1
    fi
    if nft list table inet gadnet >/dev/null 2>&1; then
        log_ok "  inet gadnet table loaded"
        for _c in input forward output prerouting postrouting; do
            if nft list chain inet gadnet "$_c" >/dev/null 2>&1; then
                log_ok "  $_c chain exists"
            else
                log_warning "  $_c chain missing from inet gadnet"
                NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
            fi
        done
    else
        log_error "inet gadnet table not loaded - check: rc-service iptables-base status"
        result=1
    fi
    return $result
}

check_firewall() {
    local result=0

    echo "Checking firewall..."

    check_firewall_nft
    return $?
}

check_dns_resolution() {
    local result=0

    echo "Checking DNS resolution..."

    if [ -f /etc/resolv.conf ]; then
        log_ok "/etc/resolv.conf exists"

        local nameservers=$(grep -c "^nameserver" /etc/resolv.conf)
        if [ "$nameservers" -gt 0 ]; then
            log_ok "Found $nameservers nameserver(s)"
            grep "^nameserver" /etc/resolv.conf | head -3 | while read -r ns addr; do
                log_info "  - $addr"
            done
        else
            log_error "No nameservers configured"
            result=1
        fi
    else
        log_error "/etc/resolv.conf not found"
        result=1
    fi

    if command -v nslookup >/dev/null 2>&1; then
        if nslookup google.com >/dev/null 2>&1; then
            log_ok "DNS resolution working (tested google.com)"
        else
            log_warning "DNS resolution not working"
            NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
        fi
    elif command -v dig >/dev/null 2>&1; then
        if dig google.com +short >/dev/null 2>&1; then
            log_ok "DNS resolution working (tested google.com)"
        else
            log_warning "DNS resolution not working"
            NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
        fi
    else
        log_info "DNS tools not available for testing"
    fi

    return $result
}

check_network_connectivity() {
    local result=0

    echo "Checking network connectivity..."

    if ip route | grep -q "^default"; then
        local default_route=$(ip route | grep "^default" | head -1)
        log_ok "Default route configured: $default_route"
    else
        log_error "No default route configured"
        result=1
    fi

    if command -v ping >/dev/null 2>&1; then
        local gateway=$(ip route | grep "^default" | head -1 | awk '{print $3}')
        if [ -n "$gateway" ]; then
            if ping -c 1 -W 2 "$gateway" >/dev/null 2>&1; then
                log_ok "Gateway reachable: $gateway"
            else
                log_warning "Gateway not reachable: $gateway"
                NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
            fi
        fi

        if ping -c 1 -W 2 8.8.8.8 >/dev/null 2>&1; then
            log_ok "External connectivity working (8.8.8.8)"
        else
            log_warning "No external connectivity"
            log_info "  This may be expected in isolated environments"
            NETWORK_VALIDATION_WARNINGS=$((NETWORK_VALIDATION_WARNINGS + 1))
        fi
    else
        log_info "ping not available for connectivity testing"
    fi

    return $result
}

validate_network() {
    local level="${1:-basic}"
    local errors=0

    echo ""
    echo "Network Validation ($level)"
    echo "--------------------"

    check_network_interfaces || errors=$((errors + 1))
    check_wan_interface || errors=$((errors + 1))

    if [ "$level" = "basic" ]; then
        NETWORK_VALIDATION_ERRORS=$errors
        return $errors
    fi

    check_lan_interface || errors=$((errors + 1))
    check_bridge_interfaces || errors=$((errors + 1))
    check_ip_forwarding || errors=$((errors + 1))
    check_firewall || errors=$((errors + 1))

    if [ "$level" = "standard" ]; then
        NETWORK_VALIDATION_ERRORS=$errors
        return $errors
    fi

    check_vlan_support || errors=$((errors + 1))
    check_wireless_interface || errors=$((errors + 1))
    check_dns_resolution || errors=$((errors + 1))
    check_network_connectivity || errors=$((errors + 1))

    NETWORK_VALIDATION_ERRORS=$errors
    return $errors
}

