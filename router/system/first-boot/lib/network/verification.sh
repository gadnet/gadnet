#!/bin/bash

if [ "${0##*/}" = "verification.sh" ]; then
    set -euo pipefail
fi

is_r8152_loaded() {
    [ -d /sys/module/r8152 ]
}

load_r8152_driver() {
    log "INFO" "Loading r8152 driver and dependencies..."
    modprobe mii 2>&1 || true
    modprobe usbnet 2>&1 || true
    modprobe cdc_ether 2>&1 || true
    if modprobe r8152 2>&1; then
        log "INFO" "✓ r8152 driver loaded successfully"
        sleep 2
        return 0
    else
        log "ERROR" "✗ Failed to load r8152 driver"
        return 1
    fi
}

log_interface_diagnostics() {
    local iface="$1"
    log "ERROR" "  Interface: $iface"
    log "ERROR" "    Exists: $([ -d "/sys/class/net/$iface" ] && echo 'YES' || echo 'NO')"
    if [ -d "/sys/class/net/$iface" ]; then
        log "ERROR" "    Operstate: $(cat /sys/class/net/$iface/operstate 2>/dev/null || echo 'UNKNOWN')"
        log "ERROR" "    Carrier: $(cat /sys/class/net/$iface/carrier 2>/dev/null || echo 'UNKNOWN')"
        local driver_path
        driver_path=$(readlink "/sys/class/net/$iface/device/driver" 2>/dev/null || echo "")
        if [ -n "$driver_path" ]; then
            log "ERROR" "    Driver: $(basename "$driver_path")"
        else
            log "ERROR" "    Driver: NONE"
        fi
        log "ERROR" "    MAC: $(cat /sys/class/net/$iface/address 2>/dev/null || echo 'UNKNOWN')"
    fi
}

wait_for_interfaces_up() {
    log "INFO" "═══════════════════════════════════════════════════════"
    log "INFO" "Phase 2: Waiting for network interfaces to be ready"
    log "INFO" "═══════════════════════════════════════════════════════"

    local max_wait=60
    local check_interval=1
    local elapsed=0
    local progress_interval=10
    local last_progress=0

    local wan_iface="${WAN_IFACE:-}"
    local lan_ifaces="${LAN_INTERFACES:-}"
    local wifi_iface="${WIFI_IFACE:-wlan0}"

    if command -v udevadm >/dev/null 2>&1; then
        log "INFO" "Waiting for udev to settle..."
        udevadm settle --timeout=5 2>&1 || true
    fi

    if ! is_r8152_loaded; then
        log "WARN" "r8152 driver not loaded, attempting to load..."
        if ! load_r8152_driver; then
            log "ERROR" "Failed to load r8152 driver - USB HAT may not work"
        fi
    else
        log "INFO" "✓ r8152 driver already loaded"
    fi

    for iface in $lan_ifaces; do
        if [ -d "/sys/class/net/$iface" ]; then
            log "INFO" "Bringing up LAN interface $iface..."
            ip link set "$iface" up 2>/dev/null || true
        fi
    done
    if [ -n "$wan_iface" ] && [ -d "/sys/class/net/$wan_iface" ]; then
        local wan_state
        wan_state=$(cat "/sys/class/net/$wan_iface/operstate" 2>/dev/null || echo "down")
        if [ "$wan_state" = "down" ]; then
            log "INFO" "Bringing up WAN interface $wan_iface..."
            ip link set "$wan_iface" up 2>/dev/null || true
        fi
    fi
    sleep 1
    local _carrier_seen=false
    for iface in $lan_ifaces $wan_iface; do
        if [ "$(cat "/sys/class/net/$iface/carrier" 2>/dev/null || echo 0)" = "1" ]; then
            _carrier_seen=true
            break
        fi
    done
    [ "$_carrier_seen" = "true" ] || sleep 1

    local wan_required=false lan_required=false
    [ -n "$wan_iface" ] && wan_required=true
    [ -n "$(echo "$lan_ifaces" | tr -d '[:space:]')" ] && lan_required=true
    if [ "$wan_required" != "true" ] && [ "$lan_required" != "true" ]; then
        log "INFO" "No WAN or LAN interface configured - nothing to wait for"
        return 0
    fi

    while [ "$elapsed" -lt "$max_wait" ]; do
        local any_up=false
        local status_msg=""
        local wan_exists=false
        local lan_exists=false
        [ "$wan_required" = "true" ] || wan_exists=true
        [ "$lan_required" = "true" ] || lan_exists=true

        if [ "$wan_required" != "true" ]; then
            status_msg="${status_msg}WAN:none "
        elif [ ! -d "/sys/class/net/$wan_iface" ]; then
            status_msg="${status_msg}WAN($wan_iface):MISSING "
        else
            wan_exists=true
            local operstate
            operstate=$(cat "/sys/class/net/$wan_iface/operstate" 2>/dev/null || echo "unknown")
            if [ "$operstate" = "up" ] || [ "$operstate" = "unknown" ]; then
                status_msg="${status_msg}WAN($wan_iface):UP "
                any_up=true
            else
                status_msg="${status_msg}WAN($wan_iface):${operstate} "
            fi
        fi

        local lan_count=0
        local lan_up=0
        local lan_found=0
        for iface in $lan_ifaces; do
            lan_count=$((lan_count + 1))
            if [ ! -d "/sys/class/net/$iface" ]; then
                if [ "$elapsed" -lt "${USB_ENUM_TIMEOUT:-20}" ]; then
                    status_msg="${status_msg}LAN($iface):ENUM "
                else
                    status_msg="${status_msg}LAN($iface):MISSING "
                fi
            else
                lan_found=$((lan_found + 1))
                lan_exists=true
                if ! ip link show "$iface" 2>/dev/null | head -1 | grep -q "UP"; then
                    ip link set "$iface" up 2>/dev/null || true
                fi
                local operstate
                operstate=$(cat "/sys/class/net/$iface/operstate" 2>/dev/null || echo "unknown")
                if [ "$operstate" = "up" ] || [ "$operstate" = "unknown" ]; then
                    status_msg="${status_msg}LAN($iface):UP "
                    lan_up=$((lan_up + 1))
                    any_up=true
                else
                    status_msg="${status_msg}LAN($iface):${operstate} "
                fi
            fi
        done

        if [ -d "/sys/class/net/$wifi_iface" ]; then
            local operstate
            operstate=$(cat "/sys/class/net/$wifi_iface/operstate" 2>/dev/null || echo "unknown")
            if [ "$operstate" = "up" ] || [ "$operstate" = "unknown" ]; then
                status_msg="${status_msg}WiFi($wifi_iface):UP "
            else
                status_msg="${status_msg}WiFi($wifi_iface):${operstate} "
            fi
        else
            status_msg="${status_msg}WiFi($wifi_iface):N/A "
        fi

        if [ "$((elapsed - last_progress))" -ge "$progress_interval" ]; then
            log "INFO" "[${elapsed}s/${max_wait}s] ${status_msg}"
            last_progress=$elapsed
        fi

        if [ "$wan_exists" = "true" ] && [ "$lan_exists" = "true" ]; then
            log "INFO" "═══════════════════════════════════════════════════════"
            log "INFO" "✓ Network interfaces detected (elapsed: ${elapsed}s)"
            log "INFO" "  - WAN: ${wan_iface:-none}"
            log "INFO" "  - LAN: $lan_found/$lan_count interfaces detected"
            if [ -d "/sys/class/net/$wifi_iface" ]; then
                log "INFO" "  - WiFi: $wifi_iface (detected)"
            fi

            if [ "$any_up" != "true" ]; then
                log "WARN" "═══════════════════════════════════════════════════════"
                log "WARN" "⚠ No interfaces have link - cables may not be connected"
                log "WARN" "  This is OK during first boot - connect cables when ready"
                log "WARN" "═══════════════════════════════════════════════════════"
            fi

            log "INFO" "═══════════════════════════════════════════════════════"
            return 0
        fi

        sleep $check_interval
        elapsed=$((elapsed + check_interval))
    done

    log "WARN" "═══════════════════════════════════════════════════════"
    log "WARN" "Network interface timeout (${max_wait}s exceeded)"
    log "WARN" "Final status: ${status_msg}"
    log "WARN" "═══════════════════════════════════════════════════════"

    if [ -z "$wan_iface" ]; then
        log "WARN" "No uplink in this topology - proceeding without a WAN interface"
        log "WARN" "  Clients are served over br-lan; attach an uplink at any time"
        log "WARN" "═══════════════════════════════════════════════════════"
        return 0
    fi

    if [ -d "/sys/class/net/$wan_iface" ]; then
        log "WARN" "WAN interface $wan_iface exists - proceeding with setup"
        log "WARN" "Some LAN interfaces may be missing - check USB HAT connection"
        log_separator
        log "WARN" "Interface Diagnostics:"
        log_interface_diagnostics "$wan_iface"
        for iface in $lan_ifaces; do
            [ -d "/sys/class/net/$iface" ] && log_interface_diagnostics "$iface"
        done
        log "WARN" "═══════════════════════════════════════════════════════"
        return 0
    fi

    log "ERROR" "═══════════════════════════════════════════════════════"
    log "ERROR" "CRITICAL: WAN interface $wan_iface not found!"
    log "ERROR" "═══════════════════════════════════════════════════════"
    log_separator
    log "ERROR" "Interface Diagnostics:"
    log_interface_diagnostics "$wan_iface"
    for iface in $lan_ifaces; do
        log_interface_diagnostics "$iface"
    done
    [ -d "/sys/class/net/$wifi_iface" ] && log_interface_diagnostics "$wifi_iface"

    log_separator
    log "ERROR" "Driver Status:"
    log "ERROR" "$(lsmod | grep -E 'r8152|usbnet|cdc_ether' || echo '  No USB network drivers loaded')"

    log_separator
    log "ERROR" "USB Devices:"
    if command -v lsusb >/dev/null 2>&1; then
        log "ERROR" "$(lsusb | grep -i '0bda:8156' || echo '  USB HAT (0bda:8156) not detected')"
    fi

    log_separator
    log "ERROR" "Recent kernel messages:"
    dmesg | tail -30 | grep -iE "r8152|usb|rp1|eth" | while read -r line; do
        log "ERROR" "  $line"
    done || true
    log "ERROR" "═══════════════════════════════════════════════════════"

    return 1
}

verify_network_ready() {
    log "INFO" "═══════════════════════════════════════════════════════"
    log "INFO" "Phase 3: Verifying network configuration"
    log "INFO" "═══════════════════════════════════════════════════════"

    local verification_failed=false
    local wan_iface="${WAN_IFACE:-}"
    local lan_ifaces="${LAN_INTERFACES:-}"
    local wifi_iface="${WIFI_IFACE:-wlan0}"

    log "INFO" "Checking networking service..."
    if rc-service networking status >/dev/null 2>&1; then
        log "INFO" "  ✓ networking service is running"
    else
        log "WARN" "  ⚠ networking service is NOT running"
        log "INFO" "  → This is normal during first-boot - bridges not yet created"
        log "INFO" "  → Networking will work once bridge-interfaces creates br-lan"
    fi

    log "INFO" "Checking sysctl service..."
    if rc-service sysctl status >/dev/null 2>&1; then
        log "INFO" "  ✓ sysctl service is running"
    else
        log "WARN" "  ✗ sysctl service is NOT running (attempting start)"
        rc-service sysctl start 2>&1 || true
    fi

    log "INFO" "Verifying WAN interface (${wan_iface:-none}) configuration..."
    if [ -z "$wan_iface" ]; then
        log "INFO" "  No WAN interface in this topology - skipping uplink checks"
    elif [ ! -d "/sys/class/net/$wan_iface" ]; then
        log "ERROR" "  ✗ WAN interface $wan_iface does NOT exist"
        verification_failed=true
    else
        local wan_state
        wan_state=$(cat "/sys/class/net/$wan_iface/operstate" 2>/dev/null || echo "unknown")

        if [ "$wan_state" = "up" ] || [ "$wan_state" = "unknown" ]; then
            log "INFO" "  ✓ WAN interface $wan_iface is UP"

            log "INFO" "  → Waiting for DHCP IP assignment (timeout: 30s)..."
            local dhcp_debug_log="/tmp/dhcp-wait.log"
            echo "[$(date '+%Y-%m-%d %H:%M:%S')] DHCP wait starting for $wan_iface" >> "$dhcp_debug_log" 2>/dev/null || true
            local dhcp_wait=0
            local dhcp_timeout=30
            while [ "$dhcp_wait" -lt "$dhcp_timeout" ]; do
                local _wan_show
                _wan_show=$(timeout 5 ip addr show "$wan_iface" 2>/dev/null) || true
                if printf '%s\n' "$_wan_show" | grep -q "inet "; then
                    local wan_ip
                    wan_ip=$(printf '%s\n' "$_wan_show" | grep "inet " | awk '{print $2}')
                    log "INFO" "  ✓ WAN IP assigned: $wan_ip"
                    break
                fi

                if [ -f "/run/udhcpc.$wan_iface.pid" ] || pgrep -f "udhcpc.*$wan_iface" >/dev/null; then
                    if [ "$((dhcp_wait % 10))" -eq 0 ]; then
                        log "INFO" "    [${dhcp_wait}s/${dhcp_timeout}s] DHCP client running, waiting for IP..."
                        echo "[$(date '+%Y-%m-%d %H:%M:%S')] DHCP wait: ${dhcp_wait}s/${dhcp_timeout}s" >> "$dhcp_debug_log" 2>/dev/null || true
                    fi
                else
                    log "WARN" "    DHCP client not running for $wan_iface"
                    echo "[$(date '+%Y-%m-%d %H:%M:%S')] DHCP WARNING: client not running" >> "$dhcp_debug_log" 2>/dev/null || true
                fi

                sleep 1
                dhcp_wait=$((dhcp_wait + 1))
            done

            if ! timeout 5 ip addr show "$wan_iface" 2>/dev/null | grep -q "inet "; then
                log "WARN" "  ⚠ WAN interface has no IP after ${dhcp_timeout}s"
                log "WARN" "  ⚠ DHCP may still be negotiating - continuing anyway"
            fi
        else
            log "WARN" "  ⚠ WAN interface $wan_iface is DOWN (state: $wan_state) - attempting recovery"
            ip link set "$wan_iface" up 2>/dev/null || true
            sleep 3

            wan_state=$(cat "/sys/class/net/$wan_iface/operstate" 2>/dev/null || echo "unknown")
            if [ "$wan_state" = "up" ] || [ "$wan_state" = "unknown" ]; then
                log "INFO" "  ✓ WAN interface $wan_iface recovered to UP"
                if ! timeout 5 ip addr show "$wan_iface" 2>/dev/null | grep -q "inet "; then
                    log "INFO" "  → Running DHCP on recovered WAN interface..."
                    udhcpc -i "$wan_iface" -n -q -t 15 2>&1 || true
                fi
            else
                log "WARN" "  ⚠ WAN interface $wan_iface still DOWN after recovery attempt"
                log "WARN" "  ⚠ This may mean no network cable is connected"
                log "WARN" "  ⚠ Continuing with setup - connect cable when ready"
            fi
        fi
    fi

    mkdir -p /run/gadnet 2>/dev/null || true
    if timeout 5 ip addr show "$wan_iface" 2>/dev/null | grep -q "inet "; then
        touch /run/gadnet/.wan-ok 2>/dev/null || true
    else
        rm -f /run/gadnet/.wan-ok 2>/dev/null || true
    fi

    log "INFO" "Verifying LAN interfaces for bridge preparation..."
    local lan_found=0
    for iface in $lan_ifaces; do
        if [ ! -d "/sys/class/net/$iface" ]; then
            log "WARN" "  ⚠ LAN interface $iface does NOT exist (may be USB device not connected)"
        else
            lan_found=$((lan_found + 1))
            local iface_state
            iface_state=$(cat "/sys/class/net/$iface/operstate" 2>/dev/null || echo "unknown")

            if [ "$iface_state" = "up" ] || [ "$iface_state" = "unknown" ]; then
                log "INFO" "  ✓ LAN interface $iface is UP"
            else
                log "WARN" "  ⚠ LAN interface $iface exists but is DOWN (state: $iface_state)"
                log "WARN" "    → No cable connected or link not established"
            fi

            local _iface_show
            _iface_show=$(timeout 5 ip addr show "$iface" 2>/dev/null) || true
            if printf '%s\n' "$_iface_show" | grep -q "inet "; then
                local iface_ip
                iface_ip=$(printf '%s\n' "$_iface_show" | grep "inet " | awk '{print $2}')
                log "WARN" "  ⚠ LAN interface $iface has IP: $iface_ip"
                log "WARN" "  ⚠ IP will be stripped when added to bridge - this is OK"
            else
                log "INFO" "    No IP assigned (correct - will be bridged)"
            fi
        fi
    done

    if [ "$lan_found" -eq 0 ]; then
        log "WARN" "  ⚠ No LAN interfaces found - USB HAT may not be connected"
        log "WARN" "  ⚠ Bridge creation may fail without LAN interfaces"
    fi

    if [ -d "/sys/class/net/$wifi_iface" ]; then
        log "INFO" "Checking WiFi interface ($wifi_iface)..."
        if timeout 5 ip link show "$wifi_iface" 2>/dev/null | grep -q "state UP"; then
            log "INFO" "  ✓ WiFi interface $wifi_iface is UP"
            local _wifi_show
            _wifi_show=$(timeout 5 ip addr show "$wifi_iface" 2>/dev/null) || true
            if printf '%s\n' "$_wifi_show" | grep -q "inet "; then
                local wifi_ip
                wifi_ip=$(printf '%s\n' "$_wifi_show" | grep "inet " | awk '{print $2}')
                log "WARN" "  ⚠ WiFi interface has IP: $wifi_ip (should be managed by Setup AP)"
            else
                log "INFO" "    No IP assigned (correct - reserved for Setup AP)"
            fi
        else
            log "WARN" "  ⚠ WiFi interface $wifi_iface exists but not UP"
        fi
    else
        log "INFO" "  WiFi interface not detected (optional - USB WiFi may be absent)"
    fi

    log "INFO" "Checking br_netfilter module..."
    if ! [ -d /sys/module/br_netfilter ]; then
        log "WARN" "br_netfilter module not loaded - attempting to load"
        if modprobe br_netfilter 2>&1; then
            log "INFO" "  ✓ br_netfilter module loaded successfully"
        else
            log "ERROR" "  ✗ Failed to load br_netfilter - bridge sysctl may not work"
            verification_failed=true
        fi
    else
        log "INFO" "  ✓ br_netfilter module already loaded"
    fi

    log "INFO" "Verifying sysctl settings..."
    local ip_forward
    ip_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo "0")
    if [ "$ip_forward" = "1" ]; then
        log "INFO" "  ✓ IP forwarding enabled (net.ipv4.ip_forward=1)"
    else
        log "WARN" "  ⚠ IP forwarding disabled (net.ipv4.ip_forward=$ip_forward)"
        log "WARN" "    Attempting to enable..."
        sysctl -w net.ipv4.ip_forward=1 2>&1 || true
    fi

    local overcommit
    overcommit=$(sysctl -n vm.overcommit_memory 2>/dev/null || echo "0")
    if [ "$overcommit" = "1" ]; then
        log "INFO" "  ✓ Memory overcommit enabled (vm.overcommit_memory=1)"
    else
        log "WARN" "  ⚠ Memory overcommit not set (vm.overcommit_memory=$overcommit)"
    fi

    if [ "$verification_failed" = "true" ]; then
        log "ERROR" "═══════════════════════════════════════════════════════"
        log "ERROR" "✗ Network verification FAILED"
        log "ERROR" "═══════════════════════════════════════════════════════"
        return 1
    else
        log "INFO" "═══════════════════════════════════════════════════════"
        log "INFO" "✓ Network configuration verified and ready"
        log "INFO" "═══════════════════════════════════════════════════════"
        return 0
    fi
}

wait_for_system_ready() {
    log "INFO" "Waiting for system to be ready for bridge creation..."

    local debug_log="/tmp/wait_for_system_ready.log"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] wait_for_system_ready: starting" >> "$debug_log" 2>/dev/null || true

    log "INFO" "Verifying kernel module availability..."
    if ! modinfo br_netfilter >/dev/null 2>&1; then
        log "ERROR" "CRITICAL: br_netfilter module does NOT exist in kernel!"
        log "ERROR" "  Kernel: $(uname -r)"
        log "ERROR" "  Check: modinfo br_netfilter"
        log "ERROR" "  Check: ls /lib/modules/$(uname -r)/kernel/net/bridge/"
        log "ERROR" "  Module may need to be compiled into kernel or added to initramfs"
        return 1
    fi
    if ! modinfo bridge >/dev/null 2>&1; then
        log "ERROR" "CRITICAL: bridge module does NOT exist in kernel!"
        log "ERROR" "  Kernel: $(uname -r)"
        log "ERROR" "  Module required for network bridge functionality"
        return 1
    fi
    log "INFO" "  [OK] br_netfilter module exists in kernel"
    log "INFO" "  [OK] bridge module exists in kernel"

    local max_wait=10
    local check_interval=2
    local elapsed=0

    while [ $elapsed -lt $max_wait ]; do
        local all_ready=true

        if ! [ -d /sys/module/br_netfilter ]; then
            log "WARN" "  Waiting for br_netfilter module..."
            all_ready=false
        fi

        if ! [ -d /sys/module/bridge ]; then
            log "WARN" "  Waiting for bridge module..."
            all_ready=false
        fi

        if ! rc-service sysctl status >/dev/null 2>&1; then
            log "WARN" "  Waiting for sysctl service..."
            all_ready=false
        fi

        if [ ! -d /proc/sys/net/bridge ]; then
            log "ERROR" "  /proc/sys/net/bridge not available!"
            all_ready=false
        fi

        if [ -f /proc/sys/net/bridge/bridge-nf-call-iptables ]; then
            local iptables_val
            iptables_val=$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || echo "0")
            if [ "$iptables_val" != "1" ]; then
                log "WARN" "  Waiting for bridge netfilter parameters..."
                all_ready=false
            fi
        fi

        if [ "$all_ready" = "true" ]; then
            log "INFO" "[OK] System ready for bridge creation (${elapsed}s elapsed)"
            log "INFO" "  [OK] br_netfilter module loaded"
            log "INFO" "  [OK] bridge module loaded"
            log "INFO" "  [OK] sysctl service configured"
            log "INFO" "  [OK] bridge netfilter enabled"
            return 0
        fi

        sleep $check_interval
        elapsed=$((elapsed + check_interval))

        echo "[$(date '+%Y-%m-%d %H:%M:%S')] wait: ${elapsed}s/${max_wait}s all_ready=$all_ready" >> "$debug_log" 2>/dev/null || true
    done

    echo "[$(date '+%Y-%m-%d %H:%M:%S')] wait_for_system_ready: TIMEOUT after ${max_wait}s" >> "$debug_log" 2>/dev/null || true
    log "ERROR" "System not ready after ${max_wait}s"
    log "ERROR" "  Diagnostics:"
    local sysctl_status
    sysctl_status=$(rc-service sysctl status 2>&1 | head -1 || echo 'FAILED')
    log "ERROR" "    - sysctl: ${sysctl_status:-<no output>}"
    log "ERROR" "    - lsmod br_netfilter: $(lsmod | grep br_netfilter || echo 'NOT LOADED')"
    log "ERROR" "    - lsmod bridge: $(lsmod | grep '^bridge ' || echo 'NOT LOADED')"
    log "ERROR" "    - /proc/sys/net/bridge: $(for _f in /proc/sys/net/bridge/*; do [ -e "$_f" ] || continue; printf '%s\n' "${_f##*/}"; done | head -5 || echo 'NOT EXIST')"

    return 1
}
