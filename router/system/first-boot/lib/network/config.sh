#!/bin/bash

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

configure_bridge_netfilter() {
    log "INFO" "Verifying bridge netfilter configuration..."

    if [ -f /etc/modules-load.d/bridge-netfilter.conf ]; then
        info "[OK] Bridge netfilter modules-load.d config exists (from image build)"
        if grep -q "^br_netfilter" /etc/modules-load.d/bridge-netfilter.conf 2>/dev/null; then
            info "  ->Config file contains correct modules (br_netfilter, bridge)"
        else
            warn "  ->Config file exists but is empty/incorrect - recreating..."
            local template="/opt/gadnet/scripts/deployment/modules-load.d/bridge-netfilter.conf"
            if [ -f "$template" ]; then
                cp "$template" /etc/modules-load.d/bridge-netfilter.conf
                chmod 644 /etc/modules-load.d/bridge-netfilter.conf
                info "  [OK] Config file recreated from template: $template"
            else
                warn "  ✗ Template not found at: $template"
                warn "  ->Using inline fallback (not recommended - templates should be deployed by alpine-zero-trust-install.sh)"
                cat > /etc/modules-load.d/bridge-netfilter.conf << 'EOF'
# Bridge netfilter modules - MUST load before sysctl service
# Required for /etc/sysctl.d/05-bridge-netfilter.conf settings
# This ensures net.bridge.* parameters exist when sysctl runs
br_netfilter
bridge
EOF
                chmod 644 /etc/modules-load.d/bridge-netfilter.conf
                info "  ->Config file recreated (template not found, using fallback)"
            fi
        fi
    else
        warn "Bridge netfilter modules-load.d config missing - creating recovery config..."
        mkdir -p /etc/modules-load.d

        local template="/opt/gadnet/scripts/deployment/modules-load.d/bridge-netfilter.conf"
        if [ -f "$template" ]; then
            cp "$template" /etc/modules-load.d/bridge-netfilter.conf
            chmod 644 /etc/modules-load.d/bridge-netfilter.conf
            info "[OK] Bridge netfilter modules-load.d config created from template: $template"
        else
            warn "✗ CRITICAL: Template not found at: $template"
            warn "  This means alpine-zero-trust-install.sh did NOT deploy templates correctly!"
            warn "  Using inline fallback (not recommended)"
            cat > /etc/modules-load.d/bridge-netfilter.conf << 'EOF'
# Bridge netfilter modules - MUST load before sysctl service
# Required for /etc/sysctl.d/05-bridge-netfilter.conf settings
# Configured by GADNET first-boot recovery
br_netfilter
bridge
EOF
            chmod 644 /etc/modules-load.d/bridge-netfilter.conf
            info "[OK] Bridge netfilter modules-load.d config created (recovery mode, fallback)"
        fi
    fi

    if [ -f /etc/sysctl.d/05-bridge-netfilter.conf ]; then
        info "[OK] Bridge netfilter sysctl config exists (from image build)"
        if grep -q "net.bridge.bridge-nf-call-iptables" /etc/sysctl.d/05-bridge-netfilter.conf 2>/dev/null; then
            info "  ->Sysctl config contains correct parameters"
        else
            warn "  ->Sysctl config exists but is empty/incorrect - recreating..."
            local sysctl_template="/opt/gadnet/scripts/deployment/sysctl.d/05-bridge-netfilter.conf"
            if [ -f "$sysctl_template" ]; then
                cp "$sysctl_template" /etc/sysctl.d/05-bridge-netfilter.conf
                chmod 644 /etc/sysctl.d/05-bridge-netfilter.conf
                info "  [OK] Sysctl config recreated from template: $sysctl_template"
            else
                warn "  ✗ Template not found at: $sysctl_template"
                warn "  ->Using inline fallback (not recommended - templates should be deployed by alpine-zero-trust-install.sh)"
                cat > /etc/sysctl.d/05-bridge-netfilter.conf << 'EOF'
# Enable netfilter on bridges (required for iptables rules on br-lan, br-trusted, etc.)
# Without these settings, iptables rules on bridge interfaces will not work
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.bridge.bridge-nf-call-arptables = 1
EOF
                chmod 644 /etc/sysctl.d/05-bridge-netfilter.conf
                info "  ->Sysctl config recreated (template not found, using fallback)"
            fi
        fi
    else
        warn "Bridge netfilter sysctl config missing - creating recovery config..."
        mkdir -p /etc/sysctl.d

        local sysctl_template="/opt/gadnet/scripts/deployment/sysctl.d/05-bridge-netfilter.conf"
        if [ -f "$sysctl_template" ]; then
            cp "$sysctl_template" /etc/sysctl.d/05-bridge-netfilter.conf
            chmod 644 /etc/sysctl.d/05-bridge-netfilter.conf
            info "[OK] Bridge netfilter sysctl config created from template: $sysctl_template"
        else
            warn "✗ CRITICAL: Template not found at: $sysctl_template"
            warn "  This means alpine-zero-trust-install.sh did NOT deploy templates correctly!"
            warn "  Using inline fallback (not recommended)"
            cat > /etc/sysctl.d/05-bridge-netfilter.conf << 'EOF'
# Enable netfilter on bridges (required for iptables rules on br-lan, br-trusted, etc.)
# Without these settings, iptables rules on bridge interfaces will not work
# Configured by GADNET first-boot recovery
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.bridge.bridge-nf-call-arptables = 1
EOF
            chmod 644 /etc/sysctl.d/05-bridge-netfilter.conf
            info "[OK] Bridge netfilter sysctl config created (recovery mode, fallback)"
        fi
    fi
}

verify_load_bridge_modules_service() {
    log "INFO" "Verifying load-bridge-modules OpenRC service..."

    if [ -f /etc/init.d/load-bridge-modules ]; then
        info "[OK]load-bridge-modules service exists (from image build)"

        if rc-status boot 2>/dev/null | grep -q "load-bridge-modules"; then
            info "  ->Service is enabled in boot runlevel"
        else
            warn "  ->Service exists but not enabled - enabling now..."
            rc-update add load-bridge-modules boot >/dev/null 2>&1
            if rc-status boot 2>/dev/null | grep -q "load-bridge-modules"; then
                info "  ->Service enabled successfully"
            else
                warn "  ->Failed to enable service (may already be scheduled)"
            fi
        fi
    else
        warn "load-bridge-modules service missing - attempting recovery..."

        local template="/opt/gadnet/scripts/deployment/init.d/load-bridge-modules"
        if [ -f "$template" ]; then
            cp "$template" /etc/init.d/load-bridge-modules
            chmod 755 /etc/init.d/load-bridge-modules
            info "[OK]load-bridge-modules service installed from template: $template"

            rc-update add load-bridge-modules boot >/dev/null 2>&1
            info "  ->Service enabled in boot runlevel"
        else
            error "✗ CRITICAL: load-bridge-modules template not found at: $template"
            error "  This means alpine-zero-trust-install.sh did NOT deploy templates correctly!"
            error "  Cannot proceed - this service is REQUIRED for br_netfilter module loading"
            error "  Module loading may fail after reboot!"
            error "  br_netfilter might not load before sysctl service"
            warn "  System will attempt fallback loading in Stage 2..."
        fi
    fi

    log "INFO" "Performing critical validation of load-bridge-modules service..."
    local service_ready=false

    if [ -f /etc/init.d/load-bridge-modules ] && [ -x /etc/init.d/load-bridge-modules ]; then
        if rc-status boot 2>/dev/null | grep -q "load-bridge-modules"; then
            info "[OK] VALIDATED: load-bridge-modules is executable and in boot runlevel"
            service_ready=true
        else
            error "✗ VALIDATION FAILED: Service not in boot runlevel"
        fi
    else
        error "✗ VALIDATION FAILED: Service file missing or not executable"
    fi

    if [ "$service_ready" = "false" ]; then
        error "════════════════════════════════════════════════════════════"
        error "CRITICAL: br_netfilter module loading NOT properly configured!"
        error "This WILL cause boot failures when sysctl tries to configure"
        error "bridge netfilter settings before the module is loaded."
        error "════════════════════════════════════════════════════════════"
        warn "Recovery: Stage 2 will attempt manual module loading as fallback"
    fi

    log "INFO" "Re-enabling load-bridge-modules to ensure persistence in LBU overlay..."
    if [ -f /etc/init.d/load-bridge-modules ]; then
        rc-update del load-bridge-modules boot 2>/dev/null || true

        local LOG_FILE="${FIRST_BOOT_LOG:-/var/log/gadnet/first-boot.log}"
        local rc_output
        rc_output=$(rc-update add load-bridge-modules boot 2>&1)
        local rc_exit=$?
        [ -n "$rc_output" ] && echo "$rc_output" >> "$LOG_FILE"
        if [ "$rc_exit" -eq 0 ]; then
            info "[OK]load-bridge-modules re-enabled in boot runlevel"

            if [ -L /etc/runlevels/boot/load-bridge-modules ]; then
                info "  ->Symlink verified: /etc/runlevels/boot/load-bridge-modules"
                info "  ->Target: $(readlink /etc/runlevels/boot/load-bridge-modules 2>/dev/null || echo 'unknown')"
                info "  ->This symlink WILL be persisted in LBU overlay"
            else
                error "  ✗ CRITICAL: Symlink NOT created at /etc/runlevels/boot/load-bridge-modules"
                error "  rc-update command succeeded but symlink is missing!"
                error "  This indicates a serious OpenRC or filesystem issue"
                error "  Service will NOT auto-start after reboot - aborting setup"
                return 1
            fi
        else
            error "Failed to re-enable load-bridge-modules service"
            error "rc-update add command failed - check OpenRC integrity"
            error "Service will NOT auto-start after reboot - aborting setup"
            return 1
        fi
    else
        error "load-bridge-modules service file not found - cannot enable"
    fi
}

detect_wan_interface() {
    log "INFO" "Auto-detecting WAN interface..."

    local _dwi_lib=""
    for _dwi_cand in /opt/gadnet/scripts/lib/interface-roles.sh \
                     "${GADNET_HOME:-/opt/gadnet}/scripts/lib/interface-roles.sh"; do
        [ -r "$_dwi_cand" ] && _dwi_lib="$_dwi_cand" && break
    done

    if [ -n "$_dwi_lib" ]; then
        # shellcheck disable=SC1090
        . "$_dwi_lib"
        IFACE_DETECT_SOURCE="stage1"
        export IFACE_DETECT_SOURCE
        gadnet_iface_resolve_roles --probe
        gadnet_iface_report_topology
    else
        log "WARN" "  interface-roles.sh not found - no WAN will be configured"
        WAN_IFACE=""
        WAN_STATE="none"
        IFACE_TOPOLOGY="unknown"
    fi

    log "INFO" "  WAN interface selected: ${WAN_IFACE:-none (${WAN_STATE:-none})}"
}

configure_wan_interface() {
    detect_wan_interface
    log "🌐 Setting up WAN connectivity on $WAN_IFACE (minimal configuration)..."

    if [ -z "$WAN_IFACE" ] || [ ! -d "/sys/class/net/$WAN_IFACE" ]; then
        if [ "${NETWORK_REQUIRE_WAN_AT_FIRST_BOOT:-false}" = "true" ]; then
            error "CRITICAL: no WAN interface and NETWORK_REQUIRE_WAN_AT_FIRST_BOOT=true"
            error "Available interfaces:"
            ls /sys/class/net/ 2>&1
            exit 1
        fi
        warn "No WAN interface available - continuing in LAN/AP-only mode"
        warn "  Topology: ${IFACE_TOPOLOGY:-unknown}"
        warn "  Setup continues offline; attach an uplink at any time"
        mkdir -p /etc/gadnet 2>/dev/null || true
        : > /etc/gadnet/.no-wan-at-firstboot 2>/dev/null || true
        console_log "[GADNET] No uplink detected - continuing setup over the Setup AP"
        return 0
    fi
    rm -f /etc/gadnet/.no-wan-at-firstboot 2>/dev/null || true

    info "[OK] Using $WAN_IFACE for WAN connectivity"
    info "📝 NOTE: Full interface detection (LAN, WiFi, zones) will run AFTER REBOOT"

    info "Bringing up $WAN_IFACE with DHCP (direct method)..."
    console_log "[GADNET] Configuring WAN interface $WAN_IFACE with DHCP..."

    if command -v ip >/dev/null 2>&1 && ip link set "$WAN_IFACE" up 2>/dev/null; then
        info "Interface brought up using 'ip' command"
    elif command -v ifconfig >/dev/null 2>&1 && ifconfig "$WAN_IFACE" up 2>/dev/null; then
        warn "'ip' command failed, using ifconfig fallback"
    else
        warn "Failed to bring up $WAN_IFACE - both 'ip' and 'ifconfig' failed"
        warn "  Verify iproute2 is installed (apk info -e iproute2)"
        warn "  Continuing without an uplink"
        return 0
    fi

    local carrier_timeout=15
    local carrier_count=0
    while [ "$carrier_count" -lt "$carrier_timeout" ]; do
        if [ "$(cat "/sys/class/net/$WAN_IFACE/carrier" 2>/dev/null)" = "1" ]; then
            info "$WAN_IFACE carrier (physical link) detected after ${carrier_count}s"
            break
        fi
        sleep 1
        carrier_count=$((carrier_count + 1))
        if [ $((carrier_count % 5)) -eq 0 ]; then
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Waiting for network link on $WAN_IFACE... ($carrier_count/${carrier_timeout}s)"
        fi
    done
    if [ "$carrier_count" -eq "$carrier_timeout" ]; then
        warn "$WAN_IFACE no carrier after ${carrier_timeout}s - DHCP may fail"
        warn "Carrier state: $(cat "/sys/class/net/$WAN_IFACE/carrier" 2>/dev/null || echo 'unreadable')"
        warn "Operstate: $(cat "/sys/class/net/$WAN_IFACE/operstate" 2>/dev/null || echo 'unknown')"
    fi

    sleep 1

    if ! udhcpc -i "$WAN_IFACE" -n -q -t 30 2>&1; then
        warn "First DHCP attempt failed - retrying..."
        sleep 2
        if ! udhcpc -i "$WAN_IFACE" -n -q -t 30 2>&1; then
            warn "Second DHCP attempt also failed - will check for IP address"
            warn "DHCP client may have failed, but interface might still get an IP"
        fi
    fi

    DHCP_TIMEOUT="${DHCP_TIMEOUT:-30}"
    DHCP_TIMEOUT=$(echo "$DHCP_TIMEOUT" | tr -d '[:space:]\r\n')
    if ! echo "$DHCP_TIMEOUT" | grep -qE '^[0-9]+$'; then
        warn "DHCP_TIMEOUT is not numeric: '$DHCP_TIMEOUT', using default 30"
        DHCP_TIMEOUT=30
    fi
    log "INFO" "⏳ Waiting for DHCP lease on $WAN_IFACE (timeout: ${DHCP_TIMEOUT}s)..."
    COUNTER=0
    while [ "$COUNTER" -lt "$DHCP_TIMEOUT" ]; do
        local has_ip=false
        local wan_ip=""

        if command -v ip >/dev/null 2>&1 && ip addr show "$WAN_IFACE" 2>/dev/null | grep -q "inet "; then
            wan_ip=$(ip addr show "$WAN_IFACE" 2>/dev/null | awk '/inet /{print $2; exit}') || true
            has_ip=true
        elif command -v ifconfig >/dev/null 2>&1; then
            wan_ip=$(ifconfig "$WAN_IFACE" 2>/dev/null | grep "inet addr:" | awk '{print $2}' | cut -d: -f2) || true
            if [ -z "$wan_ip" ]; then
                wan_ip=$(ifconfig "$WAN_IFACE" 2>/dev/null | grep "inet " | head -1 | awk '{print $2}') || true
            fi
            [ -n "$wan_ip" ] && has_ip=true
        fi

        if [ "$has_ip" = true ]; then
            WAN_IP="$wan_ip"
            log "INFO" "[OK]$WAN_IFACE has IP: $WAN_IP"
            console_log "[GADNET] WAN interface configured: $WAN_IP"
            break
        fi

        if [ "$COUNTER" -eq 0 ]; then
            if ! udhcpc -i "$WAN_IFACE" -n -q -t 5 2>&1; then
                debug "Additional DHCP attempt failed, continuing to wait for IP"
            fi
        fi

        sleep 1
        COUNTER=$((COUNTER + 1))

        if [ $((COUNTER % 5)) -eq 0 ]; then
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] ⏳ Still waiting for DHCP lease... ($COUNTER/$DHCP_TIMEOUT seconds)"
        fi
    done

    if ! validate_network "$WAN_IFACE"; then
        if [ "${NETWORK_REQUIRE_WAN_AT_FIRST_BOOT:-false}" = "true" ]; then
            error "CRITICAL: network validation failed on $WAN_IFACE"
            error "NETWORK_REQUIRE_WAN_AT_FIRST_BOOT=true, so setup stops here"
            console_log "[GADNET] ERROR: Network validation failed on $WAN_IFACE"
            exit 1
        fi
        warn "No working uplink on $WAN_IFACE - continuing offline"
        warn "  Packages are baked into the image; setup does not need the network"
        warn "  Time comes from the build timestamp until chronyd syncs later"
        mkdir -p /etc/gadnet 2>/dev/null || true
        : > /etc/gadnet/.no-wan-at-firstboot 2>/dev/null || true
        console_log "[GADNET] No internet on $WAN_IFACE - setup continues offline"
        console_log "[GADNET] Finish setup over the Setup AP, then attach an uplink"
        return 0
    fi

    log "INFO" "═══════════════════════════════════════════════════════════════════"
    log "INFO" "[OK] NETWORK READY - All connectivity tests passed"
    log "INFO" "═══════════════════════════════════════════════════════════════════"
    info "  • WAN interface: $WAN_IFACE"
    info "  • IP address: $(ip -4 addr show "$WAN_IFACE" | awk '/inet /{sub(/\/.*/,"",$2); print $2; exit}')"
    info "  • Gateway reachable: Yes"
    info "  • Internet connectivity: Verified (ping successful)"
    info "  • DNS resolution: Working"
    info "  ->Package downloads can now proceed safely"
    log "INFO" "═══════════════════════════════════════════════════════════════════"

    if { >&9; } 2>/dev/null; then
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] ════════════════════════════════════════"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] NETWORK READY FOR DOWNLOADS"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] ════════════════════════════════════════"
    fi
}

configure_network_interfaces_file() {
    log "🌐 Configuring network interfaces file..."

    log "🌉 Bridge module loading deferred to post-reboot"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] 🌉 Bridge modules deferred to post-reboot (prevents hang)"
    info "  ->br_netfilter and bridge modules will be loaded by modules-load.d at boot"
    info "  ->This eliminates first-boot hang on Raspberry Pi 5 deferred probe wait"

    export WAN_IFACE="${WAN_IFACE:-}"
    export LAN_INTERFACES="${LAN_INTERFACES:-}"
    export ALL_INTERFACES="${ALL_INTERFACES:-$WAN_IFACE}"
    configure_network_interfaces

    log "INFO" "Network configuration: Stage 1 (WAN only)"
    info "  WAN interface: ${WAN_IFACE:-none}"
    info "  LAN interfaces: (will be detected in Stage 2 after restart)"
    info "  ⏱️  Skipping USB HAT detection - faster first-boot!"

    log "INFO" "Saving network interface configuration..."
    if command -v save_network_config >/dev/null 2>&1; then
        save_network_config "$WAN_IFACE" "$LAN_INTERFACES" "$ALL_INTERFACES"
        log "INFO" "[OK] Network configuration saved to /etc/gadnet/network-interfaces.conf"
        info "  WAN: $WAN_IFACE"
        info "  LAN: ${LAN_INTERFACES:-none (will be detected in Stage 2 by bridge-interfaces service)}"
    else
        warn "save_network_config function not available - fallback will be used"
    fi

    log "INFO" "Network interfaces configured (bridge-interfaces service pre-installed in image)"

    log "🌉 Bridge interfaces configured for automatic startup after reboot"
    info "OpenRC will create bridges in correct order:"
    info "  1. networking (WAN with DHCP)"
    info "  2. bridge-interfaces (br-lan, br-isolation, br-trusted, br-iot)"
    info "  3. dnsmasq (DHCP/DNS for bridges)"
    info "  4. gadnet application (admin panel)"
    log "INFO" "[OK] All network services will start automatically after reboot"

    console_log "[GADNET] Network configuration prepared for post-reboot startup"
    console_log "[GADNET] Bridges will be created automatically by OpenRC"
}

