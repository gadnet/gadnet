#!/bin/bash

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

if [ -f "$GADNET_HOME/scripts/lib/load-system-conf.sh" ]; then
    source "$GADNET_HOME/scripts/lib/load-system-conf.sh"
    load_system_conf
elif [ -f "/opt/gadnet/scripts/lib/load-system-conf.sh" ]; then
    source "/opt/gadnet/scripts/lib/load-system-conf.sh"
    load_system_conf
fi

SCRIPT_DIR_SYSTEM="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[[ -f "$SCRIPT_DIR_SYSTEM/time-sync.sh" ]] && source "$SCRIPT_DIR_SYSTEM/time-sync.sh"
[[ -f "$SCRIPT_DIR_SYSTEM/packages.sh" ]] && source "$SCRIPT_DIR_SYSTEM/packages.sh"
[[ -f "$SCRIPT_DIR_SYSTEM/kernel.sh" ]] && source "$SCRIPT_DIR_SYSTEM/kernel.sh"
[[ -f "$SCRIPT_DIR_SYSTEM/services.sh" ]] && source "$SCRIPT_DIR_SYSTEM/services.sh"

LIB_ROOT="$(dirname "$SCRIPT_DIR_SYSTEM")"
[[ -f "$LIB_ROOT/network/config.sh" ]] && source "$LIB_ROOT/network/config.sh"
[[ -f "$LIB_ROOT/network/wifi.sh" ]] && source "$LIB_ROOT/network/wifi.sh"

show_header() {
    echo -e "${PURPLE}"
    cat << 'EOF'
   ____            _            _
  / ___| __ _  __| |_ __   ___| |_
 | |  _ / _` |/ _` | '_ \ / _ \ __|
 | |_| | (_| | (_| | | | |  __/ |_
  \____|\__,_|\__,_|_| |_|\___|\__|

  GADNET Zero Trust Network Router v1.0.0
  First Boot Setup - Alpine Linux / Raspberry Pi 5
  Enhanced Security & PWA Administration
EOF
    echo -e "${NC}"
}

setup_hostname() {
    log "INFO" "🏷️ Setting up hostname..."

    local fqdn="${GADNET_HOSTNAME:-gadnet}"
    local target_hostname="${fqdn%%.*}"

    if ! echo "$target_hostname" | grep -qE '^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$'; then
        log "WARN" "Invalid hostname '$target_hostname' (from '$fqdn') - using default 'gadnet'"
        target_hostname="gadnet"
    fi

    echo "$target_hostname" > /etc/hostname
    hostname "$target_hostname"
    info "Hostname set to: $(hostname) (FQDN: $fqdn, configurable via GADNET_HOSTNAME in system.conf)"

    rc-update add hostname boot >/dev/null 2>&1
    info "Hostname service enabled in boot runlevel"

    rc-update del hwclock boot 2>/dev/null || true
    rc-update add swclock boot >/dev/null 2>&1
    info "swclock enabled in boot runlevel (software time persistence for Pi 5)"
    info "hwclock disabled (Raspberry Pi 5 has no hardware RTC)"

    rm -f /etc/conf.d/swclock 2>/dev/null || true
    mkdir -p /var/lib/misc
    if [ ! -f /var/lib/misc/openrc-shutdowntime ]; then
        touch /var/lib/misc/openrc-shutdowntime
        info "swclock time file created: /var/lib/misc/openrc-shutdowntime"
    else
        info "swclock time file present (build-seeded): /var/lib/misc/openrc-shutdowntime"
    fi

    if rc-service hostname start; then
        log "INFO" "[OK] Hostname service started successfully"
    else
        error "CRITICAL: Failed to start hostname service"
        error "Services like chronyd will not be able to start"
        exit 1
    fi
}

setup_system() {
    log "INFO" "🔧 Setting up base system..."

    export LOG_FILE="${FIRST_BOOT_LOG:-/var/log/gadnet/first-boot.log}"

    load_rpi5_firmware_modules

    load_wifi_drivers

    load_usb_ethernet_drivers

    configure_usb_ethernet_persistence

    configure_bridge_netfilter

    verify_load_bridge_modules_service

    setup_mount_boot_media_service

    setup_overlay_check_service

    if command -v udevadm >/dev/null 2>&1; then
        info "Synchronizing with udev..."
        udevadm settle --timeout=10 2>/dev/null || true
    fi

    emergency_log "INFO" "setup_system: Step 10 - configure_wan_interface starting"
    configure_wan_interface

    install_deferred_rtl_firmware

    install_deferred_brcm_firmware

    sync_logs_immediate "phase4_pre_time_sync" || true
    emergency_log "INFO" "setup_system: Step 12 - fix_system_time starting"
    fix_system_time
    emergency_log "INFO" "setup_system: Step 12 - fix_system_time completed"
    sync_logs_immediate "phase4_post_time_sync" || true

    if [ -f /proc/device-tree/model ] && grep -qi "raspberry" /proc/device-tree/model 2>/dev/null; then
        log "INFO" "Raspberry Pi detected - all firmware pre-installed during image build, skipping auto-detection"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Firmware pre-installed - skipping driver auto-detection"
    else
        log "INFO" "🔌 Auto-detecting hardware and installing network drivers..."
        if [ -f "/opt/gadnet/scripts/lib/auto-detect-network-drivers.sh" ]; then
            /bin/sh /opt/gadnet/scripts/lib/auto-detect-network-drivers.sh
        else
            warn "Network driver auto-detection script not found - will check firmware during modprobe"
        fi
    fi

    update_package_repository

    upgrade_existing_packages

    configure_chrony

    install_critical_packages

    verify_critical_binaries

    setup_security_updates_cron

    configure_openrc_dependencies

    enable_boot_services

    export WAN_IFACE="${WAN_IFACE:-}"
    export LAN_INTERFACES="${LAN_INTERFACES:-}"
    export ALL_INTERFACES="${ALL_INTERFACES:-$WAN_IFACE}"
    configure_network_interfaces_file

    log "INFO" "Network configuration: Stage 1 (WAN only)"
    info "  WAN interface: ${WAN_IFACE:-none} (topology ${IFACE_TOPOLOGY:-unknown})"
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

    configure_kernel_parameters

    enable_default_services

    log "🌉 Bridge interfaces configured for automatic startup after reboot"
    info "OpenRC will create bridges in correct order:"
    info "  1. networking (WAN with DHCP)"
    info "  2. bridge-interfaces (br-lan, br-isolation, br-trusted, br-iot)"
    info "  3. dnsmasq (DHCP/DNS for bridges)"
    info "  4. gadnet application (admin panel)"
    log "INFO" "[OK] All network services will start automatically after reboot"

    console_log "[GADNET] Network configuration prepared for post-reboot startup"
    console_log "[GADNET] Bridges will be created automatically by OpenRC"

    log "INFO" "[OK] Initial service configuration completed"
    info "  Final OpenRC cache validation will occur in finalize_setup()"
    info "  After ALL services (gadnet, diagnostics) are created"

    install_wifi_credentials_tool

    detect_wifi_interface

    log "INFO" "[OK] Base system setup completed"
}

