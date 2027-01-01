#!/bin/bash

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

configure_openrc_dependencies() {
    log "🔧 Configuring OpenRC service dependencies per Alpine best practices..."
    info "Following Alpine guidance: 'Usually the answer to need net is NO'"
    info "  Redis: need localmount (binds to loopback only)"
    info "  Chronyd: need hostname (network sync happens asynchronously)"
    info "  Services needing bridges: use 'need bridges' NOT 'need net'"

}

enable_boot_services() {
    log "INFO" "Enabling boot runlevel services..."

    rc-update add networking boot >/dev/null 2>&1
    info "  [OK]networking (loopback) enabled in 'boot' runlevel"

    if [ -d /etc/conf.d ]; then
        if printf '%s\n' \
            "# Managed by GADNET first-boot (services.sh). See SYSLOG_ROTATE_* in system.conf." \
            "SYSLOGD_OPTS=\"-t -s ${SYSLOG_ROTATE_SIZE_KB:-2048} -b ${SYSLOG_ROTATE_KEEP:-5}\"" \
            > /etc/conf.d/syslog 2>/dev/null; then
            info "  [OK]syslog rotation set (-s ${SYSLOG_ROTATE_SIZE_KB:-2048} KB, -b ${SYSLOG_ROTATE_KEEP:-5})"
        else
            warn "  could not write /etc/conf.d/syslog - messages will keep only ~400 KB of history"
        fi
    fi

    rc-update add syslog boot >/dev/null 2>&1
    info "  [OK]syslog enabled in 'boot' runlevel"

    if ! getent passwd klogd >/dev/null 2>&1; then
        if adduser -S -D -H -s /sbin/nologin klogd >/dev/null 2>&1; then
            info "  [OK]created system user: klogd"
        else
            warn "  Could not create klogd user - kernel messages will not reach syslog"
        fi
    fi

    rc-update add klogd boot >/dev/null 2>&1
    info "  [OK]klogd enabled in 'boot' runlevel (kernel messages -> syslog)"

    if rc-service networking start >/dev/null 2>&1 || ifup lo >/dev/null 2>&1; then
        log "INFO" "[OK] Loopback interface started successfully"
        local lo_has_ip=false
        if command -v ip >/dev/null 2>&1 && ip addr show lo 2>/dev/null | grep -q "127.0.0.1"; then
            lo_has_ip=true
        elif command -v ifconfig >/dev/null 2>&1; then
            if ifconfig lo 2>/dev/null | grep -q "127.0.0.1"; then
                lo_has_ip=true
            elif ifconfig lo 2>/dev/null | grep -q "inet addr:127.0.0.1"; then
                lo_has_ip=true
            fi
        elif [ -f /proc/net/if_inet6 ] && grep -q "00000000000000000000000000000001" /proc/net/if_inet6; then
            lo_has_ip=true
        fi

        if [ "$lo_has_ip" = true ]; then
            info "Loopback IP confirmed: 127.0.0.1 is available"
        else
            warn "Loopback interface is up but 127.0.0.1 not found!"
            warn "This may cause Redis binding issues"
        fi
    else
        warn "Failed to start loopback interface - Redis may have binding issues"
    fi

    if rc-service syslog start; then
        log "INFO" "[OK] Syslog service started successfully"
    else
        warn "Failed to start syslog service - services may have logging issues"
    fi

    if rc-service klogd start >/dev/null 2>&1; then
        log "INFO" "[OK] klogd started (kernel messages -> syslog)"
    else
        warn "klogd failed to start - /var/log/messages will hold no kern.* records, so a kernel oops, OOM kill or ext4 remount-ro would leave no trace"
    fi
}

enable_default_services() {
    log "INFO" "Enabling default runlevel services in CORRECT dependency order..."

    log "INFO" "bridge-interfaces will be installed later by Stage 2"

    rc-update add dnsmasq default >/dev/null 2>&1
    rc-update add dnsmasq-gadnet-setup default >/dev/null 2>&1
    rc-update add gadnet-dnsmasq-guard default >/dev/null 2>&1
    rc-update add gadnet-net-recovery default >/dev/null 2>&1
    rc-update del sshd default >/dev/null 2>&1 || true
    rc-update add crond default >/dev/null 2>&1
    info "  [OK]dnsmasq, dnsmasq-gadnet-setup, gadnet-dnsmasq-guard, gadnet-net-recovery, crond enabled (sshd off) in 'default' runlevel"

    log "INFO" "[OK] Service enable order: dnsmasq,dnsmasq-gadnet-setup,crond,chronyd ->redis,gadnet (bridge-interfaces in Stage 2)"
}

setup_mount_boot_media_service() {
    log "INFO" "[MOUNT]Setting up mount-boot-media service (boot media auto-mount)..."

    if [ -f /etc/init.d/mount-boot-media ]; then
        rc-update del mount-boot-media boot 2>/dev/null || true

        local LOG_FILE="${FIRST_BOOT_LOG:-/var/log/gadnet/first-boot.log}"
        local rc_output
        rc_output=$(rc-update add mount-boot-media boot 2>&1)
        local rc_exit=$?
        [ -n "$rc_output" ] && echo "$rc_output" >> "$LOG_FILE"
        if [ "$rc_exit" -eq 0 ]; then
            info "[OK]mount-boot-media enabled in boot runlevel"

            if [ -L /etc/runlevels/boot/mount-boot-media ]; then
                info "  ->Symlink verified: /etc/runlevels/boot/mount-boot-media"
                info "  ->Boot media will be automatically mounted on every boot"
            else
                warn "  ⚠ Symlink not created for mount-boot-media"
                warn "  Boot media may not be automatically mounted"
            fi
        else
            warn "Failed to enable mount-boot-media service"
            warn "Boot media will need to be mounted manually"
        fi
    else
        log "INFO" "mount-boot-media service not found (will be installed by install_service_files())"
        log "INFO" "  ->Will be enabled after service files are installed"
    fi
}

setup_overlay_check_service() {
    log "INFO" "🔍 Setting up overlay-check service (critical for boot sequence)..."

    if [ -f /etc/init.d/overlay-check ]; then
        rc-update del overlay-check boot 2>/dev/null || true

        info "⏭️  Skipping overlay-check enablement (prevents boot deadlock)"
        info "  ->overlay-check will be enabled AFTER overlay is created"
        info "  ->See finalize_stage1() for delayed enablement"
        info "  ->This prevents second-boot deadlock if overlay fails to load"
    else
        log "INFO" "overlay-check service not found (will be installed by install_service_files())"
        log "INFO" "  ->Will be enabled in finalize_stage1() after overlay creation"
    fi
}

