#!/bin/bash

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

configure_kernel_parameters() {
    log "INFO" "⚙️ Configuring kernel security hardening (includes vm.overcommit_memory=1 for Redis)..."
    if configure_ip_forwarding; then
        log "INFO" "[OK] Kernel parameters configured successfully"
        info "  [OK]vm.overcommit_memory = 1 (Redis requirement)"
        info "  [OK] IP forwarding enabled"
        info "  [OK] Security hardening applied"
    else
        error "CRITICAL: Failed to configure kernel parameters"
        error "Redis and routing may not function correctly"
        console_log "[GADNET CRITICAL] Failed to configure kernel parameters"
        console_log "[GADNET CRITICAL] Redis and routing may not function correctly"
        console_log "[GADNET CRITICAL] See logs: /var/log/gadnet/first-boot.log"
        exit 1
    fi

    rc-update add sysctl boot >/dev/null 2>&1
    log "INFO" "[OK] sysctl service enabled in boot runlevel"
    info "  ->Ensures vm.overcommit_memory=1 persists across reboots"
}

