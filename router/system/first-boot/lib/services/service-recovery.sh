#!/bin/bash

set -euo pipefail

verify_all_service_symlinks() {
    log "INFO" "=========================================="
    log "INFO" "Comprehensive Service Symlink Verification"
    log "INFO" "=========================================="

    local recovery_needed=false
    local symlinks_fixed=0
    local symlinks_failed=0

    local critical_services="
        mount-boot-media:boot
        overlay-check:boot
        load-bridge-modules:boot
        first-boot-stage2:default
        redis:default
        gadnet:default
        iptables-base:default
        iptables-zones:default
    "

    log "INFO" "Checking service symlinks persistence after reboot..."

    for service_spec in $critical_services; do
        [ -z "$service_spec" ] && continue

        local service="${service_spec%%:*}"
        local runlevel="${service_spec##*:}"

        log "INFO" "Checking $service in $runlevel runlevel..."

        if [ ! -f "/etc/init.d/$service" ]; then
            log "ERROR" "  [FAIL]Service file missing: /etc/init.d/$service"
            log "ERROR" "    This is a critical failure - service was not persisted!"
            symlinks_failed=$((symlinks_failed + 1))
            continue
        fi

        if [ ! -L "/etc/runlevels/$runlevel/$service" ]; then
            log "WARN" "  [WARN]Symlink missing: /etc/runlevels/$runlevel/$service"
            log "WARN" "    Alpine LBU did not persist the symlink across reboot"
            log "INFO" "    Attempting recovery..."

            local rc_output
            rc_output=$(rc-update add "$service" "$runlevel" 2>&1)
            local rc_exit=$?
            [ -n "$rc_output" ] && info "rc-update output: $rc_output"
            if [ $rc_exit -eq 0 ]; then
                if [ -L "/etc/runlevels/$runlevel/$service" ]; then
                    log "INFO" "    [OK] Symlink recreated successfully"
                    symlinks_fixed=$((symlinks_fixed + 1))
                    recovery_needed=true
                else
                    log "ERROR" "    [FAIL]Failed to recreate symlink!"
                    symlinks_failed=$((symlinks_failed + 1))
                fi
            else
                log "ERROR" "    [FAIL]rc-update command failed!"
                symlinks_failed=$((symlinks_failed + 1))
            fi
        else
            log "INFO" "  [OK] Symlink exists and persisted correctly"

            local target=$(readlink "/etc/runlevels/$runlevel/$service")
            if [ "$target" = "/etc/init.d/$service" ]; then
                log "INFO" "    -> Target verified: $target"
            else
                log "WARN" "    [WARN]Unexpected target: $target"
            fi
        fi
    done

    log "INFO" "=========================================="
    log "INFO" "Symlink Verification Summary:"
    log "INFO" "  - Fixed: $symlinks_fixed symlinks"
    log "INFO" "  - Failed: $symlinks_failed symlinks"

    if [ $symlinks_failed -gt 0 ]; then
        log "ERROR" "CRITICAL: Some services will not start automatically!"
        log "ERROR" "Manual intervention may be required"
    fi

    if [ "$recovery_needed" = true ]; then
        log "INFO" "Re-adding /etc/runlevels to LBU and committing..."

        if ! grep -q "^+etc/runlevels" /etc/apk/protected_paths.d/lbu.list 2>/dev/null; then
            echo "+etc/runlevels" >> /etc/apk/protected_paths.d/lbu.list
            log "INFO" "  [OK] Manually added /etc/runlevels to LBU protected paths"
        fi

        local lbu_timeout="${LBU_COMMIT_TIMEOUT:-300}"
        if timeout --kill-after=10 30 lbu include /etc/runlevels 2>&1; then
            log "INFO" "  [OK]/etc/runlevels included in LBU"

            if timeout --kill-after=10 "$lbu_timeout" lbu commit -d 2>&1; then
                log "INFO" "  [OK] LBU committed - symlinks should persist on next reboot"
            else
                log "WARN" "  [WARN]LBU commit failed or timed out - symlinks may not persist"
            fi
        else
            log "WARN" "  [WARN]Failed to include /etc/runlevels in LBU"
        fi
    fi

    log "INFO" "=========================================="

    return 0
}

BRIDGE_MODULES="bridge br_netfilter"

bridge_modules_loaded() {
    local _m
    for _m in $BRIDGE_MODULES; do
        [ -d "/sys/module/${_m}" ] || return 1
    done
    return 0
}

wait_for_bridge_modules() {
    local attempts="${1:-10}"
    local i=0
    while [ "$i" -lt "$attempts" ]; do
        bridge_modules_loaded && return 0
        sleep 0.5
        i=$((i + 1))
    done
    bridge_modules_loaded
}

modprobe_bridge_modules() {
    local _m
    local _rc=0
    for _m in $BRIDGE_MODULES; do
        [ -d "/sys/module/${_m}" ] && continue
        if modprobe "$_m" 2>&1; then
            log "INFO" "  [OK] modprobe $_m succeeded"
        else
            log "ERROR" "  modprobe $_m FAILED"
            _rc=1
        fi
    done
    [ "$_rc" -eq 0 ] || return 1
    wait_for_bridge_modules 6
}

_log_bridge_module_service_log() {
    local level="${1:-INFO}"
    [ -f /var/log/bridge-modules.log ] || return 0
    log "$level" "  /var/log/bridge-modules.log (tail):"
    tail -20 /var/log/bridge-modules.log 2>/dev/null | while read -r line; do
        log "$level" "    $line"
    done
}

verify_and_start_module_services() {
    log "INFO" "Verifying module loading services..."

    verify_all_service_symlinks

    if bridge_modules_loaded; then
        log "INFO" "[OK] Bridge modules already loaded in kernel"
        return 0
    fi

    if [ ! -f /etc/init.d/load-bridge-modules ]; then
        log "WARN" "load-bridge-modules service not found in /etc/init.d/"
        log "WARN" "  This service should have been installed during image build"
        log "WARN" "  Loading bridge modules directly instead"
        if modprobe_bridge_modules; then
            log "INFO" "[OK] Bridge modules loaded without the init script"
            return 0
        fi
        log "ERROR" "Bridge modules could not be loaded and no init script exists"
        return 1
    fi

    if ! rc-status boot 2>/dev/null | grep -q "load-bridge-modules"; then
        log "WARN" "load-bridge-modules still not in boot runlevel after recovery"
        log "WARN" "  Modules are loaded below regardless; the NEXT boot is the one at risk"
    else
        log "INFO" "[OK] load-bridge-modules service is enabled in boot runlevel"
    fi

    log "INFO" "load-bridge-modules has not loaded them yet - starting the service now..."

    local service_output
    service_output=$(rc-service load-bridge-modules start 2>&1)
    local service_exit_code=$?

    if [ -n "$service_output" ]; then
        info "$service_output"
    else
        info "Service started (no output)"
    fi

    if [ "$service_exit_code" -ne 0 ]; then
        log "WARN" "load-bridge-modules start returned exit code $service_exit_code"
        log "WARN" "  Deciding on kernel state rather than on the exit code"
    fi

    if wait_for_bridge_modules 10; then
        log "INFO" "[OK] Bridge modules verified in /sys/module"
        _log_bridge_module_service_log "INFO"
        return 0
    fi

    log "WARN" "Modules still absent after waiting - loading them directly"
    if modprobe_bridge_modules; then
        log "INFO" "[OK] Bridge modules loaded via modprobe fallback"
        _log_bridge_module_service_log "INFO"
        return 0
    fi

    log "ERROR" "Bridge modules unavailable: bridge and/or br_netfilter could not be loaded"
    log "ERROR" "  lsmod (bridge/br_netfilter):"
    lsmod 2>/dev/null | grep -E "(bridge|br_netfilter)" | while read -r line; do
        log "ERROR" "    $line"
    done
    _log_bridge_module_service_log "ERROR"
    return 1
}
