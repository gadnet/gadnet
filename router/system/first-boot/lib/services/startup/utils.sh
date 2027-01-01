#!/bin/bash

set -euo pipefail

validate_service_config() {
    local service="$1"

    case "$service" in
        dnsmasq)
            if [ -f /etc/dnsmasq.conf ]; then
                if command -v dnsmasq >/dev/null 2>&1; then
                    local dnsmasq_test_output
                    dnsmasq_test_output=$(sh /opt/gadnet/scripts/security/dnsmasq-config.sh check 2>&1) || true
                    if printf '%s\n' "$dnsmasq_test_output" | grep -q "syntax check OK"; then
                        log "INFO" "  dnsmasq configuration is valid"
                        return 0
                    fi
                    log "ERROR" "  dnsmasq configuration is INVALID"
                    log "ERROR" "  dnsmasq --test output:"
                    printf '%s\n' "$dnsmasq_test_output" | while IFS= read -r _dm_line; do
                        [ -n "$_dm_line" ] && log "ERROR" "    $_dm_line"
                    done
                    log "ERROR" "  --- /etc/dhcp/zones/ ---"
                    ls -la /etc/dhcp/zones/ 2>/dev/null | while IFS= read -r _ls_line; do
                        [ -n "$_ls_line" ] && log "ERROR" "    $_ls_line"
                    done
                    for _zf in /etc/dhcp/zones/*.conf; do
                        [ -e "$_zf" ] || continue
                        log "ERROR" "  --- head -40 $_zf ---"
                        head -n 40 "$_zf" 2>/dev/null | while IFS= read -r _c_line; do
                            log "ERROR" "    $_c_line"
                        done
                    done
                    log "ERROR" "  --- /etc/dnsmasq.d/ ---"
                    ls -la /etc/dnsmasq.d/ 2>/dev/null | while IFS= read -r _ls_line; do
                        [ -n "$_ls_line" ] && log "ERROR" "    $_ls_line"
                    done
                    for _df in /etc/dnsmasq.d/*.conf; do
                        [ -e "$_df" ] || continue
                        log "ERROR" "  --- head -40 $_df ---"
                        head -n 40 "$_df" 2>/dev/null | while IFS= read -r _c_line; do
                            log "ERROR" "    $_c_line"
                        done
                    done
                    return 1
                else
                    log "WARN" "  dnsmasq binary not found in PATH - cannot validate config"
                    return 0
                fi
            else
                log "WARN" "  dnsmasq config not found: /etc/dnsmasq.conf"
                return 0
            fi
            ;;
        chronyd)
            if [ -f /etc/chrony/chrony.conf ]; then
                if [ -r /etc/chrony/chrony.conf ]; then
                    log "INFO" "  chronyd configuration exists and is readable"
                    return 0
                else
                    log "ERROR" "  chronyd config exists but is not readable"
                    return 1
                fi
            else
                log "ERROR" "  chronyd config not found: /etc/chrony/chrony.conf"
                return 1
            fi
            ;;
        wifi-control)
            log "INFO" "  wifi-control uses auto-detection (no config required)"
            return 0
            ;;
        unbound)
            mkdir -p /etc/unbound/conf.d 2>/dev/null || true
            if [ -f /etc/unbound/unbound.conf ]; then
                if command -v unbound-checkconf >/dev/null 2>&1; then
                    local check_output
                    check_output=$(unbound-checkconf /etc/unbound/unbound.conf 2>&1)
                    if [ $? -eq 0 ]; then
                        log "INFO" "  unbound configuration is valid"
                        return 0
                    else
                        log "ERROR" "  unbound configuration is INVALID:"
                        log "ERROR" "  $check_output"
                        return 1
                    fi
                else
                    log "WARN" "  unbound-checkconf not found - cannot validate config"
                    return 0
                fi
            else
                log "ERROR" "  unbound config not found: /etc/unbound/unbound.conf"
                return 1
            fi
            ;;
        *)
            log "WARN" "  Unknown service for config validation: $service"
            return 0
            ;;
    esac
}

start_and_verify_service() {
    local service="$1"
    local criticality="${2:-optional}"
    local skip_if_running="${3:-yes}"
    local start_time=$(date +%s)

    if [ ! -f "/etc/init.d/$service" ]; then
        log "ERROR" "  Service init script not found: /etc/init.d/$service"
        if [ "$criticality" = "critical" ]; then
            return 1
        else
            log "WARN" "  Skipping optional service: $service"
            return 0
        fi
    fi

    if [ "$skip_if_running" = "yes" ]; then
        if timeout 5 rc-service "$service" status >/dev/null 2>&1; then
            log "INFO" "  [SKIP] $service is already running"
            return 0
        fi
    fi

    log "INFO" "  Validating $service configuration..."
    if ! validate_service_config "$service"; then
        if [ "$criticality" = "critical" ]; then
            log "ERROR" "  Configuration validation failed for critical service: $service"
            return 1
        else
            log "WARN" "  Configuration validation failed but continuing (optional service)"
        fi
    fi

    log "INFO" "  Starting $service service..."
    local start_output
    start_output=$(timeout 60 rc-service "$service" start 2>&1)
    local exit_code=$?

    if [ $exit_code -eq 124 ]; then
        log "ERROR" "  Service $service TIMED OUT during start (60s)"
        if [ "$criticality" = "critical" ]; then
            return 1
        fi
    fi

    if [ -n "$start_output" ]; then
        while IFS= read -r line; do
            if [ -n "$line" ]; then
                log "INFO" "    $line"
            fi
        done <<< "$start_output"
    fi

    if [ $exit_code -ne 0 ]; then
        log "WARN" "  rc-service $service start returned exit code: $exit_code"
        if [ "$criticality" != "critical" ]; then
            log "WARN" "  Optional service start returned non-zero (may be expected)"
        else
            log "WARN" "  Critical service returned non-zero - will verify via status checks"
        fi
    fi

    log "INFO" "  Verifying $service status..."
    local verify_attempts=10
    local verified=false
    for i in $(seq 1 $verify_attempts); do
        if timeout 5 rc-service "$service" status >/dev/null 2>&1; then
            verified=true
            break
        fi
        log "INFO" "  Status check attempt $i/$verify_attempts - waiting for PID file..."
        sleep 1
    done

    if [ "$verified" = "true" ]; then
        local end_time=$(date +%s)
        local duration=$((end_time - start_time))
        log "INFO" "  [OK] $service is running (started in ${duration}s)"

        log "INFO" "  [AUDIT] Service started: $service at $(date -Iseconds) by first-boot-stage2"
        return 0
    else
        if [ "$criticality" = "critical" ]; then
            log "ERROR" "  [FAIL] $service is NOT running after start command ($verify_attempts status checks failed)"
            log "ERROR" "  Troubleshooting:"
            log "ERROR" "    1. Check service status: rc-service $service status"
            log "ERROR" "    2. Check init script: /etc/init.d/$service"
            log "ERROR" "    3. Check service logs in /var/log/"
            return 1
        else
            log "WARN" "  [WARN] $service is NOT running (non-critical)"
            return 0
        fi
    fi
}
