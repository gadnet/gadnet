#!/bin/bash

STAGE_LOADER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$STAGE_LOADER_DIR/stage1-loader.sh" ]; then
    . "$STAGE_LOADER_DIR/stage1-loader.sh"
else
    echo "[ERROR] stage1-loader.sh not found in $STAGE_LOADER_DIR" >&2
    exit 1
fi

start_service_with_logging() {
    local service_name="$1"
    local timeout="${2:-30}"

    if [ -z "$service_name" ]; then
        error "start_service_with_logging: service name required"
        return 1
    fi

    info "Starting service: $service_name (timeout: ${timeout}s)"

    local start_output
    local start_exit_code

    local start_output_file
    if ! start_output_file=$(mktemp /tmp/gadnet-svc-start.XXXXXX 2>/dev/null); then
        warn "Cannot capture output for $service_name; starting without a service log"
        start_output_file=/dev/null
    fi
    local -a start_options=()
    case "$service_name" in
        gadnet|iptables-zones)
            start_options=(--nodeps)
            ;;
    esac
    if timeout --kill-after=10 "$timeout" rc-service "${start_options[@]}" "$service_name" start >"$start_output_file" 2>&1; then
        start_exit_code=0
    else
        start_exit_code=$?
    fi
    start_output=
    if [ "$start_output_file" != /dev/null ]; then
        start_output=$(cat "$start_output_file" 2>/dev/null || true)
        rm -f "$start_output_file" 2>/dev/null || true
    fi

    if [ "$start_exit_code" -eq 124 ] || [ "$start_exit_code" -eq 137 ]; then
        warn "Service $service_name exceeded ${timeout}s timeout (exit $start_exit_code)"
        warn "Verification will check if service completed in background"
        return 1
    fi

    if [ -n "$start_output" ]; then
        printf '%s\n' "$start_output" | while IFS= read -r line; do
            local clean_line="${line#"${line%%[![:space:]]*}"}"
            clean_line="${clean_line%"${clean_line##*[![:space:]]}"}"
            if [ -n "$clean_line" ]; then
                log "INFO" "  [$service_name] $clean_line"
            fi
        done
    fi

    if [ $start_exit_code -eq 0 ]; then
        info "Service $service_name started successfully"

        if rc-service "$service_name" status >/dev/null 2>&1; then
            log "INFO" "Service $service_name is running"
        else
            log "INFO" "Service $service_name reports stopped after start (oneshot pattern accepted)"
        fi
        return 0
    else
        error "Failed to start service $service_name (exit code: $start_exit_code)"
        return 1
    fi
}

_aggregate_service_log() {
    local service_name="$1"
    local log_files="$2"
    local found_logs=false

    for log_file in $log_files; do
        if [ -f "$log_file" ] && [ -s "$log_file" ]; then
            found_logs=true
            log "INFO" "=== $service_name log: $log_file (last 50 lines) ==="
            tail -n 50 "$log_file" 2>/dev/null >> "${FIRST_BOOT_LOG}"
            log "INFO" "=== End of $service_name log ==="
        fi
    done

    if [ "$found_logs" = false ]; then
        log "INFO" "$service_name: No logs found or logs are empty"
    fi
}

aggregate_service_logs() {
    log_separator
    info "Aggregating service logs for troubleshooting..."
    log_separator

    _aggregate_service_log "Redis" "/var/log/redis/redis-error.log /var/log/redis/redis.log"
    _aggregate_service_log "Dnsmasq" "/var/log/dnsmasq.log /var/log/dnsmasq-gadnet-setup.log /var/log/dnsmasq-setup.log"
    _aggregate_service_log "Bridge Modules" "/var/log/bridge-modules.log"
    _aggregate_service_log "Gadnet" "/var/log/gadnet/stderr.log /var/log/gadnet/stdout.log /var/log/gadnet/api.log"

    log_separator
}

report_service_status() {
    log_separator
    info "Final Service Status Report"
    log_separator

    local services="redis gadnet dnsmasq iptables-base bridge-interfaces chronyd"

    for service in $services; do
        local status_output
        status_output=$(rc-service "$service" status 2>&1)
        local status_code=$?

        local clean_status="${status_output#"${status_output%%[![:space:]]*}"}"
        clean_status="${clean_status%"${clean_status##*[![:space:]]}"}"

        if [ $status_code -eq 0 ]; then
            log "INFO" "✓ $service: $clean_status"
        else
            local _setup_pid
            _setup_pid=$(cat /run/dnsmasq-gadnet-setup.pid 2>/dev/null || true)
            if [ "$service" = "dnsmasq" ] && [ ! -f /etc/gadnet/.setup-complete ] \
                && [ -n "$_setup_pid" ] && kill -0 "$_setup_pid" 2>/dev/null; then
                log "INFO" "○ $service: deferred (pre-admin) — setup dnsmasq serving DHCP/DNS"
            elif [ -f "/etc/init.d/$service" ]; then
                log "WARN" "✗ $service: $clean_status"
            else
                log "INFO" "  $service: not installed (optional)"
            fi
        fi
    done

    log_separator
}

export -f start_service_with_logging
export -f aggregate_service_logs
export -f report_service_status
