#!/bin/bash

set -euo pipefail

start_redis() {
    log "INFO" "Starting Redis database..."

    if [ ! -f "/etc/init.d/redis" ]; then
        log "ERROR" "Redis init script not found at /etc/init.d/redis"
        log "ERROR" "This was supposed to be created by lib/apps/redis.sh:524-652 in Stage 1"
        log "ERROR" "Cannot start Redis without init script - check Stage 1 logs"
        return 1
    fi

    if grep -q "$(printf '\r')" /etc/init.d/redis 2>/dev/null; then
        log "WARN" "  Redis init script has CRLF line endings - fixing..."
        if tr -d '\r' < /etc/init.d/redis > /etc/init.d/redis.tmp 2>/dev/null; then
            mv /etc/init.d/redis.tmp /etc/init.d/redis
            chmod +x /etc/init.d/redis
            chown root:root /etc/init.d/redis
            log "INFO" "  [OK] CRLF removed from redis init script"
        else
            log "ERROR" "  [FAIL] Could not fix CRLF in redis init script"
            rm -f /etc/init.d/redis.tmp 2>/dev/null
        fi
    fi

    if ! sh -n /etc/init.d/redis 2>/dev/null; then
        log "ERROR" "  Redis init script has syntax errors!"
        sh -n /etc/init.d/redis 2>&1 | head -3 | while read -r line; do
            log "ERROR" "    $line"
        done
        return 1
    fi

    if ! start_service_with_logging "redis"; then
        error "Failed to start Redis service"
        return 1
    fi

    local redis_password=""

    if [ -f /etc/gadnet/config.env ]; then
        redis_password=$(grep "^ZT_DB_REDIS_PASSWORD=" /etc/gadnet/config.env 2>/dev/null | cut -d'=' -f2) || true
        if [ -z "$redis_password" ]; then
            redis_password=$(grep "^REDIS_PASSWORD=" /etc/gadnet/config.env 2>/dev/null | cut -d'=' -f2) || true
        fi
    fi

    if [ -z "$redis_password" ]; then
        local REDIS_TEMP_FILE="${GADNET_REDIS_TEMP_FILE:-/run/gadnet/redis_password}"
        if [ -f "${REDIS_TEMP_FILE}" ]; then
            redis_password=$(cat "${REDIS_TEMP_FILE}" 2>/dev/null)
        elif [ -f /tmp/gadnet-secrets/redis_password ]; then
            redis_password=$(cat /tmp/gadnet-secrets/redis_password 2>/dev/null)
        elif [ -f /etc/gadnet/.redis_password_temp ]; then
            redis_password=$(cat /etc/gadnet/.redis_password_temp 2>/dev/null)
        fi
    fi

    if [ -z "$redis_password" ]; then
        log "ERROR" "Redis password not found in config.env or temp file"
        log "ERROR" "Check: ls -l /etc/gadnet/"
        return 1
    fi

    local max_wait=30
    local waited=0

    local redis_host="${REDIS_HOST:-127.0.0.1}"
    local redis_port="${REDIS_PORT:-6379}"

    log "INFO" "Waiting for Redis to be ready (max ${max_wait}s)..."

    while [ $waited -lt $max_wait ]; do
        if REDISCLI_AUTH="$redis_password" redis-cli -h "$redis_host" -p "$redis_port" ping 2>/dev/null | grep -q "PONG"; then
            log "INFO" "Redis is ready (responded to PING in ${waited}s)"

            if REDISCLI_AUTH="$redis_password" redis-cli -h "$redis_host" -p "$redis_port" SET _stage2_test "ok" >/dev/null 2>&1 && \
               REDISCLI_AUTH="$redis_password" redis-cli -h "$redis_host" -p "$redis_port" GET _stage2_test 2>/dev/null | grep -q "ok" && \
               REDISCLI_AUTH="$redis_password" redis-cli -h "$redis_host" -p "$redis_port" DEL _stage2_test >/dev/null 2>&1; then
                log "INFO" "Redis data operations verified (SET/GET/DEL working)"
                return 0
            else
                log "WARN" "Redis responds to PING but data operations failed"
                log "WARN" "Continuing anyway - validation will be performed later"
                return 0
            fi
        fi
        sleep 1
        waited=$((waited + 1))
    done

    log "ERROR" "Redis failed to start within ${max_wait} seconds"
    log "ERROR" "Check Redis logs: tail -n 50 /var/log/redis/redis.log"
    log "ERROR" "Check Redis service: rc-service redis status"
    return 1
}

_nft_has_lo_accept() {
    grep -E 'iifname "lo"' | grep -Eq '(^|[[:space:]])accept([[:space:]]|$)'
}

_nft_has_ssh_accept() {
    grep -E 'tcp dport (22|\{[^}]*[ ,]22[ ,][^}]*\})( |$)' | grep -Eq '(^|[[:space:]])accept([[:space:]]|$)'
}

apply_firewall_rules() {
    log "INFO" "Applying base firewall rules (Phase 1)..."

    if [ -f "/etc/init.d/iptables-base" ]; then
        if ! start_service_with_logging "iptables-base"; then
            error "Failed to start iptables-base service"
            return 1
        fi

        local rules_out
        if ! rules_out=$(nft list table inet gadnet 2>&1); then
            log "WARN" "  [WARN] nft list table inet gadnet failed: $rules_out"
            return 0
        fi
        if printf '%s\n' "$rules_out" | _nft_has_ssh_accept; then
            log "INFO" "  [OK] SSH rule applied (nft)"
        else
            log "WARN" "  [WARN] SSH accept rule (tcp dport 22) not found in inet gadnet"
        fi
        if printf '%s\n' "$rules_out" | _nft_has_lo_accept; then
            log "INFO" "  [OK] Loopback rule applied (nft)"
        else
            log "WARN" "  [WARN] Loopback accept rule (iifname lo) not found in inet gadnet"
        fi
        log "INFO" "  Note: Zone-specific rules (Phase 2) will be applied by iptables-zones after gadnet starts"
        return 0
    else
        log "ERROR" "iptables-base service not found"
        return 1
    fi
}

start_zone_firewall_service() {
    local svcdir="${OPENRC_SVCDIR:-/run/openrc}"
    local initd="${OPENRC_INITD:-/etc/init.d}"

    if [ ! -f "$initd/iptables-zones" ]; then
        log "WARN" "iptables-zones init script not found - skipping"
        return 0
    fi
    if [ -e "$svcdir/started/iptables-zones" ]; then
        log "INFO" "iptables-zones already started by OpenRC - zone rules in place"
        return 0
    fi
    if [ -e "$svcdir/starting/iptables-zones" ]; then
        log "INFO" "iptables-zones is parked by OpenRC behind first-boot-stage2 (keyword -timeout): it holds its exclusive lock and applies the zone rules the moment Stage 2's openrc-run exits - not started here"
        return 0
    fi

    log "INFO" "Starting iptables-zones (setup mode + zone firewall rules)..."
    if start_service_with_logging "iptables-zones" 120; then
        return 0
    fi
    if [ -e "$svcdir/starting/iptables-zones" ]; then
        log "INFO" "another openrc-run took iptables-zones meanwhile - leaving it to that one"
        return 0
    fi

    log "WARN" "iptables-zones first start attempt failed - zap+retry"
    rc-service iptables-zones zap >/dev/null 2>&1 || true
    if start_service_with_logging "iptables-zones" 120; then
        log "INFO" "iptables-zones started successfully on retry"
        return 0
    fi
    log "WARN" "iptables-zones start failed after retry - LAN captive portal may not work fully"
    log "WARN" "setup_ap.py provides fallback rules, but iptables-zones adds additional protections"
    return 1
}

force_clock_step_before_gadnet() {
    if [ -f /run/gadnet/.clock-stepped ]; then
        log "INFO" "Clock already stepped this boot — skipping"
        return 0
    fi
    if ! command -v chronyd >/dev/null 2>&1; then
        log "WARN" "chronyd not available — skipping pre-GADNET clock step"
        return 0
    fi

    if [ ! -f /run/gadnet/.wan-ok ]; then
        log "WARN" "No WAN verdict from Phase 5 — skipping pre-GADNET clock step (chronyd corrects later)"
        return 0
    fi

    local _step_timeout="${CLOCK_STEP_TIMEOUT:-45}"
    log "INFO" "Clock before step: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    if pgrep -x chronyd >/dev/null 2>&1; then
        log "INFO" "Stepping system clock via running chronyd (chronyc makestep, max ${_step_timeout}s)"
        chronyc makestep >/dev/null 2>&1 || true
        if timeout "$_step_timeout" chronyc waitsync 0 2 0 1 >/dev/null 2>&1; then
            log "INFO" "Clock stepped successfully (running chronyd)"
            mkdir -p /run/gadnet 2>/dev/null || true
            touch /run/gadnet/.clock-stepped 2>/dev/null || true
        else
            log "WARN" "chronyd did not report sync within ${_step_timeout}s (WAN may be down) — continuing with potentially drifted clock"
        fi
    else
        log "INFO" "Stepping system clock via chronyd -q (max ${_step_timeout}s)"

        if timeout "$_step_timeout" chronyd -q 'pool pool.ntp.org iburst' >/dev/null 2>&1; then
            log "INFO" "Clock stepped successfully"
            mkdir -p /run/gadnet 2>/dev/null || true
            touch /run/gadnet/.clock-stepped 2>/dev/null || true
        else
            log "WARN" "chronyd -q did not converge within ${_step_timeout}s (WAN may be down) — continuing with potentially drifted clock"
        fi
    fi

    log "INFO" "Clock after step:  $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
}

start_gadnet_application() {
    log "INFO" "Starting GADNET application..."

    force_clock_step_before_gadnet

    log "INFO" "=== GADNET PRE-START DIAGNOSTICS ==="
    log "INFO" "  PYTHONPATH: ${PYTHONPATH:-not set}"
    log "INFO" "  GADNET_HOME: ${GADNET_HOME:-not set}"
    log "INFO" "  REDIS_HOST: ${REDIS_HOST:-not set}"
    log "INFO" "  REDIS_PORT: ${REDIS_PORT:-not set}"

    if [ -f /etc/gadnet/config.env ]; then
        local redis_port_value=$(grep "^REDIS_PORT=" /etc/gadnet/config.env | cut -d'=' -f2)
        log "INFO" "  config.env REDIS_PORT: ${redis_port_value:-MISSING}"

        if echo "$redis_port_value" | grep -q '\${'; then
            log "ERROR" "  CRITICAL: Redis variables not expanded in config.env!"
            log "ERROR" "  Value: $redis_port_value"
            log "ERROR" "  Fix: Run sed to replace \${REDIS_PORT} with actual value"
        fi
    else
        log "ERROR" "  /etc/gadnet/config.env NOT FOUND!"
    fi
    log "INFO" "=== END PRE-START DIAGNOSTICS ==="

    if [ -f "/etc/init.d/gadnet" ]; then
        if ! start_service_with_logging "gadnet" 240; then
            error "Failed to start GADNET service"
            _capture_gadnet_stderr_on_failure
            sync_logs_immediate "gadnet_start_failed" "full" 2>/dev/null || true
            return 1
        fi

        local max_wait=240
        local waited=0

        local gadnet_port="${GADNET_PORT:-8443}"

        while [ $waited -lt $max_wait ]; do
            if timeout 10 curl -sf "http://localhost:${gadnet_port}/health" >/dev/null 2>&1 || \
               timeout 10 curl -k -sf "https://localhost:${gadnet_port}/health" >/dev/null 2>&1; then
                log "INFO" "GADNET application is ready"
                sync_logs_immediate "gadnet_started_ok" 2>/dev/null || true
                return 0
            fi

            if [ $((waited % 10)) -eq 0 ] && [ $waited -gt 0 ]; then
                log "INFO" "  Waiting for GADNET health check... (${waited}s/${max_wait}s)"
                if [ -f /var/run/gadnet/gadnet.pid ]; then
                    local pid=$(cat /var/run/gadnet/gadnet.pid 2>/dev/null)
                    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                        log "INFO" "  Process $pid is running, waiting..."
                    else
                        log "ERROR" "  Process $pid is NOT running!"
                        _capture_gadnet_stderr_on_failure
                        sync_logs_immediate "gadnet_process_died" "full" 2>/dev/null || true
                        return 1
                    fi
                fi
            fi

            sleep 1
            waited=$((waited + 1))
        done

        if [ -f /var/run/gadnet/gadnet.pid ]; then
            local pid=$(cat /var/run/gadnet/gadnet.pid 2>/dev/null)
            if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                if timeout 5 ss -tlnp 2>/dev/null | grep -q ":${gadnet_port}.*pid=$pid" || \
                   timeout 5 netstat -tlnp 2>/dev/null | grep -q ":${gadnet_port}.*$pid"; then
                    log "WARN" "GADNET health check slow after ${max_wait}s, but PID $pid is alive and port ${gadnet_port} is listening — accepting as started"
                    sync_logs_immediate "gadnet_soft_pass" 2>/dev/null || true
                    return 0
                fi
            fi
        fi

        log "ERROR" "GADNET application failed to start within ${max_wait} seconds"
        _capture_gadnet_stderr_on_failure
        sync_logs_immediate "gadnet_health_timeout" "full" 2>/dev/null || true
        return 1
    else
        log "ERROR" "GADNET service not found"
        return 1
    fi
}

_capture_gadnet_stderr_on_failure() {
    local timestamp=$(date '+%Y%m%d_%H%M%S')
    local backup_dir="${GADNET_PERSISTENT_LOGS:-/media/mmcblk0p1/.gadnet-logs}"
    local crash_log="${backup_dir}/gadnet-crash-${timestamp}.log"

    log "ERROR" "=== GADNET STARTUP FAILURE DIAGNOSTICS ==="

    if mountpoint -q "/media/mmcblk0p1" 2>/dev/null; then
        mkdir -p "$backup_dir" 2>/dev/null || true
        echo "=== GADNET CRASH LOG - $timestamp ===" > "$crash_log" 2>/dev/null || true
    fi

    local stderr_file="/var/log/gadnet/stderr.log"
    if [ -f "$stderr_file" ] && [ -s "$stderr_file" ]; then
        if mountpoint -q "/media/mmcblk0p1" 2>/dev/null; then
            grep -vE "(PASSWORD|_KEY=|_SECRET=|_SALT=|JWT_SECRET|ENCRYPTION_KEY|API_SECRET)" "$stderr_file" > "${backup_dir}/stderr.log" 2>/dev/null || true
            log "INFO" "stderr.log backed up to ${backup_dir}/stderr.log (sanitized)"
        fi
    else
        log "WARN" "No stderr.log found or file is empty (Python logs to api.log, see below)"
    fi

    local api_file="/var/log/gadnet/api.log"
    if [ -f "$api_file" ] && [ -s "$api_file" ]; then
        log "ERROR" "=== gadnet api.log (last 80 lines) ==="
        tail -n 80 "$api_file" 2>/dev/null | while IFS= read -r line; do
            log "ERROR" "  $line"
        done
        log "ERROR" "=== end api.log ==="
        if mountpoint -q "/media/mmcblk0p1" 2>/dev/null; then
            grep -vE "(PASSWORD|_KEY=|_SECRET=|_SALT=|JWT_SECRET|ENCRYPTION_KEY|API_SECRET)" "$api_file" > "${backup_dir}/api.log" 2>/dev/null || true
            log "INFO" "api.log backed up to ${backup_dir}/api.log (sanitized)"
        fi
    else
        log "WARN" "No api.log found or file is empty — Python likely crashed before logging was initialized"
    fi

    local stdout_file="/var/log/gadnet/stdout.log"
    if [ -f "$stdout_file" ] && [ -s "$stdout_file" ]; then
        if mountpoint -q "/media/mmcblk0p1" 2>/dev/null; then
            grep -vE "(PASSWORD|_KEY=|_SECRET=|_SALT=|JWT_SECRET|ENCRYPTION_KEY|API_SECRET)" "$stdout_file" > "${backup_dir}/stdout.log" 2>/dev/null || true
            log "INFO" "stdout.log backed up to ${backup_dir}/stdout.log (sanitized)"
        fi
    fi

    if [ -f /etc/gadnet/config.env ]; then
        log "INFO" "=== config.env (Redis variables only) ==="
        grep -E "^(REDIS_|GADNET_)" /etc/gadnet/config.env 2>/dev/null | grep -vE "(PASSWORD|_KEY=|_SECRET=|_SALT=)" | while IFS= read -r line; do
            log "INFO" "  $line"
        done
        log "INFO" "=== end config.env ==="

        if [ -f "$crash_log" ]; then
            echo "" >> "$crash_log"
            echo "=== config.env (sanitized) ===" >> "$crash_log"
            grep -vE "(PASSWORD|_KEY=|_SECRET=|_SALT=)" /etc/gadnet/config.env >> "$crash_log" 2>/dev/null || true
        fi
    fi

    log "INFO" "=== Python import test ==="
    if [ -x /opt/gadnet/venv/bin/python3 ]; then
        /opt/gadnet/venv/bin/python3 -c "
import sys
sys.path.insert(0, '/opt/gadnet')
try:
    from api.core.config import config
    print('config import: OK')
except Exception as e:
    print(f'config import FAILED: {e}')
try:
    from api.main import app
    print('app import: OK')
except Exception as e:
    print(f'app import FAILED: {e}')
" 2>&1 | while IFS= read -r line; do
            log "INFO" "  $line"
        done
    else
        log "ERROR" "  Python venv not found at /opt/gadnet/venv/bin/python3"
    fi
    log "INFO" "=== end Python import test ==="

    log "INFO" "=== END GADNET STARTUP FAILURE DIAGNOSTICS ==="

    if [ -f "$crash_log" ]; then
        log "INFO" "Crash log saved to: $crash_log"
        sync 2>/dev/null || true
    fi
}

check_bridge_ready() {
    local bridge="$1"

    if ! ip link show "$bridge" >/dev/null 2>&1; then
        return 1
    fi

    local br_flags=$(ip link show "$bridge" 2>/dev/null | head -1)
    if ! echo "$br_flags" | grep -qE "<[^>]*UP[^>]*>"; then
        return 1
    fi

    if ! ip addr show "$bridge" 2>/dev/null | grep -q "inet "; then
        return 1
    fi

    return 0
}

_bridge_ready_cached() {
    local bridge="$1" link_cache="$2" addr_cache="$3"
    echo "$link_cache" | grep -qE ": ${bridge}: <[^>]*UP[^>]*>" || return 1
    echo "$addr_cache" | grep -qE ": ${bridge} .*inet " || return 1
    return 0
}

wait_for_zone_bridges() {
    log "INFO" "Waiting for GADNET to create zone bridges..."

    local network_mode="${NETWORK_MODE:-}"
    if [ -z "$network_mode" ] || [ "$network_mode" = "auto" ]; then
        if [ -f /run/gadnet/network_mode ]; then
            network_mode=$(cat /run/gadnet/network_mode 2>/dev/null | tr -d '[:space:]') || true
        fi
    fi
    if [ -z "$network_mode" ] || [ "$network_mode" = "auto" ]; then
        if ip link show br-admin &>/dev/null; then
            network_mode="vlan"
        else
            network_mode="flat"
        fi
        log "INFO" "Network mode auto-detected by bridge check: $network_mode"
    else
        log "INFO" "Network mode from config/runtime: $network_mode"
    fi

    if [ "$network_mode" = "flat" ]; then
        if check_bridge_ready "br-lan"; then
            log "INFO" "Flat mode: br-lan is UP and ready (all zones use br-lan)"
        else
            log "WARN" "Flat mode: br-lan not ready - zones may have issues"
        fi
        return 0
    fi

    local max_wait=60
    local waited=0
    local zone_bridges="br-admin br-trusted br-guest br-isolation br-iot"

    local _lc _ac
    while [ $waited -lt $max_wait ]; do
        _lc=$(ip -o link show 2>/dev/null)
        _ac=$(ip -o addr show 2>/dev/null)

        local all_bridges_up=true
        for bridge in $zone_bridges; do
            if ! _bridge_ready_cached "$bridge" "$_lc" "$_ac"; then
                all_bridges_up=false
                break
            fi
        done

        if [ "$all_bridges_up" = "true" ]; then
            log "INFO" "All zone bridges detected as UP after ${waited}s"
            break
        fi

        if [ $((waited % 10)) -eq 0 ] && [ $waited -gt 0 ]; then
            log "WARN" "Still waiting for zone bridges (${waited}s elapsed)..."
            for bridge in $zone_bridges; do
                if _bridge_ready_cached "$bridge" "$_lc" "$_ac"; then
                    log "INFO" "  - $bridge: UP"
                else
                    log "WARN" "  - $bridge: NOT READY"
                fi
            done
        fi
        sleep 1
        waited=$((waited + 1))
    done

    _lc=$(ip -o link show 2>/dev/null)
    _ac=$(ip -o addr show 2>/dev/null)
    local zones_ready=true
    for bridge in $zone_bridges; do
        if _bridge_ready_cached "$bridge" "$_lc" "$_ac"; then
            log "INFO" "  [OK] Zone bridge $bridge is UP and ready"
        else
            log "ERROR" "  [FAIL] Zone bridge $bridge not found or not UP"
            zones_ready=false
        fi
    done

    if [ "$zones_ready" = "false" ]; then
        log "WARN" "Some zone bridges not ready after ${max_wait}s - continuing"
        for bridge in $zone_bridges; do
            if ! _bridge_ready_cached "$bridge" "$_lc" "$_ac"; then
                log "WARN" "  Missing bridge: $bridge"
            fi
        done
        return 0
    fi

    log "INFO" "All zone bridges ready"
    return 0
}
