#!/bin/bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -f "${SCRIPT_DIR}/../lib/load-system-conf.sh" ]; then
    . "${SCRIPT_DIR}/../lib/load-system-conf.sh"
    load_system_conf || echo "WARNING: Failed to load system.conf - using defaults"
fi

REDIS_CONF="${REDIS_CONF:-/etc/redis.conf}"
REDIS_PORT="${REDIS_PORT:-6379}"
REDIS_DATA_DIR="${REDIS_DATA_DIR:-/var/lib/redis}"
REDIS_LOG_DIR="${REDIS_LOG_DIR:-/var/log/redis}"
REDIS_LOG_FILE="${REDIS_LOG_FILE:-${REDIS_LOG_DIR}/redis.log}"
REDIS_PID_FILE="${REDIS_PID_FILE:-/run/redis/redis.pid}"
REDIS_USER="${REDIS_USER:-redis}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

PASS=0
FAIL=0
WARN=0

log_pass() {
    echo -e "${GREEN}✓${NC} $1"
    PASS=$((PASS + 1))
}

log_fail() {
    echo -e "${RED}✗${NC} $1"
    FAIL=$((FAIL + 1))
}

log_warn() {
    echo -e "${YELLOW}⚠${NC} $1"
    WARN=$((WARN + 1))
}

log_info() {
    echo -e "${BLUE}ℹ${NC} $1"
}

print_header() {
    echo ""
    echo "=========================================="
    echo "  Redis Diagnostic Tool for Alpine Linux"
    echo "=========================================="
    echo ""
}

print_summary() {
    echo ""
    echo "=========================================="
    echo "  Diagnostic Summary"
    echo "=========================================="
    echo -e "${GREEN}Passed:${NC}  $PASS"
    echo -e "${YELLOW}Warnings:${NC} $WARN"
    echo -e "${RED}Failed:${NC}  $FAIL"
    echo ""

    if [ $FAIL -eq 0 ]; then
        echo -e "${GREEN}All critical checks passed!${NC}"
        return 0
    else
        echo -e "${RED}Some checks failed. Review the output above for details.${NC}"
        return 1
    fi
}

check_binaries() {
    echo "Checking Redis installation..."

    if command -v redis-server >/dev/null 2>&1; then
        VERSION=$(redis-server --version | head -n1)
        log_pass "redis-server installed: $VERSION"
    else
        log_fail "redis-server not found - install with: apk add redis"
        return
    fi

    if command -v redis-cli >/dev/null 2>&1; then
        log_pass "redis-cli installed"
    else
        log_fail "redis-cli not found"
    fi
}

check_user() {
    echo ""
    echo "Checking Redis user..."

    if id "$REDIS_USER" >/dev/null 2>&1; then
        log_pass "$REDIS_USER user exists"
        USER_INFO=$(id "$REDIS_USER")
        log_info "  $USER_INFO"
    else
        log_fail "$REDIS_USER user does not exist"
    fi
}

check_config() {
    echo ""
    echo "Checking Redis configuration..."

    if [ -f "$REDIS_CONF" ]; then
        log_pass "Configuration file exists: $REDIS_CONF"
    else
        log_fail "Configuration file not found: $REDIS_CONF"
        return
    fi

    if [ -r "$REDIS_CONF" ]; then
        log_pass "Configuration file is readable"
    else
        log_fail "Configuration file is not readable"
    fi

    PERMS=$(stat -c "%a" "$REDIS_CONF" 2>/dev/null || stat -f "%Lp" "$REDIS_CONF" 2>/dev/null)
    OWNER=$(stat -c "%U:%G" "$REDIS_CONF" 2>/dev/null || stat -f "%Su:%Sg" "$REDIS_CONF" 2>/dev/null)
    log_info "  Permissions: $PERMS, Owner: $OWNER"

    if grep -q "REDIS_PASSWORD_PLACEHOLDER" "$REDIS_CONF" 2>/dev/null; then
        log_fail "Password placeholder not replaced in config"
        log_info "  First-boot setup may have failed"
    else
        log_pass "Password placeholder has been replaced"
    fi

    if grep -q "^daemonize no" "$REDIS_CONF" 2>/dev/null; then
        log_pass "daemonize is 'no' (correct for OpenRC)"
    else
        log_fail "daemonize is not set to 'no' (required for OpenRC)"
    fi

    if grep -q "^bind 127.0.0.1" "$REDIS_CONF" 2>/dev/null; then
        log_pass "bind address is localhost (secure)"
    else
        log_warn "bind address may not be localhost (security risk)"
    fi

    if grep -q "^pidfile " "$REDIS_CONF" 2>/dev/null; then
        log_warn "pidfile directive found in redis.conf"
        log_info "  When using OpenRC command_background=yes, pidfile should be removed"
        log_info "  OpenRC manages the PID file, not Redis"
    else
        log_pass "No pidfile in redis.conf (correct - OpenRC manages it)"
    fi
}

check_directories() {
    echo ""
    echo "Checking Redis directories..."

    local REDIS_RUN_DIR; REDIS_RUN_DIR=$(dirname "$REDIS_PID_FILE")
    if [ -d "$REDIS_RUN_DIR" ]; then
        log_pass "$REDIS_RUN_DIR exists"
        PERMS=$(stat -c "%a" "$REDIS_RUN_DIR" 2>/dev/null || stat -f "%Lp" "$REDIS_RUN_DIR" 2>/dev/null)
        OWNER=$(stat -c "%U:%G" "$REDIS_RUN_DIR" 2>/dev/null || stat -f "%Su:%Sg" "$REDIS_RUN_DIR" 2>/dev/null)
        log_info "  Permissions: $PERMS, Owner: $OWNER"
    else
        log_fail "$REDIS_RUN_DIR does not exist - create with: mkdir -p $REDIS_RUN_DIR && chown $REDIS_USER:$REDIS_USER $REDIS_RUN_DIR"
    fi

    if [ -d "$REDIS_DATA_DIR" ]; then
        log_pass "$REDIS_DATA_DIR exists"
        PERMS=$(stat -c "%a" "$REDIS_DATA_DIR" 2>/dev/null || stat -f "%Lp" "$REDIS_DATA_DIR" 2>/dev/null)
        OWNER=$(stat -c "%U:%G" "$REDIS_DATA_DIR" 2>/dev/null || stat -f "%Su:%Sg" "$REDIS_DATA_DIR" 2>/dev/null)
        log_info "  Permissions: $PERMS, Owner: $OWNER"
    else
        log_fail "$REDIS_DATA_DIR does not exist"
    fi

    if [ -d "$REDIS_LOG_DIR" ]; then
        log_pass "$REDIS_LOG_DIR exists"
        PERMS=$(stat -c "%a" "$REDIS_LOG_DIR" 2>/dev/null || stat -f "%Lp" "$REDIS_LOG_DIR" 2>/dev/null)
        OWNER=$(stat -c "%U:%G" "$REDIS_LOG_DIR" 2>/dev/null || stat -f "%Su:%Sg" "$REDIS_LOG_DIR" 2>/dev/null)
        log_info "  Permissions: $PERMS, Owner: $OWNER"
    else
        log_warn "$REDIS_LOG_DIR does not exist"
    fi
}

check_service() {
    echo ""
    echo "Checking OpenRC service..."

    if [ -f "/etc/init.d/redis" ]; then
        log_pass "OpenRC init script exists"

        if [ -x "/etc/init.d/redis" ]; then
            log_pass "Init script is executable"
        else
            log_fail "Init script is not executable - fix with: chmod +x /etc/init.d/redis"
        fi
    else
        log_fail "OpenRC init script not found at /etc/init.d/redis"
        return
    fi

    if [ -f "/etc/conf.d/redis" ]; then
        log_pass "OpenRC config file exists (/etc/conf.d/redis)"
    else
        log_warn "OpenRC config file not found (/etc/conf.d/redis)"
    fi

    if rc-update show 2>/dev/null | grep -q "redis "; then
        RUNLEVELS=$(rc-update show 2>/dev/null | grep "redis " | awk '{print $2}')
        log_pass "Redis enabled in runlevel: $RUNLEVELS"
    else
        log_fail "Redis not enabled in any runlevel - add with: rc-update add redis default"
    fi

    if rc-service redis status >/dev/null 2>&1; then
        log_pass "Redis service is running"
    else
        log_fail "Redis service is not running"
        log_info "  Start with: rc-service redis start"
        log_info "  Check logs: tail -50 /var/log/redis/redis.log"
    fi
}

check_port() {
    echo ""
    echo "Checking Redis port..."

    if command -v netstat >/dev/null 2>&1; then
        if netstat -tuln 2>/dev/null | grep -q ":$REDIS_PORT "; then
            log_pass "Port $REDIS_PORT is listening"
            LISTENING=$(netstat -tulpn 2>/dev/null | grep ":$REDIS_PORT " || echo "unknown")
            log_info "  $LISTENING"
        else
            log_fail "Port $REDIS_PORT is not listening"
        fi
    elif command -v ss >/dev/null 2>&1; then
        if ss -tuln 2>/dev/null | grep -q ":$REDIS_PORT "; then
            log_pass "Port $REDIS_PORT is listening"
        else
            log_fail "Port $REDIS_PORT is not listening"
        fi
    else
        log_warn "netstat/ss not available - cannot check port"
    fi
}

check_process() {
    echo ""
    echo "Checking Redis process..."

    if pgrep redis-server >/dev/null 2>&1; then
        PID=$(pgrep redis-server | head -n1)
        log_pass "Redis process running (PID: $PID)"

        PS_INFO=$(ps -p "$PID" -o user= 2>/dev/null || echo "unknown")
        log_info "  Process owner: $PS_INFO"
    else
        log_fail "Redis process not running"
    fi
}

check_connectivity() {
    echo ""
    echo "Checking Redis connectivity..."

    if ! command -v redis-cli >/dev/null 2>&1; then
        log_warn "redis-cli not available - skipping connectivity test"
        return
    fi

    if redis-cli ping >/dev/null 2>&1; then
        log_warn "Redis accessible without password (security issue)"
        log_info "  Response: $(redis-cli ping)"
    else
        if [ -f "$REDIS_CONF" ]; then
            REDIS_PASS=$(grep "^requirepass " "$REDIS_CONF" 2>/dev/null | awk '{print $2}')
            if [ -n "$REDIS_PASS" ]; then
                if REDISCLI_AUTH="$REDIS_PASS" redis-cli ping >/dev/null 2>&1; then
                    log_pass "Redis connectivity OK (with authentication)"
                else
                    log_fail "Cannot connect to Redis even with password"
                    ERROR=$(REDISCLI_AUTH="$REDIS_PASS" redis-cli ping 2>&1)
                    log_info "  Error: $ERROR"
                fi
            else
                log_warn "No password found in config, but Redis requires auth"
            fi
        fi
    fi
}

check_logs() {
    echo ""
    echo "Checking Redis logs..."

    local ERROR_LOG="${REDIS_LOG_DIR}/redis-error.log"

    if [ -f "$REDIS_LOG_FILE" ]; then
        log_pass "Redis log exists: $REDIS_LOG_FILE"

        SIZE=$(stat -c "%s" "$REDIS_LOG_FILE" 2>/dev/null || stat -f "%z" "$REDIS_LOG_FILE" 2>/dev/null)
        log_info "  Size: $SIZE bytes"

        if [ -r "$REDIS_LOG_FILE" ]; then
            if grep -i "error\|fatal\|warning" "$REDIS_LOG_FILE" | tail -5 | grep -q .; then
                log_warn "Recent errors/warnings found in log:"
                grep -i "error\|fatal\|warning" "$REDIS_LOG_FILE" | tail -5 | while read line; do
                    log_info "    $line"
                done
            else
                log_pass "No recent errors in log"
            fi
        else
            log_warn "Log file not readable"
        fi
    else
        log_warn "Redis log not found: $REDIS_LOG_FILE"
    fi

    if [ -f "$ERROR_LOG" ]; then
        log_info "Error log exists: $ERROR_LOG"
        SIZE=$(stat -c "%s" "$ERROR_LOG" 2>/dev/null || stat -f "%z" "$ERROR_LOG" 2>/dev/null)
        log_info "  Size: $SIZE bytes"
    fi
}

check_kernel() {
    echo ""
    echo "Checking kernel settings..."

    if command -v sysctl >/dev/null 2>&1; then
        OVERCOMMIT=$(sysctl -n vm.overcommit_memory 2>/dev/null || echo "unknown")
        if [ "$OVERCOMMIT" = "1" ]; then
            log_pass "vm.overcommit_memory=1 (recommended for Redis)"
        else
            log_warn "vm.overcommit_memory=$OVERCOMMIT (Redis recommends 1)"
            log_info "  Set with: echo 'vm.overcommit_memory = 1' >> /etc/sysctl.conf && sysctl -p"
        fi
    else
        log_warn "sysctl not available - cannot check kernel settings"
    fi

    if [ -f /sys/kernel/mm/transparent_hugepage/enabled ]; then
        THP=$(cat /sys/kernel/mm/transparent_hugepage/enabled)
        if echo "$THP" | grep -q "\[never\]"; then
            log_pass "Transparent Huge Pages disabled (recommended)"
        else
            log_warn "Transparent Huge Pages enabled (can cause latency)"
            log_info "  Disable with: echo never > /sys/kernel/mm/transparent_hugepage/enabled"
        fi
    fi
}

main() {
    print_header

    check_binaries
    check_user
    check_config
    check_directories
    check_service
    check_port
    check_process
    check_connectivity
    check_logs
    check_kernel

    print_summary
}

main "$@"
