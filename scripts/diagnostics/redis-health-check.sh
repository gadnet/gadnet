#!/bin/bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -f "${SCRIPT_DIR}/../lib/load-system-conf.sh" ]; then
    . "${SCRIPT_DIR}/../lib/load-system-conf.sh"
    load_system_conf || echo "WARNING: Failed to load system.conf - using defaults"
fi

REDIS_CONF="${REDIS_CONF:-/etc/redis.conf}"
REDIS_PORT="${REDIS_PORT:-6379}"
REDIS_HOST="${REDIS_HOST:-127.0.0.1}"
REDIS_DATA_DIR="${REDIS_DATA_DIR:-/var/lib/redis}"
REDIS_LOG_FILE="${REDIS_LOG_FILE:-/var/log/redis/redis.log}"
REDIS_USER="${REDIS_USER:-redis}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "=========================================="
echo "Redis Health Check - $(date)"
echo "=========================================="
echo ""

ALL_CHECKS_PASSED=true

pass() {
    echo -e "${GREEN}✓${NC} $1"
}

fail() {
    echo -e "${RED}✗${NC} $1"
    ALL_CHECKS_PASSED=false
}

warn() {
    echo -e "${YELLOW}⚠${NC} $1"
}

info() {
    echo "  $1"
}

echo "[1/8] Checking Redis service status..."
if rc-service redis status >/dev/null 2>&1; then
    pass "Redis service is running"
    rc-service redis status | grep -v "^$" | sed 's/^/  /'
else
    fail "Redis service is NOT running"
    info "Start with: rc-service redis start"
    info "Enable on boot: rc-update add redis default"
fi
echo ""

echo "[2/8] Checking Redis process..."
if pgrep -x redis-server >/dev/null 2>&1; then
    REDIS_PID=$(pgrep -x redis-server)
    pass "Redis server process found (PID: $REDIS_PID)"
    ps aux | grep "[r]edis-server" | sed 's/^/  /'
else
    fail "No redis-server process found"
    info "Check logs: tail -50 /var/log/redis/redis.log"
fi
echo ""

echo "[3/8] Checking port $REDIS_PORT..."
if netstat -tlnp 2>/dev/null | grep -q ":$REDIS_PORT"; then
    pass "Redis is listening on port $REDIS_PORT"
    netstat -tlnp 2>/dev/null | grep ":$REDIS_PORT" | sed 's/^/  /'
elif ss -tlnp 2>/dev/null | grep -q ":$REDIS_PORT"; then
    pass "Redis is listening on port $REDIS_PORT"
    ss -tlnp 2>/dev/null | grep ":$REDIS_PORT" | sed 's/^/  /'
else
    fail "Nothing listening on port $REDIS_PORT"
    info "Check if another process is using the port:"
    info "  lsof -i :$REDIS_PORT"
    info "  netstat -tlnp | grep $REDIS_PORT"
fi
echo ""

echo "[4/8] Checking Redis connectivity..."
if command -v redis-cli >/dev/null 2>&1; then
    if redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" ping 2>/dev/null | grep -q "PONG"; then
        pass "Redis responds to PING command"
    else
        fail "Redis does not respond to PING"
        if [ -f "$REDIS_CONF" ] && grep -q "^requirepass" "$REDIS_CONF"; then
            REDIS_PASS=$(grep "^requirepass" "$REDIS_CONF" | awk '{print $2}')
            if REDISCLI_AUTH="$REDIS_PASS" redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" ping 2>/dev/null | grep -q "PONG"; then
                pass "Redis responds to PING with password"
            else
                fail "Redis does not respond even with password"
            fi
        fi
    fi
else
    warn "redis-cli not found, cannot test connectivity"
    info "Install with: apk add redis"
fi
echo ""

echo "[5/8] Checking Redis configuration..."
if [ -f "$REDIS_CONF" ]; then
    pass "Redis configuration file exists: $REDIS_CONF"

    if grep -q "^bind $REDIS_HOST" "$REDIS_CONF"; then
        pass "Redis bound to $REDIS_HOST (secure)"
    elif grep -q "^bind 0.0.0.0" "$REDIS_CONF"; then
        warn "Redis bound to 0.0.0.0 (accessible from network)"
    else
        info "Custom bind address configured"
    fi

    if grep -q "^requirepass" "$REDIS_CONF"; then
        pass "Redis password authentication enabled"
    else
        warn "No password authentication (check security)"
    fi
else
    fail "Redis configuration file not found: $REDIS_CONF"
fi
echo ""

echo "[6/8] Checking Redis data directory..."
if [ -d "$REDIS_DATA_DIR" ]; then
    pass "Redis data directory exists: $REDIS_DATA_DIR"

    REDIS_DIR_PERMS=$(stat -c "%a" "$REDIS_DATA_DIR")
    REDIS_DIR_OWNER=$(stat -c "%U:%G" "$REDIS_DATA_DIR")
    info "Permissions: $REDIS_DIR_PERMS, Owner: $REDIS_DIR_OWNER"

    if [ "$REDIS_DIR_OWNER" = "${REDIS_USER}:${REDIS_USER}" ]; then
        pass "Correct ownership (${REDIS_USER}:${REDIS_USER})"
    else
        warn "Unexpected ownership: $REDIS_DIR_OWNER (expected ${REDIS_USER}:${REDIS_USER})"
        info "Fix with: chown -R ${REDIS_USER}:${REDIS_USER} $REDIS_DATA_DIR"
    fi

    DISK_USAGE=$(df -h "$REDIS_DATA_DIR" | tail -1 | awk '{print $5}')
    info "Disk usage: $DISK_USAGE"
    DISK_PERCENT=${DISK_USAGE%\%}
    if [ -n "$DISK_PERCENT" ] && [ "$DISK_PERCENT" -gt 90 ]; then
        fail "Disk usage critical: $DISK_USAGE"
    elif [ -n "$DISK_PERCENT" ] && [ "$DISK_PERCENT" -gt 80 ]; then
        warn "Disk usage high: $DISK_USAGE"
    elif [ -n "$DISK_PERCENT" ]; then
        pass "Sufficient disk space available"
    else
        warn "Could not determine disk usage from df output"
    fi
else
    fail "Redis data directory not found: $REDIS_DATA_DIR"
    info "Create with: mkdir -p $REDIS_DATA_DIR && chown ${REDIS_USER}:${REDIS_USER} $REDIS_DATA_DIR"
fi
echo ""

echo "[7/8] Checking Redis logs..."
if [ -f "$REDIS_LOG_FILE" ]; then
    pass "Redis log file exists: $REDIS_LOG_FILE"

    echo "  Recent log entries (last 10 lines):"
    tail -10 "$REDIS_LOG_FILE" | sed 's/^/    /'

    if tail -50 "$REDIS_LOG_FILE" | grep -qi "error\|fatal\|crash"; then
        warn "Found errors in recent logs"
        echo "  Errors found:"
        tail -50 "$REDIS_LOG_FILE" | grep -i "error\|fatal\|crash" | tail -5 | sed 's/^/    /'
    else
        pass "No critical errors in recent logs"
    fi
else
    warn "Redis log file not found: $REDIS_LOG_FILE"
    info "Check syslog: grep redis /var/log/messages"
fi
echo ""

echo "[8/8] Checking kernel memory overcommit setting..."
OVERCOMMIT=$(cat /proc/sys/vm/overcommit_memory)
if [ "$OVERCOMMIT" = "1" ]; then
    pass "vm.overcommit_memory = 1 (recommended for Redis)"
else
    warn "vm.overcommit_memory = $OVERCOMMIT (not optimal)"
    info "Redis recommends vm.overcommit_memory=1 for background saves"
    info "Fix with: sysctl -w vm.overcommit_memory=1"
    info "Persist: echo 'vm.overcommit_memory=1' >> /etc/sysctl.conf"
fi
echo ""

echo "=========================================="
if [ "$ALL_CHECKS_PASSED" = true ]; then
    echo -e "${GREEN}✅ ALL CHECKS PASSED${NC}"
    echo "Redis is healthy and ready for use"
else
    echo -e "${YELLOW}⚠️ SOME CHECKS FAILED${NC}"
    echo "Review the issues above and apply suggested fixes"
    echo ""
    echo "Common fixes:"
    echo "  1. Start Redis: rc-service redis start"
    echo "  2. Enable on boot: rc-update add redis default"
    echo "  3. Check logs: tail -f /var/log/redis/redis.log"
    echo "  4. Test connection: redis-cli ping"
    echo "  5. Fix permissions: chown -R redis:redis /var/lib/redis"
fi
echo "=========================================="
echo ""

if [ "$ALL_CHECKS_PASSED" = true ]; then
    exit 0
else
    exit 1
fi
