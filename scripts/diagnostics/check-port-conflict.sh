#!/bin/bash

set -euo pipefail

PORT=${1:-6379}

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}  GADNET Port Conflict Diagnostic Tool  ${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""
echo -e "${YELLOW}Checking port: ${PORT}${NC}"
echo ""

check_command() {
    if command -v "$1" >/dev/null 2>&1; then
        return 0
    else
        return 1
    fi
}

get_process_info() {
    local pid=$1
    if [ -d "/proc/$pid" ]; then
        echo "  Process Info:"
        echo "    Command: $(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || echo 'Unknown')"
        echo "    User: $(stat -c %U "/proc/$pid" 2>/dev/null || echo 'Unknown')"
        echo "    Started: $(stat -c %y "/proc/$pid" 2>/dev/null | cut -d' ' -f1,2 || echo 'Unknown')"
    fi
}

echo -e "${BLUE}1. Port Status Check${NC}"
echo "-------------------"

PORT_IN_USE=false

if check_command lsof; then
    echo -e "${GREEN}Using lsof:${NC}"
    LSOF_OUTPUT=$(lsof -i ":$PORT" 2>/dev/null || true)
    if [ -n "$LSOF_OUTPUT" ]; then
        PORT_IN_USE=true
        echo -e "${RED}⚠ Port $PORT is IN USE${NC}"
        echo "$LSOF_OUTPUT"

        PIDS=$(echo "$LSOF_OUTPUT" | awk 'NR>1 {print $2}' | sort -u)
        for PID in $PIDS; do
            echo ""
            echo "PID $PID Details:"
            get_process_info "$PID"
        done
    else
        echo -e "${GREEN}✓ Port $PORT is FREE (lsof)${NC}"
    fi
else
    echo "lsof not available"
fi

echo ""

if check_command netstat; then
    echo -e "${GREEN}Using netstat:${NC}"
    NETSTAT_OUTPUT=$(netstat -tulpn 2>/dev/null | grep ":$PORT " || true)
    if [ -n "$NETSTAT_OUTPUT" ]; then
        PORT_IN_USE=true
        echo -e "${RED}⚠ Port $PORT is IN USE${NC}"
        echo "$NETSTAT_OUTPUT"
    else
        echo -e "${GREEN}✓ Port $PORT is FREE (netstat)${NC}"
    fi
else
    echo "netstat not available"
fi

echo ""

if check_command ss; then
    echo -e "${GREEN}Using ss:${NC}"
    SS_OUTPUT=$(ss -tulpn 2>/dev/null | grep ":$PORT " || true)
    if [ -n "$SS_OUTPUT" ]; then
        PORT_IN_USE=true
        echo -e "${RED}⚠ Port $PORT is IN USE${NC}"
        echo "$SS_OUTPUT"
    else
        echo -e "${GREEN}✓ Port $PORT is FREE (ss)${NC}"
    fi
else
    echo "ss not available"
fi

echo ""

if [ "$PORT" = "6379" ]; then
    echo -e "${BLUE}2. Redis-Specific Checks${NC}"
    echo "----------------------"

    if check_command redis-server; then
        echo -e "${GREEN}Redis is installed${NC}"
        redis-server --version 2>/dev/null || echo "Version check failed"
    else
        echo -e "${YELLOW}Redis server not found in PATH${NC}"
    fi

    echo ""

    if check_command rc-service; then
        echo "OpenRC Redis service status:"
        rc-service redis status 2>&1 || echo "  Redis service not found or not running"
    fi

    echo ""
    echo "Redis processes:"
    REDIS_PROCS=$(pgrep -a redis 2>/dev/null || true)
    if [ -n "$REDIS_PROCS" ]; then
        echo -e "${YELLOW}Found Redis processes:${NC}"
        echo "$REDIS_PROCS"

        for PID in $(pgrep redis); do
            echo ""
            echo "Redis PID $PID:"
            get_process_info "$PID"
        done
    else
        echo "  No Redis processes found"
    fi

    echo ""
    echo "Redis configuration files:"
    for conf in /etc/redis.conf /etc/redis/redis.conf /usr/local/etc/redis.conf; do
        if [ -f "$conf" ]; then
            echo "  Found: $conf"
            echo "    Port setting: $(grep "^port " "$conf" 2>/dev/null || echo 'Not specified')"
            echo "    Bind setting: $(grep "^bind " "$conf" 2>/dev/null || echo 'Not specified')"
        fi
    done

    echo ""
    echo "Checking for stale PID files:"
    for pidfile in /var/run/redis.pid /var/run/redis/redis.pid /run/redis.pid /run/redis/redis.pid; do
        if [ -f "$pidfile" ]; then
            echo -e "${YELLOW}  Found PID file: $pidfile${NC}"
            PID_CONTENT=$(cat "$pidfile" 2>/dev/null)
            echo "    Contains PID: $PID_CONTENT"
            if [ -n "$PID_CONTENT" ] && [ -d "/proc/$PID_CONTENT" ]; then
                echo -e "${RED}    Process is RUNNING${NC}"
            else
                echo -e "${YELLOW}    Process is NOT running (stale PID file)${NC}"
            fi
        fi
    done
fi

echo ""
echo -e "${BLUE}3. System Resource Check${NC}"
echo "----------------------"

echo "File descriptor limits:"
ulimit -n

echo ""
echo "Memory available:"
free -h | grep -E "^Mem:" || echo "Unable to check memory"

echo ""

echo -e "${BLUE}4. Recommendations${NC}"
echo "----------------"

if $PORT_IN_USE; then
    echo -e "${RED}⚠ Port $PORT is currently in use!${NC}"
    echo ""
    echo "To free the port, try these commands:"
    echo ""
    echo "1. Stop Redis service (if running):"
    echo "   ${GREEN}rc-service redis stop${NC}"
    echo ""
    echo "2. Kill processes using the port:"
    echo "   ${GREEN}fuser -k $PORT/tcp${NC}"
    echo ""
    echo "3. Force kill Redis processes:"
    echo "   ${GREEN}pkill -9 redis-server${NC}"
    echo ""
    echo "4. Remove stale PID files:"
    echo "   ${GREEN}rm -f /var/run/redis*.pid /run/redis*.pid${NC}"
    echo ""
    echo "5. If the issue persists, check for:"
    echo "   - Multiple Redis installations"
    echo "   - Redis configured to auto-start at boot"
    echo "   - Other services using port $PORT"
else
    echo -e "${GREEN}✓ Port $PORT is free and available for use${NC}"
    echo ""
    echo "Redis should be able to start successfully on this port."
fi

echo ""
echo -e "${BLUE}========================================${NC}"
echo "Diagnostic complete"