#!/bin/bash

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -f "${SCRIPT_DIR}/../lib/load-system-conf.sh" ]; then
    . "${SCRIPT_DIR}/../lib/load-system-conf.sh"
    load_system_conf || echo "WARNING: Failed to load system.conf - using defaults"
fi

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"
GADNET_ETC_DIR="${GADNET_ETC_DIR:-/etc/gadnet}"
GADNET_LOG_DIR="${GADNET_LOG_DIR:-/var/log/gadnet}"
GADNET_PORT="${GADNET_PORT:-8443}"
REDIS_HOST="${REDIS_HOST:-127.0.0.1}"
REDIS_PORT="${REDIS_PORT:-6379}"

ENV_FILE="${GADNET_ETC_DIR}/config.env"
ENV_EXAMPLE="${GADNET_ETC_DIR}/config.env.example"
APP_DIR="$GADNET_HOME"
LOG_DIR="$GADNET_LOG_DIR"
EMERGENCY_LOG="/tmp/gadnet-startup.log"
API_PORT="$GADNET_PORT"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

ISSUES_FOUND=0
CRITICAL_ISSUES=0

echo "=========================================="
echo "GADNET Startup Troubleshooting Tool"
echo "=========================================="
echo ""

check_status() {
    local description=$1
    local command=$2
    local critical=$3

    echo -n "Checking $description... "

    if bash -c "$command" > /dev/null 2>&1; then
        echo -e "${GREEN}✓ OK${NC}"
        return 0
    else
        if [ "$critical" = "1" ]; then
            echo -e "${RED}✗ FAILED (CRITICAL)${NC}"
            CRITICAL_ISSUES=$((CRITICAL_ISSUES + 1))
        else
            echo -e "${YELLOW}⚠ WARNING${NC}"
        fi
        ISSUES_FOUND=$((ISSUES_FOUND + 1))
        return 1
    fi
}

check_file() {
    local file=$1
    local description=$2
    local critical=${3:-1}

    echo -n "Checking $description... "

    if [ -f "$file" ]; then
        if [ -r "$file" ]; then
            echo -e "${GREEN}✓ Found and readable${NC}"
            return 0
        else
            echo -e "${RED}✗ Found but not readable${NC}"
            echo "  Fix: sudo chmod 644 $file"
            ISSUES_FOUND=$((ISSUES_FOUND + 1))
            [ "$critical" = "1" ] && CRITICAL_ISSUES=$((CRITICAL_ISSUES + 1))
            return 1
        fi
    else
        if [ "$critical" = "1" ]; then
            echo -e "${RED}✗ NOT FOUND (CRITICAL)${NC}"
            CRITICAL_ISSUES=$((CRITICAL_ISSUES + 1))
        else
            echo -e "${YELLOW}⚠ NOT FOUND${NC}"
        fi
        ISSUES_FOUND=$((ISSUES_FOUND + 1))
        return 1
    fi
}

echo "1. CHECKING CONFIGURATION FILES"
echo "================================"

if ! check_file "$ENV_FILE" "config.env file" 1; then
    echo "  Fix: sudo cp $ENV_EXAMPLE $ENV_FILE"
    echo "       python scripts/setup/generate-secure-env.py"
fi

if [ -L "$APP_DIR/.env" ]; then
    echo -n "Checking .env symlink... "
    target=$(readlink -f "$APP_DIR/.env")
    if [ -f "$target" ]; then
        echo -e "${GREEN}✓ Valid symlink to $target${NC}"
    else
        echo -e "${RED}✗ Broken symlink${NC}"
        echo "  Target: $target"
        echo "  Fix: sudo ln -sf $ENV_FILE $APP_DIR/.env"
        ISSUES_FOUND=$((ISSUES_FOUND + 1))
        CRITICAL_ISSUES=$((CRITICAL_ISSUES + 1))
    fi
fi

if [ -f "$ENV_FILE" ] && [ -r "$ENV_FILE" ]; then
    echo -n "Checking critical secrets... "
    missing_secrets=""
    for secret in JWT_SECRET_KEY ENCRYPTION_KEY ZT_FILE_ENCRYPTION_KEY; do
        if ! grep -q "^$secret=" "$ENV_FILE"; then
            missing_secrets="$missing_secrets $secret"
        fi
    done

    if [ -z "$missing_secrets" ]; then
        echo -e "${GREEN}✓ All critical secrets present${NC}"
    else
        echo -e "${RED}✗ Missing secrets:$missing_secrets${NC}"
        echo "  Fix: python scripts/setup/generate-secure-env.py"
        ISSUES_FOUND=$((ISSUES_FOUND + 1))
        CRITICAL_ISSUES=$((CRITICAL_ISSUES + 1))
    fi
fi

echo ""
echo "2. CHECKING SERVICES"
echo "===================="

echo -n "Checking Redis installation... "
if command -v redis-cli > /dev/null 2>&1; then
    echo -e "${GREEN}✓ Installed${NC}"

    if ! check_status "Redis service" "redis-cli -p $REDIS_PORT ping" 1; then
        echo "  Fix: sudo rc-service redis start"
        echo "       Or: sudo systemctl start redis"
    fi

    echo -n "Checking Redis memory config... "
    overcommit=$(cat /proc/sys/vm/overcommit_memory 2>/dev/null)
    if [ "$overcommit" = "1" ]; then
        echo -e "${GREEN}✓ Configured correctly${NC}"
    else
        echo -e "${YELLOW}⚠ Not optimal (overcommit_memory=$overcommit)${NC}"
        echo "  Fix: sudo sysctl vm.overcommit_memory=1"
        echo "       echo 'vm.overcommit_memory=1' | sudo tee -a /etc/sysctl.conf"
        ISSUES_FOUND=$((ISSUES_FOUND + 1))
    fi
else
    echo -e "${RED}✗ NOT INSTALLED${NC}"
    echo "  Fix: sudo apk add redis  # For Alpine Linux"
    echo "       sudo apt install redis-server  # For Debian/Ubuntu"
    ISSUES_FOUND=$((ISSUES_FOUND + 1))
    CRITICAL_ISSUES=$((CRITICAL_ISSUES + 1))
fi

echo -n "Checking API port $API_PORT... "
if ! netstat -tuln 2>/dev/null | grep -q ":$API_PORT "; then
    echo -e "${GREEN}✓ Available${NC}"
else
    echo -e "${RED}✗ Already in use${NC}"
    echo "  Fix: Stop the service using port $API_PORT"
    echo "       netstat -tulnp | grep :$API_PORT"
    ISSUES_FOUND=$((ISSUES_FOUND + 1))
    CRITICAL_ISSUES=$((CRITICAL_ISSUES + 1))
fi

echo ""
echo "3. CHECKING PERMISSIONS"
echo "======================="

echo -n "Checking gadnet user... "
if id gadnet > /dev/null 2>&1; then
    echo -e "${GREEN}✓ Exists${NC}"

    echo -n "Checking gadnet group membership... "
    if id -nG gadnet | grep -qw gadnet; then
        echo -e "${GREEN}✓ OK${NC}"
    else
        echo -e "${YELLOW}⚠ User not in gadnet group${NC}"
        echo "  Fix: sudo usermod -a -G gadnet gadnet"
        ISSUES_FOUND=$((ISSUES_FOUND + 1))
    fi
else
    echo -e "${RED}✗ User doesn't exist${NC}"
    echo "  Fix: sudo adduser -D -s /bin/sh gadnet"
    echo "       sudo addgroup gadnet"
    echo "       sudo usermod -a -G gadnet gadnet"
    ISSUES_FOUND=$((ISSUES_FOUND + 1))
    CRITICAL_ISSUES=$((CRITICAL_ISSUES + 1))
fi

for dir in "/etc/gadnet" "/var/lib/gadnet" "/var/log/gadnet"; do
    if [ -d "$dir" ]; then
        echo -n "Checking $dir permissions... "
        owner=$(stat -c '%U:%G' "$dir" 2>/dev/null || stat -f '%Su:%Sg' "$dir" 2>/dev/null)
        if [[ "$owner" == *"gadnet"* ]]; then
            echo -e "${GREEN}✓ Owned by gadnet${NC}"
        else
            echo -e "${YELLOW}⚠ Wrong owner ($owner)${NC}"
            echo "  Fix: sudo chown -R gadnet:gadnet $dir"
            ISSUES_FOUND=$((ISSUES_FOUND + 1))
        fi
    fi
done

echo ""
echo "4. CHECKING PYTHON ENVIRONMENT"
echo "=============================="

echo -n "Checking Python version... "
if command -v python3 > /dev/null 2>&1; then
    python_version=$(python3 --version 2>&1 | awk '{print $2}')
    major=$(echo $python_version | cut -d. -f1)
    minor=$(echo $python_version | cut -d. -f2)

    if [ "$major" -eq 3 ] && [ "$minor" -ge 11 ]; then
        echo -e "${GREEN}✓ Python $python_version${NC}"
    else
        echo -e "${YELLOW}⚠ Python $python_version (3.11+ recommended)${NC}"
        ISSUES_FOUND=$((ISSUES_FOUND + 1))
    fi
else
    echo -e "${RED}✗ Python3 not found${NC}"
    echo "  Fix: sudo apk add python3  # For Alpine"
    ISSUES_FOUND=$((ISSUES_FOUND + 1))
    CRITICAL_ISSUES=$((CRITICAL_ISSUES + 1))
fi

venv_path="$APP_DIR/venv"
if [ -d "$venv_path" ]; then
    echo -n "Checking virtual environment... "
    if [ -f "$venv_path/bin/python" ]; then
        echo -e "${GREEN}✓ Found${NC}"
    else
        echo -e "${YELLOW}⚠ Invalid venv${NC}"
        echo "  Fix: python3 -m venv $venv_path"
        ISSUES_FOUND=$((ISSUES_FOUND + 1))
    fi
fi

echo -n "Checking Python packages... "
if [ -f "$venv_path/bin/pip" ]; then
    missing_packages=""
    for package in fastapi redis cryptography; do
        if ! $venv_path/bin/pip show $package > /dev/null 2>&1; then
            missing_packages="$missing_packages $package"
        fi
    done

    if [ -z "$missing_packages" ]; then
        echo -e "${GREEN}✓ Critical packages installed${NC}"
    else
        echo -e "${YELLOW}⚠ Missing:$missing_packages${NC}"
        echo "  Fix: source $venv_path/bin/activate && pip install -r requirements.txt"
        ISSUES_FOUND=$((ISSUES_FOUND + 1))
    fi
else
    echo -e "${YELLOW}⚠ Can't check (pip not found)${NC}"
fi

echo ""
echo "5. CHECKING LOGS"
echo "================"

if [ -f "$EMERGENCY_LOG" ]; then
    echo -n "Checking emergency log... "
    echo -e "${GREEN}✓ Found${NC}"
    echo ""
    echo "Last 10 lines of emergency log:"
    echo "--------------------------------"
    tail -10 "$EMERGENCY_LOG" | sed 's/^/  /'
    echo ""

    echo "Checking for error patterns:"
    if grep -q "Failed to initialize secure environment" "$EMERGENCY_LOG"; then
        echo -e "  ${RED}✗ Environment initialization failed${NC}"
        echo "    → Check .env file and secrets"
    fi
    if grep -q "Redis.*not responding" "$EMERGENCY_LOG"; then
        echo -e "  ${RED}✗ Redis connection failed${NC}"
        echo "    → Start Redis service"
    fi
    if grep -q "Permission denied" "$EMERGENCY_LOG"; then
        echo -e "  ${RED}✗ Permission errors found${NC}"
        echo "    → Fix file/directory permissions"
    fi
else
    echo "Emergency log not found (application may not have started yet)"
fi

echo ""
echo "=========================================="
echo "SUMMARY"
echo "=========================================="

if [ $CRITICAL_ISSUES -gt 0 ]; then
    echo -e "${RED}Found $CRITICAL_ISSUES CRITICAL issues that will prevent startup${NC}"
elif [ $ISSUES_FOUND -gt 0 ]; then
    echo -e "${YELLOW}Found $ISSUES_FOUND issues that may cause problems${NC}"
else
    echo -e "${GREEN}✓ No issues found - system appears ready${NC}"
fi

echo ""
echo "Quick fix commands:"
echo "-------------------"

if [ ! -f "$ENV_FILE" ]; then
    echo "1. Create config file:"
    echo "   sudo cp $ENV_EXAMPLE $ENV_FILE"
    echo "   python scripts/setup/generate-secure-env.py"
    echo ""
fi

if ! redis-cli -p $REDIS_PORT ping > /dev/null 2>&1; then
    echo "2. Start Redis:"
    echo "   sudo rc-service redis start"
    echo ""
fi

if [ $ISSUES_FOUND -gt 0 ]; then
    echo "3. Fix all permissions:"
    echo "   sudo chown -R gadnet:gadnet /etc/gadnet /var/lib/gadnet /var/log/gadnet"
    echo "   sudo chmod 644 /etc/gadnet/config.env"
    echo ""
fi

echo "4. Test startup:"
echo "   cd $APP_DIR"
echo "   source venv/bin/activate"
echo "   python -m api"
echo ""

exit $CRITICAL_ISSUES