#!/bin/bash

set -e

VALIDATION_LEVEL="${1:-standard}"
SKIP_OPTIONAL="${SKIP_OPTIONAL:-false}"

_PREFLIGHT_SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
_VALIDATION_LIB_DIR="${_PREFLIGHT_SCRIPT_DIR}/../../lib"
case "${_PREFLIGHT_SCRIPT_DIR}" in
    */router/scripts/validation) _VALIDATION_LIB_DIR="${_PREFLIGHT_SCRIPT_DIR}/../../../scripts/lib" ;;
esac
if [ -f "${_VALIDATION_LIB_DIR}/common.sh" ]; then
    # shellcheck source=../../../scripts/lib/common.sh
    . "${_VALIDATION_LIB_DIR}/common.sh"
elif [ -f "/opt/gadnet/scripts/lib/common.sh" ]; then
    # shellcheck source=/dev/null
    . "/opt/gadnet/scripts/lib/common.sh"
fi
unset _PREFLIGHT_SCRIPT_DIR _VALIDATION_LIB_DIR

MODULES_DIR="/opt/gadnet/scripts/lib"

echo "=========================================="
echo "GADNET Preflight Check"
echo "Level: $VALIDATION_LEVEL"
echo "=========================================="

echo ""
echo "Loading validation modules..."

for module in redis-validation.sh network-validation.sh package-validation.sh security-validation.sh; do
    if [ -f "$MODULES_DIR/$module" ]; then
        . "$MODULES_DIR/$module" || {
            echo -e "${RED}ERROR: Failed to load $module${NC}"
            exit 1
        }
        echo -e "${GREEN}✓${NC} Loaded $module"
    else
        echo -e "${RED}✗${NC} Module not found: $module"
        exit 1
    fi
done

TOTAL_ERRORS=0
TOTAL_WARNINGS=0

echo ""
echo "────────────────────────────────────"
if validate_redis "$VALIDATION_LEVEL"; then
    echo -e "${GREEN}✓${NC} Redis validation passed"
else
    echo -e "${RED}✗${NC} Redis validation failed"
    TOTAL_ERRORS=$((TOTAL_ERRORS + REDIS_VALIDATION_ERRORS))
fi
TOTAL_WARNINGS=$((TOTAL_WARNINGS + REDIS_VALIDATION_WARNINGS))

echo ""
echo "────────────────────────────────────"
if validate_network "$VALIDATION_LEVEL"; then
    echo -e "${GREEN}✓${NC} Network validation passed"
else
    echo -e "${RED}✗${NC} Network validation failed"
    TOTAL_ERRORS=$((TOTAL_ERRORS + NETWORK_VALIDATION_ERRORS))
fi
TOTAL_WARNINGS=$((TOTAL_WARNINGS + NETWORK_VALIDATION_WARNINGS))

echo ""
echo "────────────────────────────────────"
if validate_packages "$VALIDATION_LEVEL"; then
    echo -e "${GREEN}✓${NC} Package validation passed"
else
    echo -e "${RED}✗${NC} Package validation failed"
    TOTAL_ERRORS=$((TOTAL_ERRORS + PACKAGE_VALIDATION_ERRORS))
fi
TOTAL_WARNINGS=$((TOTAL_WARNINGS + PACKAGE_VALIDATION_WARNINGS))

echo ""
echo "────────────────────────────────────"
if validate_security "$VALIDATION_LEVEL"; then
    echo -e "${GREEN}✓${NC} Security validation passed"
else
    echo -e "${RED}✗${NC} Security validation failed"
    TOTAL_ERRORS=$((TOTAL_ERRORS + SECURITY_VALIDATION_ERRORS))
fi
TOTAL_WARNINGS=$((TOTAL_WARNINGS + SECURITY_VALIDATION_WARNINGS))

echo ""
echo "────────────────────────────────────"
echo "Additional Preflight Checks"
echo "────────────────────────────────────"

check_existing_instance() {
    local port="${GADNET_PORT:-8443}"
    if netstat -tln 2>/dev/null | grep -q ":$port "; then
        log_warning "Port $port is already in use"
        log_info "  Another instance may be running or port conflict exists"
        return 1
    else
        log_ok "Port $port is available"
        return 0
    fi
}

check_disk_space() {
    local min_space_mb=100
    local available=$(df /opt/gadnet 2>/dev/null | tail -1 | awk '{print $4}')

    if [ -n "$available" ]; then
        available_mb=$((available / 1024))
        if [ "$available_mb" -lt "$min_space_mb" ]; then
            log_warning "Low disk space: ${available_mb}MB (minimum: ${min_space_mb}MB)"
            return 1
        else
            log_ok "Disk space adequate: ${available_mb}MB available"
            return 0
        fi
    else
        log_info "Could not check disk space"
        return 0
    fi
}

check_existing_instance || TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1))
check_disk_space || TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1))

echo ""
echo "=========================================="
echo "Preflight Check Summary"
echo "=========================================="
echo -e "Errors:   ${TOTAL_ERRORS}"
echo -e "Warnings: ${TOTAL_WARNINGS}"
echo ""

if [ $TOTAL_ERRORS -eq 0 ]; then
    if [ $TOTAL_WARNINGS -eq 0 ]; then
        echo -e "${GREEN}All preflight checks passed!${NC}"
        echo "System is ready to start gadnet service."
    else
        echo -e "${YELLOW}Preflight completed with $TOTAL_WARNINGS warnings${NC}"
        echo "Service can start but some features may be limited."
    fi

    echo ""
    echo "To start the service:"
    echo "  rc-service gadnet start"
    echo ""
    echo "Or skip validation:"
    echo "  rc-service gadnet start --skip-validation"

    exit 0
else
    echo -e "${RED}Preflight failed with $TOTAL_ERRORS errors${NC}"
    echo "Please fix the errors before starting the service."
    echo ""
    echo "Common fixes:"
    echo "  1. Start Redis: rc-service redis start"
    echo "  2. Install packages: apk add redis python3 iptables"
    echo "  3. Create user: adduser -S -D -H gadnet"
    echo "  4. Fix permissions: chown -R gadnet:gadnet /var/log/gadnet"
    echo "  5. Configure doas: cp /opt/gadnet/scripts/deployment/doas.conf /etc/"

    exit 1
fi