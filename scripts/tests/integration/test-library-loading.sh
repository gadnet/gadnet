#!/bin/bash

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

PASS=0
FAIL=0

pass() {
    echo -e "${GREEN}✅ PASS:${NC} $1"
    PASS=$((PASS + 1))
}

fail() {
    echo -e "${RED}❌ FAIL:${NC} $1"
    FAIL=$((FAIL + 1))
}

info() {
    echo "ℹ️  $1"
}

echo "=========================================="
echo "Library Loading Test"
echo "Testing: Library loading and dependencies"
echo "=========================================="
echo

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIB_DIR="$SCRIPT_DIR/lib"

info "Testing common.sh loading..."

if [ -f "$LIB_DIR/common.sh" ]; then
    pass "common.sh exists at $LIB_DIR/common.sh"
else
    fail "common.sh NOT FOUND at $LIB_DIR/common.sh"
fi

if source "$LIB_DIR/common.sh" 2>/dev/null; then
    pass "common.sh loads without errors"
else
    fail "common.sh failed to load"
fi

for func in log error warn info debug check_root command_exists; do
    if declare -f "$func" >/dev/null 2>&1; then
        pass "Function $func() available from common.sh"
    else
        fail "Function $func() NOT available from common.sh"
    fi
done

for var in GADNET_HOME GADNET_CONF GADNET_LOG DEFAULT_HOSTNAME; do
    if [ -n "${!var:-}" ]; then
        pass "Variable $var set by common.sh"
    else
        fail "Variable $var NOT set by common.sh"
    fi
done

echo

info "Testing network-functions.sh loading..."

if [ -f "$LIB_DIR/network-functions.sh" ]; then
    pass "network-functions.sh exists"
else
    fail "network-functions.sh NOT FOUND"
fi

if source "$LIB_DIR/network-functions.sh" 2>/dev/null; then
    pass "network-functions.sh loads without errors"
else
    fail "network-functions.sh failed to load"
fi

for func in detect_interfaces separate_wired_wireless validate_wired_requirement \
            is_wired_interface assign_wan_lan configure_network_interfaces \
            configure_ip_forwarding; do
    if declare -f "$func" >/dev/null 2>&1; then
        pass "Function $func() available"
    else
        fail "Function $func() NOT available"
    fi
done

echo

info "Testing dependency order..."

unset -f log error warn info 2>/dev/null || true
unset GADNET_HOME GADNET_CONF GADNET_LOG 2>/dev/null || true

if source "$LIB_DIR/network-functions.sh" 2>/dev/null; then
    fail "network-functions.sh should check for common.sh dependency"
else
    pass "network-functions.sh correctly checks for common.sh"
fi

source "$LIB_DIR/common.sh" 2>/dev/null
source "$LIB_DIR/network-functions.sh" 2>/dev/null

echo

echo "=========================================="
echo "Library Loading Summary"
echo "=========================================="
echo -e "${GREEN}✅ Passed: $PASS${NC}"
echo -e "${RED}❌ Failed: $FAIL${NC}"
echo "=========================================="

if [ $FAIL -eq 0 ]; then
    echo -e "${GREEN}🎉 ALL LIBRARIES LOAD CORRECTLY!${NC}"
    echo
    echo "  ✅ common.sh loads successfully"
    echo "  ✅ network-functions.sh loads successfully"
    echo "  ✅ All required functions available"
    echo "  ✅ Dependency order enforced"
    echo
    exit 0
else
    echo -e "${RED}❌ LIBRARY LOADING FAILED${NC}"
    echo "Some libraries failed to load or dependencies missing."
    echo
    exit 1
fi
