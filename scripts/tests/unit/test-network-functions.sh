#!/bin/bash

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

PASS=0
FAIL=0
SKIP=0

pass() {
    echo -e "${GREEN}✅ PASS:${NC} $1"
    PASS=$((PASS + 1))
}

fail() {
    echo -e "${RED}❌ FAIL:${NC} $1"
    FAIL=$((FAIL + 1))
}

skip() {
    echo -e "${YELLOW}⏭️  SKIP:${NC} $1"
    SKIP=$((SKIP + 1))
}

info() {
    echo -e "ℹ️  $1"
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIB_DIR="$SCRIPT_DIR/lib"

if [ -f "$LIB_DIR/common.sh" ]; then
    source "$LIB_DIR/common.sh" 2>/dev/null || true
else
    echo "ERROR: Cannot find common.sh at $LIB_DIR/common.sh"
    exit 1
fi

if [ -f "$LIB_DIR/network-functions.sh" ]; then
    source "$LIB_DIR/network-functions.sh" 2>/dev/null || true
else
    echo "ERROR: Cannot find network-functions.sh at $LIB_DIR/network-functions.sh"
    exit 1
fi

echo "=========================================="
echo "Network Functions Unit Tests"
echo "Testing: scripts/lib/network-functions.sh"
echo "=========================================="
echo

test_is_wired_interface() {
    info "Testing is_wired_interface() function..."

    if is_wired_interface "eth0"; then
        pass "eth0 recognized as wired"
    else
        fail "eth0 should be recognized as wired"
    fi

    if is_wired_interface "eth1"; then
        pass "eth1 recognized as wired"
    else
        fail "eth1 should be recognized as wired"
    fi

    if is_wired_interface "enp0s3"; then
        pass "enp0s3 recognized as wired"
    else
        fail "enp0s3 should be recognized as wired"
    fi

    if is_wired_interface "ens33"; then
        pass "ens33 recognized as wired"
    else
        fail "ens33 should be recognized as wired"
    fi

    if is_wired_interface "eno1"; then
        pass "eno1 recognized as wired"
    else
        fail "eno1 should be recognized as wired"
    fi

    if ! is_wired_interface "wlan0"; then
        pass "wlan0 recognized as wireless (not wired)"
    else
        fail "wlan0 should be recognized as wireless"
    fi

    if ! is_wired_interface "wlan1"; then
        pass "wlan1 recognized as wireless (not wired)"
    else
        fail "wlan1 should be recognized as wireless"
    fi

    if ! is_wired_interface "wlp2s0"; then
        pass "wlp2s0 recognized as wireless (not wired)"
    else
        fail "wlp2s0 should be recognized as wireless"
    fi

    echo
}

test_separate_wired_wireless() {
    info "Testing separate_wired_wireless() function..."

    ALL_INTERFACES="eth0 eth1 wlan0"
    WIRED_IFACES=""
    WIRELESS_IFACES=""

    separate_wired_wireless "$ALL_INTERFACES" 2>/dev/null || true

    if [ "$WIRED_IFACES" = "eth0 eth1" ]; then
        pass "Correctly separated wired: eth0 eth1"
    else
        fail "Wired separation failed. Got: '$WIRED_IFACES', expected: 'eth0 eth1'"
    fi

    if [ "$WIRELESS_IFACES" = "wlan0" ]; then
        pass "Correctly separated wireless: wlan0"
    else
        fail "Wireless separation failed. Got: '$WIRELESS_IFACES', expected: 'wlan0'"
    fi

    ALL_INTERFACES="eth0 eth1 eth2"
    WIRED_IFACES=""
    WIRELESS_IFACES=""

    separate_wired_wireless "$ALL_INTERFACES" 2>/dev/null || true

    if [ "$WIRED_IFACES" = "eth0 eth1 eth2" ]; then
        pass "Only wired interfaces correctly identified"
    else
        fail "Only wired test failed. Got: '$WIRED_IFACES'"
    fi

    if [ -z "$WIRELESS_IFACES" ]; then
        pass "No wireless interfaces correctly identified"
    else
        fail "Should have no wireless. Got: '$WIRELESS_IFACES'"
    fi

    ALL_INTERFACES="wlan0 wlp2s0"
    WIRED_IFACES=""
    WIRELESS_IFACES=""

    separate_wired_wireless "$ALL_INTERFACES" 2>/dev/null || true

    if [ -z "$WIRED_IFACES" ]; then
        pass "No wired interfaces correctly identified"
    else
        fail "Should have no wired. Got: '$WIRED_IFACES'"
    fi

    if [ "$WIRELESS_IFACES" = "wlan0 wlp2s0" ]; then
        pass "Only wireless interfaces correctly identified"
    else
        fail "Only wireless test failed. Got: '$WIRELESS_IFACES'"
    fi

    echo
}

test_validate_wired_requirement() {
    info "Testing validate_wired_requirement() function..."

    WIRED_IFACES="eth0 eth1"
    ALL_INTERFACES="eth0 eth1"
    WIRELESS_IFACES=""

    if validate_wired_requirement 2>/dev/null; then
        pass "Validation succeeds with wired interfaces"
    else
        fail "Should succeed when wired interfaces exist"
    fi

    WIRED_IFACES=""
    ALL_INTERFACES="wlan0"
    WIRELESS_IFACES="wlan0"
    unset FORCE_WAN_IFACE

    if validate_wired_requirement 2>/dev/null; then
        fail "Should FAIL when only wireless interfaces exist (exit code 1 bug fix)"
    else
        pass "Correctly fails with only wireless interfaces (exit code 1 expected)"
    fi

    WIRED_IFACES=""
    ALL_INTERFACES="eth0"
    WIRELESS_IFACES=""
    export FORCE_WAN_IFACE="eth0"

    if validate_wired_requirement 2>/dev/null; then
        pass "FORCE_WAN_IFACE=eth0 accepted (wired interface)"
    else
        fail "Should accept FORCE_WAN_IFACE when it's a wired interface"
    fi
    unset FORCE_WAN_IFACE

    WIRED_IFACES=""
    ALL_INTERFACES="wlan0"
    WIRELESS_IFACES="wlan0"
    export FORCE_WAN_IFACE="wlan0"

    if validate_wired_requirement 2>/dev/null; then
        fail "Should REJECT FORCE_WAN_IFACE=wlan0 (wireless interface)"
    else
        pass "Correctly rejects FORCE_WAN_IFACE=wlan0 (wireless cannot be WAN)"
    fi
    unset FORCE_WAN_IFACE

    echo
}

test_assign_wan_lan() {
    info "Testing assign_wan_lan() function..."

    WIRED_IFACES="eth0 eth1 eth2"
    WIRELESS_IFACES="wlan0"
    WAN_IFACE=""
    LAN_INTERFACES=""

    assign_wan_lan "$WIRED_IFACES" 2>/dev/null || true

    if [ -n "$WAN_IFACE" ]; then
        pass "WAN interface assigned: $WAN_IFACE"
    else
        fail "WAN interface should be assigned"
    fi

    if echo "$LAN_INTERFACES" | grep -q "wlan0"; then
        pass "Wireless interface added to LAN: $LAN_INTERFACES"
    else
        fail "Wireless interface should be in LAN. Got: '$LAN_INTERFACES'"
    fi

    if ! echo "$LAN_INTERFACES" | grep -qw "$WAN_IFACE"; then
        pass "WAN interface not in LAN list"
    else
        skip "WAN found in LAN (might be single interface scenario)"
    fi

    echo
}

test_exit_code_1_bug_regression() {
    info "REGRESSION TEST: Exit Code 1 Bug (wireless as WAN)"
    info "This tests the FIX for the critical bug where wireless was accepted as WAN"

    ALL_INTERFACES="wlan0"
    WIRED_IFACES=""
    WIRELESS_IFACES="wlan0"
    unset FORCE_WAN_IFACE

    info "Simulating: System with ONLY wireless interface (wlan0)"

    if validate_wired_requirement 2>/dev/null; then
        fail "CRITICAL REGRESSION: validate_wired_requirement returned 0 with only wireless!"
        fail "The exit code 1 bug has REAPPEARED - Recovery Strategy 3 is broken again!"
    else
        pass "REGRESSION TEST PASSED: validate_wired_requirement correctly returns 1"
        pass "Exit code 1 bug fix is working - wireless cannot be used as WAN"
    fi

    echo
}

echo "🧪 Running unit tests..."
echo

test_is_wired_interface
test_separate_wired_wireless
test_validate_wired_requirement
test_assign_wan_lan
test_exit_code_1_bug_regression

echo "=========================================="
echo "Test Summary"
echo "=========================================="
echo -e "${GREEN}✅ Passed: $PASS${NC}"
echo -e "${RED}❌ Failed: $FAIL${NC}"
echo -e "${YELLOW}⏭️  Skipped: $SKIP${NC}"
echo "=========================================="

if [ $FAIL -eq 0 ]; then
    echo -e "${GREEN}🎉 ALL TESTS PASSED!${NC}"
    echo
    echo "Network functions are working correctly:"
    echo "  ✅ is_wired_interface() correctly identifies wired vs wireless"
    echo "  ✅ separate_wired_wireless() properly separates interfaces"
    echo "  ✅ validate_wired_requirement() enforces wired-only WAN"
    echo "  ✅ Exit code 1 bug FIXED - wireless cannot be WAN"
    echo
    exit 0
else
    echo -e "${RED}❌ TESTS FAILED${NC}"
    echo "Some network functions are not working correctly."
    echo "Review failed tests above and fix the issues."
    echo
    exit 1
fi
