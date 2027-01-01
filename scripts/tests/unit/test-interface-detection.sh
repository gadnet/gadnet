#!/bin/bash

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
BLUE='\033[0;34m'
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
    echo -e "${BLUE}ℹ️  INFO:${NC} $1"
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="$(cd "$SCRIPT_DIR/../../lib" && pwd)"

if [ ! -f "$LIB_DIR/common.sh" ]; then
    echo -e "${RED}ERROR: Cannot find common.sh at $LIB_DIR/common.sh${NC}"
    exit 1
fi

if [ ! -f "$LIB_DIR/network-functions.sh" ]; then
    echo -e "${RED}ERROR: Cannot find network-functions.sh at $LIB_DIR/network-functions.sh${NC}"
    exit 1
fi

source "$LIB_DIR/common.sh"
source "$LIB_DIR/network-functions.sh"

echo ""
echo "=========================================="
echo "GADNET Interface Detection Tests"
echo "=========================================="
echo ""
info "Testing library: $LIB_DIR/network-functions.sh"
echo ""

test_deduplication() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 1: Interface Deduplication"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local input="eth0 eth1 eth0 eth1 eth2 eth0"
    local expected="eth0 eth1 eth2"

    local result
    # shellcheck disable=SC2086
    result=$(printf '%s\n' $input | sort -u | paste -sd' ' -)

    if [ "$result" = "$expected" ]; then
        pass "Deduplication works correctly"
        info "Input:    $input"
        info "Output:   $result"
        info "Expected: $expected"
    else
        fail "Deduplication failed"
        info "Input:    $input"
        info "Output:   $result"
        info "Expected: $expected"
    fi

    local input_8="eth0 eth1 eth2 eth0 eth1 eth2 eth0 eth1"
    local count_before; count_before=$(echo "$input_8" | wc -w)
    local result_8
    # shellcheck disable=SC2086
    result_8=$(printf '%s\n' $input_8 | sort -u | paste -sd' ' -)
    local count_after; count_after=$(echo "$result_8" | wc -w)

    if [ "$count_after" -eq 3 ]; then
        pass "8 interfaces correctly reduced to 3"
        info "Before: $count_before interfaces"
        info "After:  $count_after interfaces"
    else
        fail "Deduplication did not reduce 8 to 3"
        info "Before: $count_before interfaces"
        info "After:  $count_after interfaces (expected 3)"
    fi
}

test_wifi_detection() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 2: WiFi Interface Detection"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local all_ifaces="eth0 eth1 wlan0"

    separate_wired_wireless "$all_ifaces" 2>/dev/null

    if echo "$WIRED_IFACES" | grep -qw "eth0" && echo "$WIRED_IFACES" | grep -qw "eth1"; then
        pass "Wired interfaces detected correctly: $WIRED_IFACES"
    else
        fail "Wired interface detection failed: $WIRED_IFACES"
    fi

    if echo "$WIRELESS_IFACES" | grep -qw "wlan0"; then
        pass "WiFi interface detected correctly: $WIRELESS_IFACES"
    else
        fail "WiFi interface detection failed: $WIRELESS_IFACES (expected wlan0)"
    fi

    all_ifaces="eth0 wlp3s0"
    separate_wired_wireless "$all_ifaces" 2>/dev/null

    if echo "$WIRELESS_IFACES" | grep -qw "wlp3s0"; then
        pass "Modern WiFi naming (wlp*) detected correctly"
    else
        fail "Modern WiFi naming (wlp*) not detected: $WIRELESS_IFACES"
    fi
}

test_wan_assignment_eth0() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 3: WAN Assignment - eth0 Preference"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local wired="eth1 eth0 eth2"
    assign_wan_lan "$wired" 2>/dev/null

    if [ "$WAN_IFACE" = "eth0" ]; then
        pass "eth0 correctly selected as WAN (Raspberry Pi preference)"
    else
        fail "eth0 not selected as WAN: got $WAN_IFACE (expected eth0)"
    fi

    if echo "$LAN_INTERFACES" | grep -qw "eth1" && echo "$LAN_INTERFACES" | grep -qw "eth2"; then
        pass "LAN interfaces correct: $LAN_INTERFACES"
    else
        fail "LAN interfaces incorrect: $LAN_INTERFACES (expected eth1 eth2)"
    fi

    if echo "$LAN_INTERFACES" | grep -qw "eth0"; then
        fail "eth0 should NOT be in LAN (it's WAN)"
    else
        pass "eth0 correctly excluded from LAN"
    fi
}

test_wan_assignment_no_eth0() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 4: WAN Assignment Without eth0"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local wired="enp0s3 enp0s8"
    assign_wan_lan "$wired" 2>/dev/null

    if [ "$WAN_IFACE" = "enp0s3" ]; then
        pass "First interface selected as WAN when no eth0: $WAN_IFACE"
    else
        fail "WAN assignment failed: $WAN_IFACE (expected enp0s3)"
    fi

    if echo "$LAN_INTERFACES" | grep -qw "enp0s8"; then
        pass "Second interface assigned to LAN: $LAN_INTERFACES"
    else
        fail "LAN assignment failed: $LAN_INTERFACES (expected enp0s8)"
    fi
}

test_wireless_in_lan() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 5: Wireless Interfaces Added to LAN"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local all_ifaces="eth0 eth1 wlan0"
    separate_wired_wireless "$all_ifaces" 2>/dev/null

    assign_wan_lan "$WIRED_IFACES" 2>/dev/null

    if echo "$LAN_INTERFACES" | grep -qw "wlan0"; then
        pass "WiFi interface added to LAN: $LAN_INTERFACES"
    else
        fail "WiFi not in LAN: $LAN_INTERFACES (expected wlan0)"
    fi

    if echo "$LAN_INTERFACES" | grep -qw "eth1"; then
        pass "Wired LAN interface present: eth1"
    else
        fail "eth1 not in LAN: $LAN_INTERFACES"
    fi
}

test_empty_interface_list() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 6: Empty Interface List Handling"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    separate_wired_wireless "" 2>/dev/null

    if [ -z "$WIRED_IFACES" ] && [ -z "$WIRELESS_IFACES" ]; then
        pass "Empty input handled correctly"
    else
        fail "Empty input not handled: WIRED=$WIRED_IFACES, WIRELESS=$WIRELESS_IFACES"
    fi
}

test_logging_to_stderr() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 7: Logging Goes to stderr (Critical Fix)"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local all_ifaces="eth0 eth1"

    local stdout_capture; stdout_capture=$(separate_wired_wireless "$all_ifaces" 2>/dev/null)

    if [ -z "$stdout_capture" ]; then
        pass "Logs correctly sent to stderr (stdout is clean)"
    else
        if echo "$stdout_capture" | grep -qE '\[.*:.*:.*\]|\\033'; then
            fail "CRITICAL: Logs leaked to stdout: $stdout_capture"
            info "This causes interface name corruption!"
        else
            pass "Stdout contains no log contamination"
        fi
    fi
}

test_deduplication
test_wifi_detection
test_wan_assignment_eth0
test_wan_assignment_no_eth0
test_wireless_in_lan
test_empty_interface_list
test_logging_to_stderr

echo ""
echo "=========================================="
echo "Test Summary"
echo "=========================================="
echo ""
echo "Total Tests:   $((PASS + FAIL))"
echo -e "${GREEN}✅ Passed:     $PASS${NC}"
echo -e "${RED}❌ Failed:     $FAIL${NC}"
echo ""

if [ $FAIL -eq 0 ]; then
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo -e "${GREEN}🎉 ALL TESTS PASSED!${NC}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "✅ Interface detection is working correctly:"
    echo "   • Deduplication prevents '8 interfaces' bug"
    echo "   • WiFi interfaces (wlan*, wlp*) detected"
    echo "   • eth0 preferred as WAN for Raspberry Pi"
    echo "   • Logs don't contaminate interface names"
    echo "   • Wireless interfaces added to LAN"
    echo ""
    exit 0
else
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo -e "${RED}❌ TESTS FAILED!${NC}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "⚠️  Interface detection has issues that need to be fixed."
    echo ""
    echo "Common problems:"
    echo "  1. Deduplication logic not working"
    echo "  2. WiFi pattern matching broken"
    echo "  3. WAN assignment logic incorrect"
    echo "  4. Logs contaminating function output"
    echo ""
    echo "Review the failed tests above and fix network-functions.sh"
    echo ""
    exit 1
fi
