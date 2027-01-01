#!/bin/bash

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

PASS=0
FAIL=0
WARN=0

pass() {
    echo -e "${GREEN}✅ PASS:${NC} $1"
    PASS=$((PASS + 1))
}

fail() {
    echo -e "${RED}❌ FAIL:${NC} $1"
    FAIL=$((FAIL + 1))
}

warn() {
    echo -e "${YELLOW}⚠️  WARN:${NC} $1"
    WARN=$((WARN + 1))
}

info() {
    echo -e "${BLUE}ℹ️  INFO:${NC} $1"
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
FIRST_BOOT_SCRIPT="$PROJECT_ROOT/deployment/first-boot/first-boot-stage1.sh"
FIRST_BOOT_STAGE2_SCRIPT="$PROJECT_ROOT/deployment/first-boot/first-boot-stage2.sh"

echo ""
echo "=========================================="
echo "GADNET First-Boot Integration Test"
echo "=========================================="
echo ""
info "Project root: $PROJECT_ROOT"
info "First-boot script: $FIRST_BOOT_SCRIPT"
echo ""

if [ $EUID -ne 0 ]; then
    echo -e "${YELLOW}WARNING: Not running as root - some tests will be skipped${NC}"
    echo "Run with sudo for complete testing: sudo $0"
    echo ""
fi

test_script_exists() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 1: First-Boot Script Exists"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if [ -f "$FIRST_BOOT_SCRIPT" ]; then
        pass "First-boot script exists"
    else
        fail "First-boot script NOT FOUND: $FIRST_BOOT_SCRIPT"
        return 1
    fi

    if [ -x "$FIRST_BOOT_SCRIPT" ]; then
        pass "First-boot script is executable"
    else
        fail "First-boot script is NOT executable"
    fi

    if [ -f "$FIRST_BOOT_STAGE2_SCRIPT" ]; then
        pass "First-boot stage 2 script exists"
    else
        fail "First-boot stage 2 script NOT FOUND: $FIRST_BOOT_STAGE2_SCRIPT"
    fi
}

test_modules_load() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 2: All Modules Load Correctly"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if bash -n "$FIRST_BOOT_SCRIPT" 2>/dev/null; then
        pass "First-boot script syntax is valid"
    else
        fail "First-boot script has syntax errors"
        bash -n "$FIRST_BOOT_SCRIPT"
        return 1
    fi

    local lib_dir="$PROJECT_ROOT/deployment/first-boot/lib"
    local modules=(
        "validation.sh"
        "system-setup.sh"
        "user-setup.sh"
        "security-setup.sh"
        "network-setup.sh"
        "wifi-setup.sh"
        "redis-setup.sh"
        "app-setup.sh"
        "finalize.sh"
    )

    local missing_count=0
    for module in "${modules[@]}"; do
        if [ -f "$lib_dir/$module" ]; then
            pass "Module exists: $module"
        else
            fail "Module MISSING: $module"
            missing_count=$((missing_count + 1))
        fi
    done

    if [ $missing_count -eq 0 ]; then
        pass "All ${#modules[@]} modules present"
    else
        fail "$missing_count modules are missing"
    fi

    for module in "${modules[@]}"; do
        if [ -f "$lib_dir/$module" ]; then
            if bash -n "$lib_dir/$module" 2>/dev/null; then
                pass "Module syntax valid: $module"
            else
                fail "Module has syntax errors: $module"
            fi
        fi
    done
}

test_shared_libraries() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 3: Shared Libraries Available"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local lib_dir="$PROJECT_ROOT/lib"

    if [ -f "$lib_dir/common.sh" ]; then
        pass "common.sh exists"

        if grep -q "^log()" "$lib_dir/common.sh"; then
            pass "common.sh defines log() function"
        else
            fail "common.sh missing log() function"
        fi
    else
        fail "common.sh NOT FOUND: $lib_dir/common.sh"
    fi

    if [ -f "$lib_dir/network-functions.sh" ]; then
        pass "network-functions.sh exists"

        if grep -q "^detect_interfaces()" "$lib_dir/network-functions.sh"; then
            pass "network-functions.sh defines detect_interfaces()"
        else
            fail "network-functions.sh missing detect_interfaces()"
        fi

        if grep -q "^separate_wired_wireless()" "$lib_dir/network-functions.sh"; then
            pass "network-functions.sh defines separate_wired_wireless()"
        else
            fail "network-functions.sh missing separate_wired_wireless()"
        fi
    else
        fail "network-functions.sh NOT FOUND"
    fi
}

test_interface_detection_live() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 4: Network Detection Helper Functions"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Context: Tests helper functions used POST-REBOOT"
    echo "First-boot uses: WAN_IFACE='eth0' (minimal config)"
    echo ""

    source "$PROJECT_ROOT/lib/common.sh" 2>/dev/null || { fail "Cannot load common.sh"; return 1; }
    source "$PROJECT_ROOT/lib/network-functions.sh" 2>/dev/null || { fail "Cannot load network-functions.sh"; return 1; }

    ALL_INTERFACES=$(detect_physical_interfaces 2>/dev/null)

    if [ -n "$ALL_INTERFACES" ]; then
        pass "Interfaces detected: $ALL_INTERFACES"

        local count; count=$(echo "$ALL_INTERFACES" | wc -w)
        info "Total interfaces found: $count"

        if echo "$ALL_INTERFACES" | grep -qw "eth0"; then
            pass "eth0 detected (Raspberry Pi built-in)"
        else
            warn "eth0 not found (may not be Raspberry Pi)"
        fi

        local unique_count; unique_count=$(echo "$ALL_INTERFACES" | tr ' ' '\n' | sort -u | wc -l)
        if [ "$count" -eq "$unique_count" ]; then
            pass "No duplicate interfaces (deduplication working)"
        else
            fail "DUPLICATE interfaces detected! ($count vs $unique_count unique)"
        fi

        separate_wired_wireless "$ALL_INTERFACES" 2>/dev/null

        if [ -n "$WIRED_IFACES" ]; then
            pass "Wired interfaces: $WIRED_IFACES"
        else
            fail "No wired interfaces detected"
        fi

        if [ -n "$WIRELESS_IFACES" ]; then
            pass "Wireless interfaces: $WIRELESS_IFACES"
            info "WiFi will be configured as Access Point"
        else
            warn "No wireless interfaces (WiFi AP will be skipped)"
        fi

        if [ -n "$WIRED_IFACES" ]; then
            assign_wan_lan "$WIRED_IFACES" 2>/dev/null

            if [ "$WAN_IFACE" = "eth0" ]; then
                pass "WAN correctly assigned to eth0 (Raspberry Pi preference)"
            elif [ -n "$WAN_IFACE" ]; then
                pass "WAN assigned to: $WAN_IFACE"
            else
                fail "WAN assignment failed"
            fi

            if [ -n "$LAN_INTERFACES" ]; then
                pass "LAN interfaces: $LAN_INTERFACES"
            else
                warn "No LAN interfaces (single-interface system)"
            fi
        fi
    else
        fail "No interfaces detected - this is a critical error"
    fi
}

test_time_configuration() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 5: Time Configuration"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if command -v chronyd >/dev/null 2>&1; then
        pass "chronyd is installed"
    else
        fail "chronyd is NOT installed (NTP sync will fail)"
    fi

    if [ -f /etc/chrony/chrony.conf ]; then
        pass "chrony.conf exists"

        if grep -q "makestep" /etc/chrony/chrony.conf; then
            pass "makestep configured (allows large time corrections)"
        else
            fail "makestep NOT configured (time sync may fail)"
        fi
    else
        warn "chrony.conf not found (first-boot will create it)"
    fi

    local current_year; current_year=$(date +%Y)
    if [ "$current_year" -ge 2024 ] && [ "$current_year" -le 2030 ]; then
        pass "System time is reasonable: $(date)"
    else
        fail "System time is WRONG: $(date) (year $current_year)"
    fi
}

test_required_packages() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 6: Required Packages (Pre-Installed)"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Context: Validates image build, not first-boot"
    echo ""

    local packages=(
        "python3" "redis" "dnsmasq" "iptables" "openssh"
        "bash" "curl" "openssl" "bridge-utils" "chrony"
    )

    local missing=()
    for pkg in "${packages[@]}"; do
        if command -v "$pkg" >/dev/null 2>&1; then
            pass "$pkg is installed (from image build)"
        else
            fail "$pkg is NOT installed (IMAGE BUILD ISSUE)"
            missing+=("$pkg")
        fi
    done

    if [ ${#missing[@]} -eq 0 ]; then
        pass "All required packages pre-installed in image"
    else
        fail "${#missing[@]} packages missing from image build: ${missing[*]}"
        echo "  → This indicates a problem with the image build process"
        echo "  → First-boot cannot function without these packages"
    fi
}

test_script_exists || true
test_modules_load || true
test_shared_libraries || true
test_interface_detection_live || true
test_time_configuration || true
test_required_packages || true

echo ""
echo "=========================================="
echo "Test Summary"
echo "=========================================="
echo ""
echo "Total Tests:   $((PASS + FAIL + WARN))"
echo -e "${GREEN}✅ Passed:     $PASS${NC}"
echo -e "${RED}❌ Failed:     $FAIL${NC}"
echo -e "${YELLOW}⚠️  Warnings:   $WARN${NC}"
echo ""

if [ $FAIL -eq 0 ]; then
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo -e "${GREEN}🎉 ALL TESTS PASSED!${NC}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "✅ System is ready for first-boot installation:"
    echo "   • All modules present and valid"
    echo "   • Shared libraries working"
    echo "   • Interface detection functional"
    echo "   • Time configuration correct"
    echo "   • Required packages installed"
    echo ""
    if [ $WARN -gt 0 ]; then
        echo "⚠️  Note: $WARN warnings - review above for details"
        echo ""
    fi
    echo "To run first-boot setup:"
    echo "  sudo $FIRST_BOOT_SCRIPT"
    echo ""
    exit 0
else
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo -e "${RED}❌ TESTS FAILED!${NC}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "⚠️  System is NOT ready for first-boot installation."
    echo ""
    echo "Common issues:"
    echo "  1. Missing modules or libraries"
    echo "  2. Syntax errors in scripts"
    echo "  3. Interface detection problems"
    echo "  4. Missing required packages"
    echo ""
    echo "Fix the issues above before running first-boot setup."
    echo ""
    exit 1
fi
