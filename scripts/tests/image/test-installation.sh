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
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
FIRST_BOOT_STAGE1_SCRIPT="$PROJECT_ROOT/router/system/first-boot/first-boot-stage1.sh"
FIRST_BOOT_STAGE2_SCRIPT="$PROJECT_ROOT/router/system/first-boot/first-boot-stage2.sh"
LIB_DIR="$PROJECT_ROOT/router/system/first-boot/lib"
SHARED_LIB_DIR="$PROJECT_ROOT/scripts/lib"

EXPECTED_MODULES=(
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

EXPECTED_SHARED_LIBS=(
    "common.sh"
    "network-functions.sh"
    "rpi5-hat-validation.sh"
)

test_script_exists() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 1: Script Files Exist"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if [[ -f "$FIRST_BOOT_STAGE1_SCRIPT" ]]; then
        pass "Stage 1 script exists: first-boot-stage1.sh"
    else
        fail "Stage 1 script NOT FOUND: $FIRST_BOOT_STAGE1_SCRIPT"
    fi

    if [[ -f "$FIRST_BOOT_STAGE2_SCRIPT" ]]; then
        pass "Stage 2 script exists: first-boot-stage2.sh"
    else
        fail "Stage 2 script NOT FOUND: $FIRST_BOOT_STAGE2_SCRIPT"
    fi

    if [[ -d "$LIB_DIR" ]]; then
        pass "Library directory exists: first-boot/lib/"
    else
        fail "Library directory NOT FOUND: $LIB_DIR"
    fi

    if [[ -d "$SHARED_LIB_DIR" ]]; then
        pass "Shared library directory exists: scripts/lib/"
    else
        fail "Shared library directory NOT FOUND: $SHARED_LIB_DIR"
    fi
}

test_library_modules_exist() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 2: Library Modules Exist"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    for module in "${EXPECTED_MODULES[@]}"; do
        if [[ -f "$LIB_DIR/$module" ]]; then
            pass "First-boot module exists: $module"
        else
            fail "First-boot module MISSING: $module"
        fi
    done

    for lib in "${EXPECTED_SHARED_LIBS[@]}"; do
        if [[ -f "$SHARED_LIB_DIR/$lib" ]]; then
            pass "Shared library exists: $lib"
        else
            fail "Shared library MISSING: $lib"
        fi
    done
}

test_library_loading() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 3: Library Loading (Bash Syntax)"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if bash -n "$FIRST_BOOT_STAGE1_SCRIPT" 2>/dev/null; then
        pass "Main script syntax is valid"
    else
        fail "Main script has syntax errors"
    fi

    for module in "${EXPECTED_MODULES[@]}"; do
        if [[ -f "$LIB_DIR/$module" ]]; then
            if bash -n "$LIB_DIR/$module" 2>/dev/null; then
                pass "$module syntax is valid"
            else
                fail "$module has syntax errors"
            fi
        fi
    done

    for lib in "${EXPECTED_SHARED_LIBS[@]}"; do
        if [[ -f "$SHARED_LIB_DIR/$lib" ]]; then
            if bash -n "$SHARED_LIB_DIR/$lib" 2>/dev/null; then
                pass "$lib syntax is valid"
            else
                fail "$lib has syntax errors"
            fi
        fi
    done
}

test_function_availability() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 4: Function Availability"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if source "$SHARED_LIB_DIR/common.sh" 2>/dev/null; then
        pass "common.sh loads successfully"

        if declare -F log >/dev/null 2>&1; then
            pass "log() function is available"
        else
            fail "log() function is MISSING from common.sh"
        fi

        if declare -F error >/dev/null 2>&1; then
            pass "error() function is available"
        else
            fail "error() function is MISSING from common.sh"
        fi

        if declare -F warn >/dev/null 2>&1; then
            pass "warn() function is available"
        else
            fail "warn() function is MISSING from common.sh"
        fi

        if declare -F info >/dev/null 2>&1; then
            pass "info() function is available"
        else
            fail "info() function is MISSING from common.sh"
        fi
    else
        fail "Failed to source common.sh"
    fi

    if source "$SHARED_LIB_DIR/network-functions.sh" 2>/dev/null; then
        pass "network-functions.sh loads successfully"

        if declare -F detect_interfaces >/dev/null 2>&1; then
            pass "detect_interfaces() function is available"
        else
            fail "detect_interfaces() function is MISSING from network-functions.sh"
        fi

        if declare -F configure_network_interfaces >/dev/null 2>&1; then
            pass "configure_network_interfaces() function is available"
        else
            fail "configure_network_interfaces() function is MISSING"
        fi
    else
        fail "Failed to source network-functions.sh"
    fi
}

test_dependency_order() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 5: Dependency Order"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if (
        source "$SHARED_LIB_DIR/common.sh" 2>/dev/null && \
        source "$SHARED_LIB_DIR/network-functions.sh" 2>/dev/null
    ); then
        pass "Shared libraries load in correct order (common → network-functions)"
    else
        fail "Dependency order issue with shared libraries"
    fi

    if (
        source "$SHARED_LIB_DIR/common.sh" 2>/dev/null && \
        source "$SHARED_LIB_DIR/network-functions.sh" 2>/dev/null && \
        source "$LIB_DIR/validation.sh" 2>/dev/null
    ); then
        pass "First-boot modules load after shared libraries"
    else
        fail "Dependency order issue with first-boot modules"
    fi
}

test_no_circular_dependencies() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 6: No Circular Dependencies"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if grep -q "source.*network-functions.sh" "$SHARED_LIB_DIR/common.sh" 2>/dev/null; then
        fail "Circular dependency: common.sh sources network-functions.sh"
    else
        pass "No circular dependency: common.sh → network-functions.sh"
    fi

    local circular_found=false
    for module in "${EXPECTED_MODULES[@]}"; do
        if [[ -f "$LIB_DIR/$module" ]]; then
            if grep -q "source.*common.sh\|source.*network-functions.sh" "$LIB_DIR/$module" 2>/dev/null; then
                warn "$module directly sources shared libraries (should be loaded by main script)"
                circular_found=true
            fi
        fi
    done

    if [[ "$circular_found" == "false" ]]; then
        pass "First-boot modules don't directly source shared libraries"
    fi
}

test_network_detection_simulation() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 7: Network Detection Functions"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    source "$SHARED_LIB_DIR/common.sh" 2>/dev/null
    source "$SHARED_LIB_DIR/network-functions.sh" 2>/dev/null

    if declare -F is_physical_interface >/dev/null 2>&1; then
        pass "is_physical_interface() function exists"
    else
        fail "is_physical_interface() function is MISSING"
    fi

    if declare -F get_mac_address >/dev/null 2>&1; then
        pass "get_mac_address() function exists"
    else
        fail "get_mac_address() function is MISSING"
    fi

    if declare -F is_valid_mac >/dev/null 2>&1; then
        pass "is_valid_mac() function exists"

        if is_valid_mac "00:11:22:33:44:55"; then
            pass "is_valid_mac() correctly validates valid MAC"
        else
            fail "is_valid_mac() rejects valid MAC"
        fi

        if ! is_valid_mac "invalid"; then
            pass "is_valid_mac() correctly rejects invalid MAC"
        else
            fail "is_valid_mac() accepts invalid MAC"
        fi
    else
        fail "is_valid_mac() function is MISSING"
    fi
}

echo ""
echo "=========================================="
echo "GADNET Installation Dry-Run Test"
echo "=========================================="
echo ""
info "Project root: $PROJECT_ROOT"
info "First-boot script: $FIRST_BOOT_STAGE1_SCRIPT"
info "Expected modules: ${#EXPECTED_MODULES[@]}"
info "Expected shared libs: ${#EXPECTED_SHARED_LIBS[@]} (common, network-functions, rpi5-hat-validation)"
echo ""

test_script_exists
test_library_modules_exist
test_library_loading
test_function_availability
test_dependency_order
test_no_circular_dependencies
test_network_detection_simulation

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

if [[ $FAIL -eq 0 ]]; then
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo -e "${GREEN}🎉 ALL TESTS PASSED!${NC}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "✅ Installation scripts are ready:"
    echo "   • All modules present and loadable"
    echo "   • No syntax errors"
    echo "   • Dependencies correct"
    echo "   • Functions available"
    echo "   • No circular dependencies"
    echo ""
    echo "Ready for image build:"
    echo "  sudo ./scripts/deployment/build-alpine-image.sh"
    echo ""
    exit 0
else
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo -e "${RED}❌ TESTS FAILED!${NC}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "⚠️  Installation scripts have errors."
    echo ""
    echo "Fix the issues before building the image."
    echo ""
    exit 1
fi
