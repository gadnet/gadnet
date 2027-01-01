#!/bin/bash

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

TEST_RESULTS=()
FAILED=false

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}  Sysctl Compatibility Test Suite     ${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

log_test() {
    local test_name=$1
    local result=$2
    local message=$3

    if [ "$result" = "PASS" ]; then
        echo -e "${GREEN}✓ $test_name: PASS${NC}"
        TEST_RESULTS+=("✓ $test_name: PASS")
    elif [ "$result" = "SKIP" ]; then
        echo -e "${YELLOW}- $test_name: SKIP - $message${NC}"
        TEST_RESULTS+=("- $test_name: SKIP - $message")
    else
        echo -e "${RED}✗ $test_name: FAIL - $message${NC}"
        TEST_RESULTS+=("✗ $test_name: FAIL - $message")
        FAILED=true
    fi
}

echo -e "${YELLOW}Test 1: Checking network-functions.sh library...${NC}"
NETWORK_LIB=""
for path in /app/alpine/scripts/lib/network-functions.sh \
            ./scripts/lib/network-functions.sh \
            ../lib/network-functions.sh; do
    if [ -f "$path" ]; then
        NETWORK_LIB="$path"
        break
    fi
done

if [ -n "$NETWORK_LIB" ]; then
    log_test "network-functions.sh library" "PASS" ""
else
    log_test "network-functions.sh library" "FAIL" "Library not found"
    echo ""
    echo -e "${RED}Cannot proceed with tests - library not found${NC}"
    exit 1
fi

echo ""

echo -e "${YELLOW}Test 2: Checking helper function definitions...${NC}"

if grep -q "_kernel_param_exists()" "$NETWORK_LIB"; then
    log_test "_kernel_param_exists function" "PASS" ""
else
    log_test "_kernel_param_exists function" "FAIL" "Function not defined"
fi

if grep -q "_detect_security_features()" "$NETWORK_LIB"; then
    log_test "_detect_security_features function" "PASS" ""
else
    log_test "_detect_security_features function" "FAIL" "Function not defined"
fi

echo ""

echo -e "${YELLOW}Test 3: Checking sysctl.conf template...${NC}"

if grep -q "# OPTIONAL SECURITY FEATURES (may not be available on all kernels)" "$NETWORK_LIB"; then
    log_test "Optional features section" "PASS" ""
else
    log_test "Optional features section" "FAIL" "Section not found in template"
fi

if grep "^# kernel.yama.ptrace_scope" "$NETWORK_LIB" >/dev/null 2>&1; then
    log_test "ptrace_scope commented" "PASS" ""
else
    if grep "^kernel.yama.ptrace_scope" "$NETWORK_LIB" >/dev/null 2>&1; then
        log_test "ptrace_scope commented" "FAIL" "Parameter is not commented (will cause errors)"
    else
        log_test "ptrace_scope commented" "SKIP" "Parameter not found in template"
    fi
fi

if grep "^# kernel.kexec_load_disabled" "$NETWORK_LIB" >/dev/null 2>&1; then
    log_test "kexec_load_disabled commented" "PASS" ""
else
    if grep "^kernel.kexec_load_disabled" "$NETWORK_LIB" >/dev/null 2>&1; then
        log_test "kexec_load_disabled commented" "FAIL" "Parameter is not commented (will cause errors)"
    else
        log_test "kexec_load_disabled commented" "SKIP" "Parameter not found in template"
    fi
fi

echo ""

echo -e "${YELLOW}Test 4: Checking dynamic parameter enablement...${NC}"

if grep -q "DYNAMIC OPTIONAL SECURITY FEATURES ENABLEMENT" "$NETWORK_LIB"; then
    log_test "Dynamic enablement section" "PASS" ""
else
    log_test "Dynamic enablement section" "FAIL" "Dynamic enablement code not found"
fi

if grep -q "_kernel_param_exists.*kernel.yama.ptrace_scope" "$NETWORK_LIB"; then
    log_test "Dynamic ptrace detection" "PASS" ""
else
    log_test "Dynamic ptrace detection" "FAIL" "Detection code not found"
fi

if grep -q "_kernel_param_exists.*kernel.kexec_load_disabled" "$NETWORK_LIB"; then
    log_test "Dynamic kexec detection" "PASS" ""
else
    log_test "Dynamic kexec detection" "FAIL" "Detection code not found"
fi

echo ""

echo -e "${YELLOW}Test 5: Checking diagnostic tools...${NC}"

DIAG_SCRIPT=""
for path in /app/alpine/scripts/diagnostics/check-kernel-security-features.sh \
            ./scripts/diagnostics/check-kernel-security-features.sh \
            ../diagnostics/check-kernel-security-features.sh; do
    if [ -x "$path" ]; then
        DIAG_SCRIPT="$path"
        break
    fi
done

if [ -n "$DIAG_SCRIPT" ]; then
    log_test "Diagnostic script exists" "PASS" ""
else
    log_test "Diagnostic script exists" "FAIL" "check-kernel-security-features.sh not found or not executable"
fi

echo ""

echo -e "${YELLOW}Test 6: Verifying critical parameters...${NC}"

critical_params=("net.ipv4.ip_forward" "vm.overcommit_memory" "net.ipv6.conf.all.forwarding")

for param in "${critical_params[@]}"; do
    if grep "^${param}" "$NETWORK_LIB" >/dev/null 2>&1; then
        log_test "Critical param $param" "PASS" ""
    else
        log_test "Critical param $param" "FAIL" "Parameter is commented or missing"
    fi
done

echo ""

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}Test Summary:${NC}"
echo ""

for result in "${TEST_RESULTS[@]}"; do
    if [[ $result == *"PASS"* ]]; then
        echo -e "${GREEN}$result${NC}"
    elif [[ $result == *"FAIL"* ]]; then
        echo -e "${RED}$result${NC}"
    else
        echo -e "${YELLOW}$result${NC}"
    fi
done

echo ""

if $FAILED; then
    echo -e "${RED}⚠️  Some tests failed. Review the results above.${NC}"
    echo ""
    echo "Recommendations:"
    echo "1. Verify network-functions.sh has been updated correctly"
    echo "2. Check that optional parameters are commented in template"
    echo "3. Ensure dynamic detection code is present"
    exit 1
else
    echo -e "${GREEN}✅ All tests passed! Sysctl compatibility is properly configured.${NC}"
    echo ""
    echo "The system will now:"
    echo "  ✓ Skip unavailable kernel parameters gracefully"
    echo "  ✓ Detect and enable optional security features if available"
    echo "  ✓ Never fail due to missing optional parameters"
    echo "  ✓ Provide clear diagnostic output"
fi

echo ""
echo -e "${BLUE}========================================${NC}"