#!/bin/bash

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
NC='\033[0m'

VERBOSE=false
if [ "${1:-}" = "--verbose" ]; then
    VERBOSE=true
fi

TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0
SKIPPED_TESTS=0

declare -A TEST_CATEGORIES
TEST_CATEGORIES["unit"]="Unit Tests"
TEST_CATEGORIES["integration"]="Integration Tests"
TEST_CATEGORIES["security"]="Security Tests"
TEST_CATEGORIES["validation"]="Validation Tests"

echo -e "${PURPLE}=========================================="
echo "GADNET Installation Scripts Test Suite"
echo "=========================================="
echo -e "${NC}"
echo "Running comprehensive tests..."
echo

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

run_test() {
    local test_file="$1"
    local test_name; test_name="$(basename "$test_file" .sh)"

    TOTAL_TESTS=$((TOTAL_TESTS + 1))

    if [ "$VERBOSE" = true ]; then
        echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo -e "${BLUE}Running: $test_name${NC}"
        echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

        if bash "$test_file"; then
            echo -e "${GREEN}✅ $test_name PASSED${NC}"
            PASSED_TESTS=$((PASSED_TESTS + 1))
        else
            echo -e "${RED}❌ $test_name FAILED${NC}"
            FAILED_TESTS=$((FAILED_TESTS + 1))
        fi
        echo
    else
        if bash "$test_file" >/dev/null 2>&1; then
            echo -e "${GREEN}✅${NC} $test_name"
            PASSED_TESTS=$((PASSED_TESTS + 1))
        else
            echo -e "${RED}❌${NC} $test_name"
            FAILED_TESTS=$((FAILED_TESTS + 1))
        fi
    fi
}

for category in "${!TEST_CATEGORIES[@]}"; do
    category_dir="$SCRIPT_DIR/$category"

    if [ ! -d "$category_dir" ]; then
        continue
    fi

    test_files=$(find "$category_dir" -name "test-*.sh" -type f 2>/dev/null || true)

    if [ -z "$test_files" ]; then
        continue
    fi

    echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${YELLOW}${TEST_CATEGORIES[$category]} ($category/)${NC}"
    echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

    while IFS= read -r test_file; do
        run_test "$test_file"
    done <<< "$test_files"

    echo
done

echo -e "${PURPLE}=========================================="
echo "Test Suite Summary"
echo -e "==========================================${NC}"
echo
echo "Total Tests:   $TOTAL_TESTS"
echo -e "${GREEN}✅ Passed:     $PASSED_TESTS${NC}"
echo -e "${RED}❌ Failed:     $FAILED_TESTS${NC}"
echo -e "${YELLOW}⏭️  Skipped:    $SKIPPED_TESTS${NC}"
echo

if [ $TOTAL_TESTS -gt 0 ]; then
    PASS_PERCENT=$((PASSED_TESTS * 100 / TOTAL_TESTS))
    echo "Success Rate:  ${PASS_PERCENT}%"
    echo
fi

if [ $FAILED_TESTS -eq 0 ]; then
    echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "🎉 ALL TESTS PASSED!"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo
    echo "✅ Installation scripts are:"
    echo "   • Syntactically correct"
    echo "   • Security compliant (Alpine Linux guidelines)"
    echo "   • Properly structured"
    echo "   • Free of duplicate code"
    echo "   • Network functions working correctly"
    echo "   • Libraries loading properly"
    echo
    echo "The system is ready for:"
    echo "   📦 Image building (build-alpine-image.sh)"
    echo "   🚀 Installation (first-boot-setup.sh)"
    echo "   🔒 Production deployment"
    echo
    exit 0
else
    echo -e "${RED}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "❌ TESTS FAILED"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo
    echo "⚠️  ${FAILED_TESTS} test(s) failed"
    echo
    echo "Fix the issues before proceeding with:"
    echo "   • Image building"
    echo "   • Production deployment"
    echo
    echo "Run with --verbose flag for detailed output:"
    echo "   ./run-all-tests.sh --verbose"
    echo
    exit 1
fi
