#!/bin/bash

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

TOTAL_SCRIPTS=0
PASSED_SCRIPTS=0
FAILED_SCRIPTS=0

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}OpenRC POSIX Compliance Validator${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

check_bashisms() {
    local file="$1"
    local errors=0

    echo -e "${BLUE}Checking: $file${NC}"

    if grep -n '\${PIPESTATUS' "$file" >/dev/null 2>&1; then
        echo -e "${RED}  ✗ BASHISM: PIPESTATUS found${NC}"
        grep -n '\${PIPESTATUS' "$file" | sed 's/^/    /'
        errors=$((errors + 1))
    fi

    if grep -n '\[\[' "$file" >/dev/null 2>&1; then
        echo -e "${RED}  ✗ BASHISM: Double brackets [[ found${NC}"
        grep -n '\[\[' "$file" | sed 's/^/    /'
        errors=$((errors + 1))
    fi

    if grep -nE '^\s*function\s+\w+\s*\(' "$file" >/dev/null 2>&1; then
        echo -e "${RED}  ✗ BASHISM: 'function' keyword found${NC}"
        grep -nE '^\s*function\s+\w+\s*\(' "$file" | sed 's/^/    /'
        errors=$((errors + 1))
    fi

    if grep -nE '\$\{\w+\[[0-9]+\]\}' "$file" >/dev/null 2>&1; then
        echo -e "${RED}  ✗ BASHISM: Array indexing \${var[index]} found${NC}"
        grep -nE '\$\{\w+\[[0-9]+\]\}' "$file" | sed 's/^/    /'
        errors=$((errors + 1))
    fi

    if grep -nE '\$\{\w+//.*?/.*?\}' "$file" >/dev/null 2>&1; then
        echo -e "${RED}  ✗ BASHISM: Pattern replacement \${var//} found${NC}"
        grep -nE '\$\{\w+//.*?/.*?\}' "$file" | sed 's/^/    /'
        errors=$((errors + 1))
    fi

    if grep -n '=~' "$file" >/dev/null 2>&1; then
        echo -e "${RED}  ✗ BASHISM: Regex operator =~ found${NC}"
        grep -n '=~' "$file" | sed 's/^/    /'
        errors=$((errors + 1))
    fi

    if grep -nE '^\s*export\s+-f\s+' "$file" >/dev/null 2>&1; then
        echo -e "${RED}  ✗ BASHISM: export -f (function export) found${NC}"
        grep -nE '^\s*export\s+-f\s+' "$file" | sed 's/^/    /'
        errors=$((errors + 1))
    fi

    return $errors
}

test_posix_syntax() {
    local file="$1"

    if sh -n "$file" 2>/dev/null; then
        return 0
    else
        echo -e "${RED}  ✗ POSIX syntax check failed:${NC}"
        sh -n "$file" 2>&1 | sed 's/^/    /'
        return 1
    fi
}

echo "Searching for OpenRC init scripts..."
echo ""

mapfile -t OPENRC_SCRIPTS < <(
    find . -type f -name "*.sh" -exec grep -l '^#!/sbin/openrc-run' {} \; 2>/dev/null
)

mapfile -t INITD_SCRIPTS < <(
    find . -path "*/init.d/*" -type f -exec grep -l '^#!/sbin/openrc-run' {} \; 2>/dev/null
)

ALL_SCRIPTS=("${OPENRC_SCRIPTS[@]}" "${INITD_SCRIPTS[@]}")

if [ ${#ALL_SCRIPTS[@]} -gt 0 ]; then
    mapfile -t ALL_SCRIPTS < <(printf '%s\n' "${ALL_SCRIPTS[@]}" | sort -u)
fi

if [ ${#ALL_SCRIPTS[@]} -eq 0 ]; then
    echo -e "${YELLOW}No OpenRC init scripts found${NC}"
    exit 0
fi

echo "Found ${#ALL_SCRIPTS[@]} OpenRC init script(s)"
echo ""

for script in "${ALL_SCRIPTS[@]}"; do
    TOTAL_SCRIPTS=$((TOTAL_SCRIPTS + 1))

    if check_bashisms "$script"; then
        if test_posix_syntax "$script"; then
            echo -e "${GREEN}  ✓ POSIX compliant${NC}"
            PASSED_SCRIPTS=$((PASSED_SCRIPTS + 1))
        else
            FAILED_SCRIPTS=$((FAILED_SCRIPTS + 1))
        fi
    else
        FAILED_SCRIPTS=$((FAILED_SCRIPTS + 1))
    fi

    echo ""
done

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}Summary${NC}"
echo -e "${BLUE}========================================${NC}"
echo "Total scripts checked: $TOTAL_SCRIPTS"
echo -e "${GREEN}Passed: $PASSED_SCRIPTS${NC}"
echo -e "${RED}Failed: $FAILED_SCRIPTS${NC}"

if [ $FAILED_SCRIPTS -eq 0 ]; then
    echo ""
    echo -e "${GREEN}✅ All OpenRC init scripts are POSIX compliant!${NC}"
    exit 0
else
    echo ""
    echo -e "${RED}❌ Some scripts have bashisms or POSIX compliance issues${NC}"
    echo ""
    echo "Refer to: scripts/docs/OPENRC_POSIX_GUIDELINES.md for fixes"
    exit 1
fi
