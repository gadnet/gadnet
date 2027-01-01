#!/bin/bash

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

PASS=0
FAIL=0

pass() {
    echo -e "${GREEN}✅${NC} $1"
    PASS=$((PASS + 1))
}

fail() {
    echo -e "${RED}❌${NC} $1"
    FAIL=$((FAIL + 1))
}

info() {
    echo "ℹ️  $1"
}

echo "=========================================="
echo "Bash Syntax Validation"
echo "Validating all .sh files in project"
echo "=========================================="
echo

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

info "Searching for shell scripts..."
SCRIPT_COUNT=0
ERROR_COUNT=0

while IFS= read -r -d '' script; do
    SCRIPT_COUNT=$((SCRIPT_COUNT + 1))

    rel_path="${script#"$SCRIPT_DIR"/}"

    if bash -n "$script" 2>&1; then
        pass "$rel_path"
    else
        fail "$rel_path"
        ERROR_COUNT=$((ERROR_COUNT + 1))
        bash -n "$script" 2>&1 | sed 's/^/       /' || true
    fi
done < <(find "$SCRIPT_DIR" -name "*.sh" -type f -print0 2>/dev/null)

echo
echo "=========================================="
echo "Syntax Validation Summary"
echo "=========================================="
echo "Scripts checked: $SCRIPT_COUNT"
echo -e "${GREEN}✅ Valid: $PASS${NC}"
echo -e "${RED}❌ Errors: $ERROR_COUNT${NC}"
echo "=========================================="

if [ $ERROR_COUNT -eq 0 ]; then
    echo -e "${GREEN}🎉 ALL SCRIPTS HAVE VALID SYNTAX!${NC}"
    echo
    exit 0
else
    echo -e "${RED}❌ SYNTAX ERRORS FOUND${NC}"
    echo "Fix the errors above before proceeding."
    echo
    exit 1
fi
