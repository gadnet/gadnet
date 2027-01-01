#!/bin/bash

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOYMENT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SYSTEM_DIR="$DEPLOYMENT_DIR"
if [[ -d "$SCRIPT_DIR/../../router/system" ]]; then
    DEPLOYMENT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
    SYSTEM_DIR="$DEPLOYMENT_DIR/router/system"
fi

echo "========================================"
echo "GADNET Deployment Structure Validation"
echo "========================================"
echo

total_files=0
files_with_crlf=0
files_ok=0

check_line_endings() {
    local file="$1"
    local relative_path="${file#"$DEPLOYMENT_DIR"/}"

    total_files=$((total_files + 1))

    if grep -q $'\r' "$file"; then
        echo -e "${RED}✗ CRLF FOUND${NC}: $relative_path"
        files_with_crlf=$((files_with_crlf + 1))
        return 0
    else
        echo -e "${GREEN}✓ LF OK${NC}: $relative_path"
        files_ok=$((files_ok + 1))
        return 0
    fi
}

echo "Checking first-boot shell scripts..."
for script in "$SYSTEM_DIR/first-boot/"*.sh; do
    if [ -f "$script" ]; then
        check_line_endings "$script"
    fi
done

echo
echo "Checking first-boot library files (recursive)..."
while IFS= read -r -d '' lib; do
    check_line_endings "$lib"
done < <(find "$SYSTEM_DIR/first-boot/lib" -type f -name '*.sh' -print0 2>/dev/null)

echo
echo "Checking init.d services..."
for service in "$SYSTEM_DIR/init.d/"*; do
    if [ -f "$service" ] && ! printf '%s' "$service" | grep -qE '\.md$'; then
        check_line_endings "$service"
    fi
done

echo
echo "Checking modules-load.d configs..."
for config in "$SYSTEM_DIR/modules-load.d/"*.conf; do
    if [ -f "$config" ]; then
        check_line_endings "$config"
    fi
done

echo
echo "Checking sysctl.d configs..."
for config in "$SYSTEM_DIR/sysctl.d/"*.conf; do
    if [ -f "$config" ]; then
        check_line_endings "$config"
    fi
done

echo
echo "========================================"
echo "Validation Summary"
echo "========================================"
echo "Total files checked: $total_files"
echo -e "Files with LF (OK):  ${GREEN}$files_ok${NC}"
echo -e "Files with CRLF:     ${RED}$files_with_crlf${NC}"
echo

if [ "$files_with_crlf" -eq 0 ]; then
    echo -e "${GREEN}✓ SUCCESS${NC}: All deployment files have correct Unix (LF) line endings"
    echo "System is ready for deployment to Alpine Linux."
    exit 0
else
    echo -e "${RED}✗ FAILURE${NC}: $files_with_crlf file(s) have Windows (CRLF) line endings"
    echo
    echo "To fix CRLF issues, run:"
    echo "  dos2unix <file>"
    echo "or:"
    echo "  sed -i 's/\r$//' <file>"
    echo
    echo "CRITICAL: Files with CRLF will cause failures on Alpine Linux:"
    echo "  - Module loading failures"
    echo "  - Sysctl parameter errors"
    echo "  - Service startup issues"
    exit 1
fi
