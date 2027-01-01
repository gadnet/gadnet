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

EXPECTED_MODULES=(
    "common.sh"
    "network-functions.sh"
    "rpi5-hat-validation.sh"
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

EXPECTED_BOOT_FILES=(
    "vmlinuz-rpi"
    "initramfs-rpi"
    "config.txt"
    "cmdline.txt"
)

if [[ $# -eq 0 ]]; then
    echo "Usage: $0 <mount_point>"
    echo ""
    echo "Example: $0 /mnt/alpine-image"
    echo ""
    echo "This test validates that a mounted Alpine Linux image"
    echo "contains all required files for GADNET first-boot setup."
    echo ""
    echo "To mount an image:"
    echo "  sudo losetup -fP gadnet-alpine-rpi5.img"
    echo "  sudo mkdir -p /mnt/alpine-test"
    echo "  sudo mount /dev/loop0p2 /mnt/alpine-test  # Root partition"
    echo "  ./test-image-build.sh /mnt/alpine-test"
    exit 1
fi

MOUNT_POINT="$1"

if [[ ! -d "$MOUNT_POINT" ]]; then
    echo -e "${RED}ERROR: Mount point does not exist: $MOUNT_POINT${NC}"
    exit 1
fi

if [[ ! -r "$MOUNT_POINT" ]]; then
    echo -e "${RED}ERROR: Cannot read mount point: $MOUNT_POINT${NC}"
    echo "Try running with sudo: sudo $0 $MOUNT_POINT"
    exit 1
fi

test_first_boot_main_script() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 1: First-Boot Stage Scripts"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local stage1_script="$MOUNT_POINT/opt/gadnet/scripts/deployment/first-boot/first-boot-stage1.sh"
    local stage2_script="$MOUNT_POINT/opt/gadnet/scripts/deployment/first-boot/first-boot-stage2.sh"

    if [[ -f "$stage1_script" ]]; then
        pass "Stage 1 script exists: /opt/gadnet/scripts/deployment/first-boot/first-boot-stage1.sh"
    else
        fail "Stage 1 script NOT FOUND: $stage1_script"
        return
    fi

    if [[ -f "$stage2_script" ]]; then
        pass "Stage 2 script exists: /opt/gadnet/scripts/deployment/first-boot/first-boot-stage2.sh"
    else
        fail "Stage 2 script NOT FOUND: $stage2_script"
        return
    fi

    if [[ -x "$stage1_script" ]]; then
        pass "Stage 1 script is executable"
    else
        fail "Stage 1 script is NOT executable (should be 755)"
    fi

    if [[ -x "$stage2_script" ]]; then
        pass "Stage 2 script is executable"
    else
        fail "Stage 2 script is NOT executable (should be 755)"
    fi

    local shebang; shebang=$(head -n1 "$stage1_script" | tr -d '\r' | sed 's/[[:space:]]*$//')
    if [[ "$shebang" =~ ^#!/bin/(bash|sh)$ ]]; then
        pass "Shebang is valid: $shebang"
    else
        fail "Invalid shebang: '$shebang' (expected #!/bin/bash or #!/bin/sh)"
    fi

    local size; size=$(stat -c%s "$stage1_script" 2>/dev/null || stat -f%z "$stage1_script" 2>/dev/null || echo "0")
    if [[ $size -gt 100 ]]; then
        pass "Main script size is reasonable: $size bytes"
    else
        fail "Main script is suspiciously small: $size bytes"
    fi
}

test_first_boot_library_modules() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 2: First-Boot Library Modules"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local lib_dir="$MOUNT_POINT/opt/gadnet/scripts/deployment/first-boot/lib"

    if [[ ! -d "$lib_dir" ]]; then
        fail "Library directory NOT FOUND: $lib_dir"
        return
    fi

    pass "Library directory exists: $lib_dir"

    local found_count=0
    local missing_modules=()

    for module in "${EXPECTED_MODULES[@]}"; do
        local module_path="$lib_dir/$module"

        if [[ -f "$module_path" ]]; then
            found_count=$((found_count + 1))

            if [[ -x "$module_path" ]]; then
                pass "$module exists and is executable"
            else
                warn "$module exists but is NOT executable"
            fi

            if grep -q $'\r' "$module_path" 2>/dev/null; then
                fail "$module contains CRLF line endings (should be LF only)"
            else
                pass "$module has correct line endings (LF)"
            fi
        else
            fail "$module is MISSING"
            missing_modules+=("$module")
        fi
    done

    if [[ $found_count -eq ${#EXPECTED_MODULES[@]} ]]; then
        pass "All ${#EXPECTED_MODULES[@]} expected modules found"
    else
        fail "Module count mismatch: expected ${#EXPECTED_MODULES[@]}, found $found_count"
        if [[ ${#missing_modules[@]} -gt 0 ]]; then
            echo "   Missing modules: ${missing_modules[*]}"
        fi
    fi

    local sh_files=("$lib_dir"/*.sh)
    [[ -e "${sh_files[0]}" ]] || sh_files=()
    local actual_count=${#sh_files[@]}
    if [[ $actual_count -eq ${#EXPECTED_MODULES[@]} ]]; then
        pass "No unexpected files in library directory"
    else
        warn "Library directory has $actual_count files, expected ${#EXPECTED_MODULES[@]}"
    fi
}

test_shared_libraries() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 3: Shared Libraries (Critical Fix)"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local lib_dir="$MOUNT_POINT/usr/local/lib/first-boot"

    if [[ -f "$lib_dir/common.sh" ]]; then
        pass "common.sh exists in first-boot library"

        if grep -q "^log()" "$lib_dir/common.sh"; then
            pass "common.sh contains log() function"
        else
            fail "common.sh is missing log() function"
        fi
    else
        fail "common.sh is MISSING from first-boot library (CRITICAL BUG)"
    fi

    if [[ -f "$lib_dir/network-functions.sh" ]]; then
        pass "network-functions.sh exists in first-boot library"

        if grep -q "detect_interfaces()" "$lib_dir/network-functions.sh"; then
            pass "network-functions.sh contains detect_interfaces() function"
        else
            fail "network-functions.sh is missing detect_interfaces() function"
        fi
    else
        fail "network-functions.sh is MISSING from first-boot library (CRITICAL BUG)"
    fi

    if [[ -f "$lib_dir/rpi5-hat-validation.sh" ]]; then
        pass "rpi5-hat-validation.sh exists in first-boot library"

        if grep -q "validate_rpi5_hat()" "$lib_dir/rpi5-hat-validation.sh"; then
            pass "rpi5-hat-validation.sh contains validate_rpi5_hat() function"
        else
            fail "rpi5-hat-validation.sh is missing validate_rpi5_hat() function"
        fi
    else
        fail "rpi5-hat-validation.sh is MISSING from first-boot library (CRITICAL BUG)"
    fi
}

test_boot_files() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 4: Boot Files (Raspberry Pi 5)"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local boot_dir="$MOUNT_POINT/boot"

    if [[ ! -d "$boot_dir" ]]; then
        fail "Boot directory NOT FOUND: $boot_dir"
        return
    fi

    pass "Boot directory exists: /boot"

    for boot_file in "${EXPECTED_BOOT_FILES[@]}"; do
        if [[ -f "$boot_dir/$boot_file" ]]; then
            pass "$boot_file exists"
        else
            fail "$boot_file is MISSING"
        fi
    done

    local dtb_count; dtb_count=$(find "$boot_dir" -name "*.dtb" 2>/dev/null | wc -l)
    if [[ $dtb_count -gt 0 ]]; then
        pass "Found $dtb_count device tree (.dtb) files"
    else
        warn "No device tree (.dtb) files found"
    fi
}

test_gadnet_application() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 5: GADNET Application Files"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local gadnet_home="$MOUNT_POINT/app/alpine"

    if [[ ! -d "$gadnet_home" ]]; then
        fail "GADNET home directory NOT FOUND: $gadnet_home"
        return
    fi

    pass "GADNET home directory exists: /app/alpine"

    if [[ -f "$gadnet_home/main.py" ]]; then
        pass "main.py exists"
    else
        fail "main.py is MISSING"
    fi

    if [[ -f "$gadnet_home/requirements.txt" ]]; then
        pass "requirements.txt exists"
    else
        fail "requirements.txt is MISSING"
    fi

    if [[ -d "$gadnet_home/scripts" ]]; then
        pass "scripts directory exists"
    else
        warn "scripts directory is missing"
    fi
}

test_directory_structure() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Test 6: Directory Structure"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    local required_dirs=(
        "etc/gadnet"
        "var/log/gadnet"
        "var/lib/gadnet"
        "opt/gadnet"
    )

    for dir in "${required_dirs[@]}"; do
        if [[ -d "$MOUNT_POINT/$dir" ]]; then
            pass "Directory exists: /$dir"
        else
            fail "Directory is MISSING: /$dir"
        fi
    done
}

echo ""
echo "=========================================="
echo "GADNET Alpine Image Validation Test"
echo "=========================================="
echo ""
info "Mount point: $MOUNT_POINT"
info "Expected modules: ${#EXPECTED_MODULES[@]}"
echo ""

test_first_boot_main_script
test_first_boot_library_modules
test_shared_libraries
test_boot_files
test_gadnet_application
test_directory_structure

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
    echo "✅ The image is ready for deployment:"
    echo "   • All 12 first-boot modules present (3 shared + 9 specific)"
    echo "   • Shared libraries correctly installed"
    echo "   • Boot files verified"
    echo "   • GADNET application installed"
    echo ""
    exit 0
else
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo -e "${RED}❌ TESTS FAILED!${NC}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "⚠️  The image has critical errors and should NOT be deployed."
    echo ""
    echo "Common issues:"
    echo "  1. Build script did not copy all files"
    echo "  2. common.sh or network-functions.sh missing"
    echo "  3. Incorrect source directory paths"
    echo "  4. Permission issues during build"
    echo ""
    echo "Fix the issues and rebuild the image:"
    echo "  sudo ./scripts/deployment/build-alpine-image.sh"
    echo ""
    exit 1
fi
