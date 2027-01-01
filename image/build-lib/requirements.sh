#!/bin/bash

show_system_requirements() {
    echo
    info "╔════════════════════════════════════════════════════════════════╗"
    info "║           System Requirements for Building Image               ║"
    info "╚════════════════════════════════════════════════════════════════╝"
    echo
    info "📋 Supported Environments:"
    info "  • Native Linux (Ubuntu, Debian, Arch, Alpine, etc.)"
    info "  • Windows Subsystem for Linux (WSL2)"
    echo
    info "🏗️  Current Environment:"
    info "  • System: $ENVIRONMENT"
    info "  • Architecture: $HOST_ARCH"
    info "  • Target: ARM64 (Raspberry Pi 5)"
    echo
    info "🔧 Required Tools:"
    info "  • wget, curl - for downloading files"
    info "  • losetup, fdisk, mkfs.* - for disk image creation"
    info "  • mount, umount - for filesystem operations"
    info "  • qemu-aarch64-static - for ARM64 emulation (if on x86_64)"
    info "  • gpg, sha256sum - for verification"
    info "  • gzip - for compression"
    info "  • docker - builds two ARM64 components in a container"
    info "  • Go 1.27+ - validate the real Stage 1/2 factory filesystem"
    echo
}

get_install_command() {
    local tool="$1"

    if command -v apt-get &>/dev/null; then
        case "$tool" in
            "mkfs.fat") echo "sudo apt install dosfstools" ;;
            "mkfs.ext4") echo "sudo apt install e2fsprogs" ;;
            "losetup"|"fdisk"|"mount"|"umount"|"partprobe"|"partx") echo "sudo apt install util-linux" ;;
            "qemu-aarch64-static") echo "sudo apt install qemu-user-static" ;;
            "mcopy") echo "sudo apt install mtools" ;;
            "bmaptool") echo "sudo apt install bmap-tools" ;;
            "docker") echo "sudo apt install docker.io" ;;
            "pigz") echo "sudo apt install pigz" ;;
            *) echo "sudo apt install $tool" ;;
        esac
    elif command -v apk &>/dev/null; then
        case "$tool" in
            "mkfs.fat") echo "sudo apk add dosfstools" ;;
            "mkfs.ext4") echo "sudo apk add e2fsprogs" ;;
            "partprobe"|"partx") echo "sudo apk add util-linux" ;;
            "qemu-aarch64-static") echo "sudo apk add qemu-aarch64" ;;
            "mcopy") echo "sudo apk add mtools" ;;
            "bmaptool") echo "sudo apk add bmap-tools" ;;
            "pigz") echo "sudo apk add pigz" ;;
            *) echo "sudo apk add $tool" ;;
        esac
    elif command -v pacman &>/dev/null; then
        case "$tool" in
            "mkfs.fat") echo "sudo pacman -S dosfstools" ;;
            "mkfs.ext4") echo "sudo pacman -S e2fsprogs" ;;
            "partprobe"|"partx") echo "sudo pacman -S util-linux" ;;
            "qemu-aarch64-static") echo "sudo pacman -S qemu-arch-extra" ;;
            "mcopy") echo "sudo pacman -S mtools" ;;
            "bmaptool") echo "sudo pacman -S bmap-tools" ;;
            "pigz") echo "sudo pacman -S pigz" ;;
            *) echo "sudo pacman -S $tool" ;;
        esac
    else
        echo "Install $tool using your package manager"
    fi
}

check_requirements() {

    log "🔍 Checking build requirements..."

    show_system_requirements

    local missing_tools=()
    local errors_found=false

    if [[ $EUID -ne 0 ]]; then
        echo
        error "❌ This script must be run as root for image creation"
        error ""
        error "   Solution: Run with sudo"
        error "   Example: sudo ./scripts/deployment/build-alpine-image.sh"
        echo
        exit 1
    fi

    log "Checking required tools..."
    local required_tools=("wget" "curl" "losetup" "fdisk" "mkfs.fat" "mkfs.ext4" "mount" "umount" "qemu-aarch64-static" "gpg" "sha256sum" "gzip" "go" "python3" "docker")

    for tool in "${required_tools[@]}"; do
        if command -v "$tool" &> /dev/null; then
            echo -e "  ${GREEN}✓${NC} $tool"
        else
            echo -e "  ${RED}✗${NC} $tool ${RED}(missing)${NC}"
            missing_tools+=("$tool")
            errors_found=true
        fi
    done

    if [[ ${#missing_tools[@]} -gt 0 ]]; then
        echo
        error "❌ Missing required tools detected!"
        error ""
        error "   Install missing tools with these commands:"
        echo
        for tool in "${missing_tools[@]}"; do
            local install_cmd=$(get_install_command "$tool")
            error "   $install_cmd"
        done
        echo
        error "   After installing, run this script again."
        echo
        exit 1
    fi

    log "Checking Docker with ARM64 containers..."
    if docker run --rm --platform linux/arm64 alpine:3.24 true >/dev/null 2>&1; then
        info "  ✓ Docker runs linux/arm64 containers"
    else
        error "❌ Docker cannot run linux/arm64 containers"
        error "   Start the Docker service, then enable ARM64 emulation:"
        error "   docker run --privileged --rm tonistiigi/binfmt --install arm64"
        exit 1
    fi

    log "Checking optional tools..."
    local optional_tools=("partprobe" "partx" "mcopy" "bmaptool" "pigz")
    local missing_optional=()

    for tool in "${optional_tools[@]}"; do
        if command -v "$tool" &> /dev/null; then
            echo -e "  ${GREEN}✓${NC} $tool (recommended)"
        else
            echo -e "  ${YELLOW}⚠${NC} $tool ${YELLOW}(optional, recommended)${NC}"
            missing_optional+=("$tool")
        fi
    done

    if [[ ${#missing_optional[@]} -gt 0 ]]; then
        echo
        warn "Optional tools missing (build may still work):"
        for tool in "${missing_optional[@]}"; do
            local install_cmd=$(get_install_command "$tool")
            warn "  $install_cmd"
        done
        echo
    fi

    log "Checking loop device support..."
    if [[ "$IS_WSL" == "true" ]]; then
        if ! losetup --version &>/dev/null; then
            error "❌ Loop device support not available"
            error ""
            error "   WSL requires loop device support for disk image creation."
            error "   This usually requires WSL2 with kernel 5.10.16.3 or newer."
            error ""
            error "   Check your WSL version: wsl --version"
            error "   Update WSL: wsl --update"
            echo
            exit 1
        else
            info "  ✓ Loop device support available"
        fi
    else
        info "  ✓ Loop device support available (native Linux)"
    fi

    log "Checking filesystem support..."
    local fs_errors=false

    if grep -qi vfat /proc/filesystems 2>/dev/null; then
        info "  ✓ vfat (FAT32) support available"
        export USE_MTOOLS_FOR_BOOT=false
    else
        warn "  vfat not loaded, trying to load module..."
        if modprobe vfat 2>/dev/null; then
            info "  ✓ vfat module loaded successfully"
            export USE_MTOOLS_FOR_BOOT=false
        else
            if grep -qi vfat /proc/filesystems 2>/dev/null; then
                info "  ✓ vfat support available (built-in)"
                export USE_MTOOLS_FOR_BOOT=false
            else
                warn "⚠ vfat (FAT32) filesystem support not available!"
                warn ""
                warn "   Checking for mtools as workaround..."

                if command -v mcopy &>/dev/null; then
                    info "  ✓ mtools available - will use mcopy for boot partition"
                    export USE_MTOOLS_FOR_BOOT=true
                    warn ""
                    warn "   Note: Using mtools instead of mount for boot partition"
                    warn "   This is a workaround for WSL kernels without vfat support"
                    echo
                else
                    echo
                    error "❌ Neither vfat support nor mtools are available!"
                    error ""
                    error "   Cannot access boot partition (FAT32)."
                    error ""
                    if [[ "$IS_WSL" == "true" ]]; then
                        error "   WSL kernel without vfat support detected."
                        error ""
                        error "   Solutions:"
                        error "   1. Install mtools: sudo apt install mtools"
                        error "   2. Update WSL and kernel: wsl --update (may help)"
                        error "   3. Use a different WSL distribution"
                        error "   4. Use native Linux instead of WSL"
                        error ""
                        error "   Quick fix: sudo apt install mtools && re-run"
                    else
                        error "   Install either:"
                        error "   - vfat kernel module: sudo apt install linux-modules-extra-$(uname -r)"
                        error "   - mtools: sudo apt install mtools"
                    fi
                    echo
                    fs_errors=true
                fi
            fi
        fi
    fi

    if grep -qi ext4 /proc/filesystems 2>/dev/null; then
        info "  ✓ ext4 support available"
    else
        warn "  ext4 not loaded, trying to load module..."
        if modprobe ext4 2>/dev/null; then
            info "  ✓ ext4 module loaded successfully"
        else
            if grep -qi ext4 /proc/filesystems 2>/dev/null; then
                info "  ✓ ext4 support available (built-in)"
            else
                error "  ✗ ext4 filesystem support not available!"
                fs_errors=true
            fi
        fi
    fi

    if [[ "$fs_errors" == "true" ]]; then
        exit 1
    fi

    log "Checking GADNET application files..."
    if [[ ! -d "$PROJECT_ROOT/router/api" ]]; then
        error "❌ GADNET application not found!"
        error ""
        error "   Expected location: $PROJECT_ROOT/router/api"
        error "   Current directory: $(pwd)"
        error ""
        error "   Solution: Run this script from the project root:"
        error "   cd /path/to/alpine && sudo ./scripts/deployment/build-alpine-image.sh"
        echo
        exit 1
    fi
    info "  ✓ Application directory found: $PROJECT_ROOT/router/api"

    local required_files=(
        "$PROJECT_ROOT/requirements.txt"
        "$PROJECT_ROOT/router/system/first-boot/first-boot-stage1.sh"
        "$PROJECT_ROOT/router/system/first-boot/first-boot-stage2.sh"
        "$PROJECT_ROOT/router/api/main.py"
    )

    for file in "${required_files[@]}"; do
        if [[ -f "$file" ]]; then
            echo -e "  ${GREEN}✓${NC} $(basename $file)"
        else
            echo -e "  ${RED}✗${NC} $file ${RED}(missing)${NC}"
            errors_found=true
        fi
    done

    if [[ -d "$PROJECT_ROOT/router/locale" ]]; then
        echo -e "  ${GREEN}✓${NC} locale directory (translations)"
    else
        echo -e "  ${YELLOW}⚠${NC} locale directory not found ${YELLOW}(translations will not work)${NC}"
    fi

    if [[ "$errors_found" == "true" ]]; then
        echo
        error "❌ Required files are missing!"
        error "   Ensure you have the complete GADNET project structure."
        echo
        exit 1
    fi

    echo
    log "✅ All build requirements satisfied!"
    echo
}

check_update_system_inputs() {
    local prepare="${PROJECT_ROOT}/release/server/prepare-update-system.sh"
    if [[ ! -f "$prepare" ]]; then
        warn "prepare-update-system.sh not found; update-system inputs not verified"
        return 0
    fi
    log "🔍 Checking update-system inputs (prepare-update-system.sh --check)..."
    if sh "$prepare" --check; then
        return 0
    fi
    if [[ "${UPDATE_ENABLED:-false}" == "true" ]]; then
        error "❌ Update-system inputs do not agree and UPDATE_ENABLED=true."
        error "   Run: sh release/server/prepare-update-system.sh --domain <server> --release-key <path>"
        exit 1
    fi
    warn "Update-system inputs do not agree; tolerated because UPDATE_ENABLED=false"
    return 0
}

