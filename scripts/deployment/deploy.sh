#!/bin/bash

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

_ROUTER_IP_FROM_CONFIG=""
if [[ -f "${SCRIPT_DIR}/config.sh" ]]; then
    _ROUTER_IP_FROM_CONFIG=$(
        # shellcheck disable=SC1090
        (source "${SCRIPT_DIR}/config.sh" >/dev/null 2>&1; printf '%s' "${ROUTER_IP:-}") 2>/dev/null
    )
fi
ROUTER_IP="${_ROUTER_IP_FROM_CONFIG:-192.168.1.1}"
unset _ROUTER_IP_FROM_CONFIG

log() {
    echo -e "${GREEN}[$(date +'%H:%M:%S')]${NC} $1"
}

error() {
    echo -e "${RED}[$(date +'%H:%M:%S')] ERROR:${NC} $1" >&2
}

warn() {
    echo -e "${YELLOW}[$(date +'%H:%M:%S')] WARNING:${NC} $1"
}

info() {
    echo -e "${BLUE}[$(date +'%H:%M:%S')] INFO:${NC} $1"
}

show_help() {
    echo -e "${PURPLE}"
    cat << 'EOF'
   ____            _            _
  / ___| __ _  __| |_ __   ___| |_
 | |  _ / _` |/ _` | '_ \ / _ \ __|
 | |_| | (_| | (_| | | | |  __/ |_
  \____|\__,_|\__,_|_| |_|\___|\__|

  GADNET Zero Trust Network Router
  Deployment Orchestrator v1.0.0
EOF
    echo -e "${NC}"

    echo "USAGE:"
    echo "  ./deploy.sh <command> [options]"
    echo ""
    echo "COMMANDS:"
    echo "  build        Build Alpine Linux bootable image for Raspberry Pi 5"
    echo "               Creates: build/gadnet-alpine-rpi5.img.gz"
    echo ""
    echo "  flash        Flash built image to SD card using bmaptool (fast)"
    echo "               Auto-detects SD card/USB, verifies after write"
    echo "               Usage: sudo ./deploy.sh flash [/dev/sdX] [--clean | --keep]"
    echo "               A card holding a configured router asks: [1] clean system"
    echo "               or [2] update keeping the configuration (--keep / --clean skip the menu)"
    echo ""
    echo "  install      Install GADNET on running Alpine Linux system"
    echo "               Runs: alpine-zero-trust-install.sh"
    echo ""
    echo "  help         Show this help message"
    echo ""
    echo "EXAMPLES:"
    echo "  # Build image (run on development machine with Docker/QEMU)"
    echo "  ./deploy.sh build"
    echo ""
    echo "  # Flash built image to SD card (auto-detects removable devices)"
    echo "  sudo ./deploy.sh flash"
    echo ""
    echo "  # Flash to specific device"
    echo "  sudo ./deploy.sh flash /dev/sdb"
    echo ""
    echo "  # Install on Raspberry Pi 5 (run as root on target system)"
    echo "  doas ./deploy.sh install"
    echo ""
    echo "ARCHITECTURE:"
    echo "  deploy.sh → build-alpine-image.sh → Bootable .img.gz"
    echo "  deploy.sh → alpine-zero-trust-install.sh → first-boot-setup.sh → Installed system"
    echo ""
    echo "DOCUMENTATION:"
    echo "  README.md              - Full deployment guide"
    echo "  TROUBLESHOOTING.md     - Common issues and solutions"
    echo "  first-boot/README.md   - First-boot system details"
    echo ""
}

cmd_build() {
    log "🔨 Starting GADNET Alpine Linux image build..."
    log "Target: Raspberry Pi 5 (aarch64)"
    echo ""

    if [[ ! -f "$SCRIPT_DIR/build-alpine-image.sh" ]]; then
        error "Build script not found: $SCRIPT_DIR/build-alpine-image.sh"
        exit 1
    fi

    if [[ $EUID -ne 0 ]]; then
        error "Build requires root privileges"
        error "Please run: sudo ./deploy.sh build"
        exit 1
    fi

    log "Executing: build-alpine-image.sh"
    build_exit_code=0
    bash "$SCRIPT_DIR/build-alpine-image.sh" "$@" || build_exit_code=$?

    if [[ $build_exit_code -eq 0 ]]; then
        log ""
        log "✅ Build completed successfully!"
        log ""
        log "Output image: $SCRIPT_DIR/build/gadnet-alpine-rpi5.img.gz"
        log ""
        log "Next steps:"
        log "  1. Flash image to SD card:"
        log "     sudo ./deploy.sh flash"
        log "  2. Insert SD card into Raspberry Pi 5"
        log "  3. Power on - first boot will run automatic setup"
        log "  4. After reboot, access at: https://gadnet or https://${ROUTER_IP}:8443"
    else
        error "Build failed with exit code $build_exit_code"
        error "Check logs above for details"
        exit 1
    fi
}

cmd_flash() {
    log "💾 Starting SD card flash..."
    echo ""

    source "${SCRIPT_DIR}/../../image/build-lib/common-build.sh"
    source "${SCRIPT_DIR}/../../image/build-lib/environment.sh"
    source "${SCRIPT_DIR}/../../image/build-lib/sd-flash.sh"
    source "${SCRIPT_DIR}/../../image/build-lib/sd-reflash-lib.sh"

    detect_environment

    local flash_args=()
    local arg
    for arg in "$@"; do
        case "$arg" in
            --clean) export GADNET_FLASH_MODE=clean ;;
            --keep)  export GADNET_FLASH_MODE=keep ;;
            *) flash_args+=("$arg") ;;
        esac
    done
    set -- "${flash_args[@]}"

    if [[ $EUID -ne 0 ]]; then
        error "Flashing requires root privileges"
        error "Please run: sudo ./deploy.sh flash [/dev/sdX]"
        exit 1
    fi

    local image_name="gadnet-alpine-rpi5"
    local image_path="${SCRIPT_DIR}/build/${image_name}.img.gz"

    if [[ ! -f "$image_path" ]]; then
        error "Image not found: $image_path"
        error "Run './deploy.sh build' first to create the image"
        exit 1
    fi

    info "Image found: $image_path"
    info "Image size: $(du -h "$image_path" | awk '{print $1}')"

    local bmap_path="${SCRIPT_DIR}/build/${image_name}.bmap"
    if [[ -f "$bmap_path" ]]; then
        info "Block map found: $bmap_path"
    fi

    local target_device="${1:-}"

    check_flash_requirements

    if [[ -z "$target_device" ]]; then
        local detect_rc=0
        _detect_or_wait_sd_card || detect_rc=$?
        if [[ $detect_rc -eq 2 ]]; then
            exit 0
        elif [[ $detect_rc -ne 0 ]]; then
            error "No SD card detected. Please insert an SD card and try again."
            exit 1
        fi
        target_device="$SD_TARGET_DEVICE"
    fi

    validate_not_system_disk "$target_device" || exit 1

    if [[ "${SD_AUTO_SELECTED:-false}" != "true" ]]; then
        confirm_flash_target "$target_device" || exit 0
    fi

    local flash_mode
    flash_mode="$(reflash_choose_mode "$target_device")"
    if [[ "$flash_mode" == "keep" ]]; then
        export PROJECT_ROOT="${PROJECT_ROOT:-$(cd "${SCRIPT_DIR}/../.." && pwd)}"
        reflash_flash_keep "$image_path" "$target_device" || {
            error "Update failed - the old configuration is in ${REFLASH_WORK:-the work directory}"
            exit 1
        }
        show_flash_summary "$target_device"
        return 0
    fi

    flash_image "$image_path" "$target_device" || {
        error "Flash failed!"
        exit 1
    }

    verify_flash "$image_path" "$target_device" || {
        error "Verification failed!"
        if [[ "$target_device" == WINDISK:* ]]; then
            _windisk_parse "$target_device"
            _windisk_post_verify_cleanup "$WINDISK_NUM" 2>/dev/null || true
        fi
        exit 1
    }

    if [[ "$target_device" == WINDISK:* ]]; then
        _windisk_parse "$target_device"
        _windisk_post_verify_cleanup "$WINDISK_NUM"
    fi

    show_flash_summary "$target_device"
}

cmd_install() {
    log "📦 Starting GADNET installation on Alpine Linux..."
    echo ""

    if [[ ! -f "$SCRIPT_DIR/alpine-zero-trust-install.sh" ]]; then
        error "Install script not found: $SCRIPT_DIR/alpine-zero-trust-install.sh"
        exit 1
    fi

    if [[ $EUID -ne 0 ]]; then
        error "Installation requires root privileges"
        error "Please run: doas ./deploy.sh install"
        exit 1
    fi

    if [[ ! -f /etc/alpine-release ]]; then
        warn "This does not appear to be Alpine Linux"
        warn "GADNET is designed for Alpine Linux"
        echo ""
        read -p "Continue anyway? [y/N] " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            log "Installation cancelled"
            exit 0
        fi
    fi

    log "Executing: alpine-zero-trust-install.sh"
    install_exit_code=0
    bash "$SCRIPT_DIR/alpine-zero-trust-install.sh" "$@" || install_exit_code=$?

    if [[ $install_exit_code -eq 0 ]]; then
        log ""
        log "✅ Installation completed successfully!"
        log ""
        log "System will reboot in 10 seconds..."
        log "After reboot, GADNET will be available at:"
        log "  • Dashboard: http://gadnet.lan or http://${ROUTER_IP}"
        log "  • Admin Panel: https://admin.gadnet.lan"
        log "  • API: https://${ROUTER_IP}:8443"
    else
        error "Installation failed with exit code $install_exit_code"
        error "Check logs: /var/log/gadnet/first-boot.log"
        exit 1
    fi
}

main() {
    if [[ $# -eq 0 ]]; then
        show_help
        exit 0
    fi

    case "$1" in
        build)
            shift
            cmd_build "$@"
            ;;
        flash)
            shift
            cmd_flash "$@"
            ;;
        install)
            shift
            cmd_install "$@"
            ;;
        help|--help|-h)
            show_help
            exit 0
            ;;
        *)
            error "Unknown command: $1"
            echo ""
            show_help
            exit 1
            ;;
    esac
}

main "$@"
