#!/bin/bash

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_DIR="$PROJECT_ROOT/scripts/deployment"

LIB_DIR="$PROJECT_ROOT/image/build-lib"

source "${LIB_DIR}/common-build.sh"

source "$PROJECT_ROOT/config/system.conf"

OUTPUT_DIR="${SCRIPT_DIR}/build"
CACHE_DIR="${SCRIPT_DIR}/.cache"
IMAGE_NAME="gadnet-alpine-rpi5"
IMAGE_SIZE="${IMAGE_SIZE:-12G}"
ALPINE_VERSION="3.24"
ALPINE_ARCH="aarch64"

BUILD_DIR=""
MOUNT_DIR=""

export OUTPUT_DIR CACHE_DIR IMAGE_NAME IMAGE_SIZE ALPINE_VERSION ALPINE_ARCH BUILD_DIR MOUNT_DIR

if [ "${DEBUG_BUILD:-0}" = "1" ]; then
    echo "DEBUG: Color variables after sourcing common-build.sh and system.conf:"
    echo "  BLUE='${BLUE}' ($(echo -e "${BLUE}BLUE${NC}"))"
    echo "  COLOR_BLUE='${COLOR_BLUE}' ($(echo -e "${COLOR_BLUE}COLOR_BLUE${NC}"))"
    echo "  NC='${NC}'"
    echo "  COLOR_RESET='${COLOR_RESET}'"
fi

source "${LIB_DIR}/environment.sh"

source "${LIB_DIR}/requirements.sh"

source "${LIB_DIR}/alpine-download.sh"

source "${LIB_DIR}/image-creation.sh"

source "${LIB_DIR}/alpine-install.sh"

source "${LIB_DIR}/alpine-packages.sh"
source "${LIB_DIR}/python-security.sh"
source "${LIB_DIR}/openssl-security.sh"
source "${LIB_DIR}/worktree-inputs.sh"

source "${LIB_DIR}/gadnet-install.sh"

source "${LIB_DIR}/python-packages.sh"

source "${LIB_DIR}/voice-runtime-cache.sh"
source "${LIB_DIR}/llama-runtime.sh"
source "${LIB_DIR}/piper-runtime.sh"
source "${LIB_DIR}/whisper-runtime.sh"
source "${LIB_DIR}/image-ownership.sh"

source "${LIB_DIR}/wheel-cache.sh"

source "${LIB_DIR}/verification.sh"

source "${LIB_DIR}/version-check.sh"

source "${LIB_DIR}/security-scan.sh"

source "${LIB_DIR}/manifest-generator.sh"

source "${LIB_DIR}/sbom-generator.sh"

source "${LIB_DIR}/cve-autoheal.sh"

source "${LIB_DIR}/rpi-configuration.sh"

source "${LIB_DIR}/system-payload.sh"

source "${LIB_DIR}/image-finalize.sh"

source "$PROJECT_ROOT/release/publishing/release-publish.sh"

main() {
    show_header

    log "🚀 Starting GADNET Alpine Linux image build for Raspberry Pi 5..."
    log "   Using modular architecture (refactored version)"

    info "Color test: This line should be BLUE if colors are working"

    seed_worktree_inputs
    verify_build_inputs || exit 1

    local fw_conf="$PROJECT_ROOT/config/firmware-hashes.conf"
    if [ "${GADNET_FW_HASHES_NO_AUTOLOAD:-0}" = "1" ]; then
        info "GADNET_FW_HASHES_NO_AUTOLOAD=1 set; skipping firmware-hashes.conf"
    elif [ -f "$fw_conf" ]; then
        info "Loading firmware SHA256 pins from config/firmware-hashes.conf"
        # shellcheck source=/dev/null
        source "$fw_conf"
    else
        warn "config/firmware-hashes.conf not found"
        warn "  Run: bash image/tools/firmware-pin.sh"
        warn "  Or export GADNET_FW_SHA256_* manually before this script."
    fi

    info "📋 Phase 1: Environment Detection and Setup"
    detect_environment
    setup_build_directories
    setup_cache_directory

    info "📋 Phase 2: Requirements Validation"
    check_requirements
    check_update_system_inputs

    info "📋 Phase 2.1: Release Preflight"
    publish_release_preflight "${GADNET_VERSION:?GADNET_VERSION unset}" || exit 1

    info "📋 Phase 2.5: Version Freshness and Security Pre-checks"
    run_version_checks || warn "Some version checks reported issues (non-blocking)"
    run_security_scan || warn "Security scan not clear; the final publication gate must pass before signing"

    info "📋 Phase 2.7: SBOM CVE Delta Check (committed artifacts)"
    local scan_rc=0
    if [[ "${SBOM_SCAN_SKIP:-0}" == "1" ]]; then
        warn "  SBOM_SCAN_SKIP=1 set; skipping pre-build CVE delta check"
    elif [[ ! -f "${PROJECT_ROOT}/scripts/sbom_scan.sh" ]]; then
        warn "  scripts/sbom_scan.sh not found; skipping pre-build CVE delta check"
    else
        bash "${PROJECT_ROOT}/scripts/sbom_scan.sh" --image-preflight || scan_rc=$?
        case "$scan_rc" in
            0)
                info "  The SBOM image preflight completed without blocking findings"
                ;;
            1)
                warn "  sbom_scan.sh reported new HIGH/CRITICAL findings — see audit-reports/supply-chain/sbom-scan.md"
                ;;
            *)
                warn "  sbom_scan.sh exited $scan_rc (environment/bootstrap); continuing build"
                warn "  If this is not the first build, install grype+jq and re-seed artifacts/"
                ;;
        esac
    fi

    info "📋 Phase 2.8: CVE Auto-Heal (dependency pin bumps)"
    local heal_rc=0
    run_cve_autoheal || heal_rc=$?

    cve_gate_decision "$scan_rc" "$heal_rc" construction

    # ===== PHASE 3: Alpine Linux Acquisition =====
    info "📋 Phase 3: Alpine Linux Download and Verification"
    download_alpine
    check_alpine_base_version || true
    copy_from_cache_to_build

    info "📋 Phase 4: Disk Image Creation and Partitioning"
    create_base_image

    info "📋 Phase 5: Alpine Linux Base System Installation"
    install_alpine
    setup_chroot_environment
    install_alpine_packages
    install_openssl_security_packages
    install_python_security_packages
    verify_boot_files

    info "📋 Phase 6: GADNET Application Installation"
    install_gadnet_application
    verify_first_boot_scripts

    setup_wheel_cache
    install_python_packages_in_chroot

    remove_build_deps_from_chroot || warn "Build-deps removal failed; image will be larger than necessary"

    info "📋 Phase 7: System and Boot Configuration"
    configure_system
    configure_rpi_boot

    info "📋 Phase 8: Post-Installation Verification"
    if [[ "${GADNET_VERSION_CHECK_ADVISORY:-0}" = "1" ]]; then
        run_post_install_checks || warn "Some post-install checks reported issues (advisory)"
    else
        run_post_install_checks || { error "Post-install version check failed — aborting build"; exit 1; }
    fi
    run_post_install_security_scan || warn "Post-install security scan reported issues"
    seed_apk_rollback_material
    if [[ "${GADNET_RELEASE_BUILD:-0}" = "1" ]]; then
        collect_system_payload || { error "System payload failed — release build aborted"; exit 1; }
    else
        collect_system_payload || warn "No system payload: this build cannot update libraries over the network"
    fi
    bake_client_apps

    info "📋 Phase 9: Final Verification and Image Finalization"
    repair_image_ownership || { error "Could not repair factory-image ownership"; exit 1; }
    verify_final_image_integrity
    stage_component_inventory || { error "Component inventory could not be staged — aborting build"; exit 1; }
    cleanup_and_finalize

    info "📋 Phase 10: Build Manifest Generation"
    generate_build_manifest

    info "📋 Phase 11: SBOM Generation (CycloneDX 1.6)"
    if [[ "${GADNET_RELEASE_BUILD:-0}" = "1" ]]; then
        generate_sbom_all || { error "SBOM generation failed — release build aborted (see scripts/deployment/README.md)"; exit 1; }
    else
        generate_sbom_all || warn "SBOM generation reported issues (see warnings above)"
    fi
    verify_shipped_component_inventory || {
        error "Image built but its component inventory does not match the SBOMs this build committed"
        exit 1
    }

    info "📋 Phase 11.5: CVE Re-gate (freshly generated SBOMs)"
    local regate_rc=0
    cve_regate_after_sbom || regate_rc=$?
    dependency_publication_gate || regate_rc=1

    cve_write_publication_sidecar "${OUTPUT_DIR}/${IMAGE_NAME}"

    if (( regate_rc != 0 )); then
        error "Image built but NOT fit to publish — security checks failed or are unavailable"
        error "  See audit-reports/cve-autoheal-REFUSED.md; the image under ${BUILD_DIR:-scripts/deployment/build} is not a release candidate"
        error "  The image and its .NOT-FIT-TO-PUBLISH.txt sidecar are left on disk for triage"
        exit 1
    fi

    if [[ "${CVE_PUBLICATION_VERDICT:-unknown}" == unfit:* ]]; then
        warn "🎯 Build finished, but the image is NOT FIT TO PUBLISH (${CVE_PUBLICATION_VERDICT})"
        warn "   ${CVE_PUBLICATION_DETAIL:-see audit-reports/cve-autoheal-REFUSED.md}"
        warn "   Triage: docs/security/sbom-operator.md §Triage. Flashing is blocked."
    else
        log "🎯 Build process completed successfully!"
    fi

    info "📋 Phase 12: Sign and Publish Release"
    publish_release_after_build "${GADNET_VERSION:?GADNET_VERSION unset}" || PUBLISH_FAILED=true

    info "📊 Cache status for next build:"
    info "   Pip cache: $(du -sh "${PIP_CACHE_DIR:-/tmp}" 2>/dev/null | awk '{print $1}')"
    info "   APK cache: $(du -sh "${APK_CACHE_DIR:-/tmp}" 2>/dev/null | awk '{print $1}')"
    info "   Wheel cache: $(find "${WHEEL_CACHE_DIR:-/tmp}" -name "*.whl" 2>/dev/null | wc -l) wheels"
}

cleanup_on_exit() {
    local exit_code=$?
    if [[ $exit_code -eq 0 || "${BUILD_MAIN_DONE:-false}" == "true" ]]; then
        return 0
    fi

    echo
    warn "Build interrupted (exit code: $exit_code). Cleaning up..."

    if [[ "${PIP_CACHE_MOUNTED:-false}" == "true" && -n "${MOUNT_DIR:-}" ]]; then
        umount "$MOUNT_DIR/root/.cache/pip" 2>/dev/null || true
        warn "  Pip cache unmounted (cache preserved)"
    fi

    if [[ "${WHEEL_CACHE_MOUNTED:-false}" == "true" && -n "${MOUNT_DIR:-}" ]]; then
        umount "$MOUNT_DIR/opt/wheels" 2>/dev/null || true
        warn "  Wheel cache unmounted (cache preserved)"
    fi

    if [[ "${APK_CACHE_MOUNTED:-false}" == "true" && -n "${MOUNT_DIR:-}" ]]; then
        umount "$MOUNT_DIR/var/cache/apk" 2>/dev/null || true
        warn "  APK cache unmounted (cache preserved)"
    fi

    if [[ "${CHROOT_MOUNTED:-false}" == "true" && -n "${MOUNT_DIR:-}" ]]; then
        umount "$MOUNT_DIR/sys" 2>/dev/null || true
        umount "$MOUNT_DIR/proc" 2>/dev/null || true
        umount "$MOUNT_DIR/dev" 2>/dev/null || true
    fi

    if [[ -n "${MOUNT_DIR:-}" ]]; then
        mountpoint -q "$MOUNT_DIR/boot" 2>/dev/null && umount "$MOUNT_DIR/boot" 2>/dev/null || true
        mountpoint -q "$MOUNT_DIR" 2>/dev/null && umount "$MOUNT_DIR" 2>/dev/null || true
    fi

    [[ -n "${LOOP_DEVICE:-}" ]] && losetup -d "$LOOP_DEVICE" 2>/dev/null || true

    if [[ -n "${BUILD_DIR:-}" && "$BUILD_DIR" == */gadnet-build-$$ \
          && "$BUILD_DIR" != "${OUTPUT_DIR:-}" && "${GADNET_KEEP_FAILED_BUILD:-0}" != "1" ]]; then
        if ! grep -q " $BUILD_DIR" /proc/mounts 2>/dev/null; then
            rm -rf -- "$BUILD_DIR"
            warn "  Build directory removed (GADNET_KEEP_FAILED_BUILD=1 keeps it)"
        else
            warn "  Build directory still has mounts; left in place: $BUILD_DIR"
        fi
    fi

    exit 1
}

trap cleanup_on_exit EXIT

BUILD_START_TIME=$(date +%s)

PUBLISH_FAILED=false
main "$@"
BUILD_MAIN_DONE=true

BUILD_END_TIME=$(date +%s)
BUILD_DURATION=$((BUILD_END_TIME - BUILD_START_TIME))
BUILD_MINUTES=$((BUILD_DURATION / 60))
BUILD_SECONDS=$((BUILD_DURATION % 60))
log "⏱️  Total build time: ${BUILD_MINUTES}m ${BUILD_SECONDS}s"

if [[ "${CVE_PUBLICATION_VERDICT:-unknown}" == unfit:* ]]; then
    if [[ "${CVE_ALLOW_UNFIT_FLASH:-0}" == "1" ]]; then
        warn "💾 CVE_ALLOW_UNFIT_FLASH=1: flashing an image marked ${CVE_PUBLICATION_VERDICT}"
        warn "   ${CVE_PUBLICATION_DETAIL:-see audit-reports/cve-autoheal-REFUSED.md}"
    else
        warn "💾 SD card flash refused: this image is NOT FIT TO PUBLISH (${CVE_PUBLICATION_VERDICT})"
        warn "   ${CVE_PUBLICATION_DETAIL:-see audit-reports/cve-autoheal-REFUSED.md}"
        warn "   Triage per docs/security/sbom-operator.md §Triage, then rebuild."
        warn "   The image is kept at ${OUTPUT_DIR}/${IMAGE_NAME}.img.gz; to flash it"
        warn "   anyway - knowingly provisioning a vulnerable device - re-run with"
        warn "   CVE_ALLOW_UNFIT_FLASH=1."
        SKIP_FLASH=true
    fi
fi

if [[ "${SKIP_FLASH:-}" != "true" ]]; then
    echo
    log "💾 Proceeding to SD card flash..."
    source "${LIB_DIR}/sd-flash.sh"
    source "${LIB_DIR}/sd-reflash-lib.sh"
    (
        check_flash_requirements || exit 1
        detect_rc=0
        _detect_or_wait_sd_card || detect_rc=$?
        [[ $detect_rc -eq 2 ]] && exit 0
        [[ $detect_rc -eq 0 ]] || exit 1
        TARGET_DEVICE="$SD_TARGET_DEVICE"
        validate_not_system_disk "$TARGET_DEVICE" || exit 1
        if [[ "${SD_AUTO_SELECTED:-false}" != "true" ]]; then
            confirm_flash_target "$TARGET_DEVICE" || exit 0
        fi
        FLASH_MODE="$(reflash_choose_mode "$TARGET_DEVICE")"
        if [[ "$FLASH_MODE" == "keep" ]]; then
            reflash_flash_keep "${OUTPUT_DIR}/${IMAGE_NAME}.img.gz" "$TARGET_DEVICE" || exit 1
            show_flash_summary "$TARGET_DEVICE"
            exit 0
        fi
        flash_image "${OUTPUT_DIR}/${IMAGE_NAME}.img.gz" "$TARGET_DEVICE" || exit 1
        verify_flash "${OUTPUT_DIR}/${IMAGE_NAME}.img.gz" "$TARGET_DEVICE" || exit 1
        if [[ "$TARGET_DEVICE" == WINDISK:* ]]; then
            _windisk_parse "$TARGET_DEVICE"
            _windisk_post_verify_cleanup "$WINDISK_NUM"
        fi
        show_flash_summary "$TARGET_DEVICE"
    ) || warn "SD card flash was skipped or failed - image was built successfully"
fi

case "${PUBLISH_OUTCOME:-skipped}" in
    published) log "📡 Release ${GADNET_VERSION} signed and published to ${GADNET_VPS_HOST:-the update server}" ;;
    skipped) ;;
    *) PUBLISH_FAILED=true ;;
esac
if [[ "$PUBLISH_FAILED" == "true" ]]; then
    error "Build succeeded but publishing ${GADNET_VERSION} FAILED - see the Phase 12 lines above"
    exit 1
fi

if [[ "${GADNET_WORKSPACE_CLEANUP:-1}" == "1" && "${CVE_PUBLICATION_VERDICT:-unknown}" != unfit:* ]]; then
    python3 "$PROJECT_ROOT/scripts/tools/clean_workspace.py" --apply ||
        warn "Workspace cleanup did not complete"
fi
