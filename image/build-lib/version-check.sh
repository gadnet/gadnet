#!/bin/bash

PACKAGE_REQUIREMENTS_FILE="${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}/config/package-requirements.conf"

REQUIRED_VERSION_FLOORS=(
    REDIS_MIN_VERSION
    PYTHON3_MIN_VERSION
    PY3_PIP_MIN_VERSION
    HOSTAPD_MIN_VERSION
    UNBOUND_MIN_VERSION
    OPENSSL_MIN_VERSION
)

load_package_requirements() {
    if [[ ! -f "$PACKAGE_REQUIREMENTS_FILE" ]]; then
        error "  ❌ Package requirements file not found: $PACKAGE_REQUIREMENTS_FILE"
        error "     This file is in-repo; its absence means a broken build tree,"
        error "     not a supported configuration. Refusing to guess the floors."
        return 1
    fi

    # shellcheck source=/dev/null
    if ! source "$PACKAGE_REQUIREMENTS_FILE"; then
        error "  ❌ Failed to source $PACKAGE_REQUIREMENTS_FILE (syntax error?)"
        error "     Some floors may be set and others not — refusing to continue."
        return 1
    fi

    local missing=()
    local floor
    for floor in "${REQUIRED_VERSION_FLOORS[@]}"; do
        [[ -z "${!floor:-}" ]] && missing+=("$floor")
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        error "  ❌ Package requirements loaded but ${#missing[@]} floor(s) empty: ${missing[*]}"
        error "     An empty floor silently skips that package's check. Define it"
        error "     in $PACKAGE_REQUIREMENTS_FILE or drop it from REQUIRED_VERSION_FLOORS."
        return 1
    fi

    info "  ✓ Package requirements loaded from config (${#REQUIRED_VERSION_FLOORS[@]} floors)"
    return 0
}

version_gte() {
    local version1="$1"
    local version2="$2"

    if [[ -z "$version1" ]]; then
        return 1
    fi
    if [[ -z "$version2" ]]; then
        return 0
    fi

    local highest
    highest=$(printf '%s\n%s\n' "$version1" "$version2" | sort -V | tail -n1)
    [[ "$version1" == "$highest" ]]
}

_assert_version() {
    local label="$1" detected="$2" floor="$3"

    if [[ -z "$floor" ]]; then
        error "  ❌ $label: no minimum version configured — check skipped, treating as failure"
        return 1
    fi

    if [[ -z "$detected" ]]; then
        error "  ❌ $label: version could not be determined (package missing, chroot/qemu broken, or probe pattern drifted) — requires >= $floor"
        return 1
    fi

    if version_gte "$detected" "$floor"; then
        info "  ✓ $label: $detected (>= $floor)"
        return 0
    fi

    error "  ❌ $label: $detected (requires >= $floor)"
    return 1
}

check_alpine_base_version() {
    log "Checking Alpine Linux base version..."

    local current_patch="${ALPINE_PATCH_VERSION:?Alpine patch must be selected before checking freshness}"
    info "  ✓ Using version: ${current_patch}"

    local alpine_url="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}/releases/${ALPINE_ARCH}/"

    local latest_version
    latest_version=$(curl -sSfL "$alpine_url" 2>/dev/null | \
        grep -oE 'alpine-minirootfs-[0-9]+\.[0-9]+\.[0-9]+' | \
        sed 's/alpine-minirootfs-//' | \
        sort -V | tail -n1)

    if [[ -n "$latest_version" ]]; then
        info "  ✓ Latest Alpine minirootfs: $latest_version"

        if [[ "$latest_version" != "$current_patch" ]]; then
            warn "  ⚠️  Newer Alpine patch available: ${latest_version} (using ${current_patch})"
            return 1
        fi

        local latest_minor="${latest_version%.*}"
        if [[ "$latest_minor" != "$ALPINE_VERSION" ]]; then
            warn "  ⚠️  Alpine ${latest_minor} series available (using ${ALPINE_VERSION})"
            return 1
        fi
    else
        warn "  ⚠️  Could not check latest Alpine version (network issue?)"
    fi

    return 0
}

check_python_freshness() {
    local root="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
    local py
    if command -v python3 >/dev/null 2>&1; then
        py=python3
    elif command -v python >/dev/null 2>&1; then
        py=python
    else
        warn "Version freshness unavailable: Python is missing"
        return 2
    fi
    log "Checking every locked Python package against PyPI..."
    "$py" "$root/scripts/dependency_audit.py" --project-root "$root" --freshness
}

check_alpine_packages() {

    if [[ -z "${MOUNT_DIR:-}" ]] || [[ ! -d "$MOUNT_DIR" ]]; then
        error "  ❌ Cannot check Alpine packages — MOUNT_DIR not available"
        error "     The post-install gate cannot verify an unmounted chroot."
        return 1
    fi

    log "Checking Alpine package versions against minimum requirements..."

    local failures=0

    local redis_version python_version openssl_version hostapd_version unbound_version

    redis_version=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/redis-server --version 2>/dev/null | \
        sed -n 's/.*v=\([0-9.]*\).*/\1/p' || true)
    _assert_version "Redis" "$redis_version" "${REDIS_MIN_VERSION:-}" || failures=$((failures + 1))

    python_version=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 --version 2>/dev/null | \
        sed 's/Python //' || true)
    _assert_version "Python" "$python_version" "${PYTHON3_MIN_VERSION:-}" || failures=$((failures + 1))

    if ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk info -e \
        "py3-pip>=$PY3_PIP_MIN_VERSION" >/dev/null; then
        error "Installed py3-pip does not meet the Alpine minimum $PY3_PIP_MIN_VERSION"
        failures=$((failures + 1))
    fi

    openssl_version=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/openssl version 2>/dev/null | \
        sed 's/OpenSSL \([0-9.]*\).*/\1/' || true)
    _assert_version "OpenSSL" "$openssl_version" "${OPENSSL_MIN_VERSION:-}" || failures=$((failures + 1))

    hostapd_version=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/sbin/hostapd -v 2>&1 | \
        sed -n 's/.*hostapd v\([0-9.]*\).*/\1/p' | head -n1 || true)
    _assert_version "Hostapd" "$hostapd_version" "${HOSTAPD_MIN_VERSION:-}" || failures=$((failures + 1))

    unbound_version=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/sbin/unbound -V 2>/dev/null | \
        sed -n 's/.*Version \([0-9.]*\).*/\1/p' | head -n1 || true)
    _assert_version "Unbound" "$unbound_version" "${UNBOUND_MIN_VERSION:-}" || failures=$((failures + 1))

    if [[ "${BASH_REQUIRED:-0}" = "1" ]]; then
        if ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/test -x /bin/bash; then
            error "  ❌ /bin/bash missing — first-boot stage1 wrapper would fail"
            failures=$((failures + 1))
        else
            info "  ✓ /bin/bash present (BASH_REQUIRED)"
        fi
    fi

    if [[ "$failures" -gt 0 ]]; then
        error "  ❌ $failures package(s) below minimum version requirements"
        return 1
    fi

    return 0
}

check_firmware_urls() {
    log "Verifying firmware download URLs..."

    local firmware_urls=(
        "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/cypress/cyfmac43455-sdio.bin"
        "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/cypress/cyfmac43455-sdio.clm_blob"
        "https://github.com/RPi-Distro/firmware-nonfree/raw/bookworm/debian/config/brcm80211/brcm/brcmfmac43455-sdio.txt"
        "https://github.com/RPi-Distro/firmware-nonfree/raw/bookworm/debian/config/brcm80211/brcm/brcmfmac43455-sdio.raspberrypi,5-model-b.txt"
    )

    local failures=0
    for url in "${firmware_urls[@]}"; do
        local filename
        filename=$(basename "$url")
        if curl -sIf "$url" >/dev/null 2>&1; then
            info "  ✓ $filename accessible"
        else
            warn "  ⚠️  $filename NOT accessible: $url"
            failures=$((failures + 1))
        fi
    done

    if [[ "$failures" -gt 0 ]]; then
        warn "  ⚠️  $failures firmware URL(s) not accessible (build may use fallback)"
    else
        info "  ✓ All firmware URLs accessible"
    fi

    return 0
}

run_version_checks() {
    log "🔍 Running version and freshness checks..."

    local requirements_ok=0
    load_package_requirements || requirements_ok=1

    check_python_freshness "${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}/requirements.txt"
    check_firmware_urls

    if [[ "$requirements_ok" -ne 0 ]]; then
        warn "⚠️  Version checks completed, but package requirements failed to load"
        return 1
    fi

    log "✅ Version checks completed"
    return 0
}

run_post_install_checks() {
    log "🔍 Running post-installation version verification..."

    if ! load_package_requirements; then
        error "❌ Cannot load package requirements — refusing to verify against unknown floors"
        return 1
    fi

    if ! check_alpine_packages; then
        error "❌ Post-installation version check failed — build must abort"
        return 1
    fi

    log "✅ Post-installation checks completed"
}

