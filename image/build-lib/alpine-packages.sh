#!/bin/bash

# shellcheck source=./firmware-urls.sh
source "$(dirname "${BASH_SOURCE[0]}")/firmware-urls.sh"

_GADNET_FW_PINS="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/config/firmware-pins.conf"
if [ -f "$_GADNET_FW_PINS" ]; then
    # shellcheck source=/dev/null
    source "$_GADNET_FW_PINS"
fi
unset _GADNET_FW_PINS

ALPINE_PACKAGES_TMPFILES=""
alpine_packages_add_tmpfile() {
    ALPINE_PACKAGES_TMPFILES="$ALPINE_PACKAGES_TMPFILES $1"
}
alpine_packages_cleanup_tmpfiles() {
    if [ -n "$ALPINE_PACKAGES_TMPFILES" ]; then
        # shellcheck disable=SC2086
        rm -f $ALPINE_PACKAGES_TMPFILES 2>/dev/null || true
        ALPINE_PACKAGES_TMPFILES=""
    fi
}
trap alpine_packages_cleanup_tmpfiles EXIT INT TERM

verify_firmware_sha256() {
    local file="$1"
    local expected="$2"
    local description="$3"

    if [ -z "$expected" ]; then
        case "${GADNET_FW_ENFORCE_SHA256:-1}" in
            0|false|FALSE|no|NO|off|OFF)
                warn "SHA256 check skipped for $description (GADNET_FW_ENFORCE_SHA256=0 — local dev only)"
                warn "   Set GADNET_FW_SHA256_* env var before build to enforce integrity"
                return 0
                ;;
        esac
        error "CRITICAL: firmware SHA256 enforcement is on (default)"
        error "  but no hash was provided for $description"
        local actual_sha
        actual_sha=$(sha256sum "$file" 2>/dev/null | awk '{print $1}')
        if [ -n "$actual_sha" ]; then
            error "  Downloaded file SHA256: ${actual_sha}"
        fi
        error "  -> Verify upstream authenticity (PGP/git tag/vendor advisory),"
        error "     then pin via config/firmware-hashes.conf (run scripts/deployment/firmware-pin.sh)."
        error "  -> Or export GADNET_FW_ENFORCE_SHA256=0 for a local dev build."
        rm -f "$file"
        return 1
    fi

    local actual
    actual=$(sha256sum "$file" 2>/dev/null | awk '{print $1}')
    if [ "$actual" = "$expected" ]; then
        info "  ✓ SHA256 OK for $description"
        return 0
    fi

    error "CRITICAL: SHA256 mismatch for $description"
    error "  File:     $file"
    error "  Expected: $expected"
    error "  Actual:   $actual"
    rm -f "$file"
    return 1
}

RCLONE_UPSTREAM_VERSION="${RCLONE_UPSTREAM_VERSION:-1.76.0}"
RCLONE_UPSTREAM_SHA256="${RCLONE_UPSTREAM_SHA256:-ee169016675e23a69d77240565133ff7dbc9b33d16fa8f7053d4af39f1eaeb78}"

install_rclone_upstream() {
    local v="$RCLONE_UPSTREAM_VERSION"
    local name="rclone-v${v}-linux-arm64"
    local url="https://downloads.rclone.org/v${v}/${name}.zip"
    local zip_in_chroot="/tmp/${name}.zip"
    local zip="${MOUNT_DIR}${zip_in_chroot}"

    log "Installing rclone ${v} (upstream static arm64 release)..."
    mkdir -p "${MOUNT_DIR}/tmp"
    if ! curl -fsSL --retry 3 --retry-delay 5 -o "$zip" "$url"; then
        error "rclone download failed: $url"
        rm -f "$zip"
        return 1
    fi
    alpine_packages_add_tmpfile "$zip"
    local actual
    actual=$(sha256sum "$zip" | awk '{print $1}')
    if [ "$actual" != "$RCLONE_UPSTREAM_SHA256" ]; then
        error "CRITICAL: SHA256 mismatch for $url"
        error "  Expected: $RCLONE_UPSTREAM_SHA256"
        error "  Actual:   $actual"
        rm -f "$zip"
        return 1
    fi
    if ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/busybox unzip -p \
            "$zip_in_chroot" "${name}/rclone" > "${MOUNT_DIR}/usr/bin/rclone.new"; then
        error "rclone: could not extract ${name}/rclone from the archive"
        rm -f "${MOUNT_DIR}/usr/bin/rclone.new" "$zip"
        return 1
    fi
    rm -f "$zip"
    chmod 0755 "${MOUNT_DIR}/usr/bin/rclone.new"
    mv -f "${MOUNT_DIR}/usr/bin/rclone.new" "${MOUNT_DIR}/usr/bin/rclone"
    local reported
    reported=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/rclone version 2>/dev/null | head -1)
    if [ "$reported" != "rclone v${v}" ]; then
        error "rclone: installed binary reports '${reported}', expected 'rclone v${v}'"
        return 1
    fi
    info "  ✓ ${reported} installed at /usr/bin/rclone (SHA256 verified)"
}

apk_update_with_retry() {
    local max_retries=3
    local retry_count=0
    local retry_delay=5

    while [[ $retry_count -lt $max_retries ]]; do
        if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk update; then
            return 0
        fi
        retry_count=$((retry_count + 1))
        if [[ $retry_count -lt $max_retries ]]; then
            warn "Retry $retry_count/$max_retries: apk update failed, waiting ${retry_delay}s..."
            sleep $retry_delay
            retry_delay=$((retry_delay * 2))
        fi
    done
    return 1
}

apk_add_with_retry() {
    local description="$1"
    shift
    local packages=("$@")
    local max_retries=3
    local retry_count=0
    local retry_delay=5

    local cache_flag="--no-cache"
    if [[ "${APK_CACHE_MOUNTED:-false}" == "true" ]]; then
        cache_flag=""
    fi

    local stderr_file
    stderr_file="$(mktemp -t apk_add_with_retry.XXXXXX 2>/dev/null || echo "/tmp/apk_add_with_retry.$$")"
    # shellcheck disable=SC2064
    trap "rm -f '$stderr_file'" RETURN

    while [[ $retry_count -lt $max_retries ]]; do
        if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk add \
                ${cache_flag:+"$cache_flag"} "${packages[@]}" 2>"$stderr_file"; then
            [[ -s "$stderr_file" ]] && cat "$stderr_file" >&2
            return 0
        fi
        retry_count=$((retry_count + 1))
        if [[ $retry_count -lt $max_retries ]]; then
            warn "Retry $retry_count/$max_retries: $description failed"
            if [[ -s "$stderr_file" ]]; then
                warn "  apk stderr (attempt $retry_count):"
                sed 's/^/    | /' "$stderr_file" >&2
            fi
            chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk update || true
            sleep $retry_delay
            retry_delay=$((retry_delay * 2))
        fi
    done
    error "Failed to install $description after $max_retries attempts"
    if [[ -s "$stderr_file" ]]; then
        error "  Final apk stderr:"
        sed 's/^/    | /' "$stderr_file" >&2
    fi
    return 1
}

remove_build_deps_from_chroot() {
    log "🧹 Removing Python build toolchain (.build-deps virtual)..."
    if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk info -e .build-deps >/dev/null 2>&1; then
        if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk del .build-deps; then
            info "  ✓ .build-deps removed (toolchain teardown complete)"
        else
            warn "  ⚠ apk del .build-deps failed; toolchain remains in image"
            return 1
        fi
    else
        info "  ✓ .build-deps not installed (already removed or never wrapped)"
    fi

    local _build_stragglers=(python3-dev meson py3-meson-python)
    local _present=()
    local _pkg
    for _pkg in "${_build_stragglers[@]}"; do
        if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk info -e "$_pkg" >/dev/null 2>&1; then
            _present+=("$_pkg")
        fi
    done
    if (( ${#_present[@]} > 0 )); then
        log "🧹 Removing Python dev stragglers: ${_present[*]}"
        if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk del "${_present[@]}"; then
            info "  ✓ Python dev stragglers removed"
        else
            warn "  ⚠ apk del stragglers failed; will remain in image"
            return 1
        fi
    else
        info "  ✓ Python dev stragglers not present (already removed)"
    fi
    return 0
}

install_alpine_packages() {

    log "📦 Installing Alpine Linux packages..."

    log "Setting up APK cache for faster package installation..."
    if [[ -n "${APK_CACHE_DIR:-}" ]]; then
        mkdir -p "$MOUNT_DIR/var/cache/apk"
        if mount --bind "$APK_CACHE_DIR" "$MOUNT_DIR/var/cache/apk" 2>/dev/null; then
            export APK_CACHE_MOUNTED=true
            local cache_size; cache_size=$(du -sh "$APK_CACHE_DIR" 2>/dev/null | awk '{print $1}')
            info "  ✓ APK cache mounted ($cache_size) - subsequent builds will be 3-5 min faster"
        else
            warn "Failed to mount APK cache, continuing without cache"
            export APK_CACHE_MOUNTED=false
        fi
    else
        export APK_CACHE_MOUNTED=false
    fi

    log "Setting up Alpine repositories..."
    cat > "$MOUNT_DIR/etc/apk/repositories" << EOF
https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}/main
https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}/community
EOF

    log "Initializing apk package manager..."
    apk_update_with_retry || {
        error "Failed to update apk repositories"
        exit 1
    }

    log "Installing Raspberry Pi kernel and firmware..."
    info "  → linux-rpi: Raspberry Pi optimized kernel"
    info "  → raspberrypi-bootloader: All necessary firmware for RPi 5"
    info "  → WiFi firmware: brcm/cypress (built-in), ath10k/ath9k (USB dongles), rtl (Realtek)"
    info "  → Network firmware: rtl_nic (USB Ethernet), intel (Intel NICs)"

    local _linux_rpi_pin="${GADNET_LINUX_RPI_PIN-linux-rpi=~6.18}"
    local _bootloader_pin="${GADNET_RPI_BOOTLOADER_PIN-raspberrypi-bootloader}"
    [ "${_linux_rpi_pin}" = "linux-rpi" ] || info "  → kernel pin: ${_linux_rpi_pin}"
    apk_add_with_retry "Raspberry Pi kernel and firmware" \
        "${_linux_rpi_pin}" \
        "${_bootloader_pin}" \
        linux-firmware-brcm \
        linux-firmware-cypress \
        linux-firmware-ath10k \
        linux-firmware-ath9k_htc \
        linux-firmware-rtl_nic \
        linux-firmware-rtlwifi \
        linux-firmware-intel \
        linux-firmware-other \
        wireless-regdb \
        || exit 1

    log "Downloading WPA3-compatible WiFi firmware for Raspberry Pi 5..."
    info "  → Linux kernel firmware with SAE (WPA3) support"
    info "  → Enables WPA2/WPA3 transition mode for Setup AP"
    info "  → Required for ieee80211w (Management Frame Protection)"

    mkdir -p "$MOUNT_DIR/lib/firmware/brcm"
    mkdir -p "$MOUNT_DIR/lib/firmware/cypress"

    FIRMWARE_URL="$FW_URL_KERNEL_BRCM"
    FIRMWARE_DEST="$MOUNT_DIR/lib/firmware/cypress/cyfmac43455-sdio.bin"
    FIRMWARE_LINK="$MOUNT_DIR/lib/firmware/brcm/brcmfmac43455-sdio.bin"

    local brcm_backup=""
    local cypress_backup=""
    if [ -f "$FIRMWARE_LINK" ] && [ ! -L "$FIRMWARE_LINK" ]; then
        cp "$FIRMWARE_LINK" "${FIRMWARE_LINK}.pkg-original"
        brcm_backup="${FIRMWARE_LINK}.pkg-original"
    fi
    if [ -f "$FIRMWARE_DEST" ]; then
        cp "$FIRMWARE_DEST" "${FIRMWARE_DEST}.pkg-original"
        cypress_backup="${FIRMWARE_DEST}.pkg-original"
    fi

    local tmp_fw curl_err
    tmp_fw=$(mktemp)
    curl_err=$(mktemp)
    alpine_packages_add_tmpfile "$tmp_fw"
    alpine_packages_add_tmpfile "$curl_err"
    if curl -fsL -o "$tmp_fw" "$FIRMWARE_URL" 2>"$curl_err"; then
        local fw_size
        fw_size=$(stat -c%s "$tmp_fw" 2>/dev/null || echo 0)
        if [ "$fw_size" -le 400000 ]; then
            warn "⚠️  Downloaded firmware too small (${fw_size} bytes, expected >400KB) — likely an error page or partial download"
            rm -f "$tmp_fw"
        elif ! verify_firmware_sha256 "$tmp_fw" "${GADNET_FW_SHA256_BRCM:-}" "kernel.org brcm firmware"; then
            :
        else
            mv "$tmp_fw" "$FIRMWARE_DEST"
            chmod 644 "$FIRMWARE_DEST"
            ln -sf "../cypress/cyfmac43455-sdio.bin" "$FIRMWARE_LINK"
            info "✅ WPA3 WiFi firmware installed (linux-firmware cyfmac43455, ${fw_size} bytes)"
            info "   → SAE/WPA3 support enabled"
        fi
    else
        rm -f "$tmp_fw"
        warn "⚠️  Could not download linux-firmware WPA3 firmware from $FIRMWARE_URL"
        if [ -s "$curl_err" ]; then
            warn "   curl stderr:"
            sed 's/^/     | /' "$curl_err" >&2
        fi
    fi

    if [ ! -f "$FIRMWARE_DEST" ] || [ "$(stat -c%s "$FIRMWARE_DEST" 2>/dev/null || echo 0)" -lt 400000 ]; then
        FIRMWARE_URL_FALLBACK="$FW_URL_RPI_NONFREE_BRCM"
        info "  Trying fallback firmware from RPi-Distro/firmware-nonfree..."
        local tmp_fw_fb fb_curl_err
        tmp_fw_fb=$(mktemp)
        fb_curl_err=$(mktemp)
        alpine_packages_add_tmpfile "$tmp_fw_fb"
        alpine_packages_add_tmpfile "$fb_curl_err"
        if curl -fsL -o "$tmp_fw_fb" "$FIRMWARE_URL_FALLBACK" 2>"$fb_curl_err"; then
            local fb_size
            fb_size=$(stat -c%s "$tmp_fw_fb" 2>/dev/null || echo 0)
            if [ "$fb_size" -le 400000 ]; then
                warn "⚠️  Fallback firmware too small (${fb_size} bytes, expected >400KB) — likely an error page or partial download"
                rm -f "$tmp_fw_fb"
            elif ! verify_firmware_sha256 "$tmp_fw_fb" "${GADNET_FW_SHA256_BRCM_FALLBACK:-}" "RPi-Distro brcm firmware"; then
                :
            else
                mv "$tmp_fw_fb" "$FIRMWARE_DEST"
                chmod 644 "$FIRMWARE_DEST"
                ln -sf "../cypress/cyfmac43455-sdio.bin" "$FIRMWARE_LINK"
                info "✅ WPA3 WiFi firmware installed (RPi-Distro fallback, ${fb_size} bytes)"
                info "   → SAE/WPA3 support enabled"
            fi
        else
            rm -f "$tmp_fw_fb"
            warn "⚠️  Could not download fallback firmware from $FIRMWARE_URL_FALLBACK"
            if [ -s "$fb_curl_err" ]; then
                warn "   curl stderr:"
                sed 's/^/     | /' "$fb_curl_err" >&2
            fi
        fi
    fi

    if [ ! -f "$FIRMWARE_DEST" ] || \
       [ "$(stat -c%s "$FIRMWARE_DEST" 2>/dev/null || echo 0)" -lt 400000 ]; then
        if [ "${GADNET_FW_OPTIONAL:-0}" = "1" ]; then
            warn "WPA3 firmware unavailable; continuing because GADNET_FW_OPTIONAL=1"
            warn "   Image will ship Alpine default firmware (WPA2 only)"
        else
            error "WPA3 firmware download failed for both primary and fallback URLs"
            error "  Primary:  $FIRMWARE_URL"
            error "  Fallback: $FIRMWARE_URL_FALLBACK"
            error "  Set GADNET_FW_OPTIONAL=1 to ship a WPA2-only image instead."
            return 1
        fi
    fi

    log "Downloading enhanced WiFi clm_blob for Raspberry Pi 5..."
    info "  → Improves channel availability and reduces 'limited channels' warnings"

    CLM_URL="$FW_URL_KERNEL_CLM"
    CLM_DEST="$MOUNT_DIR/lib/firmware/cypress/cyfmac43455-sdio.clm_blob"
    CLM_LINK="$MOUNT_DIR/lib/firmware/brcm/brcmfmac43455-sdio.clm_blob"

    local tmp_clm clm_curl_err
    tmp_clm=$(mktemp)
    clm_curl_err=$(mktemp)
    alpine_packages_add_tmpfile "$tmp_clm"
    alpine_packages_add_tmpfile "$clm_curl_err"
    if curl -fsL -o "$tmp_clm" "$CLM_URL" 2>"$clm_curl_err"; then
        local clm_size
        clm_size=$(stat -c%s "$tmp_clm" 2>/dev/null || echo 0)
        if [ "$clm_size" -le 1024 ]; then
            warn "⚠️  Downloaded clm_blob too small (${clm_size} bytes, expected >1KB) — keeping package version"
            rm -f "$tmp_clm"
        elif ! verify_firmware_sha256 "$tmp_clm" "${GADNET_FW_SHA256_CLM:-}" "clm_blob"; then
            :
        else
            mv "$tmp_clm" "$CLM_DEST"
            chmod 644 "$CLM_DEST"
            ln -sf "../cypress/cyfmac43455-sdio.clm_blob" "$CLM_LINK"
            info "✅ WiFi clm_blob installed successfully (${clm_size} bytes)"
        fi
    else
        rm -f "$tmp_clm"
        warn "⚠️  Could not download clm_blob from $CLM_URL (non-critical)"
        if [ -s "$clm_curl_err" ]; then
            warn "   curl stderr:"
            sed 's/^/     | /' "$clm_curl_err" >&2
        fi
        warn "   WiFi will work but may have limited channel availability"
    fi

    NVRAM_URL="$FW_URL_RPI_NONFREE_NVRAM"
    NVRAM_DEST="$MOUNT_DIR/lib/firmware/cypress/cyfmac43455-sdio.txt"

    local tmp_nvram nvram_curl_err
    tmp_nvram=$(mktemp)
    nvram_curl_err=$(mktemp)
    alpine_packages_add_tmpfile "$tmp_nvram"
    alpine_packages_add_tmpfile "$nvram_curl_err"
    if curl -fsL -o "$tmp_nvram" "$NVRAM_URL" 2>"$nvram_curl_err"; then
        local nvram_size
        nvram_size=$(stat -c%s "$tmp_nvram" 2>/dev/null || echo 0)
        if [ "$nvram_size" -le 100 ]; then
            warn "⚠️  Downloaded NVRAM config too small (${nvram_size} bytes, expected >100B) — keeping package version"
            rm -f "$tmp_nvram"
        elif ! verify_firmware_sha256 "$tmp_nvram" "${GADNET_FW_SHA256_NVRAM:-}" "NVRAM config"; then
            :
        else
            mv "$tmp_nvram" "$NVRAM_DEST"
            chmod 644 "$NVRAM_DEST"
            ln -sf "../cypress/cyfmac43455-sdio.txt" "$MOUNT_DIR/lib/firmware/brcm/brcmfmac43455-sdio.txt"
            info "✅ WiFi NVRAM config installed (${nvram_size} bytes)"
        fi
    else
        rm -f "$tmp_nvram"
        warn "⚠️  Could not download NVRAM config from $NVRAM_URL (using default)"
        if [ -s "$nvram_curl_err" ]; then
            warn "   curl stderr:"
            sed 's/^/     | /' "$nvram_curl_err" >&2
        fi
    fi

    RPI5_NVRAM_DEST="$MOUNT_DIR/lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,5-model-b.txt"
    if [ -f "$MOUNT_DIR/lib/firmware/brcm/brcmfmac43455-sdio.txt" ] || [ -L "$MOUNT_DIR/lib/firmware/brcm/brcmfmac43455-sdio.txt" ]; then
        ln -sf "brcmfmac43455-sdio.txt" "$RPI5_NVRAM_DEST"
        info "✅ WiFi RPi5 NVRAM config linked to generic NVRAM"
    else
        warn "⚠️  Generic NVRAM not found — RPi5 NVRAM not created"
    fi

    log "Validating WiFi firmware integrity..."
    local final_brcm="$MOUNT_DIR/lib/firmware/brcm/brcmfmac43455-sdio.bin"
    local final_size=0

    info "  Firmware diagnostics:"
    for f in "$MOUNT_DIR/lib/firmware/brcm/brcmfmac43455-sdio"* \
             "$MOUNT_DIR/lib/firmware/cypress/cyfmac43455-sdio"*; do
        [ -e "$f" ] && info "    $(ls -ld -- "$f")"
    done

    if [ -L "$final_brcm" ]; then
        local link_target; link_target=$(readlink "$final_brcm")
        if [ -e "$final_brcm" ]; then
            final_size=$(stat -Lc%s "$final_brcm" 2>/dev/null || echo 0)
            info "  Symlink $final_brcm -> $link_target (${final_size} bytes, target exists)"
        else
            warn "  Broken symlink: $final_brcm -> $link_target (target does NOT exist)"
            if [ -f "$MOUNT_DIR/lib/firmware/cypress/cyfmac43455-sdio.bin" ]; then
                local cy_fix_size; cy_fix_size=$(stat -c%s "$MOUNT_DIR/lib/firmware/cypress/cyfmac43455-sdio.bin" 2>/dev/null || echo 0)
                if [ "$cy_fix_size" -gt 400000 ]; then
                    rm -f "$final_brcm"
                    ln -sf "../cypress/cyfmac43455-sdio.bin" "$final_brcm"
                    final_size=$cy_fix_size
                    info "  [OK] Repaired broken symlink from cypress firmware (${cy_fix_size} bytes)"
                fi
            fi
        fi
    elif [ -f "$final_brcm" ]; then
        final_size=$(stat -c%s "$final_brcm" 2>/dev/null || echo 0)
    fi

    if [ "$final_size" -lt 400000 ]; then
        error "CRITICAL: brcmfmac43455-sdio.bin is invalid or missing (${final_size} bytes)"
        if [ -n "$brcm_backup" ] && [ -f "$brcm_backup" ]; then
            local backup_size; backup_size=$(stat -c%s "$brcm_backup" 2>/dev/null || echo 0)
            if [ "$backup_size" -gt 400000 ]; then
                rm -f "$final_brcm"
                cp "$brcm_backup" "$final_brcm"
                info "  Restored firmware from package backup (${backup_size} bytes)"
            elif [ "$backup_size" -gt 10240 ]; then
                rm -f "$final_brcm"
                cp "$brcm_backup" "$final_brcm"
                warn "  Restored small package firmware (${backup_size} bytes) - WPA2 only"
            fi
        fi
        if [ -n "$cypress_backup" ] && [ -f "$cypress_backup" ]; then
            local cy_backup_size; cy_backup_size=$(stat -c%s "$cypress_backup" 2>/dev/null || echo 0)
            if [ "$cy_backup_size" -gt 400000 ] && [ ! -f "$FIRMWARE_DEST" ]; then
                cp "$cypress_backup" "$FIRMWARE_DEST"
                info "  Restored cypress firmware from package backup (${cy_backup_size} bytes)"
            fi
        fi

        local restored_size=0
        if [ -e "$final_brcm" ]; then
            restored_size=$(stat -Lc%s "$final_brcm" 2>/dev/null || echo 0)
        fi
        if [ "$restored_size" -gt 10240 ]; then
            warn "  Firmware restored but small (${restored_size} bytes) - WiFi will work (WPA2)"
            warn "  Stage 1 deferred install will attempt to get full WPA3 firmware"
        else
            error "  FIRMWARE STILL INVALID after restore attempts (${restored_size} bytes)"
            error "  WiFi will rely on Stage 1 deferred firmware installation"
        fi
    else
        info "  ✓ Final firmware validation passed (${final_size} bytes)"
    fi

    log "Verifying WiFi firmware installation..."
    local fw_count; fw_count=$(find "$MOUNT_DIR/lib/firmware/brcm" -name "brcmfmac43455*" 2>/dev/null | wc -l)
    info "  → Found $fw_count brcmfmac43455 firmware files in brcm/"
    local cy_count; cy_count=$(find "$MOUNT_DIR/lib/firmware/cypress" -name "cyfmac43455*" 2>/dev/null | wc -l)
    info "  → Found $cy_count cyfmac43455 firmware files in cypress/"

    log "Attempting to install raspberrypi package (RP1 modules)..."
    apk_add_with_retry "raspberrypi RP1 modules" raspberrypi 2>/dev/null || {
        warn "raspberrypi package not available - will configure RP1 modules manually"
    }

    log "Creating intelligent RP1 module loader for Raspberry Pi 5..."
    info "  → Alpine Linux kernel 6.12 has LIMITED RP1 support"
    info "  → Full RP1 support available in kernel 6.17+ (released Sep 2025)"
    info "  → Alpine stable will include this in future releases (3.23+ or when next LTS kernel adopted)"
    info "  → Creating intelligent loader that handles different kernel versions"

    mkdir -p "$MOUNT_DIR/usr/local/bin"
    cat > "$MOUNT_DIR/usr/local/bin/load-rp1-modules.sh" << 'RPIEOF'
#!/bin/sh
# Intelligent RP1 module loader for Raspberry Pi 5
# Loads modules only if they exist in the current kernel

# Check if running on Raspberry Pi 5
if [ ! -f /proc/device-tree/model ] || ! grep -qi "Raspberry Pi 5" /proc/device-tree/model 2>/dev/null; then
    exit 0  # Not RPi5, nothing to do
fi

# Try to load each RP1 module if it exists
# Order is important: rp1_firmware -> rp1 -> rp1_pio
for module in rp1_firmware rp1 rp1_pio; do
    if modinfo "$module" >/dev/null 2>&1; then
        if ! [ -d "/sys/module/$module" ]; then
            modprobe "$module" 2>/dev/null || true
        fi
    fi
done
RPIEOF

    chmod +x "$MOUNT_DIR/usr/local/bin/load-rp1-modules.sh"

    info "✅ RP1 intelligent module loader created"
    info "   → Will be called during first-boot to load available RP1 modules"

    log "Installing essential system packages..."
    apk_add_with_retry "essential system packages" \
        alpine-base \
        alpine-conf \
        openrc \
        util-linux \
        coreutils \
        busybox \
        kmod \
        openssh \
        rsync \
        shadow \
        "openssl>=3.5.10-r0" \
        gpg \
        gpg-agent \
        ca-certificates \
        curl \
        bash \
        ethtool \
        iproute2 \
        iproute2-tc \
        wireguard-tools \
        net-tools \
        bridge-utils \
        pciutils \
        usbutils \
        dosfstools \
        e2fsprogs \
        e2fsprogs-extra \
        gettext \
        || exit 1
    install_rclone_upstream || exit 1

    log "Configuring brcmfmac WiFi driver options for Raspberry Pi 5..."
    info "  → Improves WiFi stability by disabling roaming and problematic features"

    mkdir -p "$MOUNT_DIR/etc/modprobe.d"
    cat > "$MOUNT_DIR/etc/modprobe.d/brcmfmac.conf" << 'EOF'
# Broadcom WiFi driver configuration for Raspberry Pi 5 (BCM43455/CYW43455)
# Reference: https://gitlab.alpinelinux.org/alpine/aports/-/issues/15318
options brcmfmac roamoff=1 feature_disable=0x282000
EOF
    chmod 644 "$MOUNT_DIR/etc/modprobe.d/brcmfmac.conf"
    info "✅ brcmfmac WiFi driver configured"

    _ensure_module_in_etc_modules() {
        local module="$1"
        local file="$MOUNT_DIR/etc/modules"
        grep -qxF -- "$module" "$file" 2>/dev/null || echo "$module" >> "$file"
    }

    log "Configuring WiFi modules for automatic loading..."
    _ensure_module_in_etc_modules "cfg80211"
    _ensure_module_in_etc_modules "brcmutil"
    _ensure_module_in_etc_modules "brcmfmac"
    _ensure_module_in_etc_modules "br_netfilter"
    info "✅ WiFi modules configured for automatic loading"

    log "Configuring USB Ethernet drivers for automatic loading..."
    info "  → RTL8156/RTL8153 USB Ethernet (2.5G HAT support)"
    info "  → Generic USB CDC Ethernet"

    for _usb_net_mod in r8152 r8153_ecm usbnet cdc_ether cdc_ncm cdc_eem \
                        cdc_subset asix ax88179_178a rndis_host ipheth mii; do
        _ensure_module_in_etc_modules "$_usb_net_mod"
    done
    _ensure_module_in_etc_modules "nf_conntrack"
    _ensure_module_in_etc_modules "nf_nat"
    _ensure_module_in_etc_modules "br_netfilter"
    _ensure_module_in_etc_modules "bridge"

    mkdir -p "$MOUNT_DIR/etc/modules-load.d"

    log "Copying USB ethernet module configuration from template..."
    cp "$PROJECT_ROOT/router/system/modules-load.d/usb-ethernet.conf" "$MOUNT_DIR/etc/modules-load.d/usb-ethernet.conf"

    if command -v dos2unix >/dev/null 2>&1; then
        dos2unix "$MOUNT_DIR/etc/modules-load.d/usb-ethernet.conf" 2>/dev/null || true
    fi

    chmod 644 "$MOUNT_DIR/etc/modules-load.d/usb-ethernet.conf"

    log "Copying WiFi modules-load.d configuration from template..."
    cp "$PROJECT_ROOT/router/system/modules-load.d/wifi.conf" "$MOUNT_DIR/etc/modules-load.d/wifi.conf"
    if command -v dos2unix >/dev/null 2>&1; then
        dos2unix "$MOUNT_DIR/etc/modules-load.d/wifi.conf" 2>/dev/null || true
    fi
    chmod 644 "$MOUNT_DIR/etc/modules-load.d/wifi.conf"
    if [ ! -r "$MOUNT_DIR/etc/modules-load.d/wifi.conf" ]; then
        error "Failed to create modules-load.d/wifi.conf"
        exit 1
    fi

    if [ ! -r "$MOUNT_DIR/etc/modules-load.d/usb-ethernet.conf" ]; then
        error "Failed to create usb-ethernet.conf"
        exit 1
    fi

    info "✅ USB Ethernet modules configured for automatic loading"
    info "   → r8152 (Realtek RTL8156 2.5G USB Ethernet)"
    info "   → usbnet (USB network framework)"
    info "   → cdc_ether (CDC Ethernet support)"
    info "   → mii (MII transceiver support)"

    log "Configuring sysctl for bridge netfilter (enables iptables on bridges)..."
    mkdir -p "$MOUNT_DIR/etc/sysctl.d"

    log "Copying sysctl bridge-netfilter configuration from template..."
    cp "$PROJECT_ROOT/router/system/sysctl.d/05-bridge-netfilter.conf" "$MOUNT_DIR/etc/sysctl.d/05-bridge-netfilter.conf"

    if command -v dos2unix >/dev/null 2>&1; then
        dos2unix "$MOUNT_DIR/etc/sysctl.d/05-bridge-netfilter.conf" 2>/dev/null || true
    fi

    chmod 644 "$MOUNT_DIR/etc/sysctl.d/05-bridge-netfilter.conf"

    if [ ! -r "$MOUNT_DIR/etc/sysctl.d/05-bridge-netfilter.conf" ]; then
        error "Failed to create sysctl.d/05-bridge-netfilter.conf"
        exit 1
    fi

    info "✅ Bridge netfilter sysctl configured"
    info "   → net.bridge.bridge-nf-call-iptables = 1"
    info "   → net.bridge.bridge-nf-call-ip6tables = 1"
    info "   → net.bridge.bridge-nf-call-arptables = 1"

    log "Copying sysctl network-security configuration from template..."
    cp "$PROJECT_ROOT/router/system/sysctl.d/50-network-security.conf" "$MOUNT_DIR/etc/sysctl.d/50-network-security.conf"

    if command -v dos2unix >/dev/null 2>&1; then
        dos2unix "$MOUNT_DIR/etc/sysctl.d/50-network-security.conf" 2>/dev/null || true
    fi

    chmod 644 "$MOUNT_DIR/etc/sysctl.d/50-network-security.conf"

    if [ ! -r "$MOUNT_DIR/etc/sysctl.d/50-network-security.conf" ]; then
        error "Failed to create sysctl.d/50-network-security.conf"
        exit 1
    fi

    info "✅ Network security sysctl configured"
    info "   → net.ipv4.ip_forward = 1 / net.ipv6.conf.all.forwarding = 1"
    info "   → rp_filter=1, accept_ra=0, accept_redirects=0, send_redirects=0"

    cp "$PROJECT_ROOT/router/system/sysctl.d/60-gadnet-continuity.conf" "$MOUNT_DIR/etc/sysctl.d/60-gadnet-continuity.conf"
    if command -v dos2unix >/dev/null 2>&1; then
        dos2unix "$MOUNT_DIR/etc/sysctl.d/60-gadnet-continuity.conf" 2>/dev/null || true
    fi
    chmod 644 "$MOUNT_DIR/etc/sysctl.d/60-gadnet-continuity.conf"
    info "   → kernel.panic_on_oops = 1"

    log "Copying sysctl kernel-printk configuration from template..."
    cp "$PROJECT_ROOT/router/system/sysctl.d/10-kernel-printk.conf" "$MOUNT_DIR/etc/sysctl.d/10-kernel-printk.conf"

    local _printk_level="${KERNEL_PRINTK_CONSOLE_LEVEL:-4}"
    if [ "${BOOT_CONSOLE_VERBOSE:-false}" = "true" ]; then
        _printk_level="${BOOT_CONSOLE_LOGLEVEL:-7}"
    fi
    case "$_printk_level" in
        [1-8]) : ;;
        *)
            warn "  Invalid KERNEL_PRINTK_CONSOLE_LEVEL '$_printk_level' - using 4"
            _printk_level=4
            ;;
    esac
    sed -i "s|^kernel.printk = .*|kernel.printk = ${_printk_level} 4 1 ${_printk_level}|"         "$MOUNT_DIR/etc/sysctl.d/10-kernel-printk.conf"

    if command -v dos2unix >/dev/null 2>&1; then
        dos2unix "$MOUNT_DIR/etc/sysctl.d/10-kernel-printk.conf" 2>/dev/null || true
    fi

    chmod 644 "$MOUNT_DIR/etc/sysctl.d/10-kernel-printk.conf"

    if [ ! -r "$MOUNT_DIR/etc/sysctl.d/10-kernel-printk.conf" ]; then
        error "Failed to create sysctl.d/10-kernel-printk.conf"
        exit 1
    fi

    info "✅ Kernel printk sysctl configured"
    info "   → kernel.printk console level = ${_printk_level}"

    log "Creating modules-load.d configuration for early bridge module loading..."
    mkdir -p "$MOUNT_DIR/etc/modules-load.d"

    log "Copying modules-load.d bridge-netfilter configuration from template..."
    cp "$PROJECT_ROOT/router/system/modules-load.d/bridge-netfilter.conf" "$MOUNT_DIR/etc/modules-load.d/bridge-netfilter.conf"

    if command -v dos2unix >/dev/null 2>&1; then
        dos2unix "$MOUNT_DIR/etc/modules-load.d/bridge-netfilter.conf" 2>/dev/null || true
    fi

    chmod 644 "$MOUNT_DIR/etc/modules-load.d/bridge-netfilter.conf"

    if [ ! -r "$MOUNT_DIR/etc/modules-load.d/bridge-netfilter.conf" ]; then
        error "Failed to create modules-load.d/bridge-netfilter.conf"
        exit 1
    fi

    info "✅ Bridge modules configured for early loading"
    info "   → br_netfilter will load before sysctl service"
    info "   → Prevents 'sysctl: unable to configure kernel parameters' error"

    log "Copying rpi-rng modules-load.d configuration..."
    cp "$PROJECT_ROOT/router/system/modules-load.d/rpi-rng.conf" "$MOUNT_DIR/etc/modules-load.d/rpi-rng.conf"

    if command -v dos2unix >/dev/null 2>&1; then
        dos2unix "$MOUNT_DIR/etc/modules-load.d/rpi-rng.conf" 2>/dev/null || true
    fi

    chmod 644 "$MOUNT_DIR/etc/modules-load.d/rpi-rng.conf"

    if [ ! -r "$MOUNT_DIR/etc/modules-load.d/rpi-rng.conf" ]; then
        error "Failed to create modules-load.d/rpi-rng.conf"
        exit 1
    fi

    info "✅ Hardware RNG configured for early loading"
    info "   → bcm2835-rng (BCM2712 HWRNG seeds kernel CRNG before keygen)"

    log "Copying rpi-fan modules-load.d configuration..."
    if ! find "$MOUNT_DIR/lib/modules" -name 'pwm-fan.ko*' 2>/dev/null | grep -q .; then
        error "pwm-fan kernel module missing from linux-rpi - Pi 5 fan would run at full speed"
        exit 1
    fi
    cp "$PROJECT_ROOT/router/system/modules-load.d/rpi-fan.conf" "$MOUNT_DIR/etc/modules-load.d/rpi-fan.conf"

    if command -v dos2unix >/dev/null 2>&1; then
        dos2unix "$MOUNT_DIR/etc/modules-load.d/rpi-fan.conf" 2>/dev/null || true
    fi

    chmod 644 "$MOUNT_DIR/etc/modules-load.d/rpi-fan.conf"

    if [ ! -r "$MOUNT_DIR/etc/modules-load.d/rpi-fan.conf" ]; then
        error "Failed to create modules-load.d/rpi-fan.conf"
        exit 1
    fi

    info "✅ Fan module configured for early loading"
    info "   → pwm_fan (Pi 5 cooler follows the DT fan curve instead of full speed)"

    if ! find "$MOUNT_DIR/lib/modules" -name 'vc4.ko*' 2>/dev/null | grep -q .; then
        error "vc4 kernel module missing from linux-rpi - local configuration GUI cannot detect a display"
        exit 1
    fi
    if ! find "$MOUNT_DIR/lib/modules" -name 'i2c-brcmstb.ko*' 2>/dev/null | grep -q . &&
        ! grep -q '/i2c-brcmstb.ko' "$MOUNT_DIR"/lib/modules/*/modules.builtin 2>/dev/null; then
        error "i2c-brcmstb missing from linux-rpi - vc4 HDMI would defer forever and blank the screen"
        exit 1
    fi
    if ! find "$MOUNT_DIR/lib/modules" -name 'snd-soc-hdmi-codec.ko*' 2>/dev/null | grep -q . &&
        ! grep -q '/snd-soc-hdmi-codec.ko' "$MOUNT_DIR"/lib/modules/*/modules.builtin 2>/dev/null; then
        error "snd-soc-hdmi-codec missing from linux-rpi - vc4 HDMI with audio would defer forever and blank the screen"
        exit 1
    fi
    rm -f "$MOUNT_DIR/etc/modules-load.d/rpi-display.conf"
    info "✅ vc4 present (loaded on demand by the local configuration launcher)"

    log "Enabling rc_parallel and clearing rc_shell_timeout in /etc/rc.conf..."
    if [ ! -f "$MOUNT_DIR/etc/rc.conf" ]; then
        touch "$MOUNT_DIR/etc/rc.conf"
    fi

    if grep -qE '^[[:space:]]*#*[[:space:]]*rc_parallel=' "$MOUNT_DIR/etc/rc.conf"; then
        sed -i -E 's|^[[:space:]]*#*[[:space:]]*rc_parallel=.*|rc_parallel="YES"|' \
            "$MOUNT_DIR/etc/rc.conf"
    else
        echo 'rc_parallel="YES"' >> "$MOUNT_DIR/etc/rc.conf"
    fi

    if grep -qE '^[[:space:]]*#*[[:space:]]*rc_shell_timeout=' "$MOUNT_DIR/etc/rc.conf"; then
        sed -i -E 's|^[[:space:]]*#*[[:space:]]*rc_shell_timeout=.*|rc_shell_timeout=0|' \
            "$MOUNT_DIR/etc/rc.conf"
    else
        echo 'rc_shell_timeout=0' >> "$MOUNT_DIR/etc/rc.conf"
    fi

    info "✅ OpenRC parallel service start enabled (BSP-INITD-02)"
    info "   → rc_parallel=YES; need-chain still enforces hard ordering"

    local _inittab="$MOUNT_DIR/etc/inittab"
    log "Ensuring console gettys (tty1 HDMI + ttyAMA0 serial) in /etc/inittab..."
    if [ ! -f "$_inittab" ]; then
        warn "  ⚠ /etc/inittab missing in rootfs — creating a minimal OpenRC inittab"
        {
            echo '::sysinit:/usr/local/sbin/gadnet-console-guard'
            echo '::sysinit:/sbin/openrc sysinit'
            echo '::sysinit:/sbin/openrc boot'
            echo '::once:/usr/local/sbin/gadnet-run-default'
            echo '::ctrlaltdel:/sbin/reboot'
            echo '::shutdown:/sbin/openrc shutdown'
        } > "$_inittab"
    fi
    if ! grep -qE '^[[:space:]]*tty1::respawn:.*getty' "$_inittab"; then
        echo 'tty1::respawn:/sbin/getty 38400 tty1' >> "$_inittab"
        info "  ✓ added tty1 getty to /etc/inittab"
    else
        info "  ✓ tty1 getty already present"
    fi
    if ! grep -qE '^[[:space:]]*ttyAMA0::respawn:.*getty' "$_inittab"; then
        echo 'ttyAMA0::respawn:/sbin/getty -L 115200 ttyAMA0 vt100' >> "$_inittab"
        info "  ✓ added ttyAMA0 serial getty to /etc/inittab"
    else
        info "  ✓ ttyAMA0 serial getty already present"
    fi
    local _securetty="$MOUNT_DIR/etc/securetty"
    touch "$_securetty"
    for _tty in tty1 ttyAMA0; do
        grep -qxE "[[:space:]]*$_tty" "$_securetty" || echo "$_tty" >> "$_securetty"
    done
    info "✅ Console gettys guaranteed (tty1 + ttyAMA0); securetty updated"

    log "Installing gadnet-run-default + gadnet-console-guard (console-always-available)..."
    mkdir -p "$MOUNT_DIR/usr/local/sbin"

    cat > "$MOUNT_DIR/usr/local/sbin/gadnet-run-default" <<'GADNET_RUN_DEFAULT_EOF'
#!/bin/sh
# gadnet-run-default - inittab ::once wrapper for the OpenRC default runlevel.
# Replaces `::wait:/sbin/openrc default` so busybox init reaches the ::respawn
# getty entries immediately instead of blocking until every default-runlevel
# service settles (incident 2026-07-02: one wedged start() = no login prompt).
# The settled marker feeds gadnet-console-guard, gadnet-boot-progress and
# gadnet-net-recovery.
mkdir -p /run/gadnet 2>/dev/null || true
/sbin/openrc default
rc=$?
: > /run/gadnet/default-settled
echo "gadnet-run-default: default runlevel settled (rc=$rc)" > /dev/kmsg 2>/dev/null || true
[ -x /opt/gadnet/scripts/lib/boot-breadcrumb.sh ] && \
    /opt/gadnet/scripts/lib/boot-breadcrumb.sh default-settled 2>/dev/null
exit $rc
GADNET_RUN_DEFAULT_EOF
    chmod 755 "$MOUNT_DIR/usr/local/sbin/gadnet-run-default"

    cat > "$MOUNT_DIR/usr/local/sbin/gadnet-console-guard" <<'GADNET_CONSOLE_GUARD_EOF'
#!/bin/sh
# gadnet-console-guard - guarantee a console login even when boot hangs.
# Invoked as the FIRST ::sysinit entry in /etc/inittab. Forks a detached
# worker and exits 0 immediately so busybox init's sysinit phase is never
# blocked. Uses only busybox tools and never depends on the overlay, OpenRC
# health, or /opt — it must work on the worst boot this device can have.
#
# Worker behaviour:
#   - wait for /run/gadnet/default-settled (written by gadnet-run-default);
#   - deadline: CONSOLE_GUARD_TIMEOUT_SEC (provisioned device, default 900s)
#     or CONSOLE_GUARD_FIRSTBOOT_TIMEOUT_SEC (factory Stage 1 legitimately
#     holds the boot runlevel for many minutes - default 2400s > the 1800s
#     Stage 1 timeout in init.d/first-boot); the count restarts while the
#     local first-boot configuration screen or console chooser is open,
#     because an operator is at the console and that screen has no deadline;
#   - on deadline: diagnostic banner to tty1 + emergency gettys on tty1 and
#     ttyAMA0, supervised until the runlevel settles. A getty is never
#     spawned while another getty owns the tty, and on handover only
#     still-at-prompt gettys (comm == getty) are reaped so a logged-in
#     emergency session is never killed.

CONSOLE_GUARD_TIMEOUT_SEC=900
CONSOLE_GUARD_FIRSTBOOT_TIMEOUT_SEC=2400
# Parsed, never executed: the web process writes system.conf (SE-02).
if [ -r /opt/gadnet/scripts/lib/load-system-conf.sh ]; then
    . /opt/gadnet/scripts/lib/load-system-conf.sh
    load_system_conf_file /etc/gadnet/system.conf 2>/dev/null
fi

_cg_kmsg() {
    echo "gadnet-console-guard: $*" > /dev/kmsg 2>/dev/null || true
}

_cg_list_dir() {
    ls "$1" 2>/dev/null | tr '\n' ' '
}

_cg_banner() {
    {
        echo ""
        echo "=================================================================="
        echo " GADNET: boot did NOT complete within ${_cg_deadline}s"
        echo " Started services: $(_cg_list_dir /run/openrc/started)"
        [ -d /run/openrc/failed ] && \
            echo " Failed services:  $(_cg_list_dir /run/openrc/failed)"
        for _m in gadnet-overlay-degraded gadnet-recovery-mode gadnet-degraded-mode; do
            [ -e "/run/$_m" ] && echo " Marker: /run/$_m"
        done
        echo " Evidence: dmesg | tail -50 ; /var/lib/gadnet/boot-stages.log"
        echo " Emergency login started on this console and serial ttyAMA0"
        echo " (115200 8N1). Press Enter for a prompt."
        echo "=================================================================="
    } > /dev/tty1 2>/dev/null || true
}

_cg_tty_has_getty() {
    pgrep -f "getty.*$1" >/dev/null 2>&1
}

_cg_reap_if_at_prompt() {
    # Kill our emergency getty only while it is still a getty (login prompt
    # untouched). Once a user logs in the same PID execs login/ash - leave it.
    [ -n "$1" ] || return 0
    if [ "$(cat "/proc/$1/comm" 2>/dev/null)" = "getty" ]; then
        kill "$1" 2>/dev/null || true
    fi
}

_cg_worker() {
    _cg_deadline="$CONSOLE_GUARD_TIMEOUT_SEC"
    if [ ! -f /etc/gadnet/.first-boot-completed ]; then
        _cg_deadline="$CONSOLE_GUARD_FIRSTBOOT_TIMEOUT_SEC"
    fi

    _waited=0
    while [ ! -f /run/gadnet/default-settled ] && [ "$_waited" -lt "$_cg_deadline" ]; do
        sleep 5
        _waited=$((_waited + 5))
        if [ -e /run/gadnet/config-gui.active ] || [ -e /run/gadnet/config-chooser.active ]; then
            _waited=0
        fi
    done
    [ -f /run/gadnet/default-settled ] && exit 0

    _cg_kmsg "default runlevel not settled after ${_cg_deadline}s - starting emergency console"
    mkdir -p /run/gadnet 2>/dev/null || true
    : > /run/gadnet/console-diag-shown
    _cg_banner
    # The Stage 1/2 progress GUI holds another VT in the foreground; the
    # banner and the emergency login are on tty1.
    chvt 1 2>/dev/null || true

    _g_tty1=""
    _g_ama0=""
    while :; do
        if ! _cg_tty_has_getty tty1; then
            setsid /sbin/getty 38400 tty1 </dev/null >/dev/null 2>&1 &
            _g_tty1=$!
            _cg_kmsg "spawned emergency getty on tty1 (pid=$_g_tty1)"
        fi
        if [ -e /dev/ttyAMA0 ] && ! _cg_tty_has_getty ttyAMA0; then
            setsid /sbin/getty -L 115200 ttyAMA0 vt100 </dev/null >/dev/null 2>&1 &
            _g_ama0=$!
            _cg_kmsg "spawned emergency getty on ttyAMA0 (pid=$_g_ama0)"
        fi
        sleep 10
        if [ -f /run/gadnet/default-settled ]; then
            _cg_kmsg "default runlevel settled - handing consoles back to init"
            _cg_reap_if_at_prompt "$_g_tty1"
            _cg_reap_if_at_prompt "$_g_ama0"
            exit 0
        fi
    done
}

( _cg_worker ) </dev/null >/dev/null 2>&1 &
exit 0
GADNET_CONSOLE_GUARD_EOF
    chmod 755 "$MOUNT_DIR/usr/local/sbin/gadnet-console-guard"

    if ! grep -q 'gadnet-console-guard' "$_inittab"; then
        sed -i '1i ::sysinit:/usr/local/sbin/gadnet-console-guard' "$_inittab"
        info "  ✓ gadnet-console-guard inserted as first sysinit entry"
    else
        info "  ✓ gadnet-console-guard already in inittab"
    fi
    if grep -qE '^::wait:/sbin/openrc default[[:space:]]*$' "$_inittab"; then
        sed -i -E 's|^::wait:/sbin/openrc default[[:space:]]*$|::once:/usr/local/sbin/gadnet-run-default|' "$_inittab"
        info "  ✓ ::wait:/sbin/openrc default → ::once:gadnet-run-default"
    elif grep -q 'gadnet-run-default' "$_inittab"; then
        info "  ✓ ::once:gadnet-run-default already in inittab"
    else
        warn "  ⚠ no '::wait:/sbin/openrc default' line found — appending ::once entry"
        echo '::once:/usr/local/sbin/gadnet-run-default' >> "$_inittab"
    fi
    info "✅ Console-always-available: guard + ::once default runlevel wired"

    log "Installing networking packages (router functionality)..."
    apk_add_with_retry "networking packages" \
        chrony \
        dnsmasq-dnssec-nftset \
        dnsmasq-utils \
        "hostapd>=2.11" \
        iw \
        nmap \
        nmap-scripts \
        nbtscan \
        util-linux-misc \
        wireless-tools \
        wpa_supplicant \
        nftables \
        conntrack-tools \
        dhcpcd \
        iputils \
        'bind-tools>=9.20.30-r0' \
        tcpdump \
        tzdata \
        vlan \
        ppp-daemon \
        ppp-pppoe \
        || exit 1


    log "Installing Unbound DNS resolver with DNSSEC support..."
    info "  -> unbound: Validating, recursive, caching DNS resolver"
    info "  -> unbound-libs: Shared libraries for unbound-control"
    info "  -> unbound-openrc: OpenRC service script"
    info "  -> Features: DNSSEC validation, DNS-over-TLS, response caching"

    apk_add_with_retry "Unbound DNS resolver" \
        "unbound>=1.25.0" \
        "unbound-libs>=1.25.0" \
        "unbound-openrc>=1.25.0" \
        || exit 1

    log "Baking DNSSEC trust anchor (unbound-anchor in chroot)..."
    mkdir -p "$MOUNT_DIR/var/lib/unbound"
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static \
        /usr/sbin/unbound-anchor -a /var/lib/unbound/root.key || {
        _anchor_rc=$?
        if [ "$_anchor_rc" != "1" ]; then
            warn "unbound-anchor rc=$_anchor_rc at build - first boot will bootstrap the anchor itself"
        fi
    }
    if [ -s "$MOUNT_DIR/var/lib/unbound/root.key" ]; then
        chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static \
            /bin/chown unbound:unbound /var/lib/unbound/root.key 2>/dev/null || true
        info "  -> DNSSEC trust anchor baked into image"
    else
        warn "  -> root.key empty/missing after bake - first boot fallback (dhcp-dns.sh) will handle it"
    fi

    log "Installing Avahi mDNS reflector..."
    apk_add_with_retry "Avahi mDNS reflector (smart-home discovery)" \
        "avahi>=0.8" \
        "avahi-tools>=0.8" \
        || exit 1

    log "Installing ippeveprinter (audit-mode printer feature)..."
    apk_add_with_retry "ippeveprinter (cups-client audit-mode IPP listener)" \
        "cups-client>=2.4" \
        "cups-filters>=1.28" \
        "cups-libs>=2.4" \
        "curl>=8.0" \
        || exit 1
    if [[ ! -x "$MOUNT_DIR/usr/bin/ippeveprinter" ]]; then
        error "cups-client did not provide the executable /usr/bin/ippeveprinter"
        exit 1
    fi

    if [ -f "$PROJECT_ROOT/scripts/deployment/bin/gadnet-ippeve-job" ]; then
        cp "$PROJECT_ROOT/scripts/deployment/bin/gadnet-ippeve-job" \
           "$MOUNT_DIR/usr/local/bin/gadnet-ippeve-job"
        chmod 0755 "$MOUNT_DIR/usr/local/bin/gadnet-ippeve-job"
    else
        warn "gadnet-ippeve-job wrapper missing in build tree; audit-mode " \
             "printing will refuse to start until provisioned."
    fi

    info "Unbound installed successfully"
    info "   -> DNSSEC validation: enabled"
    info "   -> DNS-over-TLS: supported"
    info "   -> Will be configured as upstream for dnsmasq"

    log "Gating unbound.conf template against pinned unbound binary (checkconf)..."
    local _checkconf_stage="$MOUNT_DIR/tmp/checkconf"
    mkdir -p "$_checkconf_stage/conf.d" "$MOUNT_DIR/etc/unbound" \
             "$MOUNT_DIR/var/lib/unbound" || true
    cp "$PROJECT_ROOT/router/system/config-templates/unbound.conf" \
       "$_checkconf_stage/unbound.conf" || {
        error "Failed to stage unbound.conf template for checkconf"
        exit 1
    }
    sed -i \
        -e 's|/etc/unbound/conf\.d/\*\.conf|/tmp/checkconf/conf.d/*.conf|' \
        -e '/^[[:space:]]*auto-trust-anchor-file:/d' \
        -e '/^[[:space:]]*trust-anchor-file:/d' \
        -e '/^[[:space:]]*trusted-keys-file:/d' \
        -e 's|module-config:[[:space:]]*"[^"]*"|module-config: "respip iterator"|' \
        "$_checkconf_stage/unbound.conf"
    touch "$MOUNT_DIR/etc/unbound/root.hints" \
          "$MOUNT_DIR/etc/unbound/unbound_server.key" \
          "$MOUNT_DIR/etc/unbound/unbound_server.pem" \
          "$MOUNT_DIR/etc/unbound/unbound_control.key" \
          "$MOUNT_DIR/etc/unbound/unbound_control.pem" \
          2>/dev/null || true

    local _checkconf_out
    if ! _checkconf_out=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static \
                          /usr/sbin/unbound-checkconf /tmp/checkconf/unbound.conf 2>&1); then
        error "==============================================================="
        error "CRITICAL: unbound-checkconf REJECTED template at image-build time."
        error ""
        error "$_checkconf_out"
        error ""
        error "Inspect the rejected directive above and verify it against the"
        error "pinned unbound binary's lexer. References in repo:"
        error "  router/system/config-templates/unbound.conf"
        error "  tests/fixtures/unbound-keywords.txt (refresh policy in header)"
        error "==============================================================="
        exit 1
    fi
    mkdir -p "$_checkconf_stage/resolver.d"
    cp "$PROJECT_ROOT/router/system/config-templates/unbound-resolver.conf" \
       "$_checkconf_stage/unbound-resolver.conf" || {
        error "Failed to stage unbound-resolver.conf template for checkconf"
        exit 1
    }
    sed -i \
        -e 's|/etc/unbound/resolver\.d/\*\.conf|/tmp/checkconf/resolver.d/*.conf|' \
        -e '/^[[:space:]]*auto-trust-anchor-file:/d' \
        -e 's|module-config:[[:space:]]*"[^"]*"|module-config: "iterator"|' \
        "$_checkconf_stage/unbound-resolver.conf"
    if ! _checkconf_out=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static \
                          /usr/sbin/unbound-checkconf /tmp/checkconf/unbound-resolver.conf 2>&1); then
        error "==============================================================="
        error "CRITICAL: unbound-checkconf REJECTED the resolver template."
        error ""
        error "$_checkconf_out"
        error ""
        error "  router/system/config-templates/unbound-resolver.conf"
        error "==============================================================="
        exit 1
    fi
    rm -rf "$_checkconf_stage"
    info "   -> unbound-checkconf accepted both templates (boot-loop guard passed)"

    log "Probing unbound for DoQ upstream (forward-quic-upstream) capability..."
    local _doq_probe_stage="$MOUNT_DIR/tmp/doq-probe"
    local _caps_dir="$MOUNT_DIR/etc/gadnet"
    mkdir -p "$_doq_probe_stage" "$_caps_dir"
    cat > "$_doq_probe_stage/probe.conf" <<'PROBE_EOF'
server:
    verbosity: 0
forward-zone:
    name: "."
    forward-quic-upstream: yes
    forward-addr: 1.1.1.1@853
PROBE_EOF
    local _doq_probe_out
    local _doq_supported=0
    if _doq_probe_out=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static \
                        /usr/sbin/unbound-checkconf /tmp/doq-probe/probe.conf 2>&1); then
        _doq_supported=1
    else
        if printf '%s\n' "$_doq_probe_out" | grep -q "forward-quic-upstream"; then
            _doq_supported=0
        else
            _doq_supported=0
            warn "unbound DoQ probe failed for a non-lexer reason; treating as unsupported"
            warn "$_doq_probe_out"
        fi
    fi
    local _doq_server_supported=0
    local _unbound_v_out
    if _unbound_v_out=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static \
                        /usr/sbin/unbound -V 2>&1); then
        if printf '%s\n' "$_unbound_v_out" | grep -qi 'ngtcp2'; then
            _doq_server_supported=1
        fi
    else
        warn "unbound -V failed; treating the DoQ server as unsupported"
    fi
    {
        printf '# GADNET unbound capability marker — written at image-build time.\n'
        printf '# Consumed by api/network/dns_filter/dns_protocol_manager.py\n'
        printf '# (_unbound_supports_doq_upstream) and encrypted_dns_zones.py\n'
        printf '# (unbound_supports_doq_server). Do not hand-edit on the device.\n'
        printf 'UNBOUND_SUPPORTS_DOQ_UPSTREAM=%s\n' "$_doq_supported"
        printf 'UNBOUND_SUPPORTS_DOQ_SERVER=%s\n' "$_doq_server_supported"
    } > "$_caps_dir/unbound-caps"
    if [ "$_doq_server_supported" = "1" ]; then
        info "   -> DoQ server (quic-port): SUPPORTED (unbound built with ngtcp2)"
    else
        info "   -> DoQ server (quic-port): unsupported (stock unbound, no ngtcp2)"
    fi
    if [ "$_doq_supported" = "1" ]; then
        info "   -> DoQ upstream (forward-quic-upstream): SUPPORTED by pinned unbound"
    else
        info "   -> DoQ upstream (forward-quic-upstream): unsupported (expected for unbound <=1.25.1)"
    fi
    rm -rf "$_doq_probe_stage"

    log "Reserving Unbound DNS Cookies directory (secret generated at first-boot)..."
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh -c '
        set -e
        mkdir -p /etc/unbound/cookie-secret.d
        chown -R unbound:unbound /etc/unbound/cookie-secret.d 2>/dev/null || true
        chmod 0751 /etc/unbound/cookie-secret.d
    ' || warn "DNS Cookies directory reservation failed (non-fatal — first-boot will retry)"
    info "   -> DNS Cookies secret: deferred to first-boot Stage 1 (per-router unique)"

    log "Installing system utilities and monitoring tools..."
    apk_add_with_retry "system utilities" \
        nano \
        htop \
        bash-completion \
        sudo \
        doas \
        procps-ng \
        busybox-openrc \
        logrotate \
        || exit 1

    log "Installing Redis cache and database..."
    info "  → Installing Redis 8.x from Alpine stable repository"
    info "  → Expected version: Redis 8.8+ (Query Engine, HGETEX/HSETEX, 112% perf boost)"

    apk_add_with_retry "Redis cache and database" redis redis-openrc || exit 1

    log "Verifying Redis installation..."
    REDIS_VERSION=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/redis-server --version 2>/dev/null | sed -n 's/.*v=\([0-9.]*\).*/\1/p' || echo "unknown")
    if [[ "$REDIS_VERSION" != "unknown" ]]; then
        info "✅ Redis $REDIS_VERSION installed successfully"

        REDIS_MAJOR=${REDIS_VERSION%%.*}
        if [[ "$REDIS_MAJOR" -ge 8 ]]; then
            info "  ✨ Redis 8+ detected - Query Engine and performance features available"
        else
            warn "  ⚠️  Redis $REDIS_VERSION - Expected Redis 8.x or newer"
        fi
    else
        warn "Could not determine Redis version"
    fi

    log "Installing Python runtime (permanent)..."
    apk_add_with_retry "Python runtime" \
        "python3>=3.14.0" \
        "libstdc++" \
        "py3-pip>=${PY3_PIP_MIN_VERSION:?Missing py3-pip minimum version}" \
        "py3-wheel" \
        "py3-packaging" \
        "py3-parsing" \
        "py3-idna" \
        "py3-certifi" \
        "py3-charset-normalizer" \
        "py3-urllib3" \
        "py3-requests" \
        "py3-filelock" \
        "py3-netifaces" \
        "py3-tldextract" \
        "py3-requests-file" \
        || exit 1

    log "Installing Python dev headers (python3-dev + meson + meson-python, outside .build-deps)..."
    apk_add_with_retry "Python dev headers + meson + meson-python" \
        "python3-dev" \
        "meson" \
        "py3-meson-python" \
        || exit 1

    log "Installing Python build toolchain (virtual .build-deps)..."
    apk_add_with_retry "Python build toolchain" \
        --virtual .build-deps \
        gcc \
        g++ \
        make \
        gfortran \
        openblas-dev \
        musl-dev \
        linux-headers \
        libffi-dev \
        openssl-dev \
        cargo \
        rust \
        cmake \
        ninja \
        || exit 1

    log "Verifying netifaces installation..."
    if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 -c "import netifaces" 2>/dev/null; then
        info "  ✓ netifaces (Alpine native package) installed and working"
        info "  ✓ Native aarch64 package - no Rust compilation needed"
    else
        error "  ❌ netifaces Alpine package installation failed"
        error "     This is critical - network interface detection will not work"
        exit 1
    fi

    log "Installing scientific computing libraries (for ML features)..."
    info "  → openblas: BLAS/LAPACK runtime for numerical computing"
    info "  → py3-scikit-learn + numpy + scipy + joblib + threadpoolctl"
    apk_add_with_retry "scientific computing libraries" \
        openblas \
        py3-scikit-learn \
        py3-numpy \
        py3-scipy \
        py3-joblib \
        py3-threadpoolctl \
        || exit 1

    info "✅ Using Alpine native packages for ML (avoids 10-20 min compilation)"
    info "   py3-scikit-learn version: $(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk info py3-scikit-learn | grep 'py3-scikit-learn-' | head -1 || echo 'unknown')"

    log "Surgically purging py3-dask/distributed/dask-expr/pyarrow..."

    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk del --force-broken-world \
            py3-dask py3-distributed py3-dask-expr py3-pyarrow 2>/dev/null || true

    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh -ec '
        for pkg in py3-dask py3-distributed py3-dask-expr py3-pyarrow; do
            if ! /sbin/apk info -e "$pkg" >/dev/null 2>&1; then
                continue
            fi
            # apk info -L emits "<name>-<ver> contains:" then one path per
            # line (relative, no leading "/").  Skip the header.
            paths=$(/sbin/apk info -L "$pkg" 2>/dev/null | tail -n +2 | sed "/^$/d")
            # Pass 2a: regular files / symlinks
            printf "%s\n" "$paths" | while IFS= read -r f; do
                [ -n "$f" ] && [ ! -d "/$f" ] && rm -f "/$f"
            done
            # Pass 2b: empty directories, deepest first
            printf "%s\n" "$paths" | sort -r | while IFS= read -r f; do
                [ -n "$f" ] && [ -d "/$f" ] && rmdir "/$f" 2>/dev/null || true
            done
            # Strip the package record from the apk db.  Records are
            # blank-line delimited; range = [P:name line, next blank line].
            sed -i "/^P:${pkg}\$/,/^\$/d" /lib/apk/db/installed
            echo "  - purged $pkg"
        done
    '

    local still_present
    still_present="$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk info -e \
        py3-dask py3-distributed py3-dask-expr py3-pyarrow 2>/dev/null || true)"
    if [[ -n "$still_present" ]]; then
        error "  ❌ surgical purge did not fully remove: $still_present"
        error "     apk db still references these packages — check sed pattern"
        exit 1
    fi
    info "  ✓ Verified: dask/distributed/dask-expr/pyarrow purged from apk db"

    if ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 \
            -c "import joblib; joblib.Parallel(n_jobs=2)(joblib.delayed(int)(x) for x in range(4))" 2>/dev/null; then
        error "  ❌ joblib import/parallel smoke-test failed after dask removal"
        exit 1
    fi
    info "  ✓ joblib imports and runs without dask backend"

    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh -c "
        echo '--- DIAG-A: raw py3-joblib record in /lib/apk/db/installed (PRE-PATCH) ---'
        awk '/^P:py3-joblib\$/,/^\$/' /lib/apk/db/installed | sed -n '1,80p'
        echo '--- DIAG-B: apk info -R py3-joblib (PRE-PATCH) ---'
        /sbin/apk info -R py3-joblib 2>&1 | sed 's/^/    /'
    " || true
    log "Patching py3-joblib apk-db record to drop dask/distributed depends..."
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh -ec '
python3 - /lib/apk/db/installed <<"PY"
import re
import sys
path = sys.argv[1]
blocked = {"py3-distributed", "py3-dask", "py3-dask-expr", "py3-pyarrow"}

def _bare(tok):
    # Strip any version operator (=, >, <, ~, including compound forms
    # like >=, <=, ~=) and surrounding whitespace.  A single regex split
    # is unambiguous where the prior chained .split(...) idiom missed
    # corner cases (tab separators, repeated operators, leading space
    # after "D:").
    return re.split(r"[<>=~]", tok, maxsplit=1)[0].strip()

with open(path, "r", encoding="utf-8") as fh:
    blob = fh.read()
records = blob.split("\n\n")
found = False
changed = 0
for idx, rec in enumerate(records):
    lines = rec.split("\n")
    # Apk-db record format: C: (checksum) is typically the first line and
    # P: comes second.  Match on the literal P: line anywhere in the record,
    # not on rec.startswith(), so we do not silently miss the package.
    if "P:py3-joblib" not in lines:
        continue
    found = True
    for li, line in enumerate(lines):
        if not line.startswith("D:"):
            continue
        # Split on ANY run of whitespace (tab, multiple spaces, leading
        # "D: " with space) and drop empties, so the rebuilt line cannot
        # carry a stray "" token that bypasses the blocked check.
        deps = [tok for tok in line[2:].split() if tok]
        kept = [d for d in deps if _bare(d) not in blocked]
        new_line = "D:" + " ".join(kept)
        if new_line != line:
            lines[li] = new_line
            changed += 1
    records[idx] = "\n".join(lines)
if not found:
    print("  - ERROR: no py3-joblib record found in /lib/apk/db/installed", flush=True)
    sys.exit(1)
if changed:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n\n".join(records))
    print(f"  - patched {changed} D: line(s) in py3-joblib record", flush=True)
else:
    print("  - py3-joblib D: line already clean (no-op)", flush=True)
PY
'
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh -c "
        echo '--- DIAG-C: raw py3-joblib record in /lib/apk/db/installed (POST-PATCH) ---'
        awk '/^P:py3-joblib\$/,/^\$/' /lib/apk/db/installed | sed -n '1,80p'
        echo '--- DIAG-D: apk info -R py3-joblib (POST-PATCH) ---'
        /sbin/apk info -R py3-joblib 2>&1 | sed 's/^/    /'
    " || true
    if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh -c \
            "awk '/^P:py3-joblib\$/,/^\$/' /lib/apk/db/installed" \
            | grep -E "(^D:|[[:space:]])(py3-distributed|py3-dask|py3-dask-expr|py3-pyarrow)([[:space:]=<>~]|\$)" >/dev/null; then
        error "  ❌ /lib/apk/db/installed still has blocked dep on py3-joblib D: line (raw view)"
        exit 1
    fi
    info "  ✓ py3-joblib depends-line free of blocked packages"

    log "Sweeping any orphan Python metadata for blocked packages..."
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh -c '
      for pkg in dask distributed dask_expr pyarrow; do
        rm -rf /usr/lib/python3.*/site-packages/${pkg}
        rm -rf /usr/lib/python3.*/site-packages/${pkg}-*.dist-info
        rm -rf /usr/lib/python3.*/site-packages/${pkg}-*.egg-info
      done
    ' || true
    info "  ✓ Orphan dist-info / package directories cleared"

    log "Installing image processing headers (Pillow source-build fallback)..."
    apk_add_with_retry "image processing libraries" \
        jpeg-dev \
        zlib-dev \
        freetype-dev \
        lcms2-dev \
        openjpeg-dev \
        tiff-dev \
        libpng-dev \
        libwebp-dev \
        libxcb-dev \
        || exit 1

    log "Installing USB HID support..."
    apk_add_with_retry "USB HID support" kbd eudev || exit 1

    log "Installing QR code generation tools..."
    info "  → qrencode for CLI QR code display (sudo gadnet-wifi)"
    apk_add_with_retry "QR code tools" libqrencode-tools || {
        warn "Failed to install qrencode (non-critical)"
        warn "  CLI QR code display via 'sudo gadnet-wifi' will be unavailable"
    }

    apk_add_with_retry "boot display dependencies" \
        ttf-dejavu \
        || warn "Boot display optional dependencies unavailable"

    apk_add_with_retry "local configuration GUI" py3-qt6 qt6-qtbase-x11 kbd ttf-dejavu || exit 1
    if ! find "$MOUNT_DIR/usr/lib" -name libqlinuxfb.so -print -quit | grep -q .; then
        error "Qt LinuxFB platform plugin is missing; cannot build local configuration GUI"
        exit 1
    fi
    if ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 -c 'import PyQt6.QtWidgets' >/dev/null 2>&1; then
        error "PyQt6.QtWidgets is not importable by /usr/bin/python3; cannot build local configuration GUI"
        exit 1
    fi

    if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/qrencode --version >/dev/null 2>&1; then
        QRENCODE_VERSION=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/qrencode --version 2>&1 | head -1)
        info "✅ qrencode verified: $QRENCODE_VERSION"
    else
        warn "⚠️  qrencode not working - terminal QR codes may not display"
    fi

    log "Creating login banner (/etc/issue)..."
    cat > "$MOUNT_DIR/etc/issue" << 'ISSUE_EOF'

═══════════════════════════════════════════════════════════
         GADNET Router - Alpine Linux / Raspberry Pi 5
═══════════════════════════════════════════════════════════

Login: root (password: press Enter)

Quick commands:
  gadnet-wifi                Show WiFi credentials + QR code
  gadnet-health-check        Check system status
  tail -f /var/log/gadnet/first-boot.log    Check setup progress

Setup panel: https://setup.gadnet.lan
Admin panel: https://admin.gadnet.lan

═══════════════════════════════════════════════════════════

ISSUE_EOF
    info "  ✓ Simple login banner created (/etc/issue)"

    log "Configuring PAM to allow empty root password..."

    if [ -f "$MOUNT_DIR/etc/pam.d/base-auth" ]; then
        if ! grep -q "pam_unix.so.*nullok" "$MOUNT_DIR/etc/pam.d/base-auth"; then
            sed -i 's/\(auth.*pam_unix.so\)/\1 nullok/' "$MOUNT_DIR/etc/pam.d/base-auth"
            info "  ✓ PAM configured: root can login with empty password (press Enter)"
        else
            info "  ✓ PAM already configured for nullok"
        fi
    else
        warn "  ⚠️  /etc/pam.d/base-auth not found - nullok may not work"
        warn "     Root login may require setting a password first"
    fi

    # shellcheck source=/dev/null
    source "$(dirname "${BASH_SOURCE[0]}")/security-backports.sh"
    install_security_backports "$MOUNT_DIR" || {
        error "Security backport installation failed"
        exit 1
    }

    log "✅ Alpine packages installed successfully"
}

