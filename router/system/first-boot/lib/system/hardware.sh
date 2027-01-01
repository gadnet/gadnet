#!/bin/bash

if [ "${0##*/}" = "hardware.sh" ]; then
    set -euo pipefail
fi

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

detect_kernel_rp1_support() {
    local kernel_version
    kernel_version=$(uname -r | cut -d. -f1,2)
    local kernel_major=${kernel_version%%.*}
    local kernel_minor=${kernel_version#*.}

    if [ "$kernel_major" -ge 6 ] && [ "$kernel_minor" -ge 17 ]; then
        log "INFO" "[OK] Kernel $kernel_version detected - Full RP1 support expected"
        info "  -> GPIO, I2C, SPI, UART, and Ethernet should work fully"
        return 0
    else
        log "INFO" "[WARN]  Kernel $kernel_version detected - Limited RP1 support"
        info "  -> Full RP1 support available in kernel 6.17+"
        info "  -> Core routing functionality will work, but GPIO/I2C/SPI may be limited"
        return 1
    fi
}

load_rpi5_firmware_modules() {
    info "[CONFIG] Loading Raspberry Pi 5 RP1 firmware modules..."

    detect_kernel_rp1_support

    if [ -x /usr/local/bin/load-rp1-modules.sh ]; then
        log "INFO" "Running intelligent RP1 module loader..."
        timeout 10 /usr/local/bin/load-rp1-modules.sh || warn "RP1 loader timed out or failed (expected on kernel 6.12)"

        local loaded_count=0
        for module in rp1_firmware rp1 rp1_pio; do
            if [ -d "/sys/module/$module" ]; then
                info "  [OK] $module loaded successfully"
                loaded_count=$((loaded_count + 1))
            fi
        done

        if [ $loaded_count -gt 0 ]; then
            log "INFO" "[OK] RP1 modules loaded ($loaded_count/3)"
            info "  -> GPIO, I2C, SPI, UART functionality available"
        else
            warn "[WARN]  No RP1 modules loaded"
            warn "   Current kernel may not have full RPi5 support"
            warn "   GPIO/I2C/SPI/UART may have limited functionality"
        fi
    else
        warn "RP1 module loader not found at /usr/local/bin/load-rp1-modules.sh"
        warn "Attempting manual module load..."

        for module in rp1_firmware rp1 rp1_pio; do
            if timeout 5 modprobe "$module" 2>/dev/null; then
                info "  [OK] $module loaded (manual)"
            else
                debug "  $module failed or timed out (expected on kernel 6.12)"
            fi
        done
    fi
}

load_wifi_drivers() {
    info "[WIFI] Loading WiFi drivers for Raspberry Pi 5..."

    local wifi_modules="cfg80211 brcmutil brcmfmac"
    local loaded_count=0
    local skipped=0

    for module in $wifi_modules; do
        if [ -d "/sys/module/$module" ]; then
            debug "WiFi module $module already loaded"
            loaded_count=$((loaded_count + 1))
            continue
        fi

        if ! modinfo "$module" >/dev/null 2>&1; then
            debug "WiFi module $module not available in this kernel"
            skipped=$((skipped + 1))
            continue
        fi

        if [ "$module" = "brcmfmac" ]; then
            if [ ! -d "/sys/bus/sdio" ] || [ -z "$(ls /sys/bus/sdio/devices/ 2>/dev/null)" ]; then
                warn "SDIO bus not present or has no devices"
                warn "RP1 PCI controller may not have initialized SDIO controller"
                warn "Check boot config: dtoverlay=rp1 and rp1.dtbo presence"
            fi

            local brcm_fw="/lib/firmware/brcm/brcmfmac43455-sdio.bin"
            if [ -L "$brcm_fw" ] && [ ! -e "$brcm_fw" ]; then
                warn "  Broken symlink detected: $brcm_fw -> $(readlink "$brcm_fw")"
                if [ -f "/lib/firmware/cypress/cyfmac43455-sdio.bin" ]; then
                    local cy_size=$(stat -c%s "/lib/firmware/cypress/cyfmac43455-sdio.bin" 2>/dev/null || echo 0)
                    if [ "$cy_size" -gt 10240 ]; then
                        ln -sf "../cypress/cyfmac43455-sdio.bin" "$brcm_fw"
                        info "  [OK] Repaired symlink from cypress firmware (${cy_size} bytes)"
                    fi
                fi
                if [ ! -e "$brcm_fw" ] && [ -f "${brcm_fw}.pkg-original" ]; then
                    cp "${brcm_fw}.pkg-original" "$brcm_fw"
                    info "  [OK] Restored from package backup"
                fi
            fi

            local fw_valid=false
            if [ -d "/lib/firmware/brcm" ]; then
                for fw_file in /lib/firmware/brcm/brcmfmac43455-sdio.bin /lib/firmware/cypress/cyfmac43455-sdio.bin; do
                    if [ -f "$fw_file" ]; then
                        local fw_size=$(stat -c%s "$fw_file" 2>/dev/null || echo 0)
                        if [ "$fw_size" -gt 10240 ]; then
                            info "  [OK] Firmware valid: $fw_file (${fw_size} bytes)"
                            fw_valid=true
                            break
                        else
                            warn "  Firmware too small: $fw_file (${fw_size} bytes)"
                        fi
                    fi
                done
            fi

            if [ "$fw_valid" = "false" ]; then
                if ip -4 addr show eth0 2>/dev/null | grep -q "inet "; then
                    warn "WiFi firmware missing or invalid - installing via network..."
                    command -v ensure_apk_index >/dev/null 2>&1 && ensure_apk_index || true
                    if apk add --no-cache linux-firmware-brcm linux-firmware-cypress 2>/dev/null; then
                        info "  [OK] WiFi firmware packages installed successfully"
                        sleep 2
                    else
                        error "  [FAIL] apk add failed - check network connectivity"
                        warn "  WiFi may not work without firmware"
                    fi
                else
                    warn "WiFi firmware invalid, no network yet - deferring to after DHCP"
                    warn "  Firmware will be installed by install_deferred_brcm_firmware() after Step 10"
                    BRCM_FIRMWARE_NEEDED=true
                    export BRCM_FIRMWARE_NEEDED
                fi
            fi
        fi

        if modprobe "$module" 2>/dev/null; then
            info "  [OK] $module loaded successfully"
            loaded_count=$((loaded_count + 1))
        else
            warn "  [WARN] Failed to load $module"
        fi
    done

    if [ $loaded_count -gt 0 ]; then
        log "INFO" "[OK] WiFi drivers loaded successfully ($loaded_count modules)"

        log "INFO" "Configuring WiFi modules for automatic loading on reboot..."

        if ! grep -q "^cfg80211" /etc/modules 2>/dev/null; then
            cat >> /etc/modules << 'EOF'

# WiFi modules for Raspberry Pi 5 (Broadcom BCM43455/CYW43455)
# Configured by GADNET first-boot
cfg80211
brcmutil
brcmfmac
EOF
            info "  [OK] WiFi modules added to /etc/modules"
        else
            info "  [OK] WiFi modules already in /etc/modules"
        fi

        mkdir -p /etc/modules-load.d

        local template_path="/opt/gadnet/scripts/deployment/modules-load.d/wifi.conf"
        if [ -f "$template_path" ]; then
            cp "$template_path" /etc/modules-load.d/wifi.conf
            chmod 644 /etc/modules-load.d/wifi.conf
            info "  [OK] WiFi modules config copied from template"
        else
            cat > /etc/modules-load.d/wifi.conf << 'EOF'
# WiFi modules for Raspberry Pi 5 (Broadcom BCM43455/CYW43455)
# Configured by GADNET first-boot
cfg80211
brcmutil
brcmfmac
EOF
            chmod 644 /etc/modules-load.d/wifi.conf
            info "  [OK] WiFi modules config created (template not found, using fallback)"
        fi

        info "  -> Waiting for WiFi interface (firmware loads asynchronously)..."
        local fw_wait=0
        local fw_max=15
        while [ "$fw_wait" -lt "$fw_max" ]; do
            local _wl_found=""
            for _i in /sys/class/net/wl*; do
                [ -e "$_i" ] && { _wl_found=1; break; }
            done
            if [ -n "$_wl_found" ]; then
                info "  [OK] WiFi interface detected after ${fw_wait}s"
                break
            fi
            fw_wait=$((fw_wait + 1))
            sleep 1
        done

        if command -v iw >/dev/null 2>&1; then
            local wireless_ifaces
            wireless_ifaces=$(iw dev 2>/dev/null | awk '/Interface/{printf "%s ", $2}') || true
            if [ -n "$wireless_ifaces" ]; then
                log "INFO" "[OK] WiFi interface detected: $wireless_ifaces"
                info "  -> Setup Access Point will be available"
            else
                warn "[WARN]  WiFi drivers loaded but no wireless interfaces detected"
                warn "   This may indicate missing firmware or hardware issues"

                warn "=== dmesg: brcmfmac ==="
                dmesg | grep -i "brcmfmac" | tail -20 2>/dev/null || true
                warn "=== dmesg: SDIO ==="
                dmesg | grep -i "sdio\|mmc1" | tail -10 2>/dev/null || true
                warn "=== dmesg: RP1 ==="
                dmesg | grep -i "rp1" | tail -10 2>/dev/null || true

                info "[WIFI] Attempting USB WiFi adapter fallback..."
                local usb_wifi_modules="rtl8xxxu rtl8192cu rtl8188eu rt2800usb mt7601u ath9k_htc"
                for usb_mod in $usb_wifi_modules; do
                    modprobe "$usb_mod" 2>/dev/null || true
                done
                sleep 3

                wireless_ifaces=$(iw dev 2>/dev/null | awk '/Interface/{printf "%s ", $2}') || true
                if [ -n "$wireless_ifaces" ]; then
                    log "INFO" "[OK] USB WiFi interface detected: $wireless_ifaces"
                else
                    warn "[WARN]  No WiFi interface found after USB fallback"
                fi
            fi
        fi

        mkdir -p /var/log/gadnet
        {
            echo "=== WiFi Status Report ==="
            echo "Date: $(date '+%Y-%m-%d %H:%M:%S %Z')"
            echo "Kernel: $(uname -r)"
            echo ""
            echo "=== Loaded WiFi Modules ==="
            lsmod 2>/dev/null | grep -E "cfg80211|brcmfmac|brcmutil|rtl|mt76|ath" || echo "none"
            echo ""
            echo "=== Wireless Interfaces ==="
            if command -v iw >/dev/null 2>&1; then
                iw dev 2>/dev/null || echo "none"
            else
                _wl_any=0
                for _i in /sys/class/net/wl*; do
                    [ -e "$_i" ] && { echo "${_i##*/}"; _wl_any=1; }
                done
                [ "$_wl_any" -eq 1 ] || echo "none"
            fi
            echo ""
            echo "=== Firmware Files ==="
            ls -la /lib/firmware/brcm/brcmfmac43455* 2>/dev/null || echo "no brcmfmac43455 firmware"
            ls -la /lib/firmware/cypress/cyfmac43455* 2>/dev/null || echo "no cyfmac43455 firmware"
            echo ""
            echo "=== SDIO Bus ==="
            ls /sys/bus/sdio/devices/ 2>/dev/null || echo "no SDIO devices"
        } > /var/log/gadnet/wifi-status.txt 2>&1
        info "  [OK] WiFi status saved to /var/log/gadnet/wifi-status.txt"

        return 0
    elif [ $skipped -eq 3 ]; then
        warn "[WARN]  No WiFi modules available in this kernel"
        warn "   WiFi functionality will not be available"
        info "  -> System will continue with Ethernet only"
        return 0
    else
        warn "[WARN]  WiFi driver loading incomplete"
        warn "   WiFi functionality may be limited"
        return 0
    fi
}

load_usb_ethernet_drivers() {
    log "INFO" "📡 Loading USB network drivers for HAT interfaces..."

    local modprobe_result
    if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ] || [ "${DEBUG:-0}" = "1" ]; then
        if ! modprobe r8152 2>&1; then
            modprobe_result=1
            warn "Failed to load r8152 module - error shown above"
        else
            modprobe_result=0
        fi
    else
        if ! modprobe r8152 2>/dev/null; then
            modprobe_result=1
            warn "Failed to load r8152 module - checking firmware..."
        else
            modprobe_result=0
        fi
    fi

    if [ "$modprobe_result" -ne 0 ]; then
        if [ ! -f /lib/firmware/rtl_nic/rtl8156b-2.fw ] && [ ! -f /lib/firmware/rtl_nic/rtl8156a-2.fw ]; then
            warn "RTL firmware missing - checking if already installed..."

            if apk info -e linux-firmware-rtl_nic >/dev/null 2>&1; then
                error "❌ linux-firmware-rtl_nic installed but firmware files not found"
                error "   This may indicate a corrupted package installation"
            else
                warn "linux-firmware-rtl_nic NOT pre-installed (custom hardware?)"
                warn "⏳ Deferring firmware installation until after network is configured..."
                info "   Firmware will be installed after WAN connectivity is verified"

                RTL_FIRMWARE_NEEDED=true
                export RTL_FIRMWARE_NEEDED
            fi
        else
            error "❌ Firmware exists but r8152 failed - driver/hardware issue?"
            error "   Firmware found at: /lib/firmware/rtl_nic/"
            error "   This may indicate a hardware problem or incompatible USB HAT"
        fi
    else
        info "[OK] r8152 driver loaded successfully"
    fi

    if ! modprobe usbnet 2>/dev/null; then
        warn "Failed to load usbnet module - USB network support may be limited"
    else
        info "[OK] usbnet driver loaded successfully"
    fi

    if ! modprobe cdc_ether 2>/dev/null; then
        warn "Failed to load cdc_ether module - CDC Ethernet support may be limited"
    else
        info "[OK] cdc_ether driver loaded successfully"
    fi
}

configure_usb_ethernet_persistence() {
    log "INFO" "Verifying USB Ethernet modules configuration..."

    if grep -q "^r8152" /etc/modules 2>/dev/null; then
        info "[OK] USB Ethernet modules already configured in /etc/modules (from image build)"
    else
        warn "USB Ethernet modules missing from /etc/modules - applying recovery fix..."
        cat >> /etc/modules << 'EOF'

# USB Ethernet modules for 2.5G HAT (added by first-boot recovery)
r8152
usbnet
cdc_ether
mii
EOF
        info "[OK] USB Ethernet modules added to /etc/modules (recovery mode)"
    fi

    if [ -f /etc/modules-load.d/usb-ethernet.conf ]; then
        info "[OK] USB Ethernet modules-load.d config exists (from image build)"
        if grep -q "^r8152" /etc/modules-load.d/usb-ethernet.conf 2>/dev/null; then
            info "  ->Config file contains correct modules"
        else
            warn "  ->Config file exists but is empty/incorrect - recreating..."
            cat > /etc/modules-load.d/usb-ethernet.conf << 'EOF'
# USB Ethernet drivers for Realtek RTL8156 (2.5G Ethernet HAT)
# Configured by GADNET first-boot recovery
r8152
usbnet
cdc_ether
mii
EOF
            chmod 644 /etc/modules-load.d/usb-ethernet.conf
            info "  ->Config file recreated with correct modules"
        fi
    else
        warn "USB Ethernet modules-load.d config missing - creating recovery config..."
        mkdir -p /etc/modules-load.d
        cat > /etc/modules-load.d/usb-ethernet.conf << 'EOF'
# USB Ethernet drivers for Realtek RTL8156 (2.5G Ethernet HAT)
# Configured by GADNET first-boot recovery
r8152
usbnet
cdc_ether
mii
EOF
        chmod 644 /etc/modules-load.d/usb-ethernet.conf
        info "[OK] USB Ethernet modules-load.d config created (recovery mode)"
    fi
}

install_deferred_rtl_firmware() {
    if [ "${RTL_FIRMWARE_NEEDED:-false}" = "true" ]; then
        log "📡 Installing deferred RTL firmware (network is now ready)..."
        info "   Network connectivity verified - proceeding with firmware installation"

        command -v ensure_apk_index >/dev/null 2>&1 && ensure_apk_index || true

        if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ] || [ "${DEBUG:-0}" = "1" ]; then
            if apk add --no-cache linux-firmware-rtl_nic; then
                info "[OK] RTL firmware installed successfully"
                info "   Retrying r8152 module load..."
                if modprobe r8152; then
                    info "[OK]r8152 driver loaded successfully after firmware installation"
                else
                    error "❌ r8152 still failed after firmware installation"
                    error "   This may indicate a hardware problem with the USB HAT"
                    warn "   Continuing anyway - USB HAT interfaces may not be available"
                fi
            else
                error "❌ Failed to install RTL firmware - check error message above"
                warn "   Continuing anyway - USB HAT interfaces may not be available"
            fi
        else
            if apk add --no-cache linux-firmware-rtl_nic 2>/dev/null; then
                info "[OK] RTL firmware installed successfully"
                info "   Retrying r8152 module load..."
                if modprobe r8152 2>/dev/null; then
                    info "[OK]r8152 driver loaded successfully after firmware installation"
                else
                    error "❌ r8152 still failed after firmware installation"
                    warn "   Continuing anyway - USB HAT interfaces may not be available"
                fi
            else
                error "❌ Failed to install RTL firmware"
                warn "   Continuing anyway - USB HAT interfaces may not be available"
            fi
        fi

        unset RTL_FIRMWARE_NEEDED
    fi
}

install_deferred_brcm_firmware() {
    if [ "${BRCM_FIRMWARE_NEEDED:-false}" = "true" ]; then
        log "INFO" "Installing deferred BRCM WiFi firmware (network is now ready)..."
        info "   Network connectivity verified - proceeding with firmware installation"

        command -v ensure_apk_index >/dev/null 2>&1 && ensure_apk_index || true

        if apk add --no-cache linux-firmware-brcm linux-firmware-cypress 2>/dev/null; then
            info "[OK] BRCM WiFi firmware packages installed successfully"

            local fw_file="/lib/firmware/brcm/brcmfmac43455-sdio.bin"
            local fw_size=0
            if [ -e "$fw_file" ]; then
                fw_size=$(stat -c%s "$fw_file" 2>/dev/null || echo 0)
            fi

            if [ "$fw_size" -gt 10240 ]; then
                info "  [OK] Firmware valid after install: $fw_file (${fw_size} bytes)"
            else
                warn "  Firmware still small after install (${fw_size} bytes)"
                warn "  WiFi may have limited functionality"
            fi

            if [ -d /sys/module/brcmfmac ]; then
                info "  Reloading brcmfmac to pick up new firmware..."
                rmmod brcmfmac 2>/dev/null || true
                sleep 1
                modprobe brcmfmac 2>/dev/null || true
                sleep 3

                _wl_found=""
                for _i in /sys/class/net/wl*; do
                    [ -e "$_i" ] && { _wl_found=1; break; }
                done
                if [ -n "$_wl_found" ]; then
                    info "  [OK] WiFi interface detected after firmware reload"
                else
                    warn "  WiFi interface not detected after reload"
                fi
            fi
        else
            error "Failed to install BRCM WiFi firmware"
            warn "  WiFi may not work without proper firmware"
            warn "  Manual fix: apk add linux-firmware-brcm linux-firmware-cypress"
        fi

        unset BRCM_FIRMWARE_NEEDED
    fi
}

