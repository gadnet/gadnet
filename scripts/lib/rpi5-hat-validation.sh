#!/bin/sh

if [ -z "$GADNET_HOME" ]; then
    echo "ERROR: common.sh must be sourced before rpi5-hat-validation.sh"
    exit 1
fi

is_raspberry_pi() {
    if [ -f /proc/device-tree/model ]; then
        cat /proc/device-tree/model 2>/dev/null | grep -qi "Raspberry Pi"
        return $?
    fi
    return 1
}

is_raspberry_pi_5() {
    if [ -f /proc/device-tree/model ]; then
        cat /proc/device-tree/model 2>/dev/null | grep -qi "Raspberry Pi 5"
        return $?
    fi
    return 1
}

get_rpi_model() {
    if [ -f /proc/device-tree/model ]; then
        cat /proc/device-tree/model 2>/dev/null | tr -d '\0'
    else
        echo "Unknown"
    fi
}

is_module_loaded() {
    local module="$1"
    [ -d "/sys/module/$module" ]
}

load_module() {
    local module="$1"

    if is_module_loaded "$module"; then
        debug "Module $module already loaded"
        return 0
    fi

    info "Loading module: $module"
    if modprobe "$module" 2>/dev/null; then
        info "✓ Module $module loaded successfully"
        return 0
    else
        warn "Failed to load module: $module"
        return 1
    fi
}

load_rtl8156_driver() {
    log "=== RTL8156BG DRIVER LOADING ==="

    if is_module_loaded "$RTL8156_DRIVER"; then
        info "✓ $RTL8156_DRIVER driver already loaded"
        return 0
    fi

    info "Attempting to load $RTL8156_DRIVER driver for USB 2.5G Ethernet..."

    load_module "usbnet"
    load_module "cdc_ether"
    load_module "mii"

    if load_module "$RTL8156_DRIVER"; then
        info "✓ RTL8156BG driver loaded successfully"
        return 0
    else
        error "CRITICAL: Failed to load $RTL8156_DRIVER driver"
        error "USB 2.5G Ethernet HAT will not work"
        return 1
    fi
}

configure_modules_autoload() {
    log "Configuring modules for automatic loading on boot..."

    local modules_file="/etc/modules-load.d/usb-ethernet.conf"
    mkdir -p "$(dirname "$modules_file")"

    cat > "$modules_file" << 'EOF'
# USB Ethernet drivers for 52Pi HATs (RTL8156BG 2.5G chipset)
# Part of GADNET Zero Trust Network Router
r8152       # Realtek RTL8152/RTL8153/RTL8156 USB Ethernet
usbnet      # USB network driver framework
cdc_ether   # CDC Ethernet support
mii         # MII bus support
EOF

    chmod 644 "$modules_file"
    info "✓ Modules configured for autoload: $modules_file"
}

count_rtl8156_devices() {
    if command_exists lsusb; then
        lsusb | grep -c "${RTL8156_VENDOR_ID}:${RTL8156_PRODUCT_ID}" || echo "0"
    else
        echo "0"
    fi
}

interface_exists() {
    local iface="$1"
    [ -d "/sys/class/net/$iface" ]
}

check_rtl_firmware() {
    local found=0

    for fw_path in \
        "/lib/firmware/rtl_nic/rtl8156b-2.fw" \
        "/lib/firmware/rtl_nic/rtl8156a-2.fw" \
        "/lib/firmware/rtl_nic/rtl8153a-4.fw"
    do
        if [ -f "$fw_path" ]; then
            debug "Found firmware: $fw_path"
            found=1
        fi
    done

    return $((1 - found))
}

install_rtl_firmware() {
    if check_rtl_firmware; then
        info "✓ RTL network firmware already installed"
        return 0
    fi

    warn "RTL network firmware not found, attempting to install..."

    if command_exists apk; then
        if apk add --no-cache linux-firmware-rtl_nic 2>/dev/null; then
            info "✓ RTL network firmware installed"
            return 0
        else
            warn "Failed to install linux-firmware-rtl_nic package"
            return 1
        fi
    else
        warn "Package manager not available, cannot install firmware"
        return 1
    fi
}

create_udev_rules() {
    log "Creating udev rules for RTL8156BG..."

    local udev_file="/etc/udev/rules.d/50-usb-realtek-net.rules"
    mkdir -p "$(dirname "$udev_file")"

    cat > "$udev_file" << 'EOF'
# Realtek RTL8156BG 2.5G USB Ethernet (52Pi HATs)
# Force r8152 driver instead of cdc_ncm
# Part of GADNET Zero Trust Network Router

# Load r8152 driver when RTL8156BG is detected
ACTION=="add", SUBSYSTEM=="usb", ATTRS{idVendor}=="0bda", ATTRS{idProduct}=="8156", RUN+="/sbin/modprobe r8152"
ACTION=="add", SUBSYSTEM=="net", ATTRS{idVendor}=="0bda", ATTRS{idProduct}=="8156", DRIVER=="", RUN+="/sbin/modprobe r8152"

# Blacklist cdc_ncm for this device (it doesn't work properly)
ACTION=="add", SUBSYSTEM=="usb", ATTRS{idVendor}=="0bda", ATTRS{idProduct}=="8156", RUN+="/bin/sh -c 'echo 0bda 8156 > /sys/bus/usb/drivers/cdc_ncm/unbind 2>/dev/null || true'"

# Set interface naming (optional, for consistency)
SUBSYSTEM=="net", ACTION=="add", DRIVERS=="r8152", ATTR{address}=="*", NAME="eth%n"
EOF

    chmod 644 "$udev_file"

    if command_exists udevadm; then
        udevadm control --reload-rules 2>/dev/null || true
        info "✓ udev rules created and reloaded"
    else
        info "✓ udev rules created (reload required)"
    fi
}

validate_rpi5_hat() {
    log "=== RASPBERRY PI 5 + HAT VALIDATION ==="

    local validation_errors=0

    if is_raspberry_pi; then
        local model=$(get_rpi_model)
        info "✓ Running on: $model"

        if is_raspberry_pi_5; then
            info "✓ Confirmed Raspberry Pi 5"
        else
            warn "! Not running on Raspberry Pi 5"
            warn "  This script is optimized for RPi5 + 52Pi HAT"
            warn "  Continuing anyway..."
        fi
    else
        warn "! Not running on Raspberry Pi"
        warn "  This script is optimized for RPi5 + 52Pi HAT"
        warn "  Continuing anyway (may work on other hardware)..."
    fi

    install_rtl_firmware || warn "RTL firmware installation failed"

    configure_modules_autoload

    if ! load_rtl8156_driver; then
        error "Failed to load RTL8156BG driver"
        validation_errors=$((validation_errors + 1))
    fi

    local usb_count=$(count_rtl8156_devices)
    if [ "$usb_count" -eq 0 ]; then
        warn "No RTL8156BG USB Ethernet devices detected"
        warn "52Pi HAT may not be properly connected"
        warn "Expected to find USB device: ${RTL8156_VENDOR_ID}:${RTL8156_PRODUCT_ID}"
    else
        info "✓ Found $usb_count RTL8156BG USB Ethernet device(s)"
    fi

    local hat_interfaces_found=0
    for iface in eth1 eth2; do
        if interface_exists "$iface"; then
            info "✓ HAT interface detected: $iface"
            hat_interfaces_found=$((hat_interfaces_found + 1))
        fi
    done

    if [ "$hat_interfaces_found" -eq 0 ]; then
        warn "! No HAT interfaces (eth1/eth2) detected"
        warn "  HAT may not be properly connected or driver not loaded"
    elif [ "$hat_interfaces_found" -eq 1 ]; then
        info "! Detected 1 HAT interface (expected 2 for full HAT)"
    elif [ "$hat_interfaces_found" -eq 2 ]; then
        info "✓ Detected 2 HAT interfaces (optimal configuration)"
    fi

    create_udev_rules

    log "=== VALIDATION SUMMARY ==="
    if [ "$validation_errors" -eq 0 ]; then
        log "✓ HAT validation completed successfully"
        log "  Driver loaded: $RTL8156_DRIVER"
        log "  USB devices: $usb_count"
        log "  HAT interfaces: $hat_interfaces_found"
        return 0
    else
        error "! HAT validation completed with $validation_errors error(s)"
        error "  Some functionality may not work properly"
        return 1
    fi
}

debug "rpi5-hat-validation.sh library loaded"
