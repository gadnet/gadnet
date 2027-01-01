#!/bin/sh

set -eu

SCRIPT_DIR="$(dirname "$0")"

if [ -f "$SCRIPT_DIR/../lib/common.sh" ]; then
    . "$SCRIPT_DIR/../lib/common.sh"
elif [ -f "/app/alpine/scripts/lib/common.sh" ]; then
    . "/app/alpine/scripts/lib/common.sh"
else
    log() {
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] $1"
    }

    error() {
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] ERROR: $1" >&2
    }

    warn() {
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] WARNING: $1" >&2
    }

    info() {
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] INFO: $1"
    }
fi

get_driver_package() {
    local device_id="$1"

    case "$device_id" in
        "8086:1502") echo "linux-firmware-intel" ;;
        "8086:1503") echo "linux-firmware-intel" ;;
        "8086:153a") echo "linux-firmware-intel" ;;
        "8086:153b") echo "linux-firmware-intel" ;;
        "8086:15b7") echo "linux-firmware-intel" ;;
        "8086:15b8") echo "linux-firmware-intel" ;;
        "8086:15d7") echo "linux-firmware-intel" ;;
        "8086:15d8") echo "linux-firmware-intel" ;;
        "8086:0d4c") echo "linux-firmware-intel" ;;
        "8086:0d4d") echo "linux-firmware-intel" ;;
        "8086:15e3") echo "linux-firmware-intel" ;;

        "10ec:8168") echo "linux-firmware-rtl_nic" ;;
        "10ec:8136") echo "linux-firmware-rtl_nic" ;;
        "10ec:8125") echo "linux-firmware-rtl_nic" ;;
        "10ec:8139") echo "linux-firmware-rtl_nic" ;;
        "10ec:b852") echo "linux-firmware-rtlwifi" ;;

        "14e4:1680") echo "linux-firmware-brcm" ;;
        "14e4:16b4") echo "linux-firmware-brcm" ;;
        "14e4:1686") echo "linux-firmware-brcm" ;;
        "14e4:16a3") echo "linux-firmware-brcm" ;;

        "168c:0032") echo "linux-firmware-ath9k_htc" ;;
        "168c:0036") echo "linux-firmware-ath10k" ;;
        "168c:003e") echo "linux-firmware-ath10k" ;;

        "1de4:0001") echo "linux-firmware-brcm" ;;

        *) echo "" ;;
    esac
}

get_kernel_modules() {
    local device_id="$1"
    local vendor="${device_id%%:*}"

    case "$device_id" in
        "10ec:8168") echo "r8169" ;;
        "10ec:8125") echo "r8169" ;;
        *)
            case "$vendor" in
                "8086") echo "e1000e" ;;
                "14e4") echo "tg3" ;;
                "168c") echo "ath9k ath10k" ;;
                *) echo "" ;;
            esac
            ;;
    esac
}

detect_network_hardware() {
    log "=== NETWORK HARDWARE DETECTION ==="

    if ! command -v lspci >/dev/null 2>&1; then
        log "Installing pciutils for hardware detection..."
        apk add --no-cache pciutils >/dev/null 2>&1 || true
    fi

    log "Scanning for PCI network adapters..."

    NETWORK_DEVICES=$(lspci -nn | grep -i "network\|ethernet" || true)

    if [ -z "$NETWORK_DEVICES" ]; then
        log "No PCI network devices detected"

        detect_usb_network

        detect_rpi_network

        return
    fi

    log "Found PCI network devices:"
    echo "$NETWORK_DEVICES" | while read -r line; do
        log "  $line"
    done

    DEVICE_IDS=$(echo "$NETWORK_DEVICES" | sed -n 's/.*\[\([0-9a-f]\{4\}:[0-9a-f]\{4\}\)\].*/\1/p')

    echo "$DEVICE_IDS"
}

detect_usb_network() {
    log "Checking for USB network adapters..."

    if ! command -v lsusb >/dev/null 2>&1; then
        apk add --no-cache usbutils >/dev/null 2>&1 || true
    fi

    USB_NETWORK=$(lsusb | grep -i "network\|ethernet\|wifi\|wlan" || true)

    if [ -n "$USB_NETWORK" ]; then
        log "Found USB network devices:"
        echo "$USB_NETWORK" | while read -r line; do
            log "  $line"
        done
    fi
}

detect_rpi_network() {
    log "Checking for Raspberry Pi network..."

    if [ -f /proc/device-tree/model ]; then
        MODEL=$(cat /proc/device-tree/model)
        if echo "$MODEL" | grep -qi "raspberry"; then
            log "Detected Raspberry Pi: $MODEL"
            echo "rpi"
            return
        fi
    fi
}

install_drivers_for_device() {
    local device_id="$1"

    log "Installing drivers for device: $device_id"

    local package=$(get_driver_package "$device_id")
    if [ -n "$package" ]; then
        log "  Driver package found: $package"

        if apk info -e "$package" >/dev/null 2>&1; then
            log "  ✓ Package $package already installed (from image build)"
        else
            warn "  Package $package NOT found in pre-installed firmware"
            log "  Attempting runtime installation (requires internet connection)..."

            if apk add --no-cache "$package" 2>/dev/null; then
                log "  ✓ $package installed successfully"
            else
                error "  ✗ Cannot install $package - no internet connection?"
                warn "    Network device may not work until firmware is installed"
                warn "    Connect to internet and run: apk add $package"
            fi
        fi
    else
        local vendor="${device_id%%:*}"

        case "$vendor" in
            "8086")
                log "  Intel device detected"
                if ! apk info -e linux-firmware-intel >/dev/null 2>&1; then
                    log "  Installing generic Intel firmware..."
                    apk add --no-cache linux-firmware-intel 2>/dev/null || warn "  Failed to install Intel firmware (no internet?)"
                else
                    log "  ✓ Intel firmware already installed"
                fi
                ;;
            "10ec")
                log "  Realtek device detected"
                if ! apk info -e linux-firmware-rtl_nic >/dev/null 2>&1; then
                    log "  Installing Realtek firmware..."
                    apk add --no-cache linux-firmware-rtl_nic linux-firmware-realtek 2>/dev/null || warn "  Failed to install Realtek firmware (no internet?)"
                else
                    log "  ✓ Realtek firmware already installed"
                fi
                ;;
            "14e4")
                log "  Broadcom device detected"
                if ! apk info -e linux-firmware-brcm >/dev/null 2>&1; then
                    log "  Installing Broadcom firmware..."
                    apk add --no-cache linux-firmware-brcm 2>/dev/null || warn "  Failed to install Broadcom firmware (no internet?)"
                else
                    log "  ✓ Broadcom firmware already installed"
                fi
                ;;
            "168c")
                log "  Atheros device detected"
                if ! apk info -e linux-firmware-ath10k >/dev/null 2>&1; then
                    log "  Installing Atheros firmware..."
                    apk add --no-cache linux-firmware-ath10k linux-firmware-ath11k 2>/dev/null || warn "  Failed to install Atheros firmware (no internet?)"
                else
                    log "  ✓ Atheros firmware already installed"
                fi
                ;;
            "1de4")
                log "  Raspberry Pi RP1 device detected"
                if ! apk info -e linux-firmware-brcm >/dev/null 2>&1; then
                    log "  Installing RP1 firmware..."
                    apk add --no-cache linux-firmware-brcm linux-firmware-cypress 2>/dev/null || warn "  Failed to install RP1 firmware (no internet?)"
                else
                    log "  ✓ RP1 firmware already installed"
                fi
                ;;
            *)
                log "  Unknown vendor $vendor"
                if ! apk info -e linux-firmware-other >/dev/null 2>&1; then
                    log "  Installing generic firmware..."
                    apk add --no-cache linux-firmware-other 2>/dev/null || warn "  Failed to install generic firmware (no internet?)"
                else
                    log "  ✓ Generic firmware already installed"
                fi
                ;;
        esac
    fi
}

install_kernel_modules() {
    local device_id="$1"

    log "Loading kernel modules for: $device_id"

    local modules=$(get_kernel_modules "$device_id")

    if [ -n "$modules" ]; then
        for module in $modules; do
            log "  Loading module: $module"

            if [ -d "/sys/module/$module" ]; then
                log "    Module $module already loaded"
            else
                if modprobe "$module" 2>/dev/null; then
                    log "    Module $module loaded successfully"
                else
                    log "    Warning: Failed to load module $module (may not be needed)"
                fi
            fi
        done
    else
        log "  No specific kernel modules defined for this device"
    fi
}

install_generic_network_support() {
    log "=== INSTALLING GENERIC NETWORK SUPPORT ==="

    log "Installing common network packages..."
    local pkgs="ethtool bridge-utils iproute2 iputils net-tools wireless-tools wpa_supplicant"
    local missing=""
    for pkg in $pkgs; do
        if ! apk info -e "$pkg" >/dev/null 2>&1; then
            missing="$missing $pkg"
        fi
    done
    if [ -n "$missing" ]; then
        apk add --no-cache $missing
    else
        log "All common network packages already installed"
    fi

    log "Installing generic firmware packages..."
    for pkg in linux-firmware linux-firmware-other; do
        if ! apk info -e "$pkg" >/dev/null 2>&1; then
            log "  Installing $pkg..."
            apk add --no-cache "$pkg" || warn "Failed to install $pkg (no internet?)"
        else
            log "  ✓ $pkg already installed (from image build)"
        fi
    done
}

verify_network() {
    log "=== VERIFYING NETWORK FUNCTIONALITY ==="

    log "Network interfaces:"
    ip link show | grep -E "^[0-9]+:" | while read -r line; do
        log "  $line"
    done

    INTERFACE_COUNT=$(ip link show | grep -E "^[0-9]+: (eth|enp|ens|wlan|wlp)" | wc -l)

    if [ "$INTERFACE_COUNT" -eq 0 ]; then
        error "No network interfaces detected after driver installation!"
        return 1
    fi

    log "✓ Found $INTERFACE_COUNT network interface(s)"

    ip link show | grep -E "^[0-9]+: (eth|enp|ens|wlan|wlp)" | awk -F': ' '{print $2}' | while read -r iface; do
        log "Testing interface: $iface"

        if ip link set "$iface" up 2>/dev/null; then
            log "  ✓ Interface $iface brought up successfully"

            DRIVER=$(ethtool -i "$iface" 2>/dev/null | grep "^driver:" | awk '{print $2}')
            if [ -n "$DRIVER" ]; then
                log "  ✓ Driver: $DRIVER"
            fi
        else
            log "  ! Warning: Could not bring up interface $iface"
        fi
    done
}

main() {
    log "=== GADNET.PL NETWORK DRIVER AUTO-DETECTION ==="

    install_generic_network_support

    DEVICE_IDS=$(detect_network_hardware)

    if [ -n "$DEVICE_IDS" ]; then
        echo "$DEVICE_IDS" | while read -r device_id; do
            if [ -n "$device_id" ]; then
                install_drivers_for_device "$device_id"
                install_kernel_modules "$device_id"
            fi
        done
    fi

    if detect_rpi_network | grep -q "rpi"; then
        log "Installing Raspberry Pi specific firmware..."
        apk add --no-cache linux-firmware-brcm linux-firmware-cypress
    fi

    verify_network

    log "=== NETWORK DRIVER INSTALLATION COMPLETED ==="
}

main "$@"
