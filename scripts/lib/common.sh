#!/bin/sh

export RED=''
export GREEN=''
export YELLOW=''
export BLUE=''
export PURPLE=''
export CYAN=''
export NC=''

export COLOR_RED="$RED"
export COLOR_GREEN="$GREEN"
export COLOR_YELLOW="$YELLOW"
export COLOR_BLUE="$BLUE"
export COLOR_PURPLE="$PURPLE"
export COLOR_CYAN="$CYAN"
export COLOR_RESET="$NC"

LOG_TIMESTAMP_FORMAT="+%Y-%m-%d %H:%M:%S %Z"

log() {
    [ -z "$1" ] && return 0
    local msg="$1"
    if [ $# -ge 2 ]; then
        msg="$2"
    fi
    printf "%s[%s]%s %s\n" "${GREEN:-}" "$(date "$LOG_TIMESTAMP_FORMAT")" "${NC:-}" "$msg" >&2
    if [ -e /proc/$$/fd/9 ]; then
        printf "[%s] %s\n" "$(date "$LOG_TIMESTAMP_FORMAT")" "$1" >&9 2>/dev/null || true
    fi
}

error() {
    [ -z "$1" ] && return 0
    printf "%s[%s] ERROR:%s %s\n" "${RED:-}" "$(date "$LOG_TIMESTAMP_FORMAT")" "${NC:-}" "$1" >&2
    printf "[%s] ERROR: %s\n" "$(date "$LOG_TIMESTAMP_FORMAT")" "$1" >&9 2>/dev/null || \
    echo "[$(date "$LOG_TIMESTAMP_FORMAT")] ERROR: $1" > /dev/console 2>/dev/null || true
}

warn() {
    [ -z "$1" ] && return 0
    printf "%s[%s] WARNING:%s %s\n" "${YELLOW:-}" "$(date "$LOG_TIMESTAMP_FORMAT")" "${NC:-}" "$1" >&2
    printf "[%s] WARNING: %s\n" "$(date "$LOG_TIMESTAMP_FORMAT")" "$1" >&9 2>/dev/null || \
    echo "[$(date "$LOG_TIMESTAMP_FORMAT")] WARNING: $1" > /dev/console 2>/dev/null || true
}

info() {
    [ -z "$1" ] && return 0
    printf "%s[%s] INFO:%s %s\n" "${BLUE:-}" "$(date "$LOG_TIMESTAMP_FORMAT")" "${NC:-}" "$1" >&2
    if [ -e /proc/$$/fd/9 ]; then
        printf "[%s] INFO: %s\n" "$(date "$LOG_TIMESTAMP_FORMAT")" "$1" >&9 2>/dev/null || true
    fi
}

debug() {
    if [ "${DEBUG:-0}" = "1" ] || [ "${DEBUG_FIRST_BOOT:-0}" = "1" ]; then
        printf "%s[%s] DEBUG:%s %s\n" "${CYAN:-}" "$(date "$LOG_TIMESTAMP_FORMAT")" "${NC:-}" "$1" >&2
        printf "[%s] DEBUG: %s\n" "$(date "$LOG_TIMESTAMP_FORMAT")" "$1" >&9 2>/dev/null || true
    fi
}

log_ok() {
    log "$1"
}

log_error() {
    error "$1"
}

log_warning() {
    warn "$1"
}

log_warn() {
    warn "$1"
}

log_info() {
    info "$1"
}

fatal_error() {
    local phase="${1:-unknown}"
    local message="${2:-Fatal error occurred}"

    error "FATAL ERROR in phase: $phase"
    error "Message: $message"

    if { >&9; } 2>/dev/null; then
        printf "\n" >&9
        printf "═══════════════════════════════════════════════\n" >&9
        printf "❌ FATAL ERROR OCCURRED\n" >&9
        printf "═══════════════════════════════════════════════\n" >&9
        printf "Phase: %s\n" "$phase" >&9
        printf "Error: %s\n" "$message" >&9
        printf "Time: %s\n" "$(date "$LOG_TIMESTAMP_FORMAT")" >&9
        printf "Log: /var/log/gadnet/first-boot.log\n" >&9
        printf "═══════════════════════════════════════════════\n" >&9
        printf "\n" >&9
    fi

    exit 1
}

create_flag_once() {
    local flag_path="$1"
    local description="${2:-Flag}"

    if [ -f "$flag_path" ]; then
        info "Flag already exists, not overwriting: $flag_path"
        return 0
    fi

    touch "$flag_path"
    chmod 600 "$flag_path"

    if id -u gadnet >/dev/null 2>&1; then
        chown gadnet:gadnet "$flag_path"
    else
        chown root:root "$flag_path"
    fi

    info "✅ Created flag: $description ($flag_path)"
    return 0
}

if [ -n "${BASH_SOURCE:-}" ]; then
    COMMON_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
else
    COMMON_SCRIPT_DIR=""
    for try_path in /opt/gadnet/scripts/lib ./scripts/lib; do
        if [ -f "$try_path/load-system-conf.sh" ]; then
            COMMON_SCRIPT_DIR="$try_path"
            break
        fi
    done
fi

if [ -n "$COMMON_SCRIPT_DIR" ] && [ -f "$COMMON_SCRIPT_DIR/load-system-conf.sh" ]; then
    # shellcheck disable=SC1091
    . "$COMMON_SCRIPT_DIR/load-system-conf.sh"
elif [ -f "/opt/gadnet/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck disable=SC1091
    . "/opt/gadnet/scripts/lib/load-system-conf.sh"
else
    error "CRITICAL: load-system-conf.sh not found!"
    error "Searched: $COMMON_SCRIPT_DIR/load-system-conf.sh"
    error "Searched: /opt/gadnet/scripts/lib/load-system-conf.sh"
    exit 1
fi

load_system_conf

DEFAULT_HOSTNAME="${DEFAULT_HOSTNAME:-gadnet}"
LEGACY_HOSTNAME="zero-trust-router"

LAN_SUBNET="${ROUTER_SUBNET:-192.168.1.0/24}"
ISOLATION_SUBNET="${ISOLATION_SUBNET:-192.168.10.0/24}"
TRUSTED_SUBNET="${TRUSTED_SUBNET:-192.168.20.0/24}"
IOT_SUBNET="${IOT_SUBNET:-192.168.30.0/24}"

LAN_GATEWAY="${ROUTER_IP:-192.168.1.1}"
ISOLATION_GATEWAY="${ISOLATION_GATEWAY:-192.168.10.1}"
TRUSTED_GATEWAY="${TRUSTED_GATEWAY:-192.168.20.1}"
IOT_GATEWAY="${IOT_GATEWAY:-192.168.30.1}"

LAN_DHCP_START="${LAN_DHCP_START:-192.168.1.100}"
LAN_DHCP_END="${LAN_DHCP_END:-192.168.1.200}"
ISOLATION_DHCP_START="${ISOLATION_DHCP_START:-192.168.10.100}"
ISOLATION_DHCP_END="${ISOLATION_DHCP_END:-192.168.10.200}"
TRUSTED_DHCP_START="${TRUSTED_DHCP_START:-192.168.20.100}"
TRUSTED_DHCP_END="${TRUSTED_DHCP_END:-192.168.20.200}"
IOT_DHCP_START="${IOT_DHCP_START:-192.168.30.100}"
IOT_DHCP_END="${IOT_DHCP_END:-192.168.30.200}"

export GADNET_HOME="/opt/gadnet"
export GADNET_LIB="/opt/gadnet/lib"
export GADNET_CONF="/etc/gadnet"
export GADNET_LOG="/var/log/gadnet"
export GADNET_DATA="/var/lib/gadnet"
export GADNET_CERTS="/etc/gadnet/certs"

export GADNET_TEMP="/var/lib/gadnet/temp"

INTERFACES_CONF="$GADNET_CONF/network-interfaces.conf"
BUILD_TIMESTAMP="$GADNET_CONF/build-timestamp"

SETUP_LOG="$GADNET_LOG/setup.log"
NETWORK_LOG="$GADNET_LOG/network.log"
SECURITY_LOG="$GADNET_LOG/security.log"
LOG_FILE="$GADNET_LOG/first-boot.log"

SETUP_FLAG="/etc/gadnet/.first-boot-completed"

EXPECTED_INTERFACES_MIN=1
EXPECTED_INTERFACES_OPT=3

RTL8156_VENDOR_ID="0bda"
RTL8156_PRODUCT_ID="8156"
RTL8156_DRIVER="r8152"

check_root() {
    if [ "$(id -u)" != "0" ]; then
        error "This script must be run as root"
        error "Please use: sudo $0"
        exit 1
    fi
}

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

console_log() {
    local message="$*"
    echo "$message" > /dev/console 2>/dev/null || \
    echo "$message" > /dev/tty0 2>/dev/null || \
    echo "$message" > /dev/ttyS0 2>/dev/null || \
    echo "$message" > /dev/ttyAMA0 2>/dev/null || true
}

save_network_config() {
    local wan="$1"
    local lan="$2"
    local all="$3"

    local cr nl
    cr=$(printf '\r')
    nl='
'
    wan="${wan%"$nl"}"
    wan="${wan%"$cr"}"
    lan="${lan%"$nl"}"
    lan="${lan%"$cr"}"
    all="${all%"$nl"}"
    all="${all%"$cr"}"

    if command -v gadnet_iface_write_conf >/dev/null 2>&1; then
        WAN_IFACE="$wan"
        LAN_INTERFACES="$lan"
        ALL_INTERFACES="$all"
        GADNET_IFACE_CONF="$INTERFACES_CONF"
        export WAN_IFACE LAN_INTERFACES ALL_INTERFACES GADNET_IFACE_CONF
        if gadnet_iface_write_conf; then
            chown root:root "$INTERFACES_CONF" 2>/dev/null || true
            info "Network configuration saved to $INTERFACES_CONF"
            return 0
        fi
        warn "Atomic write failed - falling back to a direct write"
    fi

    mkdir -p "$(dirname "$INTERFACES_CONF")"

    local tmp="${INTERFACES_CONF}.tmp.$$"
    cat > "$tmp" << EOF
# Network Interface Configuration
# Generated on $(date)
IFACE_SCHEMA='1'
WAN_IFACE='$wan'
LAN_INTERFACES='$lan'
ALL_INTERFACES='$all'
EOF
    chmod 600 "$tmp"
    mv -f "$tmp" "$INTERFACES_CONF"
    chown root:root "$INTERFACES_CONF" 2>/dev/null || true

    info "Network configuration saved to $INTERFACES_CONF"
}

cleanup_on_exit() {
    local exit_code=$?

    if [ $exit_code -ne 0 ]; then
        error "Script exited with error code $exit_code"
        error "Check logs at: $GADNET_LOG"

        if { >&9; } 2>/dev/null; then
            printf "\n" >&9
            printf "═══════════════════════════════════════════════\n" >&9
            printf "❌ FIRST-BOOT FAILED\n" >&9
            printf "═══════════════════════════════════════════════\n" >&9
            printf "Exit Code: %s\n" "$exit_code" >&9
            printf "Failed Phase: %s\n" "${PROGRESS_CURRENT_PHASE:-unknown}" >&9
            printf "Log Location: %s\n" "${GADNET_LOG:-/var/log/gadnet}/first-boot.log" >&9
            printf "\n" >&9
            printf "Last 10 error lines from log:\n" >&9
            printf "─────────────────────────────────────────────────\n" >&9

            if [ -f "${GADNET_LOG:-/var/log/gadnet}/first-boot.log" ]; then
                grep -E "ERROR:|WARNING:|CRITICAL:|FATAL:" "${GADNET_LOG:-/var/log/gadnet}/first-boot.log" 2>/dev/null | tail -10 | while IFS= read -r line; do
                    printf "  %s\n" "$line" >&9
                done
            else
                printf "  (Log file not found)\n" >&9
            fi

            printf "─────────────────────────────────────────────────\n" >&9
            printf "\n" >&9
            printf "To view full log:\n" >&9
            printf "  cat %s\n" "${GADNET_LOG:-/var/log/gadnet}/first-boot.log" >&9
            printf "\n" >&9
            printf "To retry first-boot:\n" >&9
            printf "  rm /var/lib/gadnet/.first-boot-in-progress\n" >&9
            printf "  /scripts/deployment/first-boot/first-boot-setup.sh\n" >&9
            printf "═══════════════════════════════════════════════\n" >&9
            printf "\n" >&9
        fi

        if [ -f /etc/network/interfaces.backup ]; then
            warn "Restoring network configuration backup..."
            cp /etc/network/interfaces.backup /etc/network/interfaces 2>/dev/null || true
        fi

        local recovery_iface="${WAN_IFACE:-}"
        if [ -n "$recovery_iface" ]; then
            if command_exists ip; then
                ip link set "$recovery_iface" up 2>/dev/null || true
            fi
            if command_exists udhcpc; then
                udhcpc -i "$recovery_iface" -n -q 2>/dev/null || true
            fi
        fi
    fi

    return $exit_code
}

if [ "${GADNET_TEST_MODE:-0}" != "1" ]; then
    trap cleanup_on_exit EXIT
fi

cleanup() {
    cleanup_on_exit
}

GADNET_VERSION="${GADNET_VERSION:-0.1.0}"
ALPINE_MIN_VERSION="3.18"

debug "common.sh library loaded"
debug "GADNET_HOME=$GADNET_HOME"
debug "GADNET_CONF=$GADNET_CONF"
