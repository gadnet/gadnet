#!/bin/bash

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [ -f "$PROJECT_ROOT/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck disable=SC1091
    source "$PROJECT_ROOT/scripts/lib/load-system-conf.sh"
elif [ -f "/opt/gadnet/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck disable=SC1091
    source "/opt/gadnet/scripts/lib/load-system-conf.sh"
else
    echo "ERROR: load-system-conf.sh not found!" >&2
    echo "Searched: $PROJECT_ROOT/scripts/lib/load-system-conf.sh" >&2
    echo "Searched: /opt/gadnet/scripts/lib/load-system-conf.sh" >&2
    exit 1
fi

load_system_conf

export GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"
export GADNET_API_DIR="${GADNET_API_DIR:-$GADNET_HOME/api}"
export GADNET_SCRIPTS_DIR="${GADNET_SCRIPTS_DIR:-$GADNET_HOME/scripts}"
export GADNET_CONFIG_DIR="${GADNET_CONFIG_DIR:-$GADNET_HOME/config}"
export GADNET_VENV_DIR="${GADNET_VENV_DIR:-$GADNET_HOME/venv}"

export GADNET_LOG_DIR="${GADNET_LOG_DIR:-/var/lib/gadnet/logs}"
export GADNET_LIB_DIR="${GADNET_LIB_DIR:-/var/lib/gadnet}"
export GADNET_ETC_DIR="${GADNET_ETC_DIR:-/etc/gadnet}"
export GADNET_CACHE_DIR="${GADNET_CACHE_DIR:-/var/cache/gadnet}"

export GADNET_CERT_DIR="$GADNET_ETC_DIR/certs"
export GADNET_SSL_CERT="$GADNET_CERT_DIR/server.pem"
export GADNET_SSL_KEY="$GADNET_CERT_DIR/server.key"

export GADNET_SERVICE_NAME="gadnet"
export GADNET_USER="gadnet"
export GADNET_GROUP="gadnet"
export GADNET_ADMIN_USER="admin"

export DEFAULT_WAN_IFACE=""
export DEFAULT_LAN_IFACE=""

export DEFAULT_LAN_SUBNET="${ROUTER_SUBNET:-192.168.1.0/24}"
export DEFAULT_LAN_GATEWAY="${ROUTER_IP:-192.168.1.1}"

export DEFAULT_ISOLATION_SUBNET="${ISOLATION_SUBNET:-192.168.10.0/24}"
export DEFAULT_ISOLATION_GATEWAY="${ISOLATION_GATEWAY:-192.168.10.1}"

export DEFAULT_TRUSTED_SUBNET="${TRUSTED_SUBNET:-192.168.20.0/24}"
export DEFAULT_TRUSTED_GATEWAY="${TRUSTED_GATEWAY:-192.168.20.1}"

export DEFAULT_IOT_SUBNET="${IOT_SUBNET:-192.168.30.0/24}"
export DEFAULT_IOT_GATEWAY="${IOT_GATEWAY:-192.168.30.1}"

export BRIDGE_LAN="${BRIDGE_LAN:-br-lan}"
export BRIDGE_ISOLATION="${ISOLATION_BRIDGE:-br-isolation}"
export BRIDGE_TRUSTED="${TRUSTED_BRIDGE:-br-trusted}"
export BRIDGE_IOT="${IOT_BRIDGE:-br-iot}"

export DHCP_RANGE_START="100"
export DHCP_RANGE_END="200"
export DHCP_LEASE_TIME="12h"

export DEFAULT_DNS_PRIMARY="1.1.1.1"
export DEFAULT_DNS_SECONDARY="8.8.8.8"

export ALPINE_VERSION="${ALPINE_VERSION:-3.24}"
export ALPINE_ARCH="${ALPINE_ARCH:-aarch64}"
export ALPINE_MIRROR="${ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"

export IMAGE_SIZE="${IMAGE_SIZE:-7G}"
export BOOT_PARTITION_SIZE="${BOOT_PARTITION_SIZE:-4096M}"
export IMAGE_NAME="${IMAGE_NAME:-gadnet-alpine-rpi5}"

export PYTHON_VERSION="${PYTHON_VERSION:-3.14}"
export PYTHON_VENV_PATH="$GADNET_HOME/venv"
export PYTHON_REQUIREMENTS_FILE="$GADNET_HOME/requirements.txt"

export FASTAPI_MIN_VERSION="0.115.0"
export UVICORN_MIN_VERSION="0.30.0"
export REDIS_PY_MIN_VERSION="7.0.0"

export REDIS_PORT="${REDIS_PORT:-6379}"
export REDIS_HOST="${REDIS_HOST:-127.0.0.1}"
export REDIS_MAXMEMORY="${REDIS_MAXMEMORY:-256mb}"
export REDIS_MAXMEMORY_POLICY="${REDIS_MAXMEMORY_POLICY:-noeviction}"
export REDIS_SAVE_POLICY="${REDIS_SAVE_POLICY:-900 1 300 10 60 10000}"

export DHCP_TIMEOUT="${DHCP_TIMEOUT:-30}"
export INTERFACE_WAIT_TIMEOUT="${INTERFACE_WAIT_TIMEOUT:-2}"
export BRIDGE_STABILIZE_TIMEOUT="${BRIDGE_STABILIZE_TIMEOUT:-1}"
export WIFI_WAIT_TIMEOUT="${WIFI_WAIT_TIMEOUT:-3}"
export USB_ENUM_TIMEOUT="${USB_ENUM_TIMEOUT:-20}"

export REDIS_WAIT_TIMEOUT="${REDIS_WAIT_TIMEOUT:-5}"
export REDIS_MAX_WAIT="${REDIS_MAX_WAIT:-30}"

export STARTUP_TIMEOUT="${STARTUP_TIMEOUT:-90}"

export REDIS_APPENDONLY="${REDIS_APPENDONLY:-yes}"

export REDIS_CONF="${REDIS_CONF:-/etc/redis.conf}"
export REDIS_DATA_DIR="${REDIS_DATA_DIR:-/var/lib/redis}"
export REDIS_LOG_FILE="${REDIS_LOG_FILE:-/var/log/redis/redis.log}"
export REDIS_PID_FILE="${REDIS_PID_FILE:-/run/redis/redis.pid}"

export GADNET_HOST="${API_HOST:-0.0.0.0}"
export GADNET_PORT="${GADNET_PORT:-8443}"
export GADNET_LOG_LEVEL="INFO"
export GADNET_WORKERS="1"

export SETUP_AP_INTERFACE="wlan0"
export SETUP_AP_SSID_PREFIX="GadNet-Setup"
export SETUP_AP_TIMEOUT="30"
export SETUP_AP_CHANNEL="6"
export SETUP_AP_SUBNET="192.168.100.0/24"
export SETUP_AP_GATEWAY="${SETUP_AP_IP:-192.168.100.1}"

export JWT_KEY_SIZE="512"
export ENCRYPTION_KEY_SIZE="512"
export FILE_ENCRYPTION_KEY_SIZE="768"

export MIN_PASSWORD_LENGTH="12"
export PASSWORD_REQUIRE_UPPER="${PASSWORD_REQUIRE_UPPER:-true}"
export PASSWORD_REQUIRE_LOWER="${PASSWORD_REQUIRE_LOWER:-true}"
export PASSWORD_REQUIRE_DIGIT="${PASSWORD_REQUIRE_DIGIT:-true}"
export PASSWORD_REQUIRE_SPECIAL="${PASSWORD_REQUIRE_SPECIAL:-true}"

export SESSION_TIMEOUT="1800"
export MAX_LOGIN_ATTEMPTS="5"
export LOGIN_LOCKOUT_TIME="900"

export FIREWALL_DEFAULT_POLICY="DROP"
export SSH_RATE_LIMIT="3/minute"
export SSH_BURST_LIMIT="5"

export LOG_LEVEL_DEFAULT="INFO"
export LOG_LEVEL_DEBUG="DEBUG"
export LOG_ROTATION_SIZE="10M"
export LOG_RETENTION_DAYS="14"

export GADNET_API_LOG="$GADNET_LOG_DIR/api.log"
export GADNET_SECURITY_LOG="$GADNET_LOG_DIR/security.log"
export GADNET_AUDIT_LOG="$GADNET_LOG_DIR/audit.log"
export GADNET_STDOUT_LOG="$GADNET_LOG_DIR/stdout.log"
export GADNET_STDERR_LOG="$GADNET_LOG_DIR/stderr.log"

export FIRST_BOOT_FLAG="$GADNET_ETC_DIR/.first-boot-completed"
export STAGE1_FLAG="$GADNET_ETC_DIR/.stage1-completed"
export STAGE2_FLAG="$GADNET_ETC_DIR/.stage2-completed"
export FIRST_BOOT_STAGE1_SCRIPT="/opt/gadnet/scripts/deployment/first-boot/first-boot-stage1.sh"
export FIRST_BOOT_STAGE2_SCRIPT="/opt/gadnet/scripts/deployment/first-boot/first-boot-stage2.sh"
export FIRST_BOOT_LIB_DIR="/opt/gadnet/scripts/deployment/first-boot/lib"

export SECRETS_FLAG="$GADNET_LIB_DIR/.secrets-generated"
export SETUP_FLAG="$GADNET_LIB_DIR/.setup-completed"

export NTP_SERVERS="${NTP_SERVERS:-pl.pool.ntp.org europe.pool.ntp.org time.cloudflare.com}"
export NTP_POOL_PRIMARY="${NTP_POOL_PRIMARY:-pl.pool.ntp.org}"
export NTP_POOL_SECONDARY="${NTP_POOL_SECONDARY:-europe.pool.ntp.org}"
export NTP_SERVERS_FALLBACK="${NTP_SERVERS_FALLBACK:-time.cloudflare.com time1.google.com time2.google.com}"
export TIMEZONE="${TIMEZONE:-Europe/Warsaw}"

export RPI_MODEL="Raspberry Pi 5"
export RPI_BOOTLOADER_VERSION="latest"
export RPI_GPU_MEM="128"

export RP1_MODULES="rp1_firmware rp1 rp1_pio"

export WIFI_MODULES="cfg80211 brcmutil brcmfmac"

export GADNET_HOSTNAME="${GADNET_HOSTNAME:-gadnet}"
export DEFAULT_HOSTNAME="${GADNET_HOSTNAME}"
export ADMIN_HOSTNAME="admin.${GADNET_HOSTNAME}"
export SETUP_HOSTNAME="setup.${GADNET_HOSTNAME}"

export GADNET_DASHBOARD_URL="http://${GADNET_HOSTNAME}"
export GADNET_ADMIN_URL="https://${ADMIN_HOSTNAME}"
export GADNET_API_URL="https://${GADNET_HOSTNAME}:8443"

export HEALTH_CHECK_INTERVAL="${HEALTH_CHECK_INTERVAL:-60}"
export SERVICE_START_TIMEOUT="${SERVICE_START_TIMEOUT:-5}"

export BACKUP_DIR="$GADNET_LIB_DIR/backups"
export BACKUP_RETENTION="7"
export BACKUP_COMPRESSION="gz"

case "${DEBUG_FIRST_BOOT:-false}" in
    true|1)
        export DEBUG_FIRST_BOOT="true"
        export DEBUG_MODE="true"
        export DEBUG="true"
        export VERBOSE_LOGGING="true"
        export ENABLE_PROFILING="true"
        export KEEP_TEMP_FILES="true"
        ;;
    *)
        export DEBUG_MODE="${DEBUG_MODE:-false}"
        export DEBUG="${DEBUG:-false}"
        export VERBOSE_LOGGING="${VERBOSE_LOGGING:-false}"
        export ENABLE_PROFILING="${ENABLE_PROFILING:-false}"
        export KEEP_TEMP_FILES="${KEEP_TEMP_FILES:-false}"
        ;;
esac

export GADNET_VERSION="${GADNET_VERSION:-0.1.0}"
export CONFIG_VERSION="1.0.0"
BUILD_DATE="$(date -u +'%Y-%m-%d')"; export BUILD_DATE

validate_config() {
    local errors=0
    local warnings=0

    if [[ -z "${GADNET_HOME:-}" ]]; then
        echo "ERROR: GADNET_HOME is not set" >&2
        errors=$((errors + 1))
    elif [[ ! -d "${GADNET_HOME}" ]] && [[ "$0" != *"build"* ]]; then
        echo "WARNING: GADNET_HOME directory does not exist: ${GADNET_HOME}" >&2
        warnings=$((warnings + 1))
    fi

    if [[ -z "${ALPINE_VERSION:-}" ]]; then
        echo "ERROR: ALPINE_VERSION is not set" >&2
        errors=$((errors + 1))
    fi

    if [[ -z "${PYTHON_VERSION:-}" ]]; then
        echo "ERROR: PYTHON_VERSION is not set" >&2
        errors=$((errors + 1))
    fi

    if [[ -z "${REDIS_PORT:-}" ]]; then
        echo "ERROR: REDIS_PORT is not set" >&2
        errors=$((errors + 1))
    fi

    if [ $errors -gt 0 ]; then
        echo "========================================" >&2
        echo "Config Validation Failed: $errors error(s), $warnings warning(s)" >&2
        echo "========================================" >&2
        echo "Required variables:" >&2
        echo "  GADNET_HOME: ${GADNET_HOME:-NOT SET}" >&2
        echo "  ALPINE_VERSION: ${ALPINE_VERSION:-NOT SET}" >&2
        echo "  PYTHON_VERSION: ${PYTHON_VERSION:-NOT SET}" >&2
        echo "  REDIS_PORT: ${REDIS_PORT:-NOT SET}" >&2
        echo "" >&2
        echo "This indicates config.sh was not sourced correctly." >&2
        return 1
    elif [ $warnings -gt 0 ]; then
        echo "Config validation passed with $warnings warning(s)" >&2
    fi

    return 0
}

if ! validate_config; then
    echo "CRITICAL: Config validation failed - cannot proceed" >&2
    echo "Sourcing script should check return code and exit if needed" >&2
fi
