#!/bin/bash

set -euo pipefail
set -o errtrace

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

CONSOLE_DEVICE=""
FD9_SETUP_SUCCESS="false"
CONSOLE_LOG="/var/log/gadnet/fbs-console.log"

export FIRST_BOOT_LOG="/var/log/gadnet/fbs2.log"
export BOOT_SEQUENCE_LOG="/var/log/gadnet/boot-sequence.log"
if ! mkdir -p /var/log/gadnet 2>/dev/null || ! touch "$FIRST_BOOT_LOG" 2>/dev/null; then
    export FIRST_BOOT_LOG="/tmp/gadnet-fbs2.log"
    export BOOT_SEQUENCE_LOG="/tmp/gadnet-boot-sequence.log"
    mkdir -p /tmp 2>/dev/null || true
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] WARNING: Using fallback log location /tmp" >> "$FIRST_BOOT_LOG" 2>/dev/null || true
else
    if id gadnet >/dev/null 2>&1; then
        chown -R gadnet:gadnet /var/log/gadnet 2>/dev/null || true
        chmod 755 /var/log/gadnet 2>/dev/null || true
    fi
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -x "${SCRIPT_DIR}/boot-display-start.sh" ]; then
    "${SCRIPT_DIR}/boot-display-start.sh" || true
fi

if [ -f "${SCRIPT_DIR}/progress-gui-start.sh" ]; then
    /bin/bash "${SCRIPT_DIR}/progress-gui-start.sh" 2 "$FIRST_BOOT_LOG" </dev/null >/dev/null 2>&1 || true
fi

exec >> "$FIRST_BOOT_LOG" 2>&1

. "${SCRIPT_DIR}/../../lib/null-device.sh"
ensure_null_device

if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ] || [ "${DEBUG_FIRST_BOOT:-false}" = "true" ]; then
    set -x
    export PS4='[${BASH_SOURCE##*/}:${LINENO}] ${FUNCNAME[0]:+${FUNCNAME[0]}(): }'
    export DEBUG_FIRST_BOOT=1
    export DEBUG=1
    echo "══════════════════════════════════════"
    echo "[DEBUG] DEBUG MODE ENABLED - STAGE 2"
    echo "══════════════════════════════════════"
fi

sync_logs_to_sd() {
    local dispatch="${1:-background}"
    local mode="${2:-}"

    if [ "$dispatch" = "background" ]; then
        sync_logs_to_sd "foreground" "${mode:-fast}" >/dev/null 2>&1 &
        return 0
    fi

    if command -v sync_logs_immediate >/dev/null 2>&1; then
        sync_logs_immediate "stage2_checkpoint" "${mode:-full}" || true
    fi
    return 0
}

sync_initd_from_gadnet_tree() {
    local standalone="/opt/gadnet/scripts/deployment/sync-initd-from-gadnet-tree.sh"
    local _sync_start
    _sync_start=$(date +%s)
    if [ -x "$standalone" ]; then
        "$standalone" && \
            log "INFO" "sync-initd-from-gadnet-tree.sh executed successfully" || \
            log "WARN" "sync-initd-from-gadnet-tree.sh reported an error (non-fatal)"
        log "INFO" "SYNC_INITD took $(( $(date +%s) - _sync_start ))s (includes rc-update -u / gendepends)"
        return 0
    fi

    log "WARN" "Standalone sync script missing: $standalone — using inline fallback"

    local src_dir="/opt/gadnet/scripts/deployment/init.d"
    if [ ! -d "$src_dir" ]; then
        log "WARN" "Init.d source tree not found: $src_dir — skipping refresh"
        return 0
    fi

    local updated=0
    local script src dst
    for script in gadnet bridge-interfaces iptables-base iptables-zones \
                  load-bridge-modules redis unbound; do
        src="$src_dir/$script"
        dst="/etc/init.d/$script"
        [ -f "$src" ] || continue
        if [ ! -f "$dst" ] || ! cmp -s "$src" "$dst"; then
            cp -f "$src" "$dst" || {
                log "WARN" "Failed to copy $src -> $dst"
                continue
            }
            chmod 755 "$dst" 2>/dev/null || true
            sed -i 's/\r$//' "$dst" 2>/dev/null || true
            log "INFO" "Refreshed /etc/init.d/$script from $src"
            updated=1
        fi
    done

    if [ "$updated" -eq 1 ]; then
        rc-update -u >/dev/null 2>&1 || true
        log "INFO" "rc-update -u executed after init.d refresh"
    else
        log "INFO" "All init.d scripts already match /opt/gadnet tree"
    fi
    log "INFO" "SYNC_INITD took $(( $(date +%s) - _sync_start ))s (inline fallback)"
}

trap 'stop_background_log_sync 2>/dev/null || true; sync_logs_to_sd foreground full' EXIT

STAGE2_SCRIPT_START_EPOCH=$(date +%s)
export STAGE2_SCRIPT_START_EPOCH
STAGE2_SCRIPT_START_MONO=$(cut -d' ' -f1 /proc/uptime 2>/dev/null | cut -d. -f1)
STAGE2_SCRIPT_START_MONO="${STAGE2_SCRIPT_START_MONO:-0}"
export STAGE2_SCRIPT_START_MONO
mkdir -p /run/gadnet 2>/dev/null || true
echo "$STAGE2_SCRIPT_START_EPOCH" > /run/gadnet/stage2-script-start 2>/dev/null || true

echo "========================================" >> "$BOOT_SEQUENCE_LOG"
echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] STAGE 2 STARTED" >> "$BOOT_SEQUENCE_LOG"
echo "Post-restart operations beginning" >> "$BOOT_SEQUENCE_LOG"
echo "========================================" >> "$BOOT_SEQUENCE_LOG"

echo "=========================================="
echo "GADNET First-Boot Setup - STAGE 2"
echo "Time: $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "Stage: Post-Restart Operations"
echo "Logging to: $FIRST_BOOT_LOG"
echo "Boot sequence log: $BOOT_SEQUENCE_LOG"
echo "=========================================="

LIB_DIR="${SCRIPT_DIR}/lib"

SYSTEM_CONF_LOADED=0
SYSTEM_CONF_PATH=""

if [ -f "/opt/gadnet/scripts/lib/load-system-conf.sh" ]; then
    echo "Loading system.conf using standardized loader (Stage 2)..."
    . /opt/gadnet/scripts/lib/load-system-conf.sh
    if load_system_conf strict; then
        SYSTEM_CONF_LOADED=1
        SYSTEM_CONF_PATH="$SYSTEM_CONF_LOADED_FROM"
        echo "[OK] Loaded system.conf using standardized loader from: $SYSTEM_CONF_PATH"
    fi
fi

if [ "$SYSTEM_CONF_LOADED" -eq 0 ]; then
    echo "========================================" >&2
    echo "FATAL ERROR: system.conf NOT FOUND (Stage 2)" >&2
    echo "========================================" >&2
    echo "" >&2
    echo "Stage 2 cannot proceed without system.conf" >&2
    echo "" >&2
    echo "Expected locations:" >&2
    echo "  - /etc/gadnet/system.conf (from LBU overlay - preferred)" >&2
    echo "  - /opt/gadnet/config/system.conf (fallback)" >&2
    echo "" >&2
    echo "This suggests that either:" >&2
    echo "  1. Stage 1 did not complete successfully" >&2
    echo "  2. LBU overlay was not committed in Stage 1" >&2
    echo "  3. LBU overlay failed to load after reboot" >&2
    echo "" >&2
    echo "Troubleshooting:" >&2
    echo "  1. Check Stage 1 log for errors:" >&2
    echo "     tail -100 /var/log/gadnet/fbs1.log" >&2
    echo "" >&2
    echo "  2. Verify LBU commit succeeded in Stage 1:" >&2
    echo "     grep 'lbu commit' /var/log/gadnet/fbs1.log" >&2
    echo "" >&2
    echo "  3. Check if /etc/gadnet directory exists:" >&2
    echo "     ls -la /etc/gadnet/" >&2
    echo "" >&2
    echo "Cannot proceed with Stage 2 - investigate Stage 1 completion" >&2
    echo "========================================" >&2
    exit 1
fi

echo "Validating critical configuration variables (Stage 2)..."

if command -v validate_required_vars >/dev/null 2>&1; then
    if ! validate_required_vars REDIS_HOST REDIS_PORT REDIS_DATABASE ROUTER_IP GADNET_HOME GADNET_PERSISTENT_LOGS GADNET_KEYS_BACKUP GADNET_LBU_BACKUP; then
        echo "========================================" >&2
        echo "FATAL ERROR: Required configuration validation failed (Stage 2)" >&2
        echo "========================================" >&2
        echo "system.conf was loaded from: $SYSTEM_CONF_PATH" >&2
        echo "Cannot proceed with Stage 2 - fix system.conf and retry" >&2
        echo "========================================" >&2
        exit 1
    fi
else
    VALIDATION_FAILED=0
    MISSING_VARS=""

    for var in REDIS_HOST REDIS_PORT REDIS_DATABASE ROUTER_IP GADNET_HOME GADNET_PERSISTENT_LOGS GADNET_KEYS_BACKUP GADNET_LBU_BACKUP; do
        value="${!var:-}"
        if [ -z "$value" ]; then
            VALIDATION_FAILED=1
            MISSING_VARS="$MISSING_VARS $var"
        fi
    done

    if [ "$VALIDATION_FAILED" -eq 1 ]; then
        echo "========================================" >&2
        echo "FATAL ERROR: Missing critical variables in system.conf (Stage 2)" >&2
        echo "========================================" >&2
        echo "" >&2
        echo "system.conf was loaded from: $SYSTEM_CONF_PATH" >&2
        echo "Missing variables:$MISSING_VARS" >&2
        echo "" >&2
        echo "Cannot proceed with Stage 2 - fix system.conf and retry" >&2
        echo "========================================" >&2
        exit 1
    fi
fi

echo "[OK] system.conf loaded and validated successfully (Stage 2)"
echo "   • Source: $SYSTEM_CONF_PATH"
echo "   • REDIS_HOST: $REDIS_HOST"
echo "   • REDIS_PORT: $REDIS_PORT"
echo "   • REDIS_DATABASE: $REDIS_DATABASE"

GADNET_DIR="${GADNET_HOME:-/opt/gadnet}"
CONFIG_DIR="${GADNET_ETC_DIR:-/etc/gadnet}"
VAR_LIB_DIR="${GADNET_LIB_DIR:-/var/lib/gadnet}"
VAR_LOG_DIR="${GADNET_LOG_DIR:-/var/log/gadnet}"
VAR_RUN_DIR="${GADNET_RUN_DIR:-/var/run/gadnet}"

GADNET_HOME="${GADNET_HOME:-$GADNET_DIR}"

export GADNET_HOME GADNET_DIR CONFIG_DIR VAR_LIB_DIR VAR_LOG_DIR VAR_RUN_DIR

STAGE1_COMPLETED_FLAG="/etc/gadnet/.stage1-completed"
STAGE2_IN_PROGRESS_FLAG="${STAGE2_IN_PROGRESS_MARKER_PATH:-/etc/gadnet/.stage2-in-progress}"
FIRST_BOOT_COMPLETED_FLAG="/etc/gadnet/.first-boot-completed"

STAGE2_LOCK_FILE="/var/run/gadnet-stage2.lock"

export TOTAL_PHASES=15
export CURRENT_PHASE=0

readonly STAGE1_CRITICAL_FILES_METADATA=(
    "/etc/gadnet/certs/server.key:Phase-5:SSL private key (must be 640 perms)"

    "/etc/gadnet/config.env:Phase-6:Application secrets and configuration"

    "/etc/redis.conf:Phase-7:Redis database configuration"

    "/etc/gadnet/network-interfaces.conf:Phase-8:Network interface mappings"

    "/etc/modules:Phase-9:Kernel modules to load at boot"
    "/etc/modules-load.d/bridge-netfilter.conf:Phase-9:Bridge netfilter module config"

    "/etc/init.d/gadnet:Phase-10:GADNET application service (must be +x)"
    "/etc/init.d/iptables-base:Phase-10:Base firewall rules service (must be +x)"
    "/etc/init.d/iptables-zones:Phase-10:Zone firewall rules service (must be +x)"
    "/etc/init.d/redis:Phase-10:Redis database service (must be +x)"

    "/etc/gadnet/.lbu-configured:Phase-11:LBU configuration marker"
    "/etc/gadnet/.stage1-completed:Phase-13:Stage 1 completion flag"
)

readonly STAGE1_CRITICAL_SERVICES=(
    "redis:default"
    "gadnet:default"
    "iptables-base:default"
    "iptables-zones:default"
)

readonly STAGE1_REQUIRED_PACKAGES=(
    "redis"
    "python3"
    "py3-pip"
    "bridge-utils"
    "nftables"
    "dnsmasq-dnssec-nftset"
    "chrony"
    "curl"
)

load_library() {
    local lib_path="$1"
    local lib_name="${lib_path##*/}"

    if [ ! -f "$lib_path" ]; then
        echo "════════════════════════════════════════════════════════════" >&2
        echo "FATAL: Library file not found: $lib_path" >&2
        echo "════════════════════════════════════════════════════════════" >&2
        echo "This is a critical error - Stage 2 cannot proceed." >&2
        echo "Possible causes:" >&2
        echo "  1. Build/deployment incomplete" >&2
        echo "  2. LBU overlay corrupted" >&2
        echo "  3. File system corruption" >&2
        echo "  4. Missing deployment step" >&2
        echo "" >&2
        echo "Expected library: $lib_name" >&2
        echo "Full path: $lib_path" >&2
        echo "LIB_DIR: ${LIB_DIR:-<not set>}" >&2
        echo "════════════════════════════════════════════════════════════" >&2
        exit 1
    fi

    if [ ! -r "$lib_path" ]; then
        echo "FATAL: Library file not readable: $lib_path" >&2
        echo "Check file permissions: ls -la $lib_path" >&2
        exit 1
    fi

    if ! source "$lib_path"; then
        echo "════════════════════════════════════════════════════════════" >&2
        echo "FATAL: Failed to source library: $lib_path" >&2
        echo "════════════════════════════════════════════════════════════" >&2
        echo "The library file exists but contains syntax errors or failed to load." >&2
        echo "Check library for bash syntax errors:" >&2
        echo "  bash -n $lib_path" >&2
        echo "════════════════════════════════════════════════════════════" >&2
        exit 1
    fi

    return 0
}

load_library "${LIB_DIR}/core/console.sh"

load_library "${LIB_DIR}/stages/stage2-loader.sh"

load_library "${LIB_DIR}/validation/general.sh"
load_library "${LIB_DIR}/validation/stage1.sh"

load_library "${LIB_DIR}/lbu/operations.sh"
load_library "${LIB_DIR}/network/verification.sh"

load_library "${LIB_DIR}/services/service-recovery.sh"
load_library "${LIB_DIR}/services/startup/startup.sh"

REQUIRED_FUNCTIONS=(
    "log"
    "report_progress"
    "log_separator"
    "init_console_device"
    "console_msg"
    "validate_stage1"
    "wait_for_boot_media"
    "verify_persistent_storage"
    "restore_encryption_keys"
    "restore_essential_config"
    "wait_for_interfaces_up"
    "verify_network_ready"
    "verify_and_start_module_services"
    "wait_for_system_ready"
    "create_network_bridges"
    "start_redis"
    "apply_firewall_rules"
    "start_gadnet_application"
    "wait_for_zone_bridges"
    "start_additional_services"
    "finalize_stage2"
)

MISSING_FUNCTIONS=""
for func in "${REQUIRED_FUNCTIONS[@]}"; do
    if ! command -v "$func" >/dev/null 2>&1; then
        MISSING_FUNCTIONS="$MISSING_FUNCTIONS $func"
    fi
done

if [ -n "$MISSING_FUNCTIONS" ]; then
    echo "════════════════════════════════════════════════════════════" >&2
    echo "FATAL: Required functions not available after loading libraries" >&2
    echo "════════════════════════════════════════════════════════════" >&2
    echo "Missing functions:$MISSING_FUNCTIONS" >&2
    echo "" >&2
    echo "This indicates a problem with library files:" >&2
    echo "  - Functions may not be exported" >&2
    echo "  - Function definitions may be missing" >&2
    echo "  - Library structure may have changed" >&2
    echo "" >&2
    echo "Check each library file for the missing function definitions." >&2
    echo "════════════════════════════════════════════════════════════" >&2
    exit 1
fi

echo "[OK] All required functions loaded successfully"

if [ -x "${SCRIPT_DIR}/boot-display-start.sh" ]; then
    "${SCRIPT_DIR}/boot-display-start.sh" || true
fi

init_console_device 2
export CURRENT_STAGE=2

rm -f /run/gadnet/stage2-phase-timings 2>/dev/null || true

if command -v start_background_log_sync >/dev/null 2>&1; then
    start_background_log_sync 30
else
    echo "[WARN] Background log sync not available - using phase-based sync only" >&2
fi

wait_for_setup_ap() {
    local max_wait=120
    local wait_count=0

    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Starting WiFi Setup AP..."
    log "INFO" "Waiting for Setup AP to become ready..."

    while [ $wait_count -lt $max_wait ]; do
        if pgrep -f "hostapd" >/dev/null 2>&1 && \
           [ -f "/etc/gadnet/setup-ap-credentials.txt" ]; then
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] WiFi Setup AP is ready!"
            log "INFO" "Setup AP is ready!"
            return 0
        fi

        wait_count=$((wait_count + 1))
        sleep 1

        if [ $((wait_count % 15)) -eq 0 ]; then
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Waiting for Setup AP... (${wait_count}s)"
        fi
    done

    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Setup AP did not start within ${max_wait}s"
    log "WARN" "Setup AP did not start within ${max_wait}s"
    return 1
}

display_wifi_welcome() {
    console_msg ""
    console_msg "============================================================"
    console_msg "  GADNET Zero Trust Router - Installation Complete!"
    console_msg "============================================================"
    console_msg ""
    console_msg "  To configure administrator access, run:"
    console_msg ""
    console_msg "     sudo gadnet-wifi"
    console_msg ""
    console_msg "  This will display the Setup AP connection details"
    console_msg "  and a QR code to scan with your phone."
    console_msg ""
    console_msg "============================================================"
    console_msg ""
}

verify_wifi_operational() {
    local issues=0
    local mode="${SETUP_AP_MODE:-bridged}"
    local br="${BRIDGE_LAN:-br-lan}"
    local router_ip="${ROUTER_IP:-192.168.1.1}"

    log "INFO" "Verifying WiFi is operational..."
    log "INFO" "  [INFO] Setup AP mode: $mode (bridge=$br, router_ip=$router_ip)"

    if ! pgrep -f "hostapd" >/dev/null 2>&1; then
        log "ERROR" "  [FAIL] hostapd is NOT running"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] hostapd is NOT running"
        issues=$((issues + 1))
    else
        log "INFO" "  [OK] hostapd is running"
    fi

    local iface="wlan0"
    if [ -d "/sys/class/net/$iface" ]; then
        local state=$(cat /sys/class/net/$iface/operstate 2>/dev/null || echo "unknown")
        if [ "$state" = "up" ]; then
            log "INFO" "  [OK] Interface $iface is UP"
        else
            log "ERROR" "  [FAIL] Interface $iface is $state (expected: up)"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] WiFi interface $iface is $state"
            issues=$((issues + 1))
        fi

        if [ "$mode" = "bridged" ]; then
            if [ -e "/sys/class/net/$iface/master" ] \
               || [ -e "/sys/class/net/$br/brif/$iface" ]; then
                log "INFO" "  [OK] $iface is a port of $br (bridged mode, no own IP expected)"
            else
                log "ERROR" "  [FAIL] $iface is not attached to $br (bridged mode requires hostapd bridge=)"
                console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] $iface not bridged to $br"
                issues=$((issues + 1))
            fi

            if ip -4 addr show "$br" 2>/dev/null | grep -q "inet ${router_ip}/"; then
                log "INFO" "  [OK] $br has IP $router_ip (captive-portal gateway)"
            else
                log "ERROR" "  [FAIL] $br is missing IP $router_ip"
                console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] $br missing $router_ip"
                issues=$((issues + 1))
            fi
        else
            local ip
            ip=$(ip addr show "$iface" 2>/dev/null | grep 'inet ' | awk '{print $2}' | head -1) || true
            if [ -n "$ip" ]; then
                log "INFO" "  [OK] IP address: $ip"
            else
                log "ERROR" "  [FAIL] No IP address on $iface"
                console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] No IP address on $iface"
                issues=$((issues + 1))
            fi
        fi
    else
        log "ERROR" "  [FAIL] Interface $iface not found"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] WiFi interface $iface not found"
        issues=$((issues + 1))
    fi

    if command -v rfkill >/dev/null 2>&1; then
        if rfkill list wifi 2>/dev/null | grep -q "Soft blocked: yes"; then
            log "ERROR" "  [FAIL] WiFi is SOFT BLOCKED"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] WiFi is blocked (rfkill)"
            issues=$((issues + 1))
        else
            log "INFO" "  [OK] WiFi not blocked"
        fi
    fi

    if command -v iw >/dev/null 2>&1; then
        local ssid=$(iw dev wlan0 info 2>/dev/null | grep ssid | awk '{print $2}')
        if [ -n "$ssid" ]; then
            log "INFO" "  [OK] Broadcasting SSID: $ssid"
        else
            log "WARN" "  [WARN] SSID not broadcasting yet (may need more time)"
        fi
    fi

    if pgrep -f "dnsmasq" >/dev/null 2>&1; then
        log "INFO" "  [OK] DHCP server (dnsmasq) is running"
    else
        log "WARN" "  [WARN] DHCP server (dnsmasq) not detected"
    fi

    if [ $issues -eq 0 ]; then
        log "INFO" "WiFi operational verification: PASSED"
    else
        log "ERROR" "WiFi operational verification: FAILED ($issues issues)"
    fi

    return $issues
}

display_wifi_error() {
    console_msg ""
    console_msg "============================================================"
    console_msg "  WARNING: WiFi Setup AP - PROBLEM DETECTED"
    console_msg "============================================================"
    console_msg ""
    console_msg "  WiFi Access Point is not working correctly."
    console_msg ""
    console_msg "  Troubleshooting commands:"
    console_msg "    rc-service gadnet status     # Check service status"
    console_msg "    rc-service gadnet restart    # Restart service"
    console_msg "    tail -f /var/log/gadnet/setup-ap.log  # View logs"
    console_msg "    iw dev wlan0 info            # WiFi diagnostics"
    console_msg "    rfkill unblock wifi          # Unblock WiFi"
    console_msg ""
    console_msg "  After fixing the issue, run:"
    console_msg "     sudo gadnet-wifi"
    console_msg ""
    console_msg "============================================================"
    console_msg ""
}

run_health_checks() {
    log "INFO" "Running comprehensive system health checks (Phase 14)..."
    log "INFO" "Using health-check.sh with validation modules"

    local health_check_script="${GADNET_HOME:-/opt/gadnet}/scripts/deployment/validation/health-check.sh"
    local check_level="standard"

    if [ ! -f "$health_check_script" ]; then
        log "ERROR" "Health check script not found: $health_check_script"
        log "ERROR" "Expected location: /opt/gadnet/scripts/deployment/validation/health-check.sh"
        log "ERROR" "Falling back to basic service status checks..."

        local fallback_status=0
        local services="redis gadnet dnsmasq chronyd"
        for service in $services; do
            if rc-service "$service" status >/dev/null 2>&1; then
                log "INFO" "  [OK] $service is running"
            else
                log "ERROR" "  [FAIL] $service is not running"
                fallback_status=1
            fi
        done
        return $fallback_status
    fi

    if [ ! -x "$health_check_script" ]; then
        log "WARN" "Health check script not executable, fixing permissions..."
        chmod +x "$health_check_script" 2>/dev/null || {
            log "ERROR" "Cannot make health check script executable"
            return 1
        }
    fi

    log "INFO" "Executing: $health_check_script $check_level"
    log_separator

    "$health_check_script" "$check_level" 2>&1
    local exit_code=$?
    if [ "$exit_code" -eq 0 ]; then
        log_separator
        log "INFO" "═══════════════════════════════════════════════════════"
        log "INFO" "[OK] All health checks passed"
        log "INFO" "═══════════════════════════════════════════════════════"
        return 0
    else
        log_separator
        log "WARN" "═══════════════════════════════════════════════════════"
        log "WARN" "Some health checks failed (exit code: $exit_code)"
        log "WARN" "System is operational but may have issues"
        log "WARN" "═══════════════════════════════════════════════════════"
        log_separator
        log "WARN" "Review health check output above for details"
        log "WARN" "Non-critical failures are acceptable during first boot"
        log "WARN" "Common issues:"
        log "WARN" "  - NTP not yet synchronized (normal, syncs within minutes)"
        log "WARN" "  - Network connectivity limited during initial setup"
        log "WARN" "  - Some services may still be initializing"
        return 1
    fi
}

cleanup_on_failure() {
    trap - ERR
    log "ERROR" "Stage 2 failed, cleaning up..."
    rm -f "$STAGE2_IN_PROGRESS_FLAG"

    if command -v _fifo_send >/dev/null 2>&1; then
        local _err_phase="${STAGE_PHASE_DESC:-Phase ${CURRENT_PHASE:-?}/${TOTAL_PHASES:-15}}"
        local _err_reason="Stage 2 aborted at phase ${CURRENT_PHASE:-?}. See /var/log/gadnet/fbs2.log."
        local _safe_phase="${_err_phase//:/-}"
        logger -t gadnet-boot-display "ERROR frame stage2_failed from first-boot-stage2 pid=$$ bashpid=${BASHPID:-?} phase=${CURRENT_PHASE:-?}" 2>/dev/null || true
        _fifo_send "ERROR:stage2_failed:${_safe_phase}:${_err_reason}" || true
    fi

    if [ -f "/var/lib/gadnet/.stage2-attempted" ] && \
       [ ! -f "/etc/gadnet/.first-boot-completed" ] && \
       ! ip link show br-lan >/dev/null 2>&1; then

        log "WARN" "=========================================="
        log "WARN" "BRIDGE DEFERRAL MODE DETECTED"
        log "WARN" "=========================================="
        log "WARN" "Stage 2 failed because bridge-interfaces was in deferral mode."
        log "WARN" "The automatic reboot has been removed. Manual intervention or a restart may be required."
        log "WARN" "=========================================="
        
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Bridge deferral detected. Stage 2 failed."

        sync_logs_to_sd foreground full

        lbu include /var/lib/gadnet 2>/dev/null || true

        if [ -x /usr/local/sbin/lbu-commit-wrapper.sh ]; then
            /usr/local/sbin/lbu-commit-wrapper.sh commit -d 2>/dev/null \
                || log "WARN" "LBU commit failed - flag may not persist"
        else
            lbu commit -d 2>/dev/null || log "WARN" "LBU commit failed - flag may not persist"
        fi
    fi

    if [ -d "/var/log/gadnet" ]; then
        log "INFO" "Copying gadnet application logs for debugging..."
        local gadnet_logs_dest="${GADNET_PERSISTENT_LOGS:-/media/mmcblk0p1/.gadnet-logs}"
        mkdir -p "$gadnet_logs_dest" 2>/dev/null || true
        for logfile in stderr.log stdout.log api.log api-worker.log api-enforcer.log; do
            if [ -f "/var/log/gadnet/$logfile" ]; then
                cp "/var/log/gadnet/$logfile" "$gadnet_logs_dest/$logfile" 2>/dev/null && \
                    log "INFO" "  Copied: $logfile" || true
            fi
        done
    fi

    sync_logs_to_sd foreground full

    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Stage 2 failed - will retry on next boot"
}

BOOT_LOOP_COUNTER_FILE="/etc/gadnet/.boot-loop-counter"
BOOT_LOOP_MAX=3
RECOVERY_MODE=0

check_boot_loop() {
    local counter=0

    mkdir -p "$(dirname "$BOOT_LOOP_COUNTER_FILE")" 2>/dev/null || true

    if [ -f "$BOOT_LOOP_COUNTER_FILE" ]; then
        counter=$(cat "$BOOT_LOOP_COUNTER_FILE" 2>/dev/null || echo 0)
        if ! echo "$counter" | grep -qE '^[0-9]+$'; then
            counter=0
        fi
    fi

    counter=$((counter + 1))
    echo "$counter" > "$BOOT_LOOP_COUNTER_FILE"

    log "INFO" "Boot attempt counter: $counter / $BOOT_LOOP_MAX"

    if [ "$counter" -ge "$BOOT_LOOP_MAX" ]; then
        log "ERROR" "═══════════════════════════════════════════════════════"
        log "ERROR" "BOOT LOOP DETECTED! ($counter failed attempts)"
        log "ERROR" "═══════════════════════════════════════════════════════"
        log "ERROR" "System has failed to complete Stage 2 multiple times."
        log "ERROR" "Entering RECOVERY MODE - skipping optional services."
        log "ERROR" ""
        log "ERROR" "To reset boot loop counter after fixing issues:"
        log "ERROR" "  rm -f $BOOT_LOOP_COUNTER_FILE"
        log "ERROR" "  reboot"
        log "ERROR" "═══════════════════════════════════════════════════════"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Boot loop detected - recovery mode"
        export RECOVERY_MODE=1
        return 1
    fi

    return 0
}

reset_boot_loop_counter() {
    if [ -f "$BOOT_LOOP_COUNTER_FILE" ]; then
        rm -f "$BOOT_LOOP_COUNTER_FILE"
        log "INFO" "Boot loop counter reset (Stage 2 completed successfully)"
    fi
}

main_stage2() {
    log "INFO" "=========================================="
    log "INFO" "GADNET First-Boot Stage 2 Starting"
    log "INFO" "=========================================="

    {
        local _se_pgid _se_cmd _se_pcmd
        _se_pgid="$(cut -d' ' -f5 /proc/$$/stat 2>/dev/null || echo unknown)"
        _se_cmd="$(tr '\0' ' ' </proc/$$/cmdline 2>/dev/null || echo unknown)"
        _se_pcmd="$(tr '\0' ' ' </proc/$PPID/cmdline 2>/dev/null || echo unknown)"
        log "INFO" "stage2 entry pid=$$ ppid=$PPID pgid=$_se_pgid rc_svcname=${RC_SVCNAME:-} rc_runlevel=${RC_RUNLEVEL:-}"
        log "INFO" "stage2 entry cmdline=$_se_cmd"
        log "INFO" "stage2 entry parent_cmdline=$_se_pcmd"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] stage2 entry pid=$$ ppid=$PPID rc_svcname=${RC_SVCNAME:-}"
    } 2>/dev/null || true
    sync_logs_immediate "stage2_entry_pid_$$" 2>/dev/null || true

    mkdir -p "$(dirname "$STAGE2_LOCK_FILE")"
    exec 200>&- 2>/dev/null || true
    exec 200>"$STAGE2_LOCK_FILE"
    if ! flock -n 200; then
        log "ERROR" "=========================================="
        log "ERROR" "Stage 2 is ALREADY RUNNING!"
        log "ERROR" "=========================================="
        log "ERROR" "Another instance of Stage 2 has an exclusive lock."
        log "ERROR" "Lock file: $STAGE2_LOCK_FILE"
        log "ERROR" ""

        {
            local _holders _hp
            _holders="$(fuser "$STAGE2_LOCK_FILE" 2>/dev/null || true)"
            _holders="$(echo "$_holders" | tr -s ' ')"
            log "ERROR" "Lock holder PIDs (fuser): ${_holders:-unknown}"
            for _hp in $_holders; do
                [ -d "/proc/$_hp" ] || continue
                log "ERROR" "  holder pid=$_hp cmdline=$(tr '\0' ' ' </proc/$_hp/cmdline 2>/dev/null || echo unknown)"
                log "ERROR" "  holder pid=$_hp status=$(grep -E '^(Pid|PPid|State):' /proc/$_hp/status 2>/dev/null | tr '\n' ' ' || echo unknown)"
                log "ERROR" "  holder pid=$_hp pgid=$(cut -d' ' -f5 /proc/$_hp/stat 2>/dev/null || echo unknown)"
            done
            log "ERROR" "ps -ef snapshot (filtered):"
            ps -ef 2>/dev/null \
                | grep -E 'first-boot|openrc|rc-svc' \
                | grep -v grep \
                | while IFS= read -r _line; do
                    log "ERROR" "  $_line"
                done
        } 2>/dev/null || true
        sync_logs_immediate "stage2_concurrent_collision" "full" 2>/dev/null || true

        log "ERROR" ""
        log "ERROR" "To prevent conflicts and data corruption, only ONE instance"
        log "ERROR" "of Stage 2 can run at a time."
        log "ERROR" ""
        log "ERROR" "To capture diagnostic logs to SD card right now, run:"
        log "ERROR" "  bash /opt/gadnet/scripts/deployment/maintenance/gadnet-dump-stage1-logs.sh"
        log "ERROR" ""
        log "ERROR" "If you believe this is an error (previous run crashed but lock persists):"
        log "ERROR" "  1. Check if Stage 2 is actually running:"
        log "ERROR" "     ps aux | grep first-boot-stage2"
        log "ERROR" "  2. If NOT running (rare - lock should auto-release on exit):"
        log "ERROR" "     rm -f $STAGE2_LOCK_FILE"
        log "ERROR" "  3. Re-run Stage 2"
        log "ERROR" "=========================================="
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Stage 2 is already running!"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Cannot start multiple instances simultaneously"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] To dump logs to SD: bash /opt/gadnet/scripts/deployment/maintenance/gadnet-dump-stage1-logs.sh"
        exit 1
    fi
    log "INFO" "[OK] Acquired exclusive lock: $STAGE2_LOCK_FILE"

    mkdir -p /var/lib/gadnet 2>/dev/null || true
    touch /var/lib/gadnet/.stage2-attempted
    log "INFO" "Stage 2 attempt flag created: /var/lib/gadnet/.stage2-attempted"

    sync_initd_from_gadnet_tree

    if [ -f "$FIRST_BOOT_COMPLETED_FLAG" ]; then
        log "INFO" "First-boot already completed - skipping Stage 2"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] First-boot already completed"
        reset_boot_loop_counter
        exit 0
    fi

    if ! check_boot_loop; then
        log "WARN" "Recovery mode active due to boot loop detection"
        log "WARN" "Optional services will be skipped to allow system recovery"
    fi

    phase_start 1 "Validating Stage 1 completion"
    if ! validate_stage1; then
        log "ERROR" "Stage 1 validation failed"
        exit 1
    fi
    phase_complete 1 "Stage 1 validated"
    sync_logs_to_sd

    phase_start 2 "Mounting boot media"
    if ! wait_for_boot_media; then
        log "ERROR" "Boot media mount failed"
        exit 1
    fi
    phase_complete 2 "Boot media mounted"

    phase_start 3 "Verifying persistent storage"
    if ! verify_persistent_storage; then
        log "ERROR" "Persistent storage verification failed"
        exit 1
    fi

    if ! restore_encryption_keys; then
        log "WARN" "Key restoration had issues, but continuing..."
    fi

    if ! restore_essential_config; then
        log "WARN" "Config restoration had issues, but continuing..."
    fi

    log "INFO" "Checking for local LBU backup..."
    check_local_backup
    phase_complete 3 "Persistent storage verified"

    touch "$STAGE2_IN_PROGRESS_FLAG"

    phase_start 4 "Waiting for network interfaces"
    if ! wait_for_interfaces_up; then
        log "ERROR" "Failed to bring up network interfaces"
        cleanup_on_failure
        exit 1
    fi
    phase_complete 4 "Network interfaces ready"

    phase_start 5 "Verifying network configuration"
    if ! verify_network_ready; then
        log "ERROR" "Network configuration verification failed"
        cleanup_on_failure
        exit 1
    fi
    phase_complete 5 "Network configuration verified"

    if command -v force_clock_step_before_gadnet >/dev/null 2>&1; then
        force_clock_step_before_gadnet || true
    fi

    phase_start 6 "Verifying module loading services"
    if ! verify_and_start_module_services; then
        log "ERROR" "Module loading service verification failed"
        log "ERROR" "Cannot proceed with bridge creation"
        log "ERROR" "  rc-service load-bridge-modules status:"
        rc-service load-bridge-modules status 2>&1 | while read -r line; do
            log "ERROR" "    $line"
        done
        log "ERROR" "  rc-status boot (module services):"
        rc-status boot 2>/dev/null | grep -E "modules" | while read -r line; do
            log "ERROR" "    $line"
        done
        cleanup_on_failure
        exit 1
    fi
    phase_complete 6 "Module loading services verified"

    phase_start 7 "Verifying system readiness for bridge creation"
    if ! wait_for_system_ready; then
        log "ERROR" "System not ready for bridge creation"
        log "ERROR" "Required modules or services not available"

        log "ERROR" "Diagnostic information:"
        local bridge_mod_status=$(rc-service load-bridge-modules status 2>&1 || echo 'NOT RUNNING')
        log "ERROR" "  - load-bridge-modules service: ${bridge_mod_status:-<no output>}"
        local sysctl_status=$(rc-service sysctl status 2>&1 || echo 'NOT RUNNING')
        log "ERROR" "  - sysctl service: ${sysctl_status:-<no output>}"

        if [ -f /var/log/bridge-modules.log ]; then
            log "ERROR" "  - load-bridge-modules logs:"
            while IFS= read -r line; do
                log "ERROR" "    $line"
            done < <(tail -10 /var/log/bridge-modules.log 2>/dev/null || true)
        fi

        cleanup_on_failure
        exit 1
    fi
    phase_complete 7 "System ready for bridge creation"

    phase_start 8 "Creating network bridges"
    if ip link show br-lan >/dev/null 2>&1; then
        log "INFO" "Network bridges (br-lan) already exist, verifying correctness and skipping creation."
    else
        if ! create_network_bridges; then
            log "ERROR" "Failed to create network bridges"
            cleanup_on_failure
            exit 1
        fi
    fi
    phase_complete 8 "Network bridges created"

    if [ -f "/etc/udev/rules.d/70-persistent-net.rules" ] && grep -q "eth" /etc/udev/rules.d/70-persistent-net.rules 2>/dev/null; then
        log "INFO" "Udev rules already exist and contain eth interfaces, verifying and skipping regeneration."
    elif [ -f "/opt/gadnet/scripts/lib/generate-udev-rules.sh" ]; then
        log "INFO" "Regenerating udev rules with LAN interfaces..."
        bash /opt/gadnet/scripts/lib/generate-udev-rules.sh || log "WARN" "Udev rule regeneration failed"
    fi

    sync_logs_to_sd

    BRLAN_TRACE_SCRIPT="/opt/gadnet/scripts/deployment/first-boot/lib/network/brlan-trace.sh"
    BRLAN_TRACE_PIDFILE="/run/gadnet/brlan-trace.pid"
    BRLAN_TCPDUMP_PIDFILE="/run/gadnet/brlan-tcpdump.pid"
    BRLAN_TCPDUMP_PCAP="/var/log/gadnet/brlan-firstboot.pcap"

    mkdir -p /run/gadnet /var/log/gadnet 2>/dev/null || true

    if [ "${FIRSTBOOT_DIAGNOSTICS:-true}" != "true" ]; then
        log "INFO" "First-boot diagnostics disabled (FIRSTBOOT_DIAGNOSTICS=false) - skipping brlan-trace + tcpdump"
    fi

    if [ "${FIRSTBOOT_DIAGNOSTICS:-true}" = "true" ] && [ ! -f /etc/gadnet/.first-boot-completed ] && [ -x "$BRLAN_TRACE_SCRIPT" ]; then
        log "INFO" "Starting br-lan trace recorder (first-boot diagnostics)"
        nohup "$BRLAN_TRACE_SCRIPT" </dev/null >/dev/null 2>&1 &
        log "INFO" "  brlan-trace.sh backgrounded (see /var/log/gadnet/brlan-trace.log)"
    fi

    if [ "${FIRSTBOOT_DIAGNOSTICS:-true}" = "true" ] && [ ! -f /etc/gadnet/.first-boot-completed ] && command -v tcpdump >/dev/null 2>&1; then
        log "INFO" "Starting tcpdump SYN/ICMP/ARP/DHCP capture on br-lan (first-boot diagnostics)"
        nohup tcpdump -i br-lan -n -U \
            -w "$BRLAN_TCPDUMP_PCAP" \
            '(tcp[tcpflags] & tcp-syn != 0) or icmp or arp or udp port 67 or udp port 68' \
            -G 600 -W 1 </dev/null >/dev/null 2>&1 &
        echo $! > "$BRLAN_TCPDUMP_PIDFILE" 2>/dev/null || true
        log "INFO" "  tcpdump backgrounded pid=$(cat "$BRLAN_TCPDUMP_PIDFILE" 2>/dev/null) -> $BRLAN_TCPDUMP_PCAP"
    fi

    phase_start 9 "Starting Redis database"
    if ! start_redis; then
        log "ERROR" "Failed to start Redis"
        cleanup_on_failure
        exit 1
    fi
    phase_complete 9 "Redis database started"

    phase_start 10 "Applying firewall rules"
    if ! apply_firewall_rules; then
        log "ERROR" "Failed to apply firewall rules"
        cleanup_on_failure
        exit 1
    fi
    phase_complete 10 "Firewall rules applied"

    log "INFO" "Starting unbound DNS resolver (required before gadnet)..."
    if ! rc-service unbound-resolver status >/dev/null 2>&1; then
        rc-service unbound-resolver start 2>/dev/null || \
            log "WARN" "unbound-resolver did not start - DNS answers will fail"
    fi
    if ! rc-service unbound status >/dev/null 2>&1; then
        rc-service unbound start 2>/dev/null || true
        local ub_ready=0
        for _ub_wait in 1 2 3 4 5; do
            if unbound-control status >/dev/null 2>&1; then
                ub_ready=1
                break
            fi
            sleep 1
        done
        if [ "$ub_ready" -eq 1 ]; then
            log "INFO" "[OK] Unbound DNS resolver started and ready"
        else
            log "WARN" "Unbound may not be ready yet — DNS might fail temporarily"
        fi
    else
        log "INFO" "[OK] Unbound DNS resolver already running"
    fi

    if [ ! -f /etc/gadnet/.setup-complete ]; then
        if _gadnet_setup_dnsmasq_running; then
            log "INFO" "[OK] Unified pre-admin dnsmasq already running (pre-Phase 11 skip)"
        elif rc-service dnsmasq-gadnet-setup start >/dev/null 2>&1 && _gadnet_setup_dnsmasq_wait_running 3; then
            log "INFO" "[OK] Unified pre-admin dnsmasq started early via dnsmasq-gadnet-setup"
            log "INFO" "     Wired devices + Setup-AP WiFi clients can obtain DHCP leases immediately."
        else
            log "WARN" "Early unified pre-admin dnsmasq launch failed — will retry in Phase 13"
        fi
    fi

    phase_start 11 "Starting GADNET application"
    if ! start_gadnet_application; then
        log "ERROR" "Failed to start GADNET application"
        cleanup_on_failure
        exit 1
    fi
    phase_complete 11 "GADNET application started"
    sync_logs_to_sd

    phase_start 12 "Waiting for zone bridges from GADNET"
    if ! wait_for_zone_bridges; then
        log "WARN" "Zone bridges not fully ready - GADNET will create them asynchronously"
        log "WARN" "Continuing Stage 2 (zone bridges are non-critical for boot completion)"
    fi
    phase_complete 12 "Zone bridges ready"

    console_info "Verifying zone bridges are ready for Phase 13..."
    local zone_verify_failed=0

    local network_mode="${NETWORK_MODE:-}"
    if [ -z "$network_mode" ] || [ "$network_mode" = "auto" ]; then
        if [ -f /run/gadnet/network_mode ]; then
            network_mode=$(cat /run/gadnet/network_mode 2>/dev/null | tr -d '[:space:]') || true
        fi
    fi
    if [ -z "$network_mode" ] || [ "$network_mode" = "auto" ]; then
        if ip link show br-admin &>/dev/null; then
            network_mode="vlan"
        else
            network_mode="flat"
        fi
        log "INFO" "  Network mode auto-detected by bridge check: $network_mode"
    else
        log "INFO" "  Network mode from config/runtime: $network_mode"
    fi

    if [ "$network_mode" = "vlan" ]; then
        for bridge in br-admin br-trusted br-guest br-isolation br-iot; do
            local br_flags=$(ip link show "$bridge" 2>/dev/null | head -1)
            local br_has_ip=$(ip addr show "$bridge" 2>/dev/null | grep -q "inet " && echo "yes" || echo "no")
            if echo "$br_flags" | grep -qE "<[^>]*UP[^>]*>" && [ "$br_has_ip" = "yes" ]; then
                log "INFO" "  Zone bridge $bridge: UP (admin flag + IP assigned)"
            else
                log "ERROR" "  Zone bridge $bridge: NOT READY after Phase 9"
                zone_verify_failed=1
            fi
        done
    else
        local br_flags=$(ip link show br-lan 2>/dev/null | head -1)
        local br_has_ip=$(ip addr show br-lan 2>/dev/null | grep -q "inet " && echo "yes" || echo "no")
        if echo "$br_flags" | grep -qE "<[^>]*UP[^>]*>" && [ "$br_has_ip" = "yes" ]; then
            log "INFO" "  br-lan bridge: UP (flat mode - all zones use br-lan)"
        else
            log "ERROR" "  br-lan bridge: NOT READY (flat mode)"
            zone_verify_failed=1
        fi
    fi
    local skip_additional_services=0
    if [ $zone_verify_failed -eq 1 ]; then
        log "WARN" "Some zone bridges not ready - Phase 13 services may have issues"
        if [ "$RECOVERY_MODE" = "1" ]; then
            log "WARN" "Recovery mode: Skipping additional services due to bridge issues"
            report_progress 13 "Additional services skipped (recovery mode)" "completed"
            skip_additional_services=1
        fi
    else
        log "INFO" "All zone bridges verified ready for Phase 13"
    fi

    log "INFO" "Zone firewall (iptables-zones): checking OpenRC state..."
    start_zone_firewall_service || true

    if [ $skip_additional_services -eq 0 ]; then
        phase_start 13 "Starting additional services"
        if ! start_additional_services; then
            log "ERROR" "Failed to start additional services"
            cleanup_on_failure
            exit 1
        fi
        phase_complete 13 "Additional services started"
    fi

    phase_start 14 "Running health checks"
    if ! run_health_checks; then
        log "WARN" "Some health checks failed, but continuing..."
    fi
    phase_complete 14 "Health checks completed"

    phase_start 15 "Finalizing setup"
    if ! finalize_stage2; then
        log "ERROR" "Failed to finalize Stage 2"
        cleanup_on_failure
        exit 1
    fi

    phase_complete 15 "Setup finalized"

    if [ -f /run/gadnet/stage2-phase-timings ]; then
        local _timing_summary _stage2_total="" _stage2_pre=""
        _timing_summary=$(tr '\n' ' ' < /run/gadnet/stage2-phase-timings) || true
        local _now_mono
        _now_mono=$(cut -d' ' -f1 /proc/uptime 2>/dev/null | cut -d. -f1)
        _now_mono="${_now_mono:-0}"
        if [ -n "${STAGE2_SCRIPT_START_MONO:-}" ] && [ -n "${STAGE_START_MONO:-}" ]; then
            _stage2_pre="pre=$(( STAGE_START_MONO - STAGE2_SCRIPT_START_MONO ))s "
        fi
        if [ -n "${STAGE2_SCRIPT_START_MONO:-}" ]; then
            _stage2_total="total=$(( _now_mono - STAGE2_SCRIPT_START_MONO ))s"
        elif [ -n "${STAGE_START_MONO:-}" ]; then
            _stage2_total="total=$(( _now_mono - STAGE_START_MONO ))s"
        fi
        log "INFO" "STAGE2 TIMING: ${_stage2_pre}${_timing_summary}${_stage2_total}"
        console_msg "STAGE2 TIMING: ${_stage2_pre}${_timing_summary}${_stage2_total}"
    fi

    sync_logs_to_sd

    if [ -f /run/gadnet/brlan-tcpdump.pid ]; then
        local _tdpid=$(cat /run/gadnet/brlan-tcpdump.pid 2>/dev/null)
        if [ -n "$_tdpid" ] && kill -0 "$_tdpid" 2>/dev/null; then
            kill -TERM "$_tdpid" 2>/dev/null || true
            log "INFO" "Stopped first-boot tcpdump (pid=$_tdpid)"
        fi
        rm -f /run/gadnet/brlan-tcpdump.pid
    fi

    if [ -x /opt/gadnet/scripts/deployment/first-boot/lib/network/iptables-snapshot.sh ]; then
        /opt/gadnet/scripts/deployment/first-boot/lib/network/iptables-snapshot.sh stage2-complete 2>/dev/null || true
    fi

    log "INFO" "=========================================="
    log "INFO" "GADNET First-Boot Setup Complete!"
    log "INFO" "=========================================="

    if [ ! -f /etc/gadnet/.first-boot-completed ]; then
        log "WARN" "Stage 2 did not reach /etc/gadnet/.first-boot-completed — leaving progress TUI visible (not switching to QR+PIN)"
    elif wait_for_setup_ap; then
        if verify_wifi_operational; then
            local fifo="/run/gadnet/boot-display.fifo"
            local bd_pidfile="/run/gadnet/boot-display.pid"
            local bd_alive=0
            if [ -f "$bd_pidfile" ] \
               && kill -0 "$(cat "$bd_pidfile" 2>/dev/null)" 2>/dev/null; then
                bd_alive=1
            fi
            if [ "$bd_alive" -eq 0 ] && [ -x "${SCRIPT_DIR}/boot-display-start.sh" ]; then
                log "WARN" "boot-display daemon not running at Stage 2 completion - relaunching it for the QR+PIN panel"
                rm -f "$bd_pidfile"
                "${SCRIPT_DIR}/boot-display-start.sh" || true
                if [ -f "$bd_pidfile" ] \
                   && kill -0 "$(cat "$bd_pidfile" 2>/dev/null)" 2>/dev/null; then
                    bd_alive=1
                else
                    log "WARN" "boot-display relaunch failed - falling back to text"
                fi
            fi
            if [ -p "$fifo" ] && [ "$bd_alive" -eq 1 ] \
               && [ -f "/etc/gadnet/setup-ap-credentials.txt" ]; then
                local wifi_ssid wifi_password
                wifi_ssid=$(grep '^WiFi SSID:' /etc/gadnet/setup-ap-credentials.txt | sed 's/^WiFi SSID: *//') || true
                wifi_password=$(grep '^WiFi Password:' /etc/gadnet/setup-ap-credentials.txt | sed 's/^WiFi Password: *//') || true
                if [ -n "$wifi_ssid" ] && [ -n "$wifi_password" ]; then
                    if _fifo_send "WIFI:${wifi_ssid}:${wifi_password}"; then
                        log "INFO" "Sent WiFi credentials to framebuffer display"
                    else
                        log "WARN" "boot-display FIFO write timed out (no reader) - falling back to text"
                        display_wifi_welcome
                    fi
                else
                    log "WARN" "Could not parse SSID/password from setup-ap-credentials.txt - falling back to text"
                    display_wifi_welcome
                fi
            else
                if [ -p "$fifo" ] && [ "$bd_alive" -eq 0 ]; then
                    log "WARN" "boot-display FIFO exists but the daemon is not running - falling back to text"
                fi
                display_wifi_welcome
            fi
        else
            display_wifi_error
            log "WARN" "WiFi Setup AP has issues - check diagnostics above"
        fi
    else
        display_wifi_error
        log "ERROR" "Setup AP failed to start within timeout"
    fi

    reset_boot_loop_counter

    exit 0
}

trap 'log "ERROR" "Stage 2 failed at line $LINENO"; cleanup_on_failure; exit 1' ERR

main_stage2
