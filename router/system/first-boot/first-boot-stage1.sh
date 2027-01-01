#!/bin/bash

set -euo pipefail
set -o errtrace

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

readonly _STAGE1_SENTINEL="/etc/gadnet/.stage1-completed"
readonly _FIRSTBOOT_SENTINEL="/etc/gadnet/.first-boot-completed"
if { [ -f "$_STAGE1_SENTINEL" ] || [ -f "$_FIRSTBOOT_SENTINEL" ]; } \
   && [ "${FORCE_STAGE1:-0}" != "1" ]; then
    echo "[stage1] Already completed (${_STAGE1_SENTINEL} or ${_FIRSTBOOT_SENTINEL} present)." >&2
    echo "[stage1] Re-running would re-partition the rootfs and reset users." >&2
    echo "[stage1] Set FORCE_STAGE1=1 to override (recovery only)." >&2
    exit 0
fi

readonly GADNET_HOME_DEFAULT="/opt/gadnet"
readonly GADNET_DEPLOYMENT_DIR_DEFAULT="/opt/gadnet/scripts/deployment"
readonly GADNET_SCRIPTS_LIB_DEFAULT="/opt/gadnet/scripts/lib"
readonly SYSTEM_CONF_PRIMARY="/opt/gadnet/config/system.conf"
readonly SYSTEM_CONF_FALLBACK="/etc/gadnet/system.conf"

CONSOLE_DEVICE=""
FD9_SETUP_SUCCESS="false"
CONSOLE_LOG="/var/log/gadnet/fbs-console.log"

mkdir -p /var/log/gadnet
chmod 750 /var/log/gadnet

FIRST_BOOT_LOG="/var/log/gadnet/fbs1.log"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/lib"

STAGE1_DONE_FLAG="/etc/gadnet/.stage1-completed"
FIRST_BOOT_DONE_FLAG="/etc/gadnet/.first-boot-completed"
if [ "${GADNET_CONFIG_APPROVED:-0}" != "1" ] && [ ! -f "$STAGE1_DONE_FLAG" ] && [ ! -f "$FIRST_BOOT_DONE_FLAG" ]; then
    # shellcheck source=../../lib/python-env.sh
    [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/python-env.sh" ] && \
        . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/python-env.sh"
    _CHOOSER_PYTHON="${GADNET_HOME:-/opt/gadnet}/venv/bin/python3"
    [ -x "$_CHOOSER_PYTHON" ] || _CHOOSER_PYTHON="python3"
    if $_CHOOSER_PYTHON -c "import rich" 2>/dev/null; then
        mkdir -p /run/gadnet 2>/dev/null || true
        touch /run/gadnet/config-chooser.active 2>/dev/null || true
        echo 1 > /proc/sys/kernel/printk 2>/dev/null || true
        TERM=linux $_CHOOSER_PYTHON "${SCRIPT_DIR}/config-chooser.py" \
            --conf "${SYSTEM_CONF_PRIMARY:-/opt/gadnet/config/system.conf}" \
            --timeout 30 2>/var/log/gadnet/config-chooser.log || true
        rm -f /run/gadnet/config-chooser.active
        printf '\033[3J\033[2J\033[H' > /dev/tty1 2>/dev/null || true
    fi
    unset _CHOOSER_PYTHON
fi
unset STAGE1_DONE_FLAG FIRST_BOOT_DONE_FLAG

if [ -x "${SCRIPT_DIR}/boot-display-start.sh" ]; then
    "${SCRIPT_DIR}/boot-display-start.sh" || true
fi

if [ -f "${SCRIPT_DIR}/progress-gui-start.sh" ]; then
    /bin/bash "${SCRIPT_DIR}/progress-gui-start.sh" 1 "$FIRST_BOOT_LOG" </dev/null >/dev/null 2>&1 || true
fi

exec >> "$FIRST_BOOT_LOG" 2>&1

STAGE1_SCRIPT_START_MONO=$(cut -d' ' -f1 /proc/uptime 2>/dev/null | cut -d. -f1)
STAGE1_SCRIPT_START_MONO="${STAGE1_SCRIPT_START_MONO:-0}"
export STAGE1_SCRIPT_START_MONO
rm -f /run/gadnet/stage1-phase-timings 2>/dev/null || true

if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ] || [ "${DEBUG_FIRST_BOOT:-false}" = "true" ]; then
    set -x
    export PS4='[$(date "+%Y-%m-%d %H:%M:%S %Z")] ${BASH_SOURCE}:${LINENO}: ${FUNCNAME[0]:+${FUNCNAME[0]}(): }'
    export DEBUG_FIRST_BOOT=1
    export DEBUG=1
    echo "══════════════════════════════════════"
    echo "[DEBUG] DEBUG MODE ENABLED - STAGE 1"
    echo "══════════════════════════════════════"
fi

echo "=========================================="
echo "GADNET First-Boot Setup - STAGE 1"
echo "Time: $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "Stage: Pre-Restart Operations"
echo "Logging to: $FIRST_BOOT_LOG"
echo "=========================================="

source "${LIB_DIR}/core/console.sh"
source "${LIB_DIR}/stages/stage1-loader.sh"

source "${LIB_DIR}/system/partition-expand.sh"
source "${LIB_DIR}/system/hardware.sh"
source "${LIB_DIR}/system/system-setup.sh"

source "${LIB_DIR}/network/dhcp-dns.sh"

source "${LIB_DIR}/apps/security.sh"
source "${LIB_DIR}/apps/redis.sh"
source "${LIB_DIR}/apps/python-app.sh"
source "${LIB_DIR}/apps/users.sh"

source "${LIB_DIR}/services/service-setup.sh"
source "${LIB_DIR}/services/dns-cookies.sh"

source "${LIB_DIR}/lbu/operations.sh"
source "${LIB_DIR}/lbu/finalization.sh"

source "${LIB_DIR}/validation/health-checks.sh"
source "${LIB_DIR}/validation/general.sh"

source "${LIB_DIR}/stages/stage1-finalize.sh"
source "${LIB_DIR}/stages/restart.sh"

init_console_device 1
export CURRENT_STAGE=1

SYSTEM_CONF_LOADED=0
SYSTEM_CONF_PATH=""

export GADNET_HOME="${GADNET_HOME:-$GADNET_HOME_DEFAULT}"
export GADNET_DEPLOYMENT_DIR="${GADNET_DEPLOYMENT_DIR:-$GADNET_DEPLOYMENT_DIR_DEFAULT}"

if [ -f "${GADNET_SCRIPTS_LIB_DEFAULT}/load-system-conf.sh" ]; then
    info "Loading system.conf using standardized loader..."
    . "${GADNET_SCRIPTS_LIB_DEFAULT}/load-system-conf.sh"
    if load_system_conf strict; then
        SYSTEM_CONF_LOADED=1
        SYSTEM_CONF_PATH="$SYSTEM_CONF_LOADED_FROM"
        info "[OK] Loaded system.conf using standardized loader from: $SYSTEM_CONF_PATH"
    fi
fi

if [ "$SYSTEM_CONF_LOADED" -eq 0 ]; then
    warn "========================================"
    warn "WARNING: system.conf NOT FOUND"
    warn "========================================"
    log_separator
    warn "Could not load system.conf from:"
    warn "  - $SYSTEM_CONF_PRIMARY"
    warn "  - $SYSTEM_CONF_FALLBACK"
    log_separator
    warn "Continuing with HARDCODED DEFAULTS"
    warn "This may work for basic operations but some features may fail"
    log_separator
    warn "If this is first boot, verify alpine-zero-trust-install.sh completed"
    warn "========================================"

    export GADNET_HOME="${GADNET_HOME:-$GADNET_HOME_DEFAULT}"
    export GADNET_DEPLOYMENT_DIR="${GADNET_DEPLOYMENT_DIR:-$GADNET_DEPLOYMENT_DIR_DEFAULT}"
else
    info "[OK] system.conf loaded successfully from: $SYSTEM_CONF_PATH"
    info "DEBUG: After loading system.conf:"
    info "  GADNET_HOME = ${GADNET_HOME}"
    info "  GADNET_DEPLOYMENT_DIR = ${GADNET_DEPLOYMENT_DIR}"
fi

info "Validating critical configuration variables..."

if command -v validate_required_vars >/dev/null 2>&1; then
    if ! validate_required_vars REDIS_HOST REDIS_PORT REDIS_DATABASE ROUTER_IP ROUTER_SUBNET GADNET_HOME GADNET_DEPLOYMENT_DIR; then
        error "========================================"
        error "FATAL ERROR: Required configuration validation failed"
        error "========================================"
        error "system.conf was loaded from: $SYSTEM_CONF_PATH"
        error "Cannot proceed with Stage 1 - fix system.conf and retry"
        error "========================================"
        exit 1
    fi
else
    VALIDATION_FAILED=0
    MISSING_VARS=""

    for var in REDIS_HOST REDIS_PORT REDIS_DATABASE ROUTER_IP ROUTER_SUBNET GADNET_HOME GADNET_DEPLOYMENT_DIR; do
        value="${!var:-}"
        if [ -z "$value" ]; then
            VALIDATION_FAILED=1
            MISSING_VARS="$MISSING_VARS $var"
        fi
    done

    if [ "$VALIDATION_FAILED" -eq 1 ]; then
        error "========================================"
        error "FATAL ERROR: Missing critical variables in system.conf"
        error "========================================"
        log_separator
        error "system.conf was loaded from: $SYSTEM_CONF_PATH"
        error "Missing variables:$MISSING_VARS"
        log_separator
        error "Cannot proceed with Stage 1 - fix system.conf and retry"
        error "========================================"
        exit 1
    fi
fi

info "[OK] Essential path variables configured:"
info "  GADNET_HOME = $GADNET_HOME"
info "  GADNET_DEPLOYMENT_DIR = $GADNET_DEPLOYMENT_DIR"

if [ ! -d "$GADNET_DEPLOYMENT_DIR" ]; then
    warn "========================================"
    warn "WARNING: GADNET_DEPLOYMENT_DIR does not exist"
    warn "========================================"
    log_separator
    warn "GADNET_DEPLOYMENT_DIR = $GADNET_DEPLOYMENT_DIR"
    warn "This directory should have been created by alpine-zero-trust-install.sh"
    log_separator
    warn "Checking parent directory:"
    ls -la "$(dirname "$GADNET_DEPLOYMENT_DIR")" 2>&1 || warn "Parent directory does not exist!"
    log_separator
    warn "Some operations may fail if deployment files are missing"
    warn "Continuing anyway - install_service_files() will provide detailed errors"
    warn "========================================"
else
    info "[OK] GADNET_DEPLOYMENT_DIR exists and is accessible"
fi

if [ "$SYSTEM_CONF_LOADED" -eq 1 ]; then
    info "[OK] system.conf loaded and validated successfully"
    info "   • Source: $SYSTEM_CONF_PATH"
    info "   • REDIS_HOST: ${REDIS_HOST:-[NOT SET]}"
    info "   • REDIS_PORT: ${REDIS_PORT:-[NOT SET]}"
    info "   • REDIS_DATABASE: ${REDIS_DATABASE:-[NOT SET]}"
else
    log_separator
    warn "[!] Running with hardcoded defaults (system.conf not loaded)"
    warn "   • Some features may not work correctly"
    warn "   • Service installation should still function"
fi

GADNET_DIR="${GADNET_HOME:-/opt/gadnet}"
CONFIG_DIR="${GADNET_ETC_DIR:-/etc/gadnet}"
VAR_LIB_DIR="${GADNET_LIB_DIR:-/var/lib/gadnet}"
VAR_LOG_DIR="${GADNET_LOG_DIR:-/var/log/gadnet}"
VAR_RUN_DIR="${GADNET_RUN_DIR:-/var/run/gadnet}"

GADNET_HOME="${GADNET_HOME:-$GADNET_DIR}"
GADNET_ETC_DIR="${GADNET_ETC_DIR:-$CONFIG_DIR}"
GADNET_LIB_DIR="${GADNET_LIB_DIR:-$VAR_LIB_DIR}"
GADNET_LOG_DIR="${GADNET_LOG_DIR:-$VAR_LOG_DIR}"

export GADNET_HOME GADNET_ETC_DIR GADNET_LOG_DIR GADNET_LIB_DIR GADNET_RUN_DIR
export GADNET_DIR CONFIG_DIR VAR_LIB_DIR VAR_LOG_DIR VAR_RUN_DIR

STAGE1_COMPLETED_FLAG="/etc/gadnet/.stage1-completed"
STAGE1_IN_PROGRESS_FLAG="/run/gadnet/.stage1-in-progress"
STAGE1_FAILED_FLAG="/etc/gadnet/.stage1-failed"
FIRST_BOOT_COMPLETED_FLAG="/etc/gadnet/.first-boot-completed"
SECRETS_GENERATED_FLAG="/etc/gadnet/.secrets-generated"

STAGE1_LOCK_FILE="/var/run/gadnet-stage1.lock"

export TOTAL_PHASES=15
export CURRENT_PHASE=0

IFS=',' read -r -a _STAGE1_PHASE_TIMEOUTS <<<"${STAGE1_PHASE_TIMEOUTS:-60,60,60,300,60,90,90,15,300,300,90,120,90,60,120}"
_STAGE1_PHASE_TIMEOUT_DEFAULT="${STAGE1_PHASE_TIMEOUT_SECONDS_DEFAULT:-120}"

_phase_timeout() {
    local _n="$1"
    local _t="${_STAGE1_PHASE_TIMEOUTS[$((_n-1))]:-$_STAGE1_PHASE_TIMEOUT_DEFAULT}"
    printf '%s' "$_t"
}

_PHASE_WATCHDOG_PID=""

_run_phase() {
    local _n="$1"; shift
    local _budget _watchdog_pid _rc _parent
    _budget="$(_phase_timeout "$_n")"
    _parent=$$

    ( exec -a gadnet-phase-watchdog sh -c '
        sleep "$1"
        echo "[$(date "+%Y-%m-%d %H:%M:%S %Z")] PHASE $3 WATCHDOG FIRED after ${1}s - killing Stage 1 pid=$2" >> "$4" 2>/dev/null
        kill -KILL "$2" 2>/dev/null || true
    ' _ "$_budget" "$_parent" "$_n" "${FIRST_BOOT_LOG:-/var/log/gadnet/fbs1.log}" ) &
    _watchdog_pid=$!
    _PHASE_WATCHDOG_PID=$_watchdog_pid
    disown "$_watchdog_pid" 2>/dev/null || true

    "$@"
    _rc=$?

    kill "$_watchdog_pid" 2>/dev/null || true
    wait "$_watchdog_pid" 2>/dev/null || true
    _PHASE_WATCHDOG_PID=""
    return "$_rc"
}

check_stage1_completed() {
    if [ -f "$STAGE1_COMPLETED_FLAG" ]; then
        log "INFO" "Stage 1 has already completed successfully"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Stage 1 already completed"
        return 0
    fi

    if [ -f "$FIRST_BOOT_COMPLETED_FLAG" ]; then
        log "INFO" "First-boot setup fully completed (both stages)"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] First-boot fully completed"
        return 0
    fi

    return 1
}

cleanup_failed_attempt() {
    if [ -f "$STAGE1_IN_PROGRESS_FLAG" ]; then
        log "WARN" "Previous Stage 1 attempt failed, cleaning up..."
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Cleaning up failed Stage 1 attempt"

        rm -f "$STAGE1_IN_PROGRESS_FLAG"

        if [ ! -f "$SECRETS_GENERATED_FLAG" ]; then
            log "INFO" "Secrets will be regenerated"
        fi
    fi
}

_dump_duplicate_invocation() {
    local _winning_pids="${1:-}"
    local _source="${2:-unknown}"
    local _dup_ts _dup_dir _dup_file _hp
    local _self_pgid _self_cmd _self_pcmd
    _dup_ts="$(date '+%Y%m%d_%H%M%S' 2>/dev/null || echo unknown)"
    _self_pgid="$(cut -d' ' -f5 /proc/$$/stat 2>/dev/null || echo unknown)"
    _self_cmd="$(tr '\0' ' ' </proc/$$/cmdline 2>/dev/null || echo unknown)"
    _self_pcmd="$(tr '\0' ' ' </proc/$PPID/cmdline 2>/dev/null || echo unknown)"
    _dup_dir="${VAR_LOG_DIR:-/var/log/gadnet}"
    _dup_file="$_dup_dir/stage1-duplicate-invocation-$_dup_ts.log"
    mkdir -p "$_dup_dir" 2>/dev/null || true
    {
        printf 'GADNET Stage 1 duplicate-invocation forensic dump\n'
        printf 'captured=%s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null || echo unknown)"
        printf 'detection_source=%s\n' "$_source"
        printf '\n=== LOSING SIDE (this process tried to enter Stage 1) ===\n'
        printf 'pid=%s\n' "$$"
        printf 'ppid=%s\n' "$PPID"
        printf 'pgid=%s\n' "$_self_pgid"
        printf 'rc_svcname=%s\n' "${RC_SVCNAME:-}"
        printf 'rc_runlevel=%s\n' "${RC_RUNLEVEL:-}"
        printf 'cmdline=%s\n' "$_self_cmd"
        printf 'parent_cmdline=%s\n' "$_self_pcmd"
        if [ -r "/proc/$$/status" ]; then
            printf '\n=== /proc/%s/status (self) ===\n' "$$"
            cat "/proc/$$/status" 2>/dev/null || true
        fi
        if [ -r "/proc/$PPID/status" ]; then
            printf '\n=== /proc/%s/status (parent) ===\n' "$PPID"
            cat "/proc/$PPID/status" 2>/dev/null || true
        fi
        printf '\n=== WINNING SIDE (already-running Stage 1) ===\n'
        printf 'pids: %s\n' "${_winning_pids:-unknown}"
        for _hp in ${_winning_pids:-}; do
            [ -d "/proc/$_hp" ] || continue
            printf '\n--- winner pid=%s ---\n' "$_hp"
            printf 'cmdline=%s\n' "$(tr '\0' ' ' <"/proc/$_hp/cmdline" 2>/dev/null || echo unknown)"
            printf 'status=%s\n' "$(grep -E '^(Pid|PPid|State|Tgid):' "/proc/$_hp/status" 2>/dev/null | tr '\n' ' ' || echo unknown)"
            printf 'pgid=%s\n' "$(cut -d' ' -f5 "/proc/$_hp/stat" 2>/dev/null || echo unknown)"
            if [ -r "/proc/$_hp/status" ]; then
                printf 'full status:\n'
                cat "/proc/$_hp/status" 2>/dev/null || true
            fi
        done
        printf '\n=== PROCESS SNAPSHOT (ps -ef) ===\n'
        ps -ef 2>/dev/null || true
        printf '\n=== RC STATUS ===\n'
        rc-status -a 2>/dev/null || true
    } > "$_dup_file" 2>/dev/null || true
    log "ERROR" "Duplicate-invocation forensic dump written: $_dup_file"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Forensic dump: $_dup_file"
    {
        printf 'gadnet-stage1: DUPLICATE INVOCATION src=%s lose_pid=%s win=%s file=%s\n' \
            "$_source" "$$" "${_winning_pids:-?}" "$_dup_file" > /dev/kmsg
    } 2>/dev/null || true
    return 0
}

main_stage1() {
    log "INFO" "=========================================="
    log "INFO" "GADNET First-Boot Stage 1 Starting"
    log "INFO" "=========================================="

    if check_stage1_completed; then
        log "INFO" "Skipping Stage 1 - already completed"
        exit 0
    else
        log "INFO" "Stage 1 completion flag not found - starting Stage 1"
        log "INFO" "Flag check: $STAGE1_COMPLETED_FLAG exists = $([ -f "$STAGE1_COMPLETED_FLAG" ] && echo 'true' || echo 'false')"
        log "INFO" "Directory check: /etc/gadnet exists = $([ -d /etc/gadnet ] && echo 'true' || echo 'false')"
    fi

    mkdir -p "$(dirname "$STAGE1_LOCK_FILE")"

    {
        local _se_pgid _se_cmd _se_pcmd
        _se_pgid="$(cut -d' ' -f5 /proc/$$/stat 2>/dev/null || echo unknown)"
        _se_cmd="$(tr '\0' ' ' </proc/$$/cmdline 2>/dev/null || echo unknown)"
        _se_pcmd="$(tr '\0' ' ' </proc/$PPID/cmdline 2>/dev/null || echo unknown)"

        local _entry_log _instance _mp
        _entry_log=""
        for _mp in /media/mmcblk0p1 /media/sda1 /media/sdb1 /run/media/mmcblk0p1; do
            if mountpoint -q "$_mp" 2>/dev/null && [ -w "$_mp" ]; then
                mkdir -p "$_mp/.gadnet-logs" 2>/dev/null || continue
                _entry_log="$_mp/.gadnet-logs/stage1-entries.log"
                break
            fi
        done
        [ -z "$_entry_log" ] && _entry_log="/tmp/.gadnet-stage1-entries.log"
        echo "$(date '+%Y-%m-%d %H:%M:%S %Z') pid=$$ ppid=$PPID rc_svcname=${RC_SVCNAME:-}" >> "$_entry_log" 2>/dev/null || true
        _instance=$(wc -l < "$_entry_log" 2>/dev/null | tr -d ' ' || echo 1)
        [ -z "$_instance" ] && _instance=1

        local _wall_boot_elapsed
        _wall_boot_elapsed="$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo unknown)"

        log "INFO" "STAGE1_ENTRY pid=$$ instance=$_instance ppid=$PPID pgid=$_se_pgid wall_boot_elapsed=${_wall_boot_elapsed} rc_svcname=${RC_SVCNAME:-} rc_runlevel=${RC_RUNLEVEL:-}"
        log "INFO" "STAGE1_ENTRY cmdline=$_se_cmd"
        log "INFO" "STAGE1_ENTRY parent_cmdline=$_se_pcmd"

        if [ -d /sys/class/watchdog/watchdog0 ]; then
            local _wd_state _wd_timeout _wd_timeleft
            _wd_state="$(cat /sys/class/watchdog/watchdog0/state 2>/dev/null || echo unknown)"
            _wd_timeout="$(cat /sys/class/watchdog/watchdog0/timeout 2>/dev/null || echo unknown)"
            _wd_timeleft="$(cat /sys/class/watchdog/watchdog0/timeleft 2>/dev/null || echo unknown)"
            log "INFO" "STAGE1_ENTRY watchdog0 state=${_wd_state} timeout=${_wd_timeout}s timeleft=${_wd_timeleft}s"
        else
            log "INFO" "STAGE1_ENTRY watchdog0 absent (no /sys/class/watchdog/watchdog0)"
        fi
        if [ -e /dev/watchdog ] || [ -e /dev/watchdog0 ]; then
            local _wd_holders
            _wd_holders="$(fuser /dev/watchdog* 2>/dev/null | tr -s ' ' || true)"
            if [ -n "$_wd_holders" ]; then
                log "INFO" "STAGE1_ENTRY watchdog FDs held by pid(s):$_wd_holders (expected: the gadnet-watchdog feeder)"
            fi
        fi
        local _kpanic _kpanic_oops _kwatchdog
        _kpanic="$(cat /proc/sys/kernel/panic 2>/dev/null || echo unknown)"
        _kpanic_oops="$(cat /proc/sys/kernel/panic_on_oops 2>/dev/null || echo unknown)"
        _kwatchdog="$(cat /proc/sys/kernel/watchdog 2>/dev/null || echo unknown)"
        log "INFO" "STAGE1_ENTRY kernel.panic=${_kpanic} panic_on_oops=${_kpanic_oops} watchdog=${_kwatchdog}"

        if [ -f /run/gadnet-boot-media-missing ]; then
            log "WARN" "STAGE1_ENTRY boot media MISSING — SD logs will NOT be preserved this boot (mount-boot-media reported no devices)"
            console_msg ""
            console_msg "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] WARN: boot media MISSING — SD logs will not be preserved this boot"
            console_msg "  All Stage 1 diagnostics will live ONLY in tmpfs and be lost on reboot."
            console_msg "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
            console_msg ""
            for _cons in /dev/console /dev/ttyAMA0; do
                [ -w "$_cons" ] 2>/dev/null && echo "[STAGE1] boot media MISSING — SD logs will not survive this boot" > "$_cons" 2>/dev/null
            done
        fi

        for _mp in /media/mmcblk0p1 /media/sda1 /media/sdb1 /run/media/mmcblk0p1; do
            if [ -r "$_mp/.gadnet-logs/stage1-exit-prior-boot.txt" ]; then
                log "INFO" "STAGE1_ENTRY prior-boot exit beacon found at $_mp:"
                while IFS= read -r _line; do
                    log "INFO" "  $_line"
                done < "$_mp/.gadnet-logs/stage1-exit-prior-boot.txt"
                break
            fi
        done

        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] STAGE1_ENTRY pid=$$ instance=$_instance ppid=$PPID rc_svcname=${RC_SVCNAME:-}"
    } 2>/dev/null || true
    sync_logs_immediate "stage1_entry_pid_$$" 2>/dev/null || true

    if [ -f "$STAGE1_IN_PROGRESS_FLAG" ]; then
        _prev_pid="$(grep -E '^pid=' "$STAGE1_IN_PROGRESS_FLAG" 2>/dev/null | head -n1 | cut -d= -f2)"
        if [ -n "$_prev_pid" ] && kill -0 "$_prev_pid" 2>/dev/null; then
            _prev_cmd="$(tr '\0' ' ' </proc/"$_prev_pid"/cmdline 2>/dev/null || echo)"
            case "$_prev_cmd" in
                *first-boot-stage1.sh*)
                    log "ERROR" "=========================================="
                    log "ERROR" "STAGE 1 IN-PROGRESS FLAG IS LIVE — refusing duplicate"
                    log "ERROR" "=========================================="
                    log "ERROR" "Flag: $STAGE1_IN_PROGRESS_FLAG"
                    log "ERROR" "Holder pid=$_prev_pid"
                    log "ERROR" "Holder cmdline=$_prev_cmd"
                    log "ERROR" "Flag content:"
                    while IFS= read -r _line; do
                        log "ERROR" "  $_line"
                    done < "$STAGE1_IN_PROGRESS_FLAG"
                    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Stage 1 in-progress flag is LIVE (pid=$_prev_pid) — refusing duplicate"
                    _dump_duplicate_invocation "$_prev_pid" "flag" || true
                    sync_logs_immediate "stage1_flag_collision" "full" 2>/dev/null || true
                    exit 1
                    ;;
                *)
                    log "WARN" "Stage1 flag points to pid=$_prev_pid but cmdline does not match first-boot-stage1.sh ('$_prev_cmd') — treating as stale and removing"
                    rm -f "$STAGE1_IN_PROGRESS_FLAG"
                    ;;
            esac
        else
            log "WARN" "Stage1 in-progress flag is stale (pid='${_prev_pid:-empty}' not running) — removing"
            rm -f "$STAGE1_IN_PROGRESS_FLAG"
        fi
    fi

    mkdir -p "$(dirname "$STAGE1_IN_PROGRESS_FLAG")" 2>/dev/null || true
    _flag_tmp="${STAGE1_IN_PROGRESS_FLAG}.tmp.$$"
    {
        printf 'pid=%s\n' "$$"
        printf 'started=%s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null || echo unknown)"
        printf 'started_unix=%s\n' "$(date '+%s' 2>/dev/null || echo unknown)"
        printf 'cmdline=%s\n' "$_se_cmd"
        printf 'parent_cmdline=%s\n' "$_se_pcmd"
        printf 'pgid=%s\n' "$_se_pgid"
        printf 'rc_svcname=%s\n' "${RC_SVCNAME:-}"
        printf 'rc_runlevel=%s\n' "${RC_RUNLEVEL:-}"
    } > "$_flag_tmp" 2>/dev/null && mv "$_flag_tmp" "$STAGE1_IN_PROGRESS_FLAG" 2>/dev/null
    log "INFO" "Acquired STAGE1_IN_PROGRESS_FLAG (pid=$$): $STAGE1_IN_PROGRESS_FLAG"

    exec 200>&- 2>/dev/null || true
    exec 200>"$STAGE1_LOCK_FILE"
    if ! flock -n 200; then
        log "ERROR" "=========================================="
        log "ERROR" "Stage 1 is ALREADY RUNNING!"
        log "ERROR" "=========================================="
        log "ERROR" "Another instance of Stage 1 has an exclusive lock."
        log "ERROR" "Lock file: $STAGE1_LOCK_FILE"
        log "ERROR" ""

        {
            local _holders _hp
            _holders="$(fuser "$STAGE1_LOCK_FILE" 2>/dev/null || true)"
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

        _dump_duplicate_invocation "${_holders:-}" "flock" || true

        sync_logs_immediate "stage1_concurrent_collision" "full" 2>/dev/null || true

        log "ERROR" ""
        log "ERROR" "To prevent conflicts and data corruption, only ONE instance"
        log "ERROR" "of Stage 1 can run at a time."
        log "ERROR" ""
        log "ERROR" "To capture diagnostic logs to SD card right now, run:"
        log "ERROR" "  bash /opt/gadnet/scripts/deployment/maintenance/gadnet-dump-stage1-logs.sh"
        log "ERROR" ""
        log "ERROR" "If you believe this is an error (previous run crashed but lock persists):"
        log "ERROR" "  1. Check if Stage 1 is actually running:"
        log "ERROR" "     ps aux | grep first-boot-stage1"
        log "ERROR" "  2. If NOT running (rare - lock should auto-release on exit):"
        log "ERROR" "     rm -f $STAGE1_LOCK_FILE"
        log "ERROR" "  3. Re-run Stage 1"
        log "ERROR" "=========================================="
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Stage 1 is already running!"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Cannot start multiple instances simultaneously"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] To dump logs to SD: bash /opt/gadnet/scripts/deployment/maintenance/gadnet-dump-stage1-logs.sh"
        exit 1
    fi
    log "INFO" "[OK] Acquired exclusive lock: $STAGE1_LOCK_FILE"

    _own_flag_pid="$(grep -E '^pid=' "$STAGE1_IN_PROGRESS_FLAG" 2>/dev/null | head -n1 | cut -d= -f2)"
    if [ -f "$STAGE1_IN_PROGRESS_FLAG" ] && [ "${_own_flag_pid:-}" != "$$" ]; then
        log "WARN" "Found stale in-progress flag from previous run (pid='${_own_flag_pid:-empty}') - cleaning up"
        cleanup_failed_attempt
    fi
    unset _own_flag_pid
    mkdir -p "$VAR_LIB_DIR"

    phase_start 1 "Checking system requirements"
    if ! _run_phase 1 check_requirements; then
        _rc=$?
        emergency_log "ERROR" "PHASE 1 FAILED: Requirements check failed (rc=$_rc, budget=$(_phase_timeout 1)s)"
        sync_logs_immediate "phase1_failed" "full" || true
        exit 1
    fi
    phase_complete 1 "System requirements verified"
    sync_after_phase 1 1

    phase_start 2 "Expanding root partition"
    if ! _run_phase 2 expand_root_partition; then
        _rc=$?
        emergency_log "ERROR" "PHASE 2 FAILED: Partition expansion failed (rc=$_rc, budget=$(_phase_timeout 2)s)"
        sync_logs_immediate "phase2_failed" "full" || true
        exit 1
    fi
    phase_complete 2 "Root partition expanded"
    sync_after_phase 1 2

    phase_start 3 "Setting up hostname"
    if ! _run_phase 3 setup_hostname; then
        _rc=$?
        emergency_log "ERROR" "PHASE 3 FAILED: Hostname setup failed (rc=$_rc, budget=$(_phase_timeout 3)s)"
        sync_logs_immediate "phase3_failed" "full" || true
        exit 1
    fi
    phase_complete 3 "Hostname configured"
    sync_after_phase 1 3

    sync_logs_immediate "pre_phase4" || true
    phase_start 4 "Configuring system and hardware"
    if ! _run_phase 4 setup_system; then
        _rc=$?
        emergency_log "ERROR" "PHASE 4 FAILED: System setup failed (rc=$_rc, budget=$(_phase_timeout 4)s)"
        sync_logs_immediate "phase4_failed" "full" || true
        exit 1
    fi
    phase_complete 4 "System configured"
    sync_after_phase 1 4

    phase_start 5 "Creating users and directories"
    if ! _run_phase 5 setup_users_and_directories; then
        _rc=$?
        emergency_log "ERROR" "PHASE 5 FAILED: User setup failed (rc=$_rc, budget=$(_phase_timeout 5)s)"
        sync_logs_immediate "phase5_failed" "full" || true
        exit 1
    fi
    if ! include_user_databases_in_lbu; then
        warn "User database LBU inclusion failed - permission tests may fail later"
    fi
    phase_complete 5 "Users and directories created"
    sync_after_phase 1 5

    phase_start 6 "Generating SSL certificates"
    if ! _run_phase 6 generate_certificates; then
        _rc=$?
        emergency_log "ERROR" "PHASE 6 FAILED: Certificate generation failed (rc=$_rc, budget=$(_phase_timeout 6)s)"
        sync_logs_immediate "phase6_failed" "full" || true
        exit 1
    fi
    phase_complete 6 "SSL certificates generated"
    sync_after_phase 1 6

    phase_start 7 "Enabling overlay-check service early"
    if ! _run_phase 7 enable_overlay_check_early; then
        _rc=$?
        emergency_log "ERROR" "PHASE 7 FAILED: Early overlay-check enablement failed (rc=$_rc, budget=$(_phase_timeout 7)s)"
        sync_logs_immediate "phase7_failed" "full" || true
        exit 1
    fi
    phase_complete 7 "Overlay-check service enabled"
    sync_after_phase 1 7

    phase_start 8 "WiFi control consolidated into gadnet service"
    _run_phase 8 true 2>/dev/null || true
    log "INFO" "WiFi interface preparation is now handled by gadnet start_pre()"
    log "INFO" "No separate wifi-control service needed"
    phase_complete 8 "WiFi control consolidated"
    sync_after_phase 1 8

    if ! setup_dns_cookies; then
        log "WARN" "DNS Cookies secret provisioning failed — Unbound will use a random per-start cookie secret"
    fi

    sync_logs_immediate "pre_phase9_network" || true
    phase_start 9 "Configuring network"
    if ! _run_phase 9 setup_network; then
        _rc=$?
        emergency_log "ERROR" "PHASE 9 FAILED: Network setup failed (rc=$_rc, budget=$(_phase_timeout 9)s)"
        sync_logs_immediate "phase9_failed" "full" || true
        exit 1
    fi
    phase_complete 9 "Network configured"
    sync_after_phase 1 9

    {
        log "INFO" "phase9_boundary my_pid=$$ my_ppid=$PPID bg_sync_pid=${BACKGROUND_SYNC_PID:-none}"
        log "INFO" "phase9_boundary jobs: $(jobs -p 2>/dev/null | tr '\n' ' ' || echo none)"
        log "INFO" "phase9_boundary NOTE: children below are FORKED HELPERS of pid=$$ — not separate Stage 1 invocations"
        log "INFO" "phase9_boundary children (ps):"
        ps -ef 2>/dev/null | awk -v me="$$" '$3==me' | while IFS= read -r _line; do
            log "INFO" "  $_line"
        done
        if [ -n "${BACKGROUND_SYNC_PID:-}" ] && [ -d "/proc/$BACKGROUND_SYNC_PID" ]; then
            log "INFO" "phase9_boundary bg_sync_cmdline=$(tr '\0' ' ' </proc/$BACKGROUND_SYNC_PID/cmdline 2>/dev/null || echo unknown)"
        fi
        if [ -d /sys/class/net ]; then
            log "INFO" "phase9_boundary ifaces=$(ls /sys/class/net 2>/dev/null | tr '\n' ',' | sed 's/,$//')"
        fi
    } 2>/dev/null || true
    sync_logs_immediate "phase9_to_10_boundary" "full" 2>/dev/null || true

    log "INFO" "Generating udev rules for persistent interface naming..."
    log "INFO" "udev_rules begin pid=$$ child_count_before=$(ps -ef 2>/dev/null | awk -v me="$$" '$3==me' | wc -l)"
    if [ -f "/opt/gadnet/scripts/lib/generate-udev-rules.sh" ]; then
        if bash /opt/gadnet/scripts/lib/generate-udev-rules.sh; then
            log "INFO" "[OK] Udev rules generated successfully"
            log "INFO" "   Interface names will be stable after next reboot"
        else
            log "WARN" "[WARN] Failed to generate udev rules"
            log "WARN" "   Interfaces will use kernel-assigned names (may change)"
        fi
    else
        log "WARN" "[WARN] Udev rules generator not found at /opt/gadnet/scripts/lib/generate-udev-rules.sh"
        log "WARN" "   Interfaces will use kernel-assigned names (may change)"
    fi
    log "INFO" "udev_rules end pid=$$ child_count_after=$(ps -ef 2>/dev/null | awk -v me="$$" '$3==me' | wc -l)"
    log "INFO" "udev_rules deferred: apply_udev_rules suppressed in Stage 1 — rules take effect on next boot"
    if [ -d /sys/class/net ]; then
        log "INFO" "udev_rules post-write ifaces=$(ls /sys/class/net 2>/dev/null | tr '\n' ',' | sed 's/,$//')"
    fi

    log "INFO" "pre_phase10:substep=after_udev_block"

    sync_logs_immediate "pre_phase10_redis" "full" || true
    log "INFO" "pre_phase10:substep=after_pre_phase10_sync"

    # Old code: `exec > >(tee -a /dev/ttyAMA0 >> "$FIRST_BOOT_LOG") 2>&1`.
    log "INFO" "pre_phase10:substep=before_uart_check"
    _PHASE10_UART_OPEN=0
    _PHASE10_UART_TEE_PID=""
    if [ -c /dev/ttyAMA0 ] && [ -w /dev/ttyAMA0 ]; then
        log "INFO" "pre_phase10:substep=before_uart_probe"
        if echo "" >/dev/ttyAMA0 2>/dev/null; then
            log "INFO" "pre_phase10:substep=before_uart_save_fd"
            exec 7>&1 8>&2
            log "INFO" "pre_phase10:substep=before_uart_coproc"
            coproc _PHASE10_UART_TEE { tee -a /dev/ttyAMA0 >> "$FIRST_BOOT_LOG"; }
            if [ -n "${_PHASE10_UART_TEE_PID:-}" ] \
               && kill -0 "$_PHASE10_UART_TEE_PID" 2>/dev/null; then
                log "INFO" "pre_phase10:substep=before_uart_dup pid=$_PHASE10_UART_TEE_PID"
                trap '' PIPE
                exec >&"${_PHASE10_UART_TEE[1]}" 2>&1
                _PHASE10_UART_OPEN=1
                log "INFO" "pre_phase10:substep=after_uart_dup uart_mirror=on"
            else
                exec 1>&7 2>&8 7>&- 8>&-
                _PHASE10_UART_TEE_PID=""
                log "WARN" "pre_phase10: UART tee coproc failed to spawn — continuing without live serial trace"
            fi
        else
            log "WARN" "pre_phase10: /dev/ttyAMA0 writability probe failed — continuing without UART mirror"
        fi
    else
        log "INFO" "pre_phase10: /dev/ttyAMA0 absent or not a character device — no UART mirror this boot"
    fi
    log "INFO" "pre_phase10:substep=before_phase_start_10 uart_mirror=$_PHASE10_UART_OPEN"

    # Phase 10: intentionally does NOT use _run_phase wrapper (Round 6, audit S1-MED-01).
    # Reason: setup_redis exports GADNET_REDIS_TEMP_FILE (redis.sh:50) and
    phase_start 10 "Configuring Redis database"
    if ! setup_redis; then
        emergency_log "ERROR" "PHASE 10 FAILED: Redis setup failed"
        sync_logs_immediate "phase10_failed" "full" || true
        if [ "$_PHASE10_UART_OPEN" = "1" ]; then
            exec 1>&7 2>&8 7>&- 8>&-
            trap - PIPE
            if [ -n "$_PHASE10_UART_TEE_PID" ]; then
                kill "$_PHASE10_UART_TEE_PID" 2>/dev/null || true
                wait "$_PHASE10_UART_TEE_PID" 2>/dev/null || true
            fi
        fi
        exit 1
    fi
    phase_complete 10 "Redis configured"

    if [ "$_PHASE10_UART_OPEN" = "1" ]; then
        exec 1>&7 2>&8 7>&- 8>&-
        trap - PIPE
        if [ -n "$_PHASE10_UART_TEE_PID" ]; then
            kill "$_PHASE10_UART_TEE_PID" 2>/dev/null || true
            wait "$_PHASE10_UART_TEE_PID" 2>/dev/null || true
        fi
        unset _PHASE10_UART_OPEN _PHASE10_UART_TEE_PID
    fi

    sync_after_phase 1 10

    phase_start 11 "Setting up Python application"
    if ! _run_phase 11 setup_python_application; then
        _rc=$?
        emergency_log "ERROR" "PHASE 11 FAILED: Python application setup failed (rc=$_rc, budget=$(_phase_timeout 11)s)"
        sync_logs_immediate "phase11_failed" "full" || true
        exit 1
    fi
    phase_complete 11 "Python application configured"
    sync_after_phase 1 11

    phase_start 12 "Installing OpenRC services"
    if ! _run_phase 12 create_openrc_service; then
        _rc=$?
        emergency_log "ERROR" "PHASE 12 FAILED: OpenRC service creation failed (rc=$_rc, budget=$(_phase_timeout 12)s)"
        sync_logs_immediate "phase12_failed" "full" || true
        exit 1
    fi
    console_info "Installing service files before Stage 2 creation..."
    if ! install_service_files; then
        emergency_log "ERROR" "PHASE 12 FAILED: Service files installation failed"
        sync_logs_immediate "phase12_install_failed" "full" || true
        exit 1
    fi
    console_info "Creating Stage 2 service..."
    if ! create_stage2_service; then
        emergency_log "ERROR" "PHASE 12 FAILED: Stage 2 service creation failed"
        sync_logs_immediate "phase12_stage2_failed" "full" || true
        exit 1
    fi
    phase_complete 12 "OpenRC services installed"
    sync_after_phase 1 12

    phase_start 13 "Finalizing configuration"
    _run_phase 13 finalize_setup
    _rc=$?
    if [ $_rc -ne 0 ]; then
        emergency_log "ERROR" "PHASE 13 FAILED: Finalization failed (rc=$_rc, budget=$(_phase_timeout 13)s)"
        sync_logs_immediate "phase13_failed" "full" || true
        exit 1
    fi
    phase_complete 13 "Configuration finalized"
    sync_after_phase 1 13

    phase_start 14 "Preparing health checks for Stage 2"
    _run_phase 14 setup_health_check
    _rc=$?
    if [ $_rc -ne 0 ]; then
        emergency_log "ERROR" "PHASE 14 FAILED: Health check setup failed (rc=$_rc, budget=$(_phase_timeout 14)s)"
        sync_logs_immediate "phase14_failed" "full" || true
        exit 1
    fi
    phase_complete 14 "Health checks prepared"
    sync_after_phase 1 14

    phase_start 15 "Completing Stage 1 and preparing restart"

    console_info "Running final Stage 1 finalization..."
    _run_phase 15 finalize_stage1
    _rc=$?
    if [ $_rc -ne 0 ]; then
        emergency_log "ERROR" "PHASE 15 FAILED: Stage 1 finalization failed (rc=$_rc, budget=$(_phase_timeout 15)s)"
        sync_logs_immediate "phase15_finalize_failed" "full" || true
        exit 1
    fi

    phase_complete 15 "Stage 1 completed - preparing restart"
    sync_after_phase 1 15

    if [ -f /run/gadnet/stage1-phase-timings ]; then
        _s1_timing_summary=$(tr '\n' ' ' < /run/gadnet/stage1-phase-timings) || true
        _s1_now_mono=$(cut -d' ' -f1 /proc/uptime 2>/dev/null | cut -d. -f1)
        _s1_now_mono="${_s1_now_mono:-0}"
        _s1_pre=""
        if [ -n "${STAGE_START_MONO:-}" ] && [ "${STAGE1_SCRIPT_START_MONO:-0}" -gt 0 ]; then
            _s1_pre="pre=$(( STAGE_START_MONO - STAGE1_SCRIPT_START_MONO ))s "
        fi
        STAGE1_PHASES_END_MONO="$_s1_now_mono"
        export STAGE1_PHASES_END_MONO
        log "INFO" "STAGE1 TIMING: ${_s1_pre}${_s1_timing_summary}phases=$(( _s1_now_mono - STAGE1_SCRIPT_START_MONO ))s"
        console_msg "STAGE1 TIMING: ${_s1_pre}${_s1_timing_summary}phases=$(( _s1_now_mono - STAGE1_SCRIPT_START_MONO ))s"
    fi

    console_info "Performing final log sync before restart..."
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Flushing writes to SD card - this may take up to 1 minute..."
    sync_logs_immediate "stage1_complete_pre_restart" "full" || true
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Log sync complete"

    console_info "Initiating system restart for Stage 2..."
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] System restart will begin shortly..."
    emergency_log "INFO" "Stage 1 COMPLETE - System restarting now"

    rm -rf /tmp/apk.* /tmp/.apk.* /tmp/pip-* /tmp/__pycache__ /tmp/lbu-*.log /tmp/.lbu-* /tmp/tmp.* /tmp/.tmp.* 2>/dev/null || true
    find /tmp -maxdepth 1 -type f -mmin +1 -delete 2>/dev/null || true
    find /tmp -maxdepth 2 -type d ! -name tmp -empty -delete 2>/dev/null || true
    log "INFO" "/tmp cleanup before prepare_restart: $(df -m /tmp 2>/dev/null | awk 'NR==2 {print $4}')MB free"

    prepare_restart
    log "ERROR" "System restart failed"
    exit 1
}

handle_stage1_error() {
    trap - ERR
    local line_number="${BASH_LINENO[0]:-unknown}"
    local command="${BASH_COMMAND:-unknown}"
    local last_phase="${STAGE_LAST_PHASE:-unknown}"
    local phase_desc="${STAGE_PHASE_DESC:-unknown}"

    echo "${last_phase}" > "/tmp/.stage1-last-phase" 2>/dev/null || true
    echo "${phase_desc}" > "/tmp/.stage1-phase-${last_phase}" 2>/dev/null || true

    exec 200>&- 2>/dev/null || true

    emergency_log "ERROR" "═══════════════════════════════════════════════════════════"
    emergency_log "ERROR" "STAGE 1 CRITICAL FAILURE"
    emergency_log "ERROR" "═══════════════════════════════════════════════════════════"
    emergency_log "ERROR" "Failed at line: $line_number"
    emergency_log "ERROR" "Failed command: $command"
    emergency_log "ERROR" "Last phase: $last_phase/15 - $phase_desc"
    emergency_log "ERROR" "═══════════════════════════════════════════════════════════"

    log "ERROR" "Stage 1 failed at line $line_number"
    log "ERROR" "Command: $command"
    log "ERROR" "Last phase: $last_phase/15 - $phase_desc"

    sync_logs_immediate "stage1_error_line_${line_number}" "full" || true

    rm -f "$STAGE1_IN_PROGRESS_FLAG"

    exit 1
}

trap 'handle_stage1_error' ERR

trap '[ -n "${_PHASE_WATCHDOG_PID:-}" ] && kill "$_PHASE_WATCHDOG_PID" 2>/dev/null; (stop_background_log_sync 2>/dev/null || true; wait 2>/dev/null || true); sync_logs_immediate "stage1_exit" "full" 2>/dev/null || true; rm -f "$STAGE1_IN_PROGRESS_FLAG" 2>/dev/null || true; [ -f "$STAGE1_COMPLETED_FLAG" ] && rm -f "$STAGE1_FAILED_FLAG" 2>/dev/null || true' EXIT

start_background_log_sync 30

main_stage1

log "ERROR" "Unexpected: Stage 1 completed without restart"
exit 1
