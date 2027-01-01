#!/bin/sh

exec 8>&-

DELAY="${1:-2}"
LOG="/var/log/gadnet/restart.log"
GADNET_PID_FILE="/var/run/gadnet/gadnet.pid"

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi
GADNET_PORT_HTTP="${CAPTIVE_PORTAL_PORT:-8080}"
GADNET_PORT_HTTPS="${GADNET_PORT:-8443}"

CORRELATION_ID="${GADNET_CORRELATION_ID:-unknown}"

mkdir -p /var/log/gadnet 2>/dev/null || true

log_msg() {
    local msg="$1"
    local timestamp; timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[$timestamp] [corr=$CORRELATION_ID] $msg" >> "$LOG"
    logger -t gadnet-restart "[corr=$CORRELATION_ID] $msg"
}

_resolve_redis_pw() {
    _grp_pw=""
    if [ -f /etc/gadnet/config.env ]; then
        _grp_pw=$(grep "^ZT_DB_REDIS_PASSWORD=" /etc/gadnet/config.env 2>/dev/null | cut -d'=' -f2)
        if [ -z "$_grp_pw" ]; then
            _grp_pw=$(grep "^REDIS_PASSWORD=" /etc/gadnet/config.env 2>/dev/null | cut -d'=' -f2)
        fi
    fi
    if [ -z "$_grp_pw" ] && [ -f /etc/gadnet/.redis_password_temp ]; then
        _grp_pw=$(cat /etc/gadnet/.redis_password_temp 2>/dev/null)
    fi
    [ -n "$_grp_pw" ] && export REDISCLI_AUTH="$_grp_pw"
    unset _grp_pw
}

_restart_redis() {
    timeout 2 redis-cli -e --raw -h "${REDIS_HOST:-127.0.0.1}" -p "${REDIS_PORT:-6379}" "$@" 2>/dev/null
}

_reset_zone_readiness() {
    local process_rc=0 reply
    pgrep -f "$GADNET_PROCESS_PATTERN" >/dev/null 2>&1 || process_rc=$?
    [ "$process_rc" -eq 1 ] || return 1
    _resolve_redis_pw
    reply=$(_restart_redis DEL setup:zones_ready) || return 1
    case "$reply" in 0|1) return 0 ;; *) return 1 ;; esac
}

_restart_admin_state() {
    local reply
    reply=$(_restart_redis GET system:admin_configured) || return 1
    case "$reply" in
        ""|"(nil)"|false|0|null|'"0"'|'"false"') printf '%s\n' pre-admin ;;
        true|1|'"1"') printf '%s\n' post-admin ;;
        '{'*)
            printf '%s' "$reply" | python3 -c '
import json
import sys

try:
    configured = json.load(sys.stdin).get("configured", True)
except (ValueError, AttributeError):
    sys.exit(1)
if configured is True:
    print("post-admin")
elif configured is False:
    print("pre-admin")
else:
    sys.exit(1)
'
            ;;
        *) return 1 ;;
    esac
}

_wait_for_zone_readiness() {
    local attempt reply
    if [ "$setup_state_known" -ne 1 ]; then
        log_msg "WARNING: admin state unconfirmed; zone readiness is unavailable"
        return 1
    fi
    if [ "$setup_done" -eq 0 ]; then
        log_msg "PHASE 6E: pre-admin boot; zone readiness is not required"
        return 0
    fi
    if [ "$redis_ready" -ne 1 ] || [ "$zone_readiness_reset" -ne 1 ]; then
        log_msg "WARNING: fresh zone readiness unavailable after restart"
        return 1
    fi
    for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if reply=$(_restart_redis GET setup:zones_ready); then
            case "$reply" in
                '{'*)
                    if printf '%s' "$reply" | python3 -c '
import json
import sys
from datetime import datetime

try:
    proof = json.load(sys.stdin)
    timestamp = datetime.fromisoformat(proof["timestamp"])
    valid = proof.get("ready") is True and timestamp.tzinfo is not None and timestamp.timestamp() > int(sys.argv[1])
except (ValueError, AttributeError, KeyError, TypeError, OverflowError, OSError):
    valid = False
sys.exit(0 if valid else 1)
' "$zone_readiness_not_before"; then
                        log_msg "ZONES_READY: setup:zones_ready confirmed (attempt $attempt/15)"
                        return 0
                    fi
                    ;;
            esac
        fi
        [ "$attempt" -eq 15 ] || sleep 2
    done
    log_msg "WARNING: setup:zones_ready was not confirmed within 15 attempts"
    return 1
}

_clear_restart_flag() {
    local _exit_rc=$?
    if [ "${_FLOCK_ACQUIRED:-0}" != "1" ]; then
        return $_exit_rc
    fi
    _hb_stop_heartbeat
    if ! command -v redis-cli >/dev/null 2>&1; then
        return $_exit_rc
    fi
    _resolve_redis_pw
    _deleted=$(redis-cli -h "${REDIS_HOST:-127.0.0.1}" -p "${REDIS_PORT:-6379}" DEL restart:in_progress restart:heartbeat 2>/dev/null | tr -cd '0-9')
    _straggler=$(redis-cli -h "${REDIS_HOST:-127.0.0.1}" -p "${REDIS_PORT:-6379}" GET restart:heartbeat 2>/dev/null | tr -d '\r\n')
    if [ -n "$_straggler" ]; then
        redis-cli -h "${REDIS_HOST:-127.0.0.1}" -p "${REDIS_PORT:-6379}" DEL restart:heartbeat >/dev/null 2>&1 || true
        log_msg "restart:heartbeat re-set by a straggler after DEL (value=$_straggler) - deleted again"
    fi
    log_msg "restart:in_progress + restart:heartbeat cleared (deleted=${_deleted:-?} exit=$_exit_rc)"
    return $_exit_rc
}

_HEARTBEAT_PID=""
_HEARTBEAT_STOP=""
_start_heartbeat() {
    if ! command -v redis-cli >/dev/null 2>&1; then
        return 0
    fi
    _resolve_redis_pw
    _HEARTBEAT_STOP="${LOCK_FILE}.hb-stop"
    rm -f "$_HEARTBEAT_STOP" 2>/dev/null || true
    _hb_parent=$$
    (
        while true; do
            [ -f "$_HEARTBEAT_STOP" ] && exit 0
            kill -0 "$_hb_parent" 2>/dev/null || exit 0
            if read -r _hb_x _hb_comm _hb_state _hb_ppid _hb_rest </proc/self/stat 2>/dev/null; then
                [ "$_hb_ppid" = "$_hb_parent" ] || exit 0
            fi
            redis-cli -h "${REDIS_HOST:-127.0.0.1}" -p "${REDIS_PORT:-6379}" SET restart:heartbeat "$_hb_parent" EX 30 >/dev/null 2>&1 || true
            sleep 5
        done
    ) &
    _HEARTBEAT_PID=$!
}

_hb_stop_heartbeat() {
    [ -n "$_HEARTBEAT_STOP" ] && { touch "$_HEARTBEAT_STOP" 2>/dev/null || true; }
    if [ -n "$_HEARTBEAT_PID" ]; then
        pkill -TERM -P "$_HEARTBEAT_PID" 2>/dev/null || true
        kill -TERM "$_HEARTBEAT_PID" 2>/dev/null || true
        wait "$_HEARTBEAT_PID" 2>/dev/null || true
        _HEARTBEAT_PID=""
    fi
    [ -n "$_HEARTBEAT_STOP" ] && { rm -f "$_HEARTBEAT_STOP" 2>/dev/null || true; }
    return 0
}

GADNET_PROCESS_PATTERN='gadnet.*uvicorn|uvicorn.*gadnet|python.*api[.]main'

force_kill_gadnet() {
    log_msg "Checking for remaining gadnet processes..."

    if [ -f "$GADNET_PID_FILE" ]; then
        local pid; pid=$(cat "$GADNET_PID_FILE" 2>/dev/null)
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            log_msg "PID file process $pid still running - sending SIGTERM"
            kill -TERM "$pid" 2>/dev/null
            sleep 2
            if kill -0 "$pid" 2>/dev/null; then
                log_msg "Process $pid didn't stop - sending SIGKILL"
                kill -KILL "$pid" 2>/dev/null
                sleep 1
            fi
        fi
        rm -f "$GADNET_PID_FILE"
    fi

    if pgrep -f "$GADNET_PROCESS_PATTERN" > /dev/null 2>&1; then
        log_msg "WARNING: Additional gadnet processes detected - killing forcefully"
        pkill -TERM -f "$GADNET_PROCESS_PATTERN" 2>/dev/null
        sleep 2
        if pgrep -f "$GADNET_PROCESS_PATTERN" > /dev/null 2>&1; then
            log_msg "Processes still running after SIGTERM - sending SIGKILL"
            pkill -KILL -f "$GADNET_PROCESS_PATTERN" 2>/dev/null
            sleep 1
        fi
    fi
}

ensure_ports_free() {
    local ports="$GADNET_PORT_HTTP $GADNET_PORT_HTTPS"
    local blocked=0

    for port in $ports; do
        if ss -tlnp 2>/dev/null | grep -q ":${port}\b"; then
            log_msg "WARNING: Port $port still in use"
            local pids; pids=$(ss -tlnp 2>/dev/null | grep ":${port}\b" | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | sort -u)
            if [ -n "$pids" ]; then
                for pid in $pids; do
                    if [ -n "$pid" ]; then
                        log_msg "Killing process $pid blocking port $port"
                        kill -KILL "$pid" 2>/dev/null
                    fi
                done
                sleep 1
            fi

            if ss -tlnp 2>/dev/null | grep -q ":${port}\b"; then
                log_msg "ERROR: Cannot free port $port"
                blocked=1
            else
                log_msg "Port $port is now free"
            fi
        else
            log_msg "Port $port is free"
        fi
    done

    return $blocked
}

verify_service_ports() {
    local max_wait=30
    local waited=0

    log_msg "Verifying service is listening on port $GADNET_PORT_HTTPS..."

    while [ $waited -lt $max_wait ]; do
        if ss -tlnp 2>/dev/null | grep -q ":${GADNET_PORT_HTTPS}.*python\|:${GADNET_PORT_HTTPS}.*uvicorn"; then
            log_msg "SUCCESS: Service is listening on port $GADNET_PORT_HTTPS"
            return 0
        fi

        sleep 1
        waited=$((waited + 1))

        if [ $((waited % 5)) -eq 0 ]; then
            log_msg "Still waiting for port $GADNET_PORT_HTTPS... (${waited}s/${max_wait}s)"
        fi
    done

    log_msg "WARNING: Service not listening on port $GADNET_PORT_HTTPS after ${max_wait}s"
    return 1
}

_FLOCK_ACQUIRED=0
trap _clear_restart_flag EXIT

LOCK_FILE="/var/run/gadnet/restart.lock"
mkdir -p /var/run/gadnet 2>/dev/null || true

_restart_lock_holders() {
    _rlh_target=$(readlink -f "$LOCK_FILE" 2>/dev/null) || return 0
    for _rlh_fd in /proc/[0-9]*/fd/*; do
        [ "$(readlink "$_rlh_fd" 2>/dev/null)" = "$_rlh_target" ] || continue
        _rlh_pid=${_rlh_fd#/proc/}
        _rlh_pid=${_rlh_pid%%/*}
        [ "$_rlh_pid" = "$$" ] && continue
        echo "$_rlh_pid"
    done | sort -u
}

_restart_lock_held_by_restart() {
    for _rlr_pid in $(_restart_lock_holders); do
        if tr '\0' ' ' < "/proc/${_rlr_pid}/cmdline" 2>/dev/null | grep -q 'gadnet-restart\.sh'; then
            return 0
        fi
    done
    return 1
}

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    exec 9>&-
    if _restart_lock_held_by_restart; then
        log_msg "Another restart is already in progress - aborting duplicate"
        exit 0
    fi
    _leak_pids=$(_restart_lock_holders | tr '\n' ' ')
    log_msg "Restart lock held by non-restart process(es) [${_leak_pids% }] - leaked fd from an earlier restart; replacing the lock file"
    rm -f "$LOCK_FILE"
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        log_msg "Another restart took the new lock first - aborting duplicate"
        exit 0
    fi
fi
_FLOCK_ACQUIRED=1

[ -f "$LOG" ] && mv -f "$LOG" "$LOG.prev" 2>/dev/null || true

_start_heartbeat
log_msg "restart:heartbeat refresher started (pid=$_HEARTBEAT_PID, EX 30 every 5s)"

log_msg "=============================================="
log_msg "Service restart initiated (delay: ${DELAY}s)"
log_msg "Called by: $(whoami) (UID: $(id -u))"
log_msg "Parent PID: $PPID"
log_msg "=============================================="

log_msg "Waiting ${DELAY}s for HTTP response delivery..."
sleep "$DELAY"

if [ -x /etc/init.d/gadnet-worker ]; then
    log_msg "PHASE 0: Stopping gadnet-worker service..."
    if /sbin/rc-service gadnet-worker stop >> "$LOG" 2>&1; then
        log_msg "gadnet-worker stop completed"
    else
        log_msg "WARNING: gadnet-worker stop returned non-zero (continuing)"
    fi
else
    log_msg "PHASE 0: no gadnet-worker service present - skipping"
fi
if [ -x /etc/init.d/gadnet-enforcer ]; then
    log_msg "PHASE 0: Stopping gadnet-enforcer service..."
    if /sbin/rc-service gadnet-enforcer stop >> "$LOG" 2>&1; then
        log_msg "gadnet-enforcer stop completed"
    else
        log_msg "WARNING: gadnet-enforcer stop returned non-zero (continuing)"
    fi
fi
if [ -x /etc/init.d/gadnet-browser-gateway ]; then
    log_msg "PHASE 0: Stopping gadnet-browser-gateway service..."
    if /sbin/rc-service gadnet-browser-gateway stop >> "$LOG" 2>&1; then
        log_msg "gadnet-browser-gateway stop completed"
    else
        log_msg "WARNING: gadnet-browser-gateway stop returned non-zero (continuing)"
    fi
fi

log_msg "PHASE 1: Stopping gadnet service..."
if /sbin/rc-service gadnet stop >> "$LOG" 2>&1; then
    log_msg "rc-service stop command completed successfully"
else
    log_msg "WARNING: rc-service stop returned non-zero exit code"
fi

log_msg "Waiting for service to fully stop (3s)..."
sleep 3

log_msg "PHASE 2: Verifying service is stopped..."
if /sbin/rc-service gadnet status >/dev/null 2>&1; then
    log_msg "WARNING: rc-service reports service still running after stop!"
fi

if pgrep -f "$GADNET_PROCESS_PATTERN" > /dev/null 2>&1; then
    log_msg "WARNING: gadnet processes still running after rc-service stop!"
    force_kill_gadnet
    log_msg "Force kill completed"
else
    log_msg "No gadnet processes detected"
fi

zone_readiness_reset=0
if _reset_zone_readiness && zone_readiness_reset_at=$(date +%s); then
    zone_readiness_not_before=$((zone_readiness_reset_at + 1))
    zone_readiness_reset=1
    log_msg "Cleared stale setup:zones_ready (new instance must re-assert it)"
else
    log_msg "WARNING: reset of setup:zones_ready was not confirmed"
fi

log_msg "PHASE 3: Ensuring ports are free..."
if ! ensure_ports_free; then
    log_msg "ERROR: Cannot free required ports - restart may fail"
fi

_pt_lib=/opt/gadnet/scripts/lib/privileged-tree.sh
if [ -f "$_pt_lib" ] && [ ! -L "$_pt_lib" ] && [ "$(stat -c %u "$_pt_lib" 2>/dev/null)" = 0 ]; then
    # shellcheck source=../lib/privileged-tree.sh
    . "$_pt_lib"
    harden_app_tree /opt/gadnet || log_msg "PHASE 3.1: WARN could not clear group/other write in /opt/gadnet"
    install_session_checker_cron /opt/gadnet || log_msg "PHASE 3.1: WARN session checker cron not moved"
    ensure_lbu_excludes || log_msg "PHASE 3.1: WARN could not update lbu.list excludes"
    refresh_root_copies /opt/gadnet || log_msg "PHASE 3.1: WARN could not refresh a root copy"
fi
unset _pt_lib

_rp_lib=/opt/gadnet/scripts/lib/runtime-permissions.sh
if [ -f "$_rp_lib" ] && [ ! -L "$_rp_lib" ] && [ "$(stat -c %u "$_rp_lib" 2>/dev/null)" = 0 ]; then
    # shellcheck source=../lib/runtime-permissions.sh
    . "$_rp_lib"
    if ! gadnet_repair_runtime_permissions /; then
        log_msg "ERROR: could not restore Stage 1/2 runtime permissions"
        exit 1
    fi
else
    log_msg "ERROR: trusted runtime-permissions.sh missing"
    exit 1
fi
unset _rp_lib

_bm_lib=/opt/gadnet/scripts/lib/boot-media.sh
if [ -f "$_bm_lib" ] && [ ! -L "$_bm_lib" ] && [ "$(stat -c %u "$_bm_lib" 2>/dev/null)" = 0 ]; then
    # shellcheck source=../lib/boot-media.sh
    . "$_bm_lib"
    boot_media_fstab_harden /etc/fstab || log_msg "PHASE 3.15: WARN could not update /etc/fstab"
    if [ -n "$(boot_media_mounts_open)" ]; then
        if boot_media_remount_private; then
            log_msg "PHASE 3.15: boot media remounted root-only"
        else
            log_msg "PHASE 3.15: boot media busy - root-only mount applies at the next boot"
        fi
    fi
fi
unset _bm_lib

_rr_lib=/opt/gadnet/scripts/lib/release-requirements.sh
if [ -f "$_rr_lib" ] && [ ! -L "$_rr_lib" ] && [ "$(stat -c %u "$_rr_lib" 2>/dev/null)" = 0 ]; then
    # shellcheck source=../lib/release-requirements.sh
    . "$_rr_lib"
    log_msg "PHASE 3.2: Release requirements check..."
    if ! release_requirements_run; then
        log_msg "ERROR: mandatory release security requirements failed"
        exit 1
    fi
fi
unset _rr_lib

if [ -f "$GADNET_PID_FILE" ]; then
    log_msg "Removing stale PID file"
    rm -f "$GADNET_PID_FILE"
fi

sleep 2

log_msg "PHASE 3.5: Post-admin firewall flush check (pre-start)..."
setup_done=0
setup_state_known=0
setup_signal=""
if [ -f /etc/gadnet/.setup-complete ]; then
    setup_done=1
    setup_state_known=1
    setup_signal="file"
else
    _resolve_redis_pw
    case "$(_restart_admin_state)" in
        post-admin)
            setup_done=1
            setup_state_known=1
            setup_signal="redis"
            ;;
        pre-admin)
            setup_state_known=1
            ;;
    esac
fi
_ib_restart_reason="iptables-common.sh not available"
if [ "$setup_done" -eq 1 ] && [ -f /opt/gadnet/scripts/lib/iptables-common.sh ]; then
    # shellcheck source=/dev/null
    . /opt/gadnet/scripts/lib/iptables-common.sh
    if command -v iptables_base_restart_needed >/dev/null 2>&1; then
        if _ib_restart_reason=$(iptables_base_restart_needed); then
            :
        else
            setup_done_base_current=1
        fi
    fi
fi
if [ "$setup_done" -eq 1 ] && [ "${setup_done_base_current:-0}" -eq 1 ]; then
    log_msg "Setup completed — iptables-base already holds the post-admin ruleset for the current inputs; not restarting it (a restart would detach the zone dispatches while gadnet is down)"
elif [ "$setup_done" -eq 1 ]; then
    log_msg "iptables-base rebuild required: ${_ib_restart_reason}"
    if [ "$setup_signal" = "redis" ]; then
        log_msg "Setup completed (Redis fallback) — restarting iptables-base (--nodeps) to flush pre-admin REJECTs"
    else
        log_msg "Setup completed — restarting iptables-base (--nodeps) to flush pre-admin REJECTs (no service cascade)"
    fi
    if /sbin/rc-service --nodeps iptables-base restart >> "$LOG" 2>&1 9>&-; then
        log_msg "iptables-base restart completed (--nodeps; zone matrix will be laid down by the starting gadnet)"
    else
        log_msg "WARNING: iptables-base restart failed — pre-admin REJECTs may persist"
    fi
else
    log_msg "Pre-admin boot — skipping iptables-base flush"
fi
unset setup_signal setup_done_base_current _ib_restart_reason

log_msg "PHASE 4: Starting gadnet service..."
gadnet_start_rc=1
for attempt in 1 2 3; do
    /sbin/rc-service gadnet start >> "$LOG" 2>&1 9>&-
    gadnet_start_rc=$?
    if [ "$gadnet_start_rc" -eq 0 ]; then
        log_msg "rc-service start succeeded (attempt $attempt/3, rc=0)"
        break
    fi
    log_msg "rc-service start failed (attempt $attempt/3, rc=$gadnet_start_rc)"
    if [ "$attempt" -lt 3 ]; then
        log_msg "Retrying in 5s..."
        sleep 5
    fi
done
if [ "$gadnet_start_rc" -ne 0 ]; then
    log_msg "ERROR: rc-service start failed after 3 attempts (final rc=$gadnet_start_rc)"
fi

if [ -x /etc/init.d/gadnet-worker ]; then
    log_msg "PHASE 4b: Starting gadnet-worker service..."
    if /sbin/rc-service gadnet-worker start >> "$LOG" 2>&1 9>&-; then
        log_msg "gadnet-worker start completed"
    else
        log_msg "WARNING: gadnet-worker start returned non-zero (API unaffected)"
    fi
fi
if [ -x /etc/init.d/gadnet-enforcer ]; then
    log_msg "PHASE 4b: Starting gadnet-enforcer service..."
    if /sbin/rc-service gadnet-enforcer start >> "$LOG" 2>&1 9>&-; then
        log_msg "gadnet-enforcer start completed"
    else
        log_msg "WARNING: gadnet-enforcer start returned non-zero (API unaffected)"
    fi
fi

# PHASE 4c: Start the GADNET Browser CONNECT gateway (plan D-1). This is the
if [ ! -x /etc/init.d/gadnet-browser-gateway ] &&
    [ -f /opt/gadnet/scripts/deployment/init.d/gadnet-browser-gateway ]; then
    log_msg "PHASE 4c: Installing gadnet-browser-gateway service (first time on this device)..."
    if cp /opt/gadnet/scripts/deployment/init.d/gadnet-browser-gateway /etc/init.d/gadnet-browser-gateway &&
        chmod +x /etc/init.d/gadnet-browser-gateway; then
        log_msg "gadnet-browser-gateway installed"
    else
        log_msg "WARNING: gadnet-browser-gateway could not be installed (continuing)"
    fi
fi
if [ -x /etc/init.d/gadnet-browser-gateway ] &&
    ! /sbin/rc-update show default 2>/dev/null |
        grep -Eq '^[[:space:]]*gadnet-browser-gateway[[:space:]]*[|]'; then
    log_msg "PHASE 4c: Enabling gadnet-browser-gateway in the default runlevel..."
    if /sbin/rc-update add gadnet-browser-gateway default >> "$LOG" 2>&1; then
        log_msg "gadnet-browser-gateway enabled"
    else
        log_msg "WARNING: gadnet-browser-gateway could not be enabled (continuing)"
    fi
fi
if [ -x /etc/init.d/gadnet-browser-gateway ]; then
    log_msg "PHASE 4c: Starting gadnet-browser-gateway service..."
    if /sbin/rc-service gadnet-browser-gateway start >> "$LOG" 2>&1 9>&-; then
        log_msg "gadnet-browser-gateway start completed"
    else
        log_msg "WARNING: gadnet-browser-gateway start returned non-zero (API unaffected)"
    fi
fi

# PHASE 5: Verify service is running correctly
log_msg "PHASE 5: Verifying service startup..."

if /sbin/rc-service gadnet status >/dev/null 2>&1; then
    log_msg "rc-service reports service is running"
else
    log_msg "WARNING: rc-service reports service is NOT running"
fi

if verify_service_ports; then
    log_msg "Port verification passed"
else
    log_msg "WARNING: Port verification failed - service may not have restarted correctly"
fi

log_msg "Performing API health check..."
health_passed=0
if command -v curl >/dev/null 2>&1; then
    if curl -k -s --max-time 10 https://localhost:${GADNET_PORT_HTTPS}/health >/dev/null 2>&1; then
        log_msg "SUCCESS: HTTPS health check passed on port $GADNET_PORT_HTTPS"
        health_passed=1
    elif curl -s --max-time 10 http://localhost:${GADNET_PORT_HTTP}/health >/dev/null 2>&1; then
        log_msg "WARNING: Only HTTP responding on port $GADNET_PORT_HTTP - mTLS may not be enabled"
        health_passed=1
    else
        log_msg "ERROR: No health endpoint responding"
    fi
else
    log_msg "WARNING: curl not available - skipping API health check"
    health_passed=1
fi

log_msg "Checking zone bridges..."
network_mode="${NETWORK_MODE:-}"
if [ -z "$network_mode" ] || [ "$network_mode" = "auto" ]; then
    if ip link show br-admin >/dev/null 2>&1; then
        network_mode="vlan"
    else
        network_mode="flat"
    fi
    log_msg "Network mode auto-detected: $network_mode"
else
    log_msg "Network mode from config: $network_mode"
fi

if [ "$network_mode" = "flat" ]; then
    if ip link show br-lan >/dev/null 2>&1; then
        log_msg "  br-lan: EXISTS (flat mode - all zones use br-lan)"
    else
        log_msg "  br-lan: NOT FOUND (flat mode)"
    fi
else
    for bridge in br-lan br-admin br-trusted br-guest br-isolation br-iot; do
        if ip link show "$bridge" >/dev/null 2>&1; then
            log_msg "  $bridge: EXISTS"
        else
            log_msg "  $bridge: NOT FOUND"
        fi
    done
fi

log_msg "PHASE 6: Verifying DNS resolution..."
dns_ready=0

base_name="${GADNET_HOSTNAME%%.*}"
admin_domain="admin.${base_name}"
full_admin_domain="admin.${GADNET_HOSTNAME}"

check_dns() {
    local domain="$1"
    local server="${2:-127.0.0.1}"
    if command -v nslookup >/dev/null 2>&1; then
        nslookup "$domain" "$server" >/dev/null 2>&1
    elif command -v host >/dev/null 2>&1; then
        host "$domain" "$server" >/dev/null 2>&1
    elif command -v dig >/dev/null 2>&1; then
        dig "@$server" "$domain" +short +time=2 2>/dev/null | grep -q .
    else
        grep -Eq "^(host-record=${domain},|address=/${domain}/)" "${DNSMASQ_CONFIG:-/etc/dnsmasq.conf}" 2>/dev/null
    fi
}

pre_admin_dnsmasq_active() {
    [ ! -f /etc/gadnet/.setup-complete ] && return 0
    local pid
    pid=$(cat /var/run/dnsmasq-gadnet-setup.pid 2>/dev/null) || return 1
    [ -n "$pid" ] || return 1
    kill -0 "$pid" 2>/dev/null
}

for attempt in 1 2 3 4 5; do
    if check_dns "$admin_domain" "127.0.0.1"; then
        log_msg "DNS_READY: $admin_domain resolves to ${ROUTER_IP:-unknown} (attempt $attempt)"
        dns_ready=1
        break
    fi

    log_msg "DNS check failed for $admin_domain (attempt $attempt/5)"

    if pre_admin_dnsmasq_active; then
        log_msg "Pre-admin dnsmasq active — skipping rc-service dnsmasq (re)start; \
DNS resolution failures are expected until admin registration completes"
        sleep 2
        continue
    fi

    if ! pgrep -x dnsmasq >/dev/null 2>&1; then
        log_msg "dnsmasq not running — starting..."
        rc-service dnsmasq start >> "$LOG" 2>&1 9>&- || true
    else
        log_msg "dnsmasq running but not resolving — restarting..."
        rc-service dnsmasq restart >> "$LOG" 2>&1 9>&- || true
    fi
    sleep 2
done

if check_dns "${GADNET_HOSTNAME}" "127.0.0.1"; then
    log_msg "DNS_READY: ${GADNET_HOSTNAME} resolves (verified)"
else
    log_msg "WARNING: ${GADNET_HOSTNAME} does not resolve via local DNS"
fi

if [ $dns_ready -eq 0 ]; then
    log_msg "WARNING: DNS verification failed for $admin_domain after 5 attempts"
    log_msg "Admin panel may not be accessible via domain name"
fi

log_msg "PHASE 6B: Verifying Redis connectivity..."
redis_ready=0

_resolve_redis_pw

if command -v redis-cli >/dev/null 2>&1; then
    for attempt in 1 2 3 4 5; do
        if _ping_reply=$(_restart_redis ping) && [ "$_ping_reply" = PONG ]; then
            log_msg "REDIS_READY: Redis responding on ${REDIS_HOST:-127.0.0.1}:${REDIS_PORT:-6379} (attempt $attempt)"
            redis_ready=1
            break
        fi
        log_msg "Redis not responding (attempt $attempt/5)"
        sleep 1
    done
    if [ $redis_ready -eq 0 ]; then
        log_msg "WARNING: Redis not responding after 5 attempts"
    fi
else
    log_msg "WARNING: redis-cli not available — Redis readiness unconfirmed"
fi

log_msg "PHASE 6C: Verifying mTLS certificates..."
certs_ready=0
cert_path="${SERVER_CERT_PATH:-/etc/gadnet/certs/server.pem}"
key_path="${SERVER_KEY_PATH:-/etc/gadnet/certs/server.key}"
if [ -f "$cert_path" ] && [ -f "$key_path" ]; then
    log_msg "CERTS_READY: mTLS certificates present ($cert_path, $key_path)"
    certs_ready=1
else
    log_msg "WARNING: mTLS certificates missing (cert: $cert_path, key: $key_path)"
fi

log_msg "PHASE 6D: Verifying health status is fully healthy..."
health_fully_ready=0
if command -v curl >/dev/null 2>&1; then
    health_json=$(curl -k -s --max-time 10 "https://localhost:${GADNET_PORT_HTTPS}/health" 2>/dev/null)
    if echo "$health_json" | grep -q '"status"[[:space:]]*:[[:space:]]*"healthy"'; then
        log_msg "HEALTH_READY: /health reports status=healthy"
        health_fully_ready=1
    elif echo "$health_json" | grep -q '"status"'; then
        health_status=$(echo "$health_json" | sed -n 's/.*"status"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
        log_msg "WARNING: /health reports status=$health_status (not healthy)"
    else
        log_msg "WARNING: Could not parse /health response"
    fi
else
    log_msg "WARNING: curl not available — skipping full health check"
    health_fully_ready=1
fi

log_msg "PHASE 6E: Verifying setup:zones_ready..."
if [ -f /etc/gadnet/.setup-complete ]; then
    setup_done=1
    setup_state_known=1
fi
zones_ready=0
if _wait_for_zone_readiness; then
    zones_ready=1
fi

_GR_PERMIT_CHAINS="GADNET_BASE_FORWARD_PRE GADNET_BASE_FORWARD GADNET_ZONES_FORWARD GADNET_ZONES_FORWARD_LATE"
_gr_nft_matching() {
    local rules
    rules=$(nft -a list table inet gadnet 2>/dev/null) || return 1
    printf '%s\n' "$rules" | awk -v re="$1" '
        $1 == "chain" { chain = $2; next }
        $1 == "}" { chain = ""; next }
        chain != "" && / # handle [0-9]+$/ {
            if (match($0, /comment "[^"]*"/)) {
                comment = substr($0, RSTART + 9, RLENGTH - 10)
                if (comment ~ re) print chain, $NF
            }
        }'
}

_gr_nft_delete() {
    local commands
    commands=$(printf '%s\n' "$1" | awk -v chains="$_GR_PERMIT_CHAINS" '
        BEGIN { n = split(chains, a, " "); for (i = 1; i <= n; i++) own[a[i]] = 1 }
        $1 in own { print "delete rule inet gadnet " $1 " handle " $2 }
    ') || return 1
    [ -n "$commands" ] || return 0
    printf '%s\n' "$commands" | nft -f - >/dev/null 2>&1
}

_gr_remove_restart_permits() {
    local setup_done="$1" matches attempt
    local tags='^gadnet:post_admin:boot_window_permit$'
    if [ "$setup_done" -eq 1 ]; then
        tags='^gadnet:(post_admin:boot_window_permit|(first_boot|setup_mode|setup_ap):lan_permissive|iptables_zones:deferred_permissive)$'
    fi
    for attempt in 1 2; do
        matches=$(_gr_nft_matching "$tags") || return 1
        [ -n "$matches" ] || return 0
        _gr_nft_delete "$matches" || :
    done
    matches=$(_gr_nft_matching "$tags") || return 1
    [ -z "$matches" ]
}

# PHASE 7 owns permits installed by the Phase 3.5 firewall restart.
log_msg "PHASE 7: Tearing down boot-window FORWARD permit..."
permit_cleared=0
if [ "$zones_ready" -eq 1 ]; then
    if _gr_remove_restart_permits "${setup_done:-0}"; then
        permit_cleared=1
        log_msg "Temporary FORWARD permit removal confirmed (nftables)"
    else
        log_msg "ERROR: temporary FORWARD permit removal was not confirmed (nftables)"
    fi
else
    log_msg "WARNING: zones not ready — keeping boot-window permit so the LAN stays reachable"
fi

# Final status — require ALL checks to pass
all_ready=1
[ ${gadnet_start_rc:-1} -ne 0 ] && all_ready=0
[ $health_passed -eq 0 ] && all_ready=0
[ $dns_ready -eq 0 ] && all_ready=0
[ $redis_ready -eq 0 ] && all_ready=0
[ $certs_ready -eq 0 ] && all_ready=0
[ $health_fully_ready -eq 0 ] && all_ready=0
[ $zones_ready -eq 0 ] && all_ready=0
[ ${permit_cleared:-0} -eq 0 ] && all_ready=0

if [ $all_ready -eq 1 ] && ss -tlnp 2>/dev/null | grep -q ":${GADNET_PORT_HTTPS}"; then
    log_msg "=============================================="
    log_msg "RESTART COMPLETED SUCCESSFULLY"
    log_msg "SERVICES_READY: All checks passed"
    log_msg "  rc-service start: rc=$gadnet_start_rc"
    log_msg "  Port $GADNET_PORT_HTTPS: listening"
    log_msg "  DNS: $admin_domain resolves"
    log_msg "  Redis: responding"
    log_msg "  Certificates: present"
    log_msg "  Health: fully healthy"
    log_msg "  Zones: ready"
    log_msg "  Boot-window permit: cleared"
    log_msg "=============================================="
    exit 0
else
    log_msg "=============================================="
    log_msg "WARNING: RESTART COMPLETED WITH ISSUES"
    log_msg "  gadnet_start_rc=${gadnet_start_rc:-?} health_passed=$health_passed dns_ready=$dns_ready redis_ready=$redis_ready certs_ready=$certs_ready health_fully_ready=$health_fully_ready zones_ready=$zones_ready permit_cleared=${permit_cleared:-?}"
    log_msg "=============================================="
    log_msg "Checking logs for errors..."
    if [ -f /var/log/gadnet/stderr.log ]; then
        log_msg "Last 30 lines of stderr.log:"
        tail -30 /var/log/gadnet/stderr.log >> "$LOG" 2>&1
    fi
    if [ "$zones_ready" -eq 1 ] && [ "${permit_cleared:-0}" -eq 1 ] &&
        [ "$health_passed" -eq 1 ] && [ "${gadnet_start_rc:-1}" -eq 0 ]; then
        exit 0
    fi
    exit 1
fi
