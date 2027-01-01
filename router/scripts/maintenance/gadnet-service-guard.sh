#!/bin/sh

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi

[ "${SERVICE_GUARD_ENABLED:-true}" = "true" ] || exit 0

SERVICES="${SERVICE_GUARD_SERVICES:-redis unbound unbound-resolver dnsmasq gadnet gadnet-worker gadnet-enforcer chronyd}"
GRACE="${SERVICE_GUARD_BOOT_GRACE_SECONDS:-300}"
MAX_PER_HOUR="${SERVICE_GUARD_MAX_RESTARTS_PER_HOUR:-4}"
PROBE_FAILS="${SERVICE_GUARD_PROBE_FAILURES:-3}"
REBOOT_ENABLED="${SERVICE_GUARD_REBOOT_ENABLED:-true}"
REBOOT_MIN_H="${SERVICE_GUARD_REBOOT_MIN_INTERVAL_HOURS:-6}"
REBOOT_NOTICE_S="${SERVICE_GUARD_REBOOT_NOTICE_SECONDS:-70}"
STATE_PATH="${SERVICE_GUARD_STATE_PATH:-/run/gadnet/service-guard.json}"
REBOOT_LOG="${SERVICE_GUARD_REBOOT_LOG:-/var/lib/gadnet/service-guard-reboots}"
TAG="gadnet-service-guard"
RUN_DIR="${GUARD_RUN_DIR:-/run/gadnet-guard}"
SETUP_MARKER="${GUARD_SETUP_MARKER:-/etc/gadnet/.setup-complete}"
UPTIME_FILE="${GUARD_UPTIME_FILE:-/proc/uptime}"
RUNLEVEL_ROOT="${GUARD_RUNLEVEL_ROOT:-/etc/runlevels}"
CONFIG_ENV="${GUARD_CONFIG_ENV:-/etc/gadnet/config.env}"
REBOOT_CMD="${GUARD_REBOOT_CMD:-reboot}"
LBU_COMMIT_CMD="${GUARD_LBU_COMMIT_CMD:-/usr/local/sbin/gadnet-lbu-commit.sh}"
OPENRC_DIR="${GUARD_OPENRC_DIR:-/run/openrc}"
OPENRC_BIN="${GUARD_OPENRC_BIN:-/usr/libexec/rc/bin}"

mkdir -p "$RUN_DIR" "$(dirname "$STATE_PATH")" 2>/dev/null || true
exec 8>"$RUN_DIR/lock"
if command -v flock >/dev/null 2>&1; then
    flock -n 8 || exit 0
fi

log() { logger -t "$TAG" -p "daemon.$1" -- "$2" 2>/dev/null || true; }

uptime_s=$(cut -d' ' -f1 "$UPTIME_FILE" 2>/dev/null | cut -d. -f1)
case "$uptime_s" in ''|*[!0-9]*) uptime_s=0 ;; esac
now=$(date +%s)

[ -f "$SETUP_MARKER" ] || exit 0
[ "$uptime_s" -ge "$GRACE" ] || exit 0
if pgrep -f 'gadnet-update-apply\.sh|gadnet-restart\.sh|gadnet-apk-update\.sh|first-boot-stage2' >/dev/null 2>&1; then
    exit 0
fi

in_runlevel() { [ -e "$RUNLEVEL_ROOT/default/$1" ] || [ -e "$RUNLEVEL_ROOT/boot/$1" ]; }

bounded() {
    if command -v timeout >/dev/null 2>&1; then timeout "$@"; else shift; "$@"; fi
}

fast_app_status() {
    case "$1" in
        gadnet) _fp="${GADNET_PID_FILE:-/run/gadnet/gadnet.pid}" ;;
        gadnet-worker) _fp="${GADNET_WORKER_PID_FILE:-/run/gadnet/gadnet-worker.pid}" ;;
        gadnet-enforcer) _fp="${GADNET_ENFORCER_PID_FILE:-/run/gadnet/gadnet-enforcer.pid}" ;;
        *) return 1 ;;
    esac
    [ -x "$OPENRC_BIN/service_crashed" ] || return 1
    [ -f "$_fp" ] && [ ! -L "$_fp" ] || return 1
    _pid=$(bounded 2 head -c 32 "$_fp" 2>/dev/null 8>&-) || return 1
    case "$_pid" in ''|*[!0-9]*|0) return 1 ;; esac
    kill -0 "$_pid" 2>/dev/null || return 1
    RC_SVCNAME="$1" bounded 2 "$OPENRC_BIN/service_crashed" >/dev/null 2>&1 8>&-
    [ "$?" = 1 ]
}

svc_state() {
    for _d in starting stopping; do
        [ -e "$OPENRC_DIR/$_d/$1" ] && { echo "$_d"; return; }
    done
    if [ -e "$OPENRC_DIR/started/$1" ]; then
        if fast_app_status "$1" || bounded 20 rc-service "$1" status >/dev/null 2>&1 8>&-; then
            echo started
        else
            echo crashed
        fi
        return
    fi
    [ -e "$OPENRC_DIR/inactive/$1" ] && { echo inactive; return; }
    echo stopped
}

redis_password() {
    _rp=$(grep '^ZT_DB_REDIS_PASSWORD=' "$CONFIG_ENV" 2>/dev/null | head -1 | cut -d'=' -f2-)
    [ -n "$_rp" ] || _rp=$(grep '^REDIS_PASSWORD=' "$CONFIG_ENV" 2>/dev/null | head -1 | cut -d'=' -f2-)
    printf '%s' "$_rp" | tr -d '"'\'''
}

probe() {
    case "$1" in
        redis)
            command -v redis-cli >/dev/null 2>&1 || return 0
            REDISCLI_AUTH="$(redis_password)" redis-cli -h "${REDIS_HOST:-127.0.0.1}" \
                -p "${REDIS_PORT:-6379}" ping 2>&1 | grep -qE 'PONG|NOAUTH|WRONGPASS|LOADING' ;;
        gadnet)
            command -v curl >/dev/null 2>&1 || return 0
            curl -sk --connect-timeout 2 --max-time 5 -o /dev/null \
                "https://127.0.0.1:${GADNET_PORT:-8443}/livez" \
                || curl -s --connect-timeout 2 --max-time 5 -o /dev/null \
                "http://127.0.0.1:${GADNET_PORT:-8443}/livez" ;;
        unbound)
            dns_probe "${ROUTER_IP:-192.168.1.1}" "${UNBOUND_FRONT_PORT:-5335}" ;;
        unbound-resolver)
            dns_probe 127.0.0.1 "${UNBOUND_RESOLVER_PORT:-5354}" ;;
        dnsmasq)
            dns_probe 127.0.0.1 53 ;;
        *) return 0 ;;
    esac
}

dns_probe() {
    command -v dig >/dev/null 2>&1 || return 0
    dig @"$1" -p "$2" localhost A +time=2 +tries=1 >/dev/null 2>&1
}

recent_restarts() {
    _f="$RUN_DIR/$1.restarts"
    [ -f "$_f" ] || { echo 0; return; }
    awk -v c=$((now - 3600)) '$1 >= c' "$_f" > "$_f.tmp" 2>/dev/null && mv "$_f.tmp" "$_f"
    wc -l < "$_f" | tr -d ' '
}

set_oom() {
    for _pid in $(pidof "$1" 2>/dev/null); do
        [ -w "/proc/$_pid/oom_score_adj" ] && echo "$2" > "/proc/$_pid/oom_score_adj" 2>/dev/null
    done
}

json=""
escalate=""
for svc in $SERVICES; do
    in_runlevel "$svc" || continue
    st=$(svc_state "$svc")
    action="none"
    case "$st" in
        starting|stopping)
            : ;;
        started)
            if probe "$svc"; then
                rm -f "$RUN_DIR/$svc.fails"
            else
                fails=$(( $(cat "$RUN_DIR/$svc.fails" 2>/dev/null || echo 0) + 1 ))
                echo "$fails" > "$RUN_DIR/$svc.fails"
                st="unresponsive"
                [ "$fails" -ge "$PROBE_FAILS" ] && action="restart"
            fi ;;
        *)
            action="restart" ;;
    esac
    restarts=$(recent_restarts "$svc")
    if [ "$action" = "restart" ]; then
        if [ "$restarts" -lt "$MAX_PER_HOUR" ]; then
            log warning "$svc is $st - restarting (restart $((restarts + 1))/$MAX_PER_HOUR this hour)"
            echo "$now" >> "$RUN_DIR/$svc.restarts"
            restarts=$((restarts + 1))
            rm -f "$RUN_DIR/$svc.fails"
            if rc-service "$svc" restart >/dev/null 2>&1 8>&-; then
                action="restarted"
                echo "$now" > "$RUN_DIR/$svc.last_restart"
            else
                action="restart_failed"
                log err "$svc restart failed"
            fi
        else
            action="gave_up"
            log err "$svc is $st and reached $MAX_PER_HOUR restarts this hour - giving up"
            if probe "$svc"; then
                log warning "$svc still answers its probe - not rebooting for it"
            else
                case "$svc" in redis|gadnet) escalate="$escalate $svc" ;; esac
            fi
        fi
    fi
    last=$(cat "$RUN_DIR/$svc.last_restart" 2>/dev/null || echo 0)
    json="${json}${json:+,}\"$svc\":{\"state\":\"$st\",\"action\":\"$action\",\"restarts_last_hour\":$restarts,\"last_restart\":$last}"
done

set_oom redis-server -900
set_oom unbound -500
set_oom dnsmasq -500

if [ "$(cat /proc/sys/kernel/panic_on_oops 2>/dev/null)" = "0" ]; then
    sysctl -qw kernel.panic_on_oops=1 2>/dev/null || true
fi

reboot_state="none"
if [ -n "$escalate" ]; then
    last_reboot=$(tail -n1 "$REBOOT_LOG" 2>/dev/null | cut -d' ' -f1)
    case "$last_reboot" in ''|*[!0-9]*) last_reboot=0 ;; esac
    if [ "$REBOOT_ENABLED" != "true" ]; then
        reboot_state="disabled"
    elif [ "$uptime_s" -lt 1800 ]; then
        reboot_state="blocked_uptime"
    elif [ $((now - last_reboot)) -lt $((REBOOT_MIN_H * 3600)) ]; then
        reboot_state="blocked_interval"
    else
        reboot_state="rebooting"
    fi
fi

tmp="$STATE_PATH.tmp"
printf '{"checked_at":%s,"uptime":%s,"reboot":"%s","escalate":"%s","services":{%s}}\n' \
    "$now" "$uptime_s" "$reboot_state" "${escalate# }" "$json" > "$tmp" 2>/dev/null \
    && chmod 0644 "$tmp" && mv "$tmp" "$STATE_PATH"

if [ "$reboot_state" = "rebooting" ]; then
    mkdir -p "$(dirname "$REBOOT_LOG")" 2>/dev/null || true
    echo "$now${escalate}" >> "$REBOOT_LOG"
    log crit "critical service(s)${escalate} cannot be recovered - rebooting the router"
    case "$REBOOT_NOTICE_S" in ''|*[!0-9]*) REBOOT_NOTICE_S=70 ;; esac
    [ "$REBOOT_NOTICE_S" -gt 0 ] && sleep "$REBOOT_NOTICE_S"
    $LBU_COMMIT_CMD >/dev/null 2>&1 8>&- || true
    $REBOOT_CMD 8>&-
fi
exit 0
