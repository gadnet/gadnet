#!/bin/sh

umask 022
_script_dir="$(cd "$(dirname "$0")" && pwd)"
_network_lib_dir="${_script_dir}/../lib"
case "${_script_dir}" in
    */router/scripts/network) _network_lib_dir="${_script_dir%/router/scripts/network}/scripts/lib" ;;
esac
_test_root="${GADNET_TEST_ROOT:-}"
_test_path="$PATH"
_state_dir="$_test_root/run/gadnet-fw"
mkdir -p "$_state_dir" 2>/dev/null
chmod 700 "$_state_dir" 2>/dev/null
TMPDIR="$_state_dir"
export TMPDIR

if [ -f "$_network_lib_dir/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "$_network_lib_dir/load-system-conf.sh"
    load_system_conf >/dev/null 2>&1 || true
fi
if [ "${GADNET_TEST_ROOT:-}" != "$_test_root" ]; then
    logger -t gadnet-wan-failover "system.conf sets GADNET_TEST_ROOT - not running" 2>/dev/null
    exit 0
fi

_set_paths() {
    P="$_test_root"
    LOG_TAG="gadnet-wan-failover"
    STATE_DIR="$_state_dir"
    STATE="$STATE_DIR/wan-failover.state"
    PERSIST_DIR="$P/var/lib/gadnet-wan"
    HOLD_FILE="$PERSIST_DIR/wan-failover.hold"
    ROLE_FILE="$P/etc/gadnet/network-interfaces.conf"
    PORTS_DIR="$P/var/lib/gadnet/ports"
    STATUS_NAME="wan-failover.status"
    SWITCH_RESULT="$PORTS_DIR/wan-switch.result"
    RUN_DIR="$P/run/gadnet"
    REQUEST="$RUN_DIR/wan-switch.request"
    SWITCH_LOCK="$P/run/gadnet-wan-switch.lock"
    HELPER="${_script_dir}/gadnet-wan-switch.sh"
    SYSFS="$P/sys"
    PROC="$P/proc"
}

_pin_env() {
    _set_paths
    if [ -n "$P" ]; then
        PATH="$_test_path"
    else
        PATH="/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
    fi
    export PATH
    unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT ENV BASH_ENV CDPATH
    IFS=$(printf ' \t\nX')
    IFS="${IFS%X}"
    TMPDIR="$STATE_DIR"
    export TMPDIR
}
_pin_env

[ "${WAN_FAILOVER_ENABLED:-false}" = "true" ] || exit 0

RUN_SECONDS="${WAN_FAILOVER_RUN_SECONDS:-55}"
TABLE="${WAN_FAILOVER_TABLE:-202}"
RULE_PRIO="${WAN_FAILOVER_RULE_PRIORITY:-1002}"
INTERVAL="${WAN_FAILOVER_INTERVAL_SECONDS:-10}"
FAIL_COUNT="${WAN_FAILOVER_FAIL_COUNT:-3}"
RECOVER_COUNT="${WAN_FAILOVER_RECOVER_COUNT:-6}"
HOLD="${WAN_FAILOVER_HOLD_SECONDS:-300}"
HOLD_MAX="${WAN_FAILOVER_HOLD_MAX_SECONDS:-3600}"
CHECK_IPS="${WAN_FAILOVER_CHECK_IPS:-1.1.1.1 9.9.9.9}"

for _n in "$RUN_SECONDS" "$TABLE" "$RULE_PRIO" "$INTERVAL" "$FAIL_COUNT" "$RECOVER_COUNT" "$HOLD" "$HOLD_MAX"; do
    case "$_n" in ""|*[!0-9]*) logger -t "$LOG_TAG" "non-numeric setting '$_n' - not running"; exit 0 ;; esac
done
[ "$INTERVAL" -ge 2 ] || INTERVAL=2
[ "$HOLD_MAX" -ge "$HOLD" ] || HOLD_MAX="$HOLD"

exec 9> "$STATE_DIR/wan-failover.lock" || exit 0
flock -n 9 || exit 0

log() { logger -t "$LOG_TAG" "$*" 2>/dev/null || true; }

_ipv4() {
    printf '%s\n' "$1" | grep -Eq '^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'
}

_ifname() {
    case "$1" in ""|*[!A-Za-z0-9._-]*) return 1 ;; esac
    return 0
}

persist_dir_ok() {
    [ ! -L "$PERSIST_DIR" ] || return 1
    if [ ! -d "$PERSIST_DIR" ]; then
        ( umask 077; mkdir -p "$PERSIST_DIR" ) 2>/dev/null || [ -d "$PERSIST_DIR" ] || return 1
        [ ! -L "$PERSIST_DIR" ] || return 1
    fi
    [ "$(stat -c %u "$PERSIST_DIR" 2>/dev/null)" = "$(id -u)" ] || return 1
    chmod 700 "$PERSIST_DIR"
}

mv_no_dir() {
    if [ -z "${_mv_t:-}" ]; then
        _mv_t=no
        mv --help 2>&1 | grep -q -- '-T' && _mv_t=yes
    fi
    if [ "$_mv_t" = yes ]; then
        mv -f -T "$1" "$2"
    else
        [ ! -d "$2" ] && mv -f "$1" "$2"
    fi
}

publish() {
    case "$2" in ""|*/*|.*) return 1 ;; esac
    persist_dir_ok || return 1
    mkdir -p "$1" 2>/dev/null
    { [ -d "$1" ] && [ ! -L "$1" ]; } || return 1
    if [ -L "$1/$2" ] || [ -d "$1/$2" ]; then
        return 1
    fi
    [ "$(stat -c %d "$PERSIST_DIR" 2>/dev/null)" = "$(stat -c %d "$1" 2>/dev/null)" ] || return 1
    _pf="$PERSIST_DIR/.publish.$$"
    rm -f "$_pf"
    if ( umask 077; cat > "$_pf" ) && chmod "$3" "$_pf" && mv_no_dir "$_pf" "$1/$2"; then
        return 0
    fi
    rm -f "$_pf"
    return 1
}

_mac_of() {
    _m=$(cat "$SYSFS/class/net/$1/address" 2>/dev/null | tr 'ABCDEF' 'abcdef')
    if [ -n "${WAN_MAC_CLONE:-}" ] && [ -n "${WAN_PORT_MAC:-}" ] &&
       [ "$_m" = "$(printf '%s' "$WAN_MAC_CLONE" | tr 'ABCDEF' 'abcdef')" ]; then
        _m=$(printf '%s' "$WAN_PORT_MAC" | tr 'ABCDEF' 'abcdef')
    fi
    printf '%s' "$_m"
}

load_roles() {
    WAN_IFACE=""; WAN_L3_IFACE=""; STANDBY_WAN_IFACE=""; STANDBY_WAN_L3_IFACE=""
    load_role_conf "$ROLE_FILE" || true
    ACTIVE_DEV="${WAN_L3_IFACE:-$WAN_IFACE}"
    STANDBY_DEV="${STANDBY_WAN_L3_IFACE:-$STANDBY_WAN_IFACE}"
    _ifname "$ACTIVE_DEV" || ACTIVE_DEV=""
    _ifname "$STANDBY_DEV" || STANDBY_DEV=""
}

set_rp_filter() {
    _rp="$PROC/sys/net/ipv4/conf/$1/rp_filter"
    [ -w "$_rp" ] || return 0
    [ "$(cat "$_rp" 2>/dev/null)" = "$2" ] || echo "$2" > "$_rp" 2>/dev/null
}

standby_route() {
    [ -n "$STANDBY_DEV" ] && [ -d "$SYSFS/class/net/$STANDBY_DEV" ] || return 1
    _sb_gw=""
    case "$STANDBY_DEV" in
        ppp*) ;;
        *)
            _pri=$(printf '%s' "${WAN_PRIMARY_MAC:-}" | tr 'ABCDEF' 'abcdef')
            if [ -n "$_pri" ] && [ "$(_mac_of "$STANDBY_WAN_IFACE")" = "$_pri" ]; then
                [ "${WAN_MODE:-dhcp}" = static ] && _sb_gw="${WAN_STATIC_GATEWAY:-}"
            else
                [ "${WAN2_MODE:-dhcp}" = static ] && _sb_gw="${WAN2_STATIC_GATEWAY:-}"
            fi
            [ -n "$_sb_gw" ] || _sb_gw=$(cat "$STATE_DIR/wan-standby.gw" 2>/dev/null)
            _ipv4 "$_sb_gw" || return 1
            ;;
    esac
    if [ -n "$_sb_gw" ]; then
        ip route replace default via "$_sb_gw" dev "$STANDBY_DEV" table "$TABLE" 2>/dev/null || return 1
    else
        ip route replace default dev "$STANDBY_DEV" table "$TABLE" 2>/dev/null || return 1
    fi
    ip rule show 2>/dev/null | grep -q "oif $STANDBY_DEV lookup $TABLE" \
        || ip rule add priority "$RULE_PRIO" oif "$STANDBY_DEV" lookup "$TABLE" 2>/dev/null
    return 0
}

reachable() {
    [ -n "$1" ] && [ -d "$SYSFS/class/net/$1" ] || return 1
    for _ip in $CHECK_IPS; do
        _ipv4 "$_ip" || continue
        ping -c 1 -W 2 -I "$1" "$_ip" >/dev/null 2>&1 && return 0
    done
    return 1
}

swapped_pins() {
    _out=""
    for _t in ${PORT_ROLE_PINS:-}; do
        case "$_t" in
            *=wan) _t="${_t%=wan}=wan2" ;;
            *=wan2) _t="${_t%=wan2}=wan" ;;
        esac
        _out="${_out:+$_out }$_t"
    done
    printf '%s' "$_out"
}

switch_busy() {
    if [ -e "$REQUEST" ] || [ -L "$REQUEST" ]; then
        return 0
    fi
    [ -f "$SWITCH_LOCK" ] || return 1
    if ( exec 8< "$SWITCH_LOCK" && flock -n 8 ) 2>/dev/null; then
        return 1
    fi
    return 0
}

write_status() {
    {
        echo "ACTIVE_IFACE=$WAN_IFACE"
        echo "ACTIVE_DEV=$ACTIVE_DEV"
        echo "ACTIVE_OK=$1"
        echo "STANDBY_IFACE=$STANDBY_WAN_IFACE"
        echo "STANDBY_DEV=$STANDBY_DEV"
        echo "STANDBY_OK=$2"
        echo "ON_BACKUP=$ON_BACKUP"
        echo "CHECKED_AT=$(date +%s)"
        echo "LAST_SWAP_AT=${LAST_SWAP_AT:-0}"
        echo "LAST_SWAP_REASON=${LAST_SWAP_REASON:-}"
    } | publish "$PORTS_DIR" "$STATUS_NAME" 644 || log "cannot publish the status file"
}

swap_succeeded() {
    [ -f "$SWITCH_RESULT" ] && [ ! -L "$SWITCH_RESULT" ] || return 1
    _res=$(timeout 2 head -c 4096 "$SWITCH_RESULT" 2>/dev/null)
    printf '%s\n' "$_res" | grep -qx "NONCE=$1" || return 1
    printf '%s\n' "$_res" | grep -qx "RESULT=ok"
}

run_helper() {
    if [ -n "$P" ]; then
        env -i PATH="$PATH" GADNET_TEST_ROOT="$P" /bin/sh "$HELPER" >/dev/null 2>&1 9>&-
    else
        env -i PATH="$PATH" /bin/sh "$HELPER" >/dev/null 2>&1 9>&-
    fi
}

swap() {
    _nonce=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    _pins=$(swapped_pins)
    _req="$STATE_DIR/wan-switch.request.new"
    rm -f "$_req"
    {
        echo "NONCE=$_nonce"
        echo "PINS=$_pins"
        echo "AUTO_CONFIRM=1"
        echo "CONFIRM_SECONDS=60"
    } > "$_req" && chmod 600 "$_req" || { rm -f "$_req"; return 1; }
    mkdir -p "$RUN_DIR" 2>/dev/null
    if [ -L "$REQUEST" ] || [ -d "$REQUEST" ] || ! mv_no_dir "$_req" "$REQUEST"; then
        rm -f "$_req"
        log "cannot place the switch request - swap ($1) skipped"
        return 1
    fi
    log "swapping uplinks ($1): $WAN_IFACE -> $STANDBY_WAN_IFACE"
    _old_addrs=$(active_addrs)
    [ -n "$_old_addrs" ] || _old_addrs="$ACTIVE_ADDRS"
    _now=$(date +%s)
    _prev="$LAST_SWAP_AT"
    [ "$LAST_ATTEMPT_AT" -gt "$_prev" ] && _prev="$LAST_ATTEMPT_AT"
    if [ "$_prev" -eq 0 ] || [ $((_now - _prev)) -ge "$HOLD_MAX" ]; then
        SWAP_STREAK=1
    elif [ "$SWAP_STREAK" -lt 16 ]; then
        SWAP_STREAK=$((SWAP_STREAK + 1))
    fi
    run_helper
    _rc=$?
    LAST_ATTEMPT_AT=$(date +%s)
    if [ "$_rc" -eq 0 ] && swap_succeeded "$_nonce"; then
        flush_nat_of "$_old_addrs"
        ACTIVE_ADDRS=""
        LAST_SWAP_AT="$LAST_ATTEMPT_AT"
        LAST_SWAP_REASON="$1"
    else
        if [ -f "$REQUEST" ] && [ ! -L "$REQUEST" ] &&
           timeout 2 head -c 4096 "$REQUEST" 2>/dev/null | grep -qx "NONCE=$_nonce"; then
            rm -f "$REQUEST"
        fi
        log "uplink swap ($1) not done: helper exit $_rc"
    fi
    ACTIVE_FAILS=0; STANDBY_OKS=0
    save_state
    # shellcheck disable=SC2034
    SYSTEM_CONF_LOADED_FROM=""
    load_system_conf >/dev/null 2>&1 || true
    _pin_env
    load_state
    load_roles
}

active_addrs() {
    [ -n "$ACTIVE_DEV" ] || return 0
    for _aa in $(ip -4 -o addr show dev "$ACTIVE_DEV" 2>/dev/null | awk '{ print $4 }'); do
        _aa="${_aa%/*}"
        _ipv4 "$_aa" && printf '%s ' "$_aa"
    done
}

flush_nat_of() {
    command -v conntrack >/dev/null 2>&1 || return 0
    for _fa in $1; do
        _ipv4 "$_fa" || continue
        conntrack -D --src-nat --reply-dst "$_fa" >/dev/null 2>&1
    done
    return 0
}

_num() {
    case "$1" in ""|*[!0-9]*) echo 0 ;; *) echo "$1" ;; esac
}

_kv() {
    sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1 | tr -d "'\"\r"
}

save_state() {
    {
        echo "ACTIVE_FAILS=$ACTIVE_FAILS"
        echo "STANDBY_OKS=$STANDBY_OKS"
        echo "ACTIVE_ADDRS='$ACTIVE_ADDRS'"
    } > "$STATE.tmp" && mv -f "$STATE.tmp" "$STATE"
    persist_dir_ok || { log "no safe directory for the hold state"; return 0; }
    _hold_tmp="$PERSIST_DIR/.wan-failover.hold.$$"
    if {
        echo "LAST_SWAP_AT=$LAST_SWAP_AT"
        echo "LAST_ATTEMPT_AT=$LAST_ATTEMPT_AT"
        echo "LAST_SWAP_REASON='$LAST_SWAP_REASON'"
        echo "SWAP_STREAK=$SWAP_STREAK"
    } > "$_hold_tmp" && mv -f "$_hold_tmp" "$HOLD_FILE"; then
        return 0
    fi
    rm -f "$_hold_tmp"
    log "cannot save the hold state"
}

load_state() {
    ACTIVE_FAILS=$(_num "$(_kv "$STATE" ACTIVE_FAILS)")
    STANDBY_OKS=$(_num "$(_kv "$STATE" STANDBY_OKS)")
    ACTIVE_ADDRS=""
    for _sa in $(_kv "$STATE" ACTIVE_ADDRS); do
        _ipv4 "$_sa" && ACTIVE_ADDRS="${ACTIVE_ADDRS:+$ACTIVE_ADDRS }$_sa"
    done
    LAST_SWAP_AT=0; LAST_ATTEMPT_AT=0; LAST_SWAP_REASON=""; SWAP_STREAK=0
    if persist_dir_ok && [ -f "$HOLD_FILE" ] && [ ! -L "$HOLD_FILE" ]; then
        LAST_SWAP_AT=$(_num "$(_kv "$HOLD_FILE" LAST_SWAP_AT)")
        LAST_ATTEMPT_AT=$(_num "$(_kv "$HOLD_FILE" LAST_ATTEMPT_AT)")
        SWAP_STREAK=$(_num "$(_kv "$HOLD_FILE" SWAP_STREAK)")
        LAST_SWAP_REASON=$(_kv "$HOLD_FILE" LAST_SWAP_REASON | tr -cd 'A-Za-z0-9 ._-')
    fi
    [ "$SWAP_STREAK" -le 16 ] || SWAP_STREAK=16
}

current_hold() {
    _ch="$HOLD"
    _ci=1
    while [ "$_ci" -lt "$SWAP_STREAK" ] && [ "$_ch" -lt "$HOLD_MAX" ]; do
        _ch=$((_ch * 2))
        _ci=$((_ci + 1))
    done
    [ "$_ch" -le "$HOLD_MAX" ] || _ch="$HOLD_MAX"
    echo "$_ch"
}
load_state
_end=$(( $(date +%s) + RUN_SECONDS ))
_paused=0
while :; do
    if switch_busy; then
        [ "$_paused" = 1 ] || log "a WAN switch is running - checks paused"
        _paused=1
    else
        _paused=0
        load_roles
        if [ -z "$STANDBY_DEV" ] || [ -z "$ACTIVE_DEV" ]; then
            exit 0
        fi
        _pri=$(printf '%s' "${WAN_PRIMARY_MAC:-}" | tr 'ABCDEF' 'abcdef')
        ON_BACKUP=false
        [ -n "$_pri" ] && [ "$(_mac_of "$WAN_IFACE")" != "$_pri" ] && ON_BACKUP=true

        set_rp_filter "$ACTIVE_DEV" 1
        set_rp_filter "$STANDBY_DEV" 2
        _aa_now=$(active_addrs)
        [ -z "$_aa_now" ] || ACTIVE_ADDRS="${_aa_now% }"
        a_ok=false; s_ok=false
        reachable "$ACTIVE_DEV" && a_ok=true
        standby_route && reachable "$STANDBY_DEV" && s_ok=true
        if [ "$a_ok" = true ]; then ACTIVE_FAILS=0; else ACTIVE_FAILS=$((ACTIVE_FAILS + 1)); fi
        if [ "$s_ok" = true ]; then STANDBY_OKS=$((STANDBY_OKS + 1)); else STANDBY_OKS=0; fi
        write_status "$a_ok" "$s_ok"
        save_state

        _now=$(date +%s)
        _last="$LAST_ATTEMPT_AT"
        if [ "$LAST_SWAP_AT" -gt "$_last" ] && [ "$LAST_SWAP_AT" -le "$_now" ]; then
            _last="$LAST_SWAP_AT"
        fi
        if [ "$_last" -gt "$_now" ]; then
            LAST_ATTEMPT_AT="$_now"
            _last="$_now"
            save_state
        fi
        if [ $((_now - _last)) -ge "$(current_hold)" ]; then
            if [ "$ACTIVE_FAILS" -ge "$FAIL_COUNT" ] && [ "$s_ok" = true ]; then
                swap "active link down"
                write_status unknown unknown
            elif [ "$ON_BACKUP" = true ] && [ "${WAN_FAILBACK:-true}" = true ] &&
                 [ "$STANDBY_OKS" -ge "$RECOVER_COUNT" ]; then
                swap "provider link back"
                write_status unknown unknown
            fi
        fi
    fi

    [ "$(date +%s)" -lt "$_end" ] || break
    sleep "$INTERVAL"
done
exit 0
