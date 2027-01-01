#!/bin/sh

exec 8>&-
umask 022

_script_dir="$(cd "$(dirname "$0")" && pwd)"
_network_lib_dir="${_script_dir}/../lib"
case "${_script_dir}" in
    */router/scripts/network) _network_lib_dir="${_script_dir%/router/scripts/network}/scripts/lib" ;;
esac
_test_root="${GADNET_TEST_ROOT:-}"
_test_path="$PATH"
_work="$_test_root/run/gadnet-fw/wan-switch"
mkdir -p "$_work" 2>/dev/null
chmod 700 "$_test_root/run/gadnet-fw" "$_work" 2>/dev/null
TMPDIR="$_work"
export TMPDIR

if [ -f "$_network_lib_dir/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "$_network_lib_dir/load-system-conf.sh"
    load_system_conf_file "$_test_root/etc/gadnet/system.conf" >/dev/null 2>&1 || true
fi
if [ "${GADNET_TEST_ROOT:-}" != "$_test_root" ]; then
    logger -t gadnet-wan-switch "system.conf sets GADNET_TEST_ROOT - refusing to run" 2>/dev/null
    exit 1
fi
_bridge="${BRIDGE_LAN:-br-lan}"
case "$_bridge" in ""|*[!A-Za-z0-9._-]*) _bridge="br-lan" ;; esac
_log=""

_set_paths() {
    P="$_test_root"
    SCRIPT_DIR="$_script_dir"
    LIB_DIR="$_network_lib_dir"
    WORK="$_work"
    CONF="$P/etc/gadnet/system.conf"
    ROLE_FILE="$P/etc/gadnet/network-interfaces.conf"
    IFACES="$P/etc/network/interfaces"
    RUN_DIR="$P/run/gadnet"
    REQUEST="${RUN_DIR}/wan-switch.request"
    CONFIRM="${RUN_DIR}/wan-switch.confirm"
    PORTS_DIR="$P/var/lib/gadnet/ports"
    STAGE_DIR="$P/var/lib/gadnet-wan"
    RESULT_NAME="wan-switch.result"
    APPLIED_NAME="wan-switch.applied"
    DEADLINE_NAME="wan-switch.deadline"
    LOCK="$P/run/gadnet-wan-switch.lock"
    LOG_PATH="$P/var/log/gadnet/wan-switch.log"
    LOG="${_log:-/dev/null}"
    PPP_DIR="$P/etc/ppp"
    PPP_RUN="$P/var/run"
    RESOLV="$P/etc/resolv.conf"
    SYSFS="$P/sys"
    PROC="$P/proc"
    PPPD_LIB="$P/usr/lib/pppd"
    RESTART_HELPER="${_script_dir}/../service/gadnet-restart.sh"
    LBU_COMMIT="$P/usr/local/sbin/gadnet-lbu-commit.sh"
    BRIDGE="$_bridge"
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
    TMPDIR="$WORK"
    GADNET_SYSFS_ROOT="$SYSFS"
    GADNET_IFACE_CONF="$ROLE_FILE"
    export TMPDIR GADNET_SYSFS_ROOT GADNET_IFACE_CONF
    if [ -z "$P" ]; then
        GADNET_HOME="/opt/gadnet"
        export GADNET_HOME
    fi
}
_pin_env

mkdir -p "${LOG_PATH%/*}" 2>/dev/null
if [ -L "$LOG_PATH" ] || { [ -e "$LOG_PATH" ] && [ ! -f "$LOG_PATH" ]; }; then
    exec 7>/dev/null
else
    exec 7>>"$LOG_PATH"
    if [ -z "$P" ] && [ -e "/proc/$$/fd/7" ] &&
       [ "$(readlink "/proc/$$/fd/7" 2>/dev/null)" != "$LOG_PATH" ]; then
        exec 7>/dev/null
    fi
fi
if [ -e /proc/self/fd/7 ]; then
    _log="/proc/self/fd/7"
elif [ -n "$P" ]; then
    _log="$LOG_PATH"
else
    _log="/dev/null"
fi
LOG="$_log"

log() {
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >&7
    logger -t gadnet-wan-switch "$*" 2>/dev/null || true
}

stage_dir_ok() {
    [ ! -L "$STAGE_DIR" ] || return 1
    if [ ! -d "$STAGE_DIR" ]; then
        ( umask 077; mkdir "$STAGE_DIR" ) 2>/dev/null || [ -d "$STAGE_DIR" ] || return 1
        [ ! -L "$STAGE_DIR" ] || return 1
    fi
    [ "$(stat -c %u "$STAGE_DIR" 2>/dev/null)" = "$(id -u)" ] || return 1
    chmod 700 "$STAGE_DIR"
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
    stage_dir_ok || return 1
    mkdir -p "$1" 2>/dev/null
    { [ -d "$1" ] && [ ! -L "$1" ]; } || return 1
    if [ -L "$1/$2" ] || [ -d "$1/$2" ]; then
        return 1
    fi
    [ "$(stat -c %d "$STAGE_DIR" 2>/dev/null)" = "$(stat -c %d "$1" 2>/dev/null)" ] || return 1
    _pf="$STAGE_DIR/.publish.$$"
    rm -f "$_pf"
    if ( umask 077; cat > "$_pf" ) && chmod "$3" "$_pf" && mv_no_dir "$_pf" "$1/$2"; then
        return 0
    fi
    rm -f "$_pf"
    return 1
}

write_result() {
    {
        echo "RESULT=$1"
        echo "NONCE=${NONCE:-}"
        echo "TS=$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        echo "DETAIL=$2"
    } | publish "$PORTS_DIR" "$RESULT_NAME" 644 || log "cannot publish the result file"
    log "result: $1 ${2:+($2)}"
}

mark_switched() {
    echo "SWITCHED_AT=$(date +%s)" | publish "$PORTS_DIR" "$APPLIED_NAME" 644 \
        || log "cannot publish the switch marker"
}

CONF_DIRTY=0
APPLY_STARTED=0
fail() {
    if [ "$CONF_DIRTY" = 1 ] && [ "$APPLY_STARTED" = 0 ]; then
        restore_file "$WORK/system.conf.bak" "$CONF" || log "cannot restore system.conf"
        restore_extra
        log "system.conf and the PPPoE files restored"
    fi
    write_result failed "$1"
    exit 1
}

exec 9> "$LOCK" || exit 1
chmod 644 "$LOCK" 2>/dev/null
if ! flock -n 9; then
    log "another WAN switch is running - request left in place"
    exit 75
fi

if [ -L "$REQUEST" ]; then
    rm -f "$REQUEST"
    fail "request is a symlink"
fi
[ -f "$REQUEST" ] || fail "no request"
rm -f "$WORK/request"
if ! timeout 5 head -c 4097 "$REQUEST" > "$WORK/request" 2>/dev/null; then
    rm -f "$REQUEST" "$WORK/request"
    fail "request unreadable"
fi
rm -f "$REQUEST"
if [ "$(wc -c < "$WORK/request")" -gt 4096 ]; then
    rm -f "$WORK/request"
    fail "request too large"
fi

NONCE=""; PINS=""; AUTO_CONFIRM="0"; CONFIRM_SECONDS="120"
DROP_TARGET_TRUNK=0
R_SET=0; R_MODE="dhcp"; R_VLAN=""; R_CLONE=""; R_PORT_MAC=""; R_ADDR=""; R_GW=""
R_DNS=""; R_USER=""; R_PASS=""; R_MTU=""
R2_SET=0; R2_MODE="dhcp"; R2_ADDR=""; R2_GW=""; R_PRIMARY=""
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        NONCE=*) NONCE="${line#NONCE=}" ;;
        PINS=*) PINS="${line#PINS=}" ;;
        AUTO_CONFIRM=*) AUTO_CONFIRM="${line#AUTO_CONFIRM=}" ;;
        CONFIRM_SECONDS=*) CONFIRM_SECONDS="${line#CONFIRM_SECONDS=}" ;;
        DROP_TARGET_TRUNK=1) DROP_TARGET_TRUNK=1 ;;
        WAN_SET=1) R_SET=1 ;;
        WAN_MODE=*) R_MODE="${line#WAN_MODE=}" ;;
        WAN_VLAN_ID=*) R_VLAN="${line#WAN_VLAN_ID=}" ;;
        WAN_MAC_CLONE=*) R_CLONE="${line#WAN_MAC_CLONE=}" ;;
        WAN_PORT_MAC=*) R_PORT_MAC="${line#WAN_PORT_MAC=}" ;;
        WAN_STATIC_ADDRESS=*) R_ADDR="${line#WAN_STATIC_ADDRESS=}" ;;
        WAN_STATIC_GATEWAY=*) R_GW="${line#WAN_STATIC_GATEWAY=}" ;;
        WAN_STATIC_DNS=*) R_DNS="${line#WAN_STATIC_DNS=}" ;;
        WAN_PPPOE_USER=*) R_USER="${line#WAN_PPPOE_USER=}" ;;
        WAN_PPPOE_PASSWORD=*) R_PASS="${line#WAN_PPPOE_PASSWORD=}" ;;
        WAN_PPPOE_MTU=*) R_MTU="${line#WAN_PPPOE_MTU=}" ;;
        WAN2_SET=1) R2_SET=1 ;;
        WAN2_MODE=*) R2_MODE="${line#WAN2_MODE=}" ;;
        WAN2_STATIC_ADDRESS=*) R2_ADDR="${line#WAN2_STATIC_ADDRESS=}" ;;
        WAN2_STATIC_GATEWAY=*) R2_GW="${line#WAN2_STATIC_GATEWAY=}" ;;
        WAN_PRIMARY_MAC=*) R_PRIMARY="${line#WAN_PRIMARY_MAC=}" ;;
        "") ;;
        *) _bad_line=1; break ;;
    esac
done < "$WORK/request"
rm -f "$WORK/request"
if [ "${_bad_line:-0}" = 1 ]; then
    NONCE=""
    fail "unknown request line"
fi

case "$NONCE" in
    *[!0-9a-f]*|"") NONCE=""; fail "bad nonce" ;;
esac
[ "${#NONCE}" -eq 32 ] || fail "bad nonce length"
case "$AUTO_CONFIRM" in 0|1) ;; *) fail "bad AUTO_CONFIRM" ;; esac
case "$CONFIRM_SECONDS" in *[!0-9]*|"") fail "bad CONFIRM_SECONDS" ;; esac
[ "$CONFIRM_SECONDS" -ge 60 ] && [ "$CONFIRM_SECONDS" -le 900 ] || fail "CONFIRM_SECONDS out of range"

WAN_COUNT=0
TARGET_MAC=""
for tok in $PINS; do
    printf '%s\n' "$tok" | grep -Eq '^([0-9a-f]{2}:){5}[0-9a-f]{2}=(wan|wan2|lan|trunk|off|zone:[a-z0-9][a-z0-9_-]{0,31})$' \
        || fail "bad pin token"
    case "$tok" in
        *=wan) WAN_COUNT=$((WAN_COUNT + 1)); TARGET_MAC="${tok%=wan}" ;;
    esac
done
[ "$WAN_COUNT" -eq 1 ] || fail "exactly one port must be the WAN"

_re_mac='^([0-9a-f]{2}:){5}[0-9a-f]{2}$'
_re_ip4='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'
_match() { printf '%s\n' "$1" | grep -Eq "$2"; }
_ip2int() {
    _i_ifs="$IFS"; IFS=.
    # shellcheck disable=SC2086
    set -- $1
    IFS="$_i_ifs"
    echo $(( ($1 << 24) + ($2 << 16) + ($3 << 8) + $4 ))
}
_unicast_mac() {
    _match "$1" "$_re_mac" || return 1
    [ "$1" != "00:00:00:00:00:00" ] || return 1
    _first=$(printf '%d' "0x${1%%:*}")
    [ $((_first & 1)) -eq 0 ]
}
_check_cidr() {
    case "$1" in */*) ;; *) fail "$2 needs a prefix length (a.b.c.d/nn)" ;; esac
    _C_IP="${1%/*}"; _C_LEN="${1#*/}"
    _match "$_C_IP" "$_re_ip4" || fail "bad $2"
    case "$_C_LEN" in ""|*[!0-9]*) fail "bad $2 prefix length" ;; esac
    [ "$_C_LEN" -ge 1 ] && [ "$_C_LEN" -le 32 ] || fail "$2 prefix length out of range"
    _C_MASK=$(( (0xFFFFFFFF << (32 - _C_LEN)) & 0xFFFFFFFF ))
    _ci=$(_ip2int "$_C_IP")
    _C_NET=$(( _ci & _C_MASK ))
    if [ "$3" = 1 ] && [ "$_C_LEN" -lt 31 ]; then
        _bc=$(( _C_NET | (~_C_MASK & 0xFFFFFFFF) ))
        { [ "$_ci" -ne "$_C_NET" ] && [ "$_ci" -ne "$_bc" ]; } \
            || fail "$2 is the network or broadcast address"
    fi
}
_check_gw() {
    _match "$1" "$_re_ip4" || fail "bad $2"
    [ "$1" != "$_C_IP" ] || fail "$2 cannot be the router's own address"
    if [ "$_C_LEN" -lt 32 ]; then
        [ $(( $(_ip2int "$1") & _C_MASK )) -eq "$_C_NET" ] || fail "$2 must be inside the WAN subnet"
    fi
}

case "$R_MODE" in dhcp|static|pppoe) ;; *) fail "bad WAN_MODE" ;; esac
if [ -n "$R_VLAN" ]; then
    case "$R_VLAN" in *[!0-9]*) fail "bad WAN_VLAN_ID" ;; esac
    [ "$R_VLAN" -ge 1 ] && [ "$R_VLAN" -le 4094 ] || fail "WAN_VLAN_ID out of range"
fi
[ -z "$R_CLONE" ] || _unicast_mac "$R_CLONE" || fail "bad WAN_MAC_CLONE"
[ -z "$R_PORT_MAC" ] || _match "$R_PORT_MAC" "$_re_mac" || fail "bad WAN_PORT_MAC"
[ -z "$R_CLONE" ] || [ -n "$R_PORT_MAC" ] || fail "WAN_MAC_CLONE needs WAN_PORT_MAC"
if [ -n "$R_ADDR" ]; then
    _check_cidr "$R_ADDR" WAN_STATIC_ADDRESS 1
    [ -z "$R_GW" ] || _check_gw "$R_GW" WAN_STATIC_GATEWAY
elif [ -n "$R_GW" ]; then
    fail "WAN_STATIC_GATEWAY needs WAN_STATIC_ADDRESS"
fi
_dns_n=0
for _d in $(printf '%s' "$R_DNS" | tr ',' ' '); do
    _match "$_d" "$_re_ip4" || fail "bad WAN_STATIC_DNS"
    _dns_n=$((_dns_n + 1))
done
[ "$_dns_n" -le 3 ] || fail "at most three WAN_STATIC_DNS servers"
[ -z "$R_USER" ] || _match "$R_USER" '^[A-Za-z0-9@._+-]{1,64}$' || fail "bad WAN_PPPOE_USER"
if [ -n "$R_PASS" ]; then
    printf '%s' "$R_PASS" | LC_ALL=C grep -Eq '^[]!#-[^-~]{1,128}$' || fail "bad WAN_PPPOE_PASSWORD"
fi
if [ -n "$R_MTU" ]; then
    case "$R_MTU" in *[!0-9]*) fail "bad WAN_PPPOE_MTU" ;; esac
    [ "$R_MTU" -ge 576 ] && [ "$R_MTU" -le 1492 ] || fail "WAN_PPPOE_MTU out of range"
fi
if [ "$R_SET" = "1" ] && [ "$R_MODE" = "static" ]; then
    [ -n "$R_ADDR" ] || fail "static mode needs WAN_STATIC_ADDRESS"
fi
if [ "$R_SET" = "1" ] && [ "$R_MODE" = "pppoe" ]; then
    [ -n "$R_USER" ] || fail "PPPoE needs WAN_PPPOE_USER"
    [ -n "$R_PASS" ] || fail "PPPoE needs WAN_PPPOE_PASSWORD"
    command -v pppd >/dev/null 2>&1 || fail "PPPoE needs pppd (ppp-pppoe) - install the router update first"
    ls "$PPPD_LIB"/*/pppoe.so >/dev/null 2>&1 || ls "$PPPD_LIB"/*/rp-pppoe.so >/dev/null 2>&1 \
        || fail "PPPoE needs the pppoe plugin (ppp-pppoe) - install the router update first"
fi

case "$R2_MODE" in dhcp|static) ;; *) fail "bad WAN2_MODE" ;; esac
if [ -n "$R2_ADDR" ]; then
    _check_cidr "$R2_ADDR" WAN2_STATIC_ADDRESS 0
    [ -z "$R2_GW" ] || _check_gw "$R2_GW" WAN2_STATIC_GATEWAY
elif [ -n "$R2_GW" ]; then
    fail "WAN2_STATIC_GATEWAY needs WAN2_STATIC_ADDRESS"
fi
if [ "$R2_SET" = "1" ] && [ "$R2_MODE" = "static" ]; then
    { [ -n "$R2_ADDR" ] && [ -n "$R2_GW" ]; } || fail "a static spare needs an address and a gateway"
fi
[ -z "$R_PRIMARY" ] || _match "$R_PRIMARY" "$_re_mac" || fail "bad WAN_PRIMARY_MAC"
_WAN2_COUNT=0
for tok in $PINS; do
    case "$tok" in *=wan2) _WAN2_COUNT=$((_WAN2_COUNT + 1)) ;; esac
done
[ "$_WAN2_COUNT" -le 1 ] || fail "at most one spare uplink"

_cur_clone=$(printf '%s' "${WAN_MAC_CLONE:-}" | tr 'ABCDEF' 'abcdef')
_match "$_cur_clone" "$_re_mac" || _cur_clone=""
_clones_seen="$_cur_clone $R_CLONE"
TARGET=""
for dev in "$SYSFS"/class/net/*; do
    [ -r "$dev/address" ] || continue
    _addr=$(cat "$dev/address")
    case "${dev##*/}" in wanv*|ppp*|br-*) continue ;; esac
    if [ "$_addr" = "$TARGET_MAC" ] ||
       { [ -n "$_cur_clone" ] && [ "$_addr" = "$_cur_clone" ] && [ "${WAN_PORT_MAC:-}" = "$TARGET_MAC" ]; }; then
        TARGET="${dev##*/}"
        break
    fi
done
[ -n "$TARGET" ] || fail "no port with MAC $TARGET_MAC"

set_conf_value() {
    _key="$1"; _val="$2"
    case "$_key" in ""|[!A-Z]*|*[!A-Z0-9_]*) log "refused config key '$_key'"; return 1 ;; esac
    case "$_val" in *"
"*) log "refused a multi-line value for $_key"; return 1 ;; esac
    _value_pattern='^[A-Za-z0-9 :=._@+/,-]*$'
    if [ "$_key" = PORT_TRUNK_CONFIG ]; then
        _value_pattern='^[A-Za-z0-9 :=._/;,-]*$'
    fi
    if [ -n "$_val" ] && ! printf '%s\n' "$_val" | LC_ALL=C grep -Eq "$_value_pattern"; then
        log "refused a value for $_key"
        return 1
    fi
    _new=$(mktemp "${CONF%/*}/.system.conf.XXXXXX") || return 1
    if grep -Eq "^[[:space:]]*(export[[:space:]]+)?${_key}=" "$CONF"; then
        sed -E "s|^([[:space:]]*(export[[:space:]]+)?)${_key}=.*|\\1${_key}=\"${_val}\"|" "$CONF" > "$_new" \
            || { rm -f "$_new"; return 1; }
    else
        {
            cat "$CONF"
            [ -z "$(tail -c 1 "$CONF")" ] || echo
            printf 'export %s="%s"\n' "$_key" "$_val"
        } > "$_new" || { rm -f "$_new"; return 1; }
    fi
    CONF_DIRTY=1
    _owner=$(stat -c '%u:%g' "$CONF" 2>/dev/null || echo "0:0")
    _mode=$(stat -c '%a' "$CONF" 2>/dev/null || echo "644")
    chown "$_owner" "$_new" 2>/dev/null
    chmod "$_mode" "$_new" && mv -f "$_new" "$CONF" || { rm -f "$_new"; return 1; }
}

restore_file() {
    [ -f "$1" ] || return 0
    _owner=$(stat -c '%u:%g' "$2" 2>/dev/null || echo "0:0")
    _mode=$(stat -c '%a' "$2" 2>/dev/null || echo "644")
    if stage_dir_ok &&
       [ "$(stat -c %d "$STAGE_DIR" 2>/dev/null)" = "$(stat -c %d "${2%/*}" 2>/dev/null)" ]; then
        _rt="$STAGE_DIR/.restore.$$"
        rm -f "$_rt"
    else
        _rt=$(mktemp "${2%/*}/.restore.XXXXXX") || return 1
    fi
    if cp "$1" "$_rt" && { chown "$_owner" "$_rt" 2>/dev/null; true; } \
        && chmod "$_mode" "$_rt" && mv_no_dir "$_rt" "$2"; then
        return 0
    fi
    rm -f "$_rt"
    return 1
}

service_started() {
    rc-service "$1" status >/dev/null 2>&1
}

_stop_pppd() {
    _pf="$PPP_RUN/$1.pid"
    [ -f "$_pf" ] && [ ! -L "$_pf" ] || return 0
    _pid=$(head -n 1 "$_pf" 2>/dev/null | tr -dc '0-9')
    [ -n "$_pid" ] || return 0
    [ "$(cat "$PROC/$_pid/comm" 2>/dev/null)" = pppd ] || return 0
    kill "$_pid" 2>/dev/null
    _w=0
    while [ -d "$PROC/$_pid" ] && [ "$_w" -lt 5 ]; do
        sleep 1
        _w=$((_w + 1))
    done
    if [ -d "$PROC/$_pid" ]; then
        kill -9 "$_pid" 2>/dev/null
        log "pppd $_pid ($1) did not stop - killed"
    fi
}

_take_down() {
    [ -n "$1" ] || return 0
    if [ -f "$2" ]; then
        ifdown -f -i "$2" "$1" >>"$LOG" 2>&1 9>&- || true
    else
        ifdown -f "$1" >>"$LOG" 2>&1 9>&- || true
    fi
    case "$1" in
        ppp[0-9]|ppp[0-9][0-9]) _stop_pppd "$1" ;;
    esac
    pkill -f "udhcpc .*-i $1( |\$)" 2>/dev/null || true
    [ -d "$SYSFS/class/net/$1" ] && ip addr flush dev "$1" 2>/dev/null
    return 0
}

iface_block() {
    [ -r "$1" ] || return 0
    awk -v d="$2" '
        $1 == "auto" { on = 0; for (i = 2; i <= NF; i++) if ($i == d) print "auto " d; next }
        $1 == "iface" { on = ($2 == d); if (on) print; next }
        /^[ \t]/ { if (on) print; next }
        { on = 0 }' "$1"
}

ppp_sum() {
    for _ps in "$PPP_DIR/peers/gadnet-wan" "$PPP_DIR/peers/gadnet-wan-standby" \
               "$PPP_DIR/chap-secrets" "$PPP_DIR/pap-secrets"; do
        if [ -f "$_ps" ]; then cksum < "$_ps"; else echo none; fi
    done | cksum
}

uplink_unchanged() {
    [ -n "$3" ] && [ -n "$4" ] || return 1
    { [ "$1" = "$3" ] && [ "$2" = "$4" ]; } || return 1
    [ -d "$SYSFS/class/net/$4" ] && [ -f "$5" ] || return 1
    _uu_new=$(iface_block "$6" "$4")
    [ -n "$_uu_new" ] || return 1
    [ "$(iface_block "$5" "$4")" = "$_uu_new" ] || return 1
    if [ "$3" != "$4" ]; then
        [ "$(iface_block "$5" "$3")" = "$(iface_block "$6" "$3")" ] || return 1
    fi
    case "$4" in
        ppp[0-9]|ppp[0-9][0-9])
            [ -f "$WORK/ppp.active" ] || return 1
            [ "$(ppp_sum)" = "$(cat "$WORK/ppp.active")" ] || return 1
            ;;
    esac
    return 0
}

_restore_macs() {
    _want_clone=$(printf '%s' "${WAN_MAC_CLONE:-}" | tr 'ABCDEF' 'abcdef')
    _want_port=$(printf '%s' "${WAN_PORT_MAC:-}" | tr 'ABCDEF' 'abcdef')
    _clones=$(printf '%s %s' "${_clones_seen:-}" "$_want_clone" | tr 'ABCDEF' 'abcdef')
    for _dev in "$SYSFS"/class/net/*; do
        _n="${_dev##*/}"
        case "$_n" in lo|wanv*|ppp*|br-*|*.*) continue ;; esac
        [ -r "$_dev/address" ] || continue
        _a=$(tr 'ABCDEF' 'abcdef' < "$_dev/address")
        for _c in $_clones; do
            [ "$_a" = "$_c" ] || continue
            _perm=$(ethtool -P "$_n" 2>/dev/null | sed -n 's/^Permanent address:[[:space:]]*//p' | tr 'ABCDEF' 'abcdef')
            if ! printf '%s\n' "$_perm" | grep -Eq '^([0-9a-f]{2}:){5}[0-9a-f]{2}$' ||
               [ "$_perm" = "00:00:00:00:00:00" ]; then
                log "$_n carries the clone $_c and has no readable permanent address - left as is"
                break
            fi
            [ "$_perm" != "$_a" ] || break
            if [ "$_c" = "$_want_clone" ] && [ "$_perm" = "$_want_port" ]; then
                break
            fi
            ip link set "$_n" down 2>/dev/null
            if ip link set "$_n" address "$_perm" 2>>"$LOG"; then
                log "$_n: cloned MAC $_c removed, permanent $_perm restored"
            else
                log "$_n: could not restore the permanent MAC $_perm"
            fi
            break
        done
    done
}

_write_peers() {
    _wp_rc=0
    _wp_msg=$(gadnet_wan_write_peers "$PPP_DIR/peers" "${WAN_IFACE:-}" "${STANDBY_WAN_IFACE:-}") || _wp_rc=$?
    [ -z "$_wp_msg" ] || log "$_wp_msg"
    return "$_wp_rc"
}

apply_layout() {
    (
        if command -v load_system_conf_file >/dev/null 2>&1; then
            # shellcheck disable=SC2034
            SYSTEM_CONF_LOADED_FROM=""
            load_system_conf_file "$CONF" >/dev/null 2>&1 || exit 2
        else
            exit 2
        fi
        command -v _pin_env >/dev/null 2>&1 && _pin_env
        OLD_WAN=""
        OLD_L3=""
        OLD_STANDBY=""
        OLD_STANDBY_L3=""
        if [ -r "$ROLE_FILE" ]; then
            OLD_WAN=$(sed -n "s/^WAN_IFACE='\\(.*\\)'$/\\1/p" "$ROLE_FILE" | head -n 1)
            OLD_L3=$(sed -n "s/^WAN_L3_IFACE='\\(.*\\)'$/\\1/p" "$ROLE_FILE" | head -n 1)
            OLD_STANDBY=$(sed -n "s/^STANDBY_WAN_IFACE='\\(.*\\)'$/\\1/p" "$ROLE_FILE" | head -n 1)
            OLD_STANDBY_L3=$(sed -n "s/^STANDBY_WAN_L3_IFACE='\\(.*\\)'$/\\1/p" "$ROLE_FILE" | head -n 1)
        fi
        [ -n "$OLD_L3" ] || OLD_L3="$OLD_WAN"
        [ -n "$OLD_STANDBY_L3" ] || OLD_STANDBY_L3="$OLD_STANDBY"
        # shellcheck source=/dev/null
        . "${LIB_DIR}/common.sh" >/dev/null 2>&1
        # shellcheck source=/dev/null
        . "${LIB_DIR}/network-functions.sh" >/dev/null 2>&1 || exit 2
        # shellcheck source=/dev/null
        command -v gadnet_wan_pppoe_peers >/dev/null 2>&1 || . "${LIB_DIR}/wan-stanza.sh"
        command -v _pin_env >/dev/null 2>&1 && _pin_env
        command -v _restore_macs >/dev/null 2>&1 && _restore_macs
        gadnet_iface_resolve_roles --no-probe 2>>"$LOG"
        export IFACE_DETECT_SOURCE="wan-switch"
        NETIF_ROLES_RESOLVED=1
        export NETIF_ROLES_RESOLVED
        if [ -z "$WAN_IFACE" ] && [ "${_allow_no_wan:-0}" != 1 ]; then
            exit 4
        fi
        configure_network_interfaces >>"$LOG" 2>&1 || exit 5
        _write_peers || exit 7
        gadnet_iface_write_conf 2>>"$LOG" || exit 3

        _old_if="$WORK/interfaces.active"
        _l3="${WAN_L3_IFACE:-$WAN_IFACE}"
        _sb_l3="${STANDBY_WAN_L3_IFACE:-${STANDBY_WAN_IFACE:-}}"
        _keep_active=0
        _keep_standby=0
        if uplink_unchanged "$OLD_WAN" "$OLD_L3" "${WAN_IFACE:-}" "$_l3" "$_old_if" "$IFACES"; then
            _keep_active=1
            log "uplink $_l3 unchanged - left running"
        fi
        if uplink_unchanged "$OLD_STANDBY" "$OLD_STANDBY_L3" "${STANDBY_WAN_IFACE:-}" "$_sb_l3" "$_old_if" "$IFACES"; then
            _keep_standby=1
            log "standby uplink $_sb_l3 unchanged - left running"
        fi
        [ "$_keep_standby" = 1 ] || _take_down "$OLD_STANDBY_L3" "$_old_if"
        [ "$_keep_active" = 1 ] || _take_down "$OLD_L3" "$_old_if"
        if [ "$_keep_active" = 0 ] && [ -n "$OLD_WAN" ] && [ "$OLD_WAN" != "$OLD_L3" ]; then
            ip addr flush dev "$OLD_WAN" 2>/dev/null || true
        fi
        cp "$IFACES" "$_old_if" 2>/dev/null
        ppp_sum > "$WORK/ppp.active" 2>/dev/null
        for p in $LAN_INTERFACES; do
            [ -d "$SYSFS/class/net/$p" ] || continue
            [ -e "$SYSFS/class/net/$p/wireless" ] && continue
            if [ ! -e "$SYSFS/class/net/$BRIDGE/brif/$p" ]; then
                ip link set "$p" master "$BRIDGE" 2>>"$LOG" || exit 6
            fi
            ip link set "$p" up 2>>"$LOG" || exit 6
        done
        for p in $PENDING_INTERFACES $DISABLED_INTERFACES; do
            ip link set "$p" nomaster 2>/dev/null || true
        done
        for p in $DISABLED_INTERFACES; do
            ip link set "$p" down 2>/dev/null || true
        done
        if [ -n "${WAN_IFACE:-}" ]; then
            ip link set "$WAN_IFACE" nomaster 2>>"$LOG" || exit 6
            ip link set "$WAN_IFACE" up 2>>"$LOG" || exit 6
            if [ "$_keep_active" = 0 ]; then
                timeout 40 ifup "$_l3" >>"$LOG" 2>&1 9>&- || log "ifup $_l3 did not come up (yet)"
            fi
        fi
        if [ -n "${STANDBY_WAN_IFACE:-}" ] && [ "$_keep_standby" = 0 ]; then
            ip link set "$STANDBY_WAN_IFACE" nomaster 2>/dev/null || true
            timeout 20 ifup "$_sb_l3" >>"$LOG" 2>&1 9>&- \
                || log "standby $_sb_l3 did not come up (yet)"
        fi
        echo "${WAN_IFACE:-}" > "$WORK/applied-wan"
    )
    _rc=$?
    [ "$_rc" -eq 0 ] || return "$_rc"

    if service_started iptables-base; then
        rc-service --nodeps iptables-base restart >>"$LOG" 2>&1 9>&- || return 1
    fi
    if service_started iptables-zones; then
        rc-service --nodeps iptables-zones restart >>"$LOG" 2>&1 9>&- || return 1
    fi
    GADNET_CORRELATION_ID="wan-switch-$(printf '%s' "$NONCE" | cut -c1-8)" \
        /bin/sh "$RESTART_HELPER" 3 >>"$LOG" 2>&1 9>&- || return 1
    return 0
}

log "switch requested: target=$TARGET ($TARGET_MAC) pins='$PINS' auto=$AUTO_CONFIRM"
rm -f "$CONFIRM" 2>/dev/null
cp "$CONF" "$WORK/system.conf.bak" || fail "cannot back up system.conf"
cp "$ROLE_FILE" "$WORK/roles.bak" 2>/dev/null
cp "$IFACES" "$WORK/interfaces.bak" 2>/dev/null
rm -f "$WORK/interfaces.active" "$WORK/ppp.active"
cp "$IFACES" "$WORK/interfaces.active" 2>/dev/null
ppp_sum > "$WORK/ppp.active" 2>/dev/null
OLD_HAD_WAN=0
grep -q "^WAN_IFACE='..*'$" "$WORK/roles.bak" 2>/dev/null && OLD_HAD_WAN=1
PPP_FILES="$PPP_DIR/peers/gadnet-wan $PPP_DIR/peers/gadnet-wan-standby $PPP_DIR/chap-secrets $PPP_DIR/pap-secrets $RESOLV"
rm -rf "$WORK/ppp"
mkdir -p "$WORK/ppp"
for _f in $PPP_FILES; do
    [ -f "$_f" ] && cp -p "$_f" "$WORK/ppp/$(printf '%s' "${_f#"$P"}" | tr '/' '_')"
done

restore_extra() {
    for _f in $PPP_FILES; do
        _b="$WORK/ppp/$(printf '%s' "${_f#"$P"}" | tr '/' '_')"
        if [ -f "$_b" ]; then
            cp -p "$_b" "$_f"
        else
            case "$_f" in
                */peers/gadnet-wan|*/peers/gadnet-wan-standby) rm -f "$_f" ;;
            esac
        fi
    done
}

rollback() {
    log "$1 - restoring"
    _rb=0
    restore_file "$WORK/system.conf.bak" "$CONF" || { log "cannot restore system.conf"; _rb=1; }
    restore_file "$WORK/interfaces.bak" "$IFACES" || { log "cannot restore the interfaces file"; _rb=1; }
    restore_file "$WORK/roles.bak" "$ROLE_FILE" || { log "cannot restore the role file"; _rb=1; }
    restore_extra
    mark_switched
    _allow_no_wan=1
    [ "$OLD_HAD_WAN" = 1 ] && _allow_no_wan=0
    apply_layout
    _al=$?
    _allow_no_wan=0
    if [ "$_al" -ne 0 ]; then
        log "previous layout could not be applied (step $_al)"
        _rb=1
    fi
    return "$_rb"
}

set_conf_value PORT_ROLE_PINS "$PINS" || fail "cannot write PORT_ROLE_PINS"
if [ "$DROP_TARGET_TRUNK" = 1 ] && [ -n "${PORT_TRUNK_CONFIG:-}" ]; then
    _trunks=$(printf '%s\n' "$PORT_TRUNK_CONFIG" | LC_ALL=C awk -v target="$TARGET_MAC" '
        {
            for (i = 1; i <= NF; i++) {
                if (tolower(substr($i, 1, index($i, "=") - 1)) != target) {
                    printf "%s%s", sep, $i
                    sep = " "
                }
            }
        }
    ') || fail "cannot filter PORT_TRUNK_CONFIG"
    if [ "$_trunks" != "$PORT_TRUNK_CONFIG" ]; then
        set_conf_value PORT_TRUNK_CONFIG "$_trunks" || fail "cannot write PORT_TRUNK_CONFIG"
    fi
fi
set_conf_value WAN_INTERFACE "" || fail "cannot clear WAN_INTERFACE"
if [ "$R_SET" = "1" ]; then
    set_conf_value WAN_MODE "$R_MODE" || fail "cannot write WAN_MODE"
    set_conf_value WAN_VLAN_ID "$R_VLAN" || fail "cannot write WAN_VLAN_ID"
    set_conf_value WAN_MAC_CLONE "$R_CLONE" || fail "cannot write WAN_MAC_CLONE"
    set_conf_value WAN_PORT_MAC "$R_PORT_MAC" || fail "cannot write WAN_PORT_MAC"
    set_conf_value WAN_STATIC_ADDRESS "$R_ADDR" || fail "cannot write WAN_STATIC_ADDRESS"
    set_conf_value WAN_STATIC_GATEWAY "$R_GW" || fail "cannot write WAN_STATIC_GATEWAY"
    set_conf_value WAN_STATIC_DNS "$R_DNS" || fail "cannot write WAN_STATIC_DNS"
    set_conf_value WAN_PPPOE_USER "$R_USER" || fail "cannot write WAN_PPPOE_USER"
    set_conf_value WAN_PPPOE_MTU "$R_MTU" || fail "cannot write WAN_PPPOE_MTU"
    if [ "$R_MODE" = "pppoe" ]; then
        mkdir -p "$PPP_DIR" || fail "cannot create $PPP_DIR"
        (
            umask 077
            printf '"%s" * "%s" *\n' "$R_USER" "$R_PASS" > "$PPP_DIR/chap-secrets.new" \
                && printf '"%s" * "%s" *\n' "$R_USER" "$R_PASS" > "$PPP_DIR/pap-secrets.new" \
                && chmod 600 "$PPP_DIR/chap-secrets.new" "$PPP_DIR/pap-secrets.new" \
                && mv -f "$PPP_DIR/chap-secrets.new" "$PPP_DIR/chap-secrets" \
                && mv -f "$PPP_DIR/pap-secrets.new" "$PPP_DIR/pap-secrets"
        ) || { rm -f "$PPP_DIR/chap-secrets.new" "$PPP_DIR/pap-secrets.new"; fail "cannot write the PPPoE secrets"; }
    fi
    if [ "$R_MODE" = "static" ] && [ -n "$R_DNS" ]; then
        _rn=$(mktemp "${RESOLV%/*}/.resolv.conf.XXXXXX") || fail "cannot write resolv.conf"
        for _d in $(printf '%s' "$R_DNS" | tr ',' ' '); do
            echo "nameserver $_d"
        done > "$_rn" && chmod 644 "$_rn" && mv -f "$_rn" "$RESOLV" \
            || { rm -f "$_rn"; fail "cannot write resolv.conf"; }
    fi
fi
R_PASS=""
if [ "$R2_SET" = "1" ]; then
    set_conf_value WAN2_MODE "$R2_MODE" || fail "cannot write WAN2_MODE"
    set_conf_value WAN2_STATIC_ADDRESS "$([ "$R2_MODE" = static ] && printf '%s' "$R2_ADDR")" || fail "cannot write WAN2_STATIC_ADDRESS"
    set_conf_value WAN2_STATIC_GATEWAY "$([ "$R2_MODE" = static ] && printf '%s' "$R2_GW")" || fail "cannot write WAN2_STATIC_GATEWAY"
    set_conf_value WAN_PRIMARY_MAC "$R_PRIMARY" || fail "cannot write WAN_PRIMARY_MAC"
fi

APPLY_STARTED=1
mark_switched
if ! apply_layout; then
    rollback "layout failed" \
        || fail "the new layout could not be applied; restoring the previous one failed too (rollback_failed)"
    fail "the new layout could not be applied"
fi
APPLIED=$(cat "$WORK/applied-wan" 2>/dev/null)
if [ "$APPLIED" != "$TARGET" ]; then
    rollback "the resolver chose $APPLIED" \
        || fail "the resolver chose $APPLIED, not $TARGET; restoring the previous layout failed too (rollback_failed)"
    fail "the resolver chose $APPLIED, not $TARGET"
fi

persist_layout() {
    if [ -x "$LBU_COMMIT" ] && "$LBU_COMMIT" >>"$LOG" 2>&1 9>&-; then
        return 0
    fi
    rollback "persistent save failed" \
        || fail "persistent save failed; restoring the previous layout failed too (rollback_failed)"
    [ -x "$LBU_COMMIT" ] && "$LBU_COMMIT" >>"$LOG" 2>&1 9>&-
    fail "persistent save failed; previous configuration restored"
}

if [ "$AUTO_CONFIRM" = "1" ]; then
    persist_layout
    write_result ok "auto-confirmed (setup)"
    exit 0
fi

DEADLINE=$(( $(date +%s) + CONFIRM_SECONDS ))
{
    echo "NONCE=$NONCE"
    echo "DEADLINE=$DEADLINE"
} | publish "$PORTS_DIR" "$DEADLINE_NAME" 644 || log "cannot publish the deadline"
log "waiting ${CONFIRM_SECONDS}s for confirmation"
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    if [ -f "$CONFIRM" ] && [ ! -L "$CONFIRM" ]; then
        GOT=$(timeout 2 head -c 64 "$CONFIRM" 2>/dev/null | tr -d '\r\n ')
        if [ "$GOT" = "$NONCE" ]; then
            rm -f "$CONFIRM"
            persist_layout
            write_result ok "confirmed"
            exit 0
        fi
    fi
    sleep 2
done

if rollback "not confirmed in time"; then
    write_result rolled_back "not confirmed within ${CONFIRM_SECONDS}s"
    exit 0
fi
write_result failed "not confirmed within ${CONFIRM_SECONDS}s; restoring the previous layout failed (rollback_failed)"
exit 1
