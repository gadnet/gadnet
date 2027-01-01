#!/bin/sh

gadnet_wan_netmask() {
    _wn_bits="$1"; _wn_out=""; _wn_i=0
    while [ "$_wn_i" -lt 4 ]; do
        if [ "$_wn_bits" -ge 8 ]; then
            _wn_oct=255; _wn_bits=$((_wn_bits - 8))
        else
            _wn_oct=$(( (256 - (1 << (8 - _wn_bits))) % 256 )); _wn_bits=0
        fi
        _wn_out="${_wn_out:+$_wn_out.}$_wn_oct"
        _wn_i=$((_wn_i + 1))
    done
    printf '%s' "$_wn_out"
}

gadnet_wan_profile_of() {
    _wpo_mac=$(printf '%s' "$1" | tr 'ABCDEF' 'abcdef')
    _wpo_pri=$(printf '%s' "${WAN_PRIMARY_MAC:-}" | tr 'ABCDEF' 'abcdef')
    if [ -z "$_wpo_pri" ] || [ "$_wpo_mac" = "$_wpo_pri" ]; then
        echo primary
    else
        echo backup
    fi
}

_gws_log() {
    echo "wan-stanza: $*" >&2
    logger -t gadnet-wan-stanza -- "$*" 2>/dev/null || true
}
_gws_is_ip4() {
    printf '%s\n' "$1" | grep -Eq '^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'
}
_gws_is_unicast_mac() {
    printf '%s\n' "$1" | grep -Eq '^([0-9a-f]{2}:){5}[0-9a-f]{2}$' || return 1
    [ "$1" != "00:00:00:00:00:00" ] || return 1
    [ $(( $(printf '%d' "0x${1%%:*}") & 1 )) -eq 0 ]
}
_gws_is_addr() {
    _gws_is_ip4 "${1%/*}" || return 1
    case "$1" in */*) ;; *) return 0 ;; esac
    case "${1#*/}" in ""|*[!0-9]*) return 1 ;; esac
    [ "${1#*/}" -ge 1 ] && [ "${1#*/}" -le 32 ]
}
_gws_is_ifname() {
    case "$1" in ""|.|..|*[!A-Za-z0-9_.@-]*) return 1 ;; esac
    [ ${#1} -le 15 ]
}
gadnet_wan_hostname() {
    _gwh="${DEFAULT_HOSTNAME:-${GADNET_HOSTNAME:-gadnet}}"
    if printf '%s\n' "$_gwh" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$' &&
       [ ${#_gwh} -le 253 ]; then
        printf '%s' "$_gwh"
    else
        _gws_log "hostname '$_gwh' refused - using gadnet"
        printf 'gadnet'
    fi
}

_gadnet_wan_load_profile() {
    _P_BAD=""
    if [ "$1" = backup ]; then
        _P_MODE="${WAN2_MODE:-dhcp}"
        case "$_P_MODE" in static|dhcp) ;; *) _P_MODE=dhcp ;; esac
        _P_VLAN=""; _P_CLONE=""
        _P_ADDR="${WAN2_STATIC_ADDRESS:-}"; _P_GW="${WAN2_STATIC_GATEWAY:-}"
        _P_MTU=""
        _gws_pfx=WAN2
    else
        _P_MODE="${WAN_MODE:-dhcp}"
        case "$_P_MODE" in dhcp|static|pppoe) ;; *) _P_BAD="WAN_MODE"; _P_MODE=dhcp ;; esac
        _P_VLAN="${WAN_VLAN_ID:-}"
        _P_CLONE=$(printf '%s' "${WAN_MAC_CLONE:-}" | tr 'ABCDEF' 'abcdef')
        _P_PORT_MAC=$(printf '%s' "${WAN_PORT_MAC:-}" | tr 'ABCDEF' 'abcdef')
        _P_ADDR="${WAN_STATIC_ADDRESS:-}"; _P_GW="${WAN_STATIC_GATEWAY:-}"
        _P_MTU="${WAN_PPPOE_MTU:-1492}"
        _gws_pfx=WAN
        case "$_P_VLAN" in
            "") ;;
            *[!0-9]*) _P_BAD="${_P_BAD:-WAN_VLAN_ID}"; _P_VLAN="" ;;
            *) { [ "$_P_VLAN" -ge 1 ] && [ "$_P_VLAN" -le 4094 ]; } ||
                   { _P_BAD="${_P_BAD:-WAN_VLAN_ID}"; _P_VLAN=""; } ;;
        esac
        _gws_mtu_ok=1
        case "$_P_MTU" in
            ""|*[!0-9]*) _gws_mtu_ok=0 ;;
            *) { [ "$_P_MTU" -ge 576 ] && [ "$_P_MTU" -le 1500 ]; } || _gws_mtu_ok=0 ;;
        esac
        if [ "$_gws_mtu_ok" = 0 ]; then
            [ "$_P_MODE" = pppoe ] && _P_BAD="${_P_BAD:-WAN_PPPOE_MTU}"
            _P_MTU=1492
        fi
        [ "$_P_MTU" -gt 1492 ] && _P_MTU=1492
        if [ -n "$_P_CLONE" ] &&
           { ! _gws_is_unicast_mac "$_P_CLONE" || ! _gws_is_unicast_mac "$_P_PORT_MAC"; }; then
            _gws_log "WAN_MAC_CLONE / WAN_PORT_MAC refused - port keeps its own MAC"
            _P_CLONE=""
        fi
    fi
    if [ -n "$_P_ADDR" ] && ! _gws_is_addr "$_P_ADDR"; then
        [ "$_P_MODE" = static ] && _P_BAD="${_P_BAD:-${_gws_pfx}_STATIC_ADDRESS}"
        _P_ADDR=""
    fi
    if [ -n "$_P_GW" ] && ! _gws_is_ip4 "$_P_GW"; then
        [ "$_P_MODE" = static ] && _P_BAD="${_P_BAD:-${_gws_pfx}_STATIC_GATEWAY}"
        _P_GW=""
    fi
    if [ "$_P_MODE" = static ] && [ -z "$_P_ADDR" ]; then
        _P_BAD="${_P_BAD:-${_gws_pfx}_STATIC_ADDRESS}"
    fi
    return 0
}

gadnet_wan_l3_of() {
    _gadnet_wan_load_profile "${2:-primary}"
    if [ "$_P_MODE" = pppoe ]; then
        [ "${3:-active}" = standby ] && printf 'ppp1' || printf 'ppp0'
        return 0
    fi
    if [ -n "$_P_VLAN" ]; then printf 'wanv%s' "$_P_VLAN"; else printf '%s' "$1"; fi
}

gadnet_wan_stanza() {
    _ws_port="$1"
    [ -n "$_ws_port" ] || return 0
    _ws_profile="${2:-primary}"
    _ws_role="${3:-active}"
    if ! _gws_is_ifname "$_ws_port"; then
        _gws_log "port name '$_ws_port' refused - stanza not rendered"
        return 1
    fi
    _gadnet_wan_load_profile "$_ws_profile"
    if [ -n "$_P_BAD" ]; then
        _gws_log "$_P_BAD in system.conf is not valid - stanza not rendered"
        return 1
    fi
    _ws_mode="$_P_MODE"
    _ws_vid="$_P_VLAN"
    _ws_dev="$_ws_port"
    [ -n "$_ws_vid" ] && _ws_dev="wanv${_ws_vid}"

    _ws_pre=""
    if [ -n "$_P_CLONE" ]; then
        _ws_pre="${_ws_pre}    pre-up if [ \"\$(cat /sys/class/net/${_ws_port}/address)\" = ${_P_PORT_MAC} ]; then ip link set ${_ws_port} down && ip link set ${_ws_port} address ${_P_CLONE}; fi
"
    fi
    _ws_pre="${_ws_pre}    pre-up ip link set ${_ws_port} up
"
    if [ -n "$_ws_vid" ]; then
        _ws_pre="${_ws_pre}    pre-up ip link add link ${_ws_port} name ${_ws_dev} type vlan id ${_ws_vid} 2>/dev/null || true
    pre-up ip link set ${_ws_dev} up
"
    fi

    echo "# WAN ${_ws_role} (${_ws_profile}) - mode ${_ws_mode}${_ws_vid:+, operator VLAN ${_ws_vid}}${_P_CLONE:+, MAC ${_P_CLONE}}"
    if [ "$_ws_dev" != "$_ws_port" ] || [ "$_ws_mode" = "pppoe" ]; then
        echo "iface ${_ws_port} inet manual"
        echo
    fi

    _ws_len="${_P_ADDR#*/}"
    [ "$_ws_len" = "$_P_ADDR" ] && _ws_len=24
    if [ "$_ws_role" = standby ]; then
        case "$_ws_mode" in
            pppoe)
                echo "auto ppp1"
                echo "iface ppp1 inet manual"
                printf '%s' "$_ws_pre"
                echo "    up /usr/sbin/pppd call gadnet-wan-standby"
                echo "    down kill \$(cat /var/run/ppp1.pid 2>/dev/null) 2>/dev/null || true"
                ;;
            static)
                echo "auto ${_ws_dev}"
                echo "iface ${_ws_dev} inet manual"
                printf '%s' "$_ws_pre"
                echo "    up ip addr replace ${_P_ADDR%/*}/${_ws_len} dev ${_ws_dev}"
                echo "    down ip addr flush dev ${_ws_dev} 2>/dev/null || true"
                ;;
            *)
                echo "auto ${_ws_dev}"
                echo "iface ${_ws_dev} inet manual"
                printf '%s' "$_ws_pre"
                echo "    up udhcpc -b -i ${_ws_dev} -p /var/run/udhcpc.${_ws_dev}.pid -s /opt/gadnet/scripts/network/wan-standby-udhcpc.sh"
                echo "    down kill \$(cat /var/run/udhcpc.${_ws_dev}.pid 2>/dev/null) 2>/dev/null || true"
                echo "    down ip addr flush dev ${_ws_dev} 2>/dev/null || true"
                ;;
        esac
    else
        case "$_ws_mode" in
            static)
                echo "auto ${_ws_dev}"
                echo "iface ${_ws_dev} inet static"
                printf '%s' "$_ws_pre"
                echo "    address ${_P_ADDR%/*}"
                echo "    netmask $(gadnet_wan_netmask "$_ws_len")"
                [ -n "$_P_GW" ] && echo "    gateway ${_P_GW}"
                ;;
            pppoe)
                echo "auto ppp0"
                echo "iface ppp0 inet manual"
                printf '%s' "$_ws_pre"
                echo "    up /usr/sbin/pppd call gadnet-wan"
                echo "    down kill \$(cat /var/run/ppp0.pid 2>/dev/null) 2>/dev/null || true"
                ;;
            *)
                echo "auto ${_ws_dev}"
                echo "iface ${_ws_dev} inet dhcp"
                printf '%s' "$_ws_pre"
                echo "    hostname $(gadnet_wan_hostname)"
                ;;
        esac
    fi
    if [ -n "$_ws_vid" ]; then
        echo "    post-down ip link del ${_ws_dev} 2>/dev/null || true"
    fi
}

gadnet_wan_pppoe_peers() {
    _wp_dev="$1"
    _wp_role="${2:-active}"
    _wp_mtu="${WAN_PPPOE_MTU:-1492}"
    if [ "$_wp_role" = standby ]; then
        _wp_unit=1; _wp_route="nodefaultroute"
    else
        _wp_unit=0; _wp_route="defaultroute
replacedefaultroute"
    fi
    cat <<EOF
# GADNET WAN - PPPoE (RFC 2516), ${_wp_role}. Generated from system.conf (wan-stanza.sh); do not edit.
plugin pppoe.so
nic-${_wp_dev}
user "${WAN_PPPOE_USER}"
unit ${_wp_unit}
noipdefault
${_wp_route}
persist
maxfail 0
holdoff 10
mtu ${_wp_mtu}
mru ${_wp_mtu}
noauth
hide-password
lcp-echo-interval 20
lcp-echo-failure 3
EOF
}

gadnet_wan_write_peers() {
    [ "${WAN_MODE:-dhcp}" = pppoe ] || return 0
    _gwp_dir="$1"
    printf '%s\n' "${WAN_PPPOE_USER:-}" | grep -Eq '^[A-Za-z0-9@._+-]{1,64}$' ||
        { echo "PPPoE peers: bad WAN_PPPOE_USER in system.conf - kept"; return 1; }
    _gwp_mtu="${WAN_PPPOE_MTU:-1492}"
    case "$_gwp_mtu" in ""|*[!0-9]*) echo "PPPoE peers: bad WAN_PPPOE_MTU - kept"; return 1 ;; esac
    { [ "$_gwp_mtu" -ge 576 ] && [ "$_gwp_mtu" -le 1500 ]; } ||
        { echo "PPPoE peers: WAN_PPPOE_MTU out of range - kept"; return 1; }
    if [ "$_gwp_mtu" -gt 1492 ]; then
        echo "PPPoE peers: WAN_PPPOE_MTU $_gwp_mtu above the RFC 2516 maximum - using 1492"
        _gwp_mtu=1492
    fi
    _gwp_vid="${WAN_VLAN_ID:-}"
    case "$_gwp_vid" in *[!0-9]*) echo "PPPoE peers: bad WAN_VLAN_ID - kept"; return 1 ;; esac
    _gwp_port=""
    for _gwp_p in "${2:-}" "${3:-}"; do
        [ -n "$_gwp_p" ] || continue
        if [ "$(gadnet_wan_profile_of "$(gadnet_iface_mac "$_gwp_p")")" = primary ]; then
            _gwp_port="$_gwp_p"
            break
        fi
    done
    [ -n "$_gwp_port" ] || return 0
    _gws_is_ifname "$_gwp_port" || { echo "PPPoE peers: refused port name '$_gwp_port'"; return 1; }
    _gwp_dev="$_gwp_port"
    [ -n "$_gwp_vid" ] && _gwp_dev="wanv$_gwp_vid"
    mkdir -p "$_gwp_dir" || { echo "PPPoE peers: cannot create $_gwp_dir"; return 1; }
    for _gwp_role in active standby; do
        _gwp_peer="$_gwp_dir/gadnet-wan"
        [ "$_gwp_role" = standby ] && _gwp_peer="$_gwp_dir/gadnet-wan-standby"
        if ! (
            umask 077
            WAN_PPPOE_MTU="$_gwp_mtu" gadnet_wan_pppoe_peers "$_gwp_dev" "$_gwp_role" > "$_gwp_peer.new"
        ) || ! chmod 600 "$_gwp_peer.new" || ! mv -f "$_gwp_peer.new" "$_gwp_peer"; then
            rm -f "$_gwp_peer.new"
            echo "PPPoE peers: could not write $_gwp_peer"
            return 1
        fi
    done
    echo "PPPoE peers: nic-$_gwp_dev"
}
