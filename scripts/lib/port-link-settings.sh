#!/bin/sh

_pls_log() {
    if command -v log_info >/dev/null 2>&1; then log_info "$*"; else echo "[port-link] $*" >&2; fi
}

_pls_warn() {
    if command -v log_warn >/dev/null 2>&1; then log_warn "$*"; else echo "[port-link] WARN: $*" >&2; fi
}

_pls_parse() {
    _pp_mtu="-"; _pp_link="-"
    _pp_old_ifs="$IFS"; IFS=','
    for _pp_tok in $1; do
        case "$_pp_tok" in
            mtu:[0-9]*)
                _pp_v="${_pp_tok#mtu:}"
                case "$_pp_v" in *[!0-9]*) continue ;; esac
                [ "$_pp_v" -ge 576 ] && [ "$_pp_v" -le 9216 ] && _pp_mtu="$_pp_v"
                ;;
            link:auto|link:10-half|link:10-full|link:100-half|link:100-full|link:1000-full|link:2500-full|link:5000-full|link:10000-full)
                _pp_link="${_pp_tok#link:}"
                ;;
        esac
    done
    IFS="$_pp_old_ifs"
    printf '%s %s' "$_pp_mtu" "$_pp_link"
}

_pls_link_args() {
    case "$1" in
        auto) echo "autoneg on" ;;
        10-half) echo "autoneg off speed 10 duplex half" ;;
        10-full) echo "autoneg off speed 10 duplex full" ;;
        100-half) echo "autoneg off speed 100 duplex half" ;;
        100-full) echo "autoneg off speed 100 duplex full" ;;
        *-full) echo "autoneg on speed ${1%-full} duplex full" ;;
    esac
}

gadnet_port_apply_link_settings() {
    [ -n "${PORT_LINK_SETTINGS:-}" ] || return 0
    _pls_ip="${GADNET_PLS_IP:-ip}"
    _pls_ethtool="${GADNET_PLS_ETHTOOL:-ethtool}"
    for _pls_name in $(gadnet_iface_enumerate_wired); do
        _pls_mac=$(gadnet_iface_mac "$_pls_name")
        [ -n "$_pls_mac" ] || continue
        for _pls_tok in $PORT_LINK_SETTINGS; do
            _pls_k=$(printf '%s' "${_pls_tok%%=*}" | tr 'ABCDEF' 'abcdef')
            [ "$_pls_k" = "$_pls_mac" ] || continue
            # shellcheck disable=SC2046
            set -- $(_pls_parse "${_pls_tok#*=}")
            _pls_mtu="$1"; _pls_link="$2"
            if [ "$_pls_mtu" != "-" ]; then
                if "$_pls_ip" link set "$_pls_name" mtu "$_pls_mtu" 2>/dev/null; then
                    _pls_log "port $_pls_name: MTU $_pls_mtu"
                else
                    _pls_warn "port $_pls_name: MTU $_pls_mtu refused by the driver"
                fi
            fi
            if [ "$_pls_link" != "-" ] && [ "$_pls_link" != "auto" ]; then
                # shellcheck disable=SC2046
                if "$_pls_ethtool" -s "$_pls_name" $(_pls_link_args "$_pls_link") 2>/dev/null; then
                    _pls_log "port $_pls_name: link $_pls_link"
                else
                    _pls_warn "port $_pls_name: link $_pls_link refused by the driver"
                fi
            fi
            break
        done
    done
    return 0
}
