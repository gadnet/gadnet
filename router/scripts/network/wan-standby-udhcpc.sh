#!/bin/sh

# shellcheck disable=SC2154
STATE_DIR="/run/gadnet-fw"
GW_FILE="$STATE_DIR/wan-standby.gw"
_re_ip4='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'

case "$interface" in ""|*[!A-Za-z0-9._-]*) exit 0 ;; esac

case "$1" in
    deconfig)
        ip addr flush dev "$interface" 2>/dev/null
        ip link set "$interface" up 2>/dev/null
        rm -f "$GW_FILE"
        ;;
    bound|renew)
        printf '%s\n' "$ip" | grep -Eq "$_re_ip4" || exit 0
        _mask="${subnet:-255.255.255.0}"
        printf '%s\n' "$_mask" | grep -Eq "$_re_ip4" || _mask="255.255.255.0"
        ip addr flush dev "$interface" 2>/dev/null
        ip addr add "$ip/$_mask" dev "$interface" 2>/dev/null
        mkdir -p "$STATE_DIR" 2>/dev/null
        chmod 700 "$STATE_DIR" 2>/dev/null
        # shellcheck disable=SC2086
        set -- $router
        _gw="${1:-}"
        if printf '%s\n' "$_gw" | grep -Eq "$_re_ip4"; then
            printf '%s\n' "$_gw" > "$GW_FILE.tmp" && mv -f "$GW_FILE.tmp" "$GW_FILE"
        else
            rm -f "$GW_FILE"
        fi
        ;;
    leasefail|nak)
        rm -f "$GW_FILE"
        ;;
esac
exit 0
