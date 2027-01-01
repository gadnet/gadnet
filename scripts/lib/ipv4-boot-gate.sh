#!/bin/sh

arm_ipv4_boot_gate() {
    [ -f /etc/gadnet/.setup-complete ] || return 0
    [ ! -e /run/openrc/started/gadnet ] || return 0
    [ -f /opt/gadnet/api/network/routing/ipv4_boot_gate.py ] || return 0
    grep -Eq '^[[:space:]]+await _release_startup_ipv4_gate\(\)[[:space:]]*$' \
        /opt/gadnet/api/startup/lifespan.py 2>/dev/null || return 0

    local marker=/run/gadnet-ipv4-boot-gate
    local rules
    if [ -f "$marker" ]; then
        return 0
    fi

    rules=$(ip -N -4 rule show pref 0) || return 1
    [ "$(printf '%s\n' "$rules" | awk '{$1=$1;print}')" = "0: from all lookup 255" ] || return 1

    rules=$(ip -N -4 rule show pref 1) || return 1
    if [ -z "$rules" ]; then
        ip -4 rule add pref 1 not iif lo prohibit protocol 242 || return 1
        rules=$(ip -N -4 rule show pref 1) || return 1
    fi
    case "$(printf '%s\n' "$rules" | awk '{$1=$1;print}')" in
        "1: not from all iif lo 8 proto 242"|"1: not from all iif lo prohibit proto 242") ;;
        *) return 1 ;;
    esac
    (umask 022; set -C; printf '1\n' > "$marker")
}
