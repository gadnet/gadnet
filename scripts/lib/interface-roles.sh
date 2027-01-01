#!/bin/sh

GADNET_SYSFS_ROOT="${GADNET_SYSFS_ROOT:-/sys}"

GADNET_IFACE_CONF="${GADNET_IFACE_CONF:-/etc/gadnet/network-interfaces.conf}"

GADNET_IFACE_SCHEMA=2

_ir_log() {
    if command -v log_info >/dev/null 2>&1; then
        log_info "$*"
    else
        echo "[interface-roles] $*" >&2
    fi
}

_ir_warn() {
    if command -v log_warn >/dev/null 2>&1; then
        log_warn "$*"
    else
        echo "[interface-roles] WARN: $*" >&2
    fi
}

_ir_net_dir() {
    echo "${GADNET_SYSFS_ROOT}/class/net"
}

_ir_read_attr() {
    _ira_path="$1"
    _ira_val=""
    [ -r "$_ira_path" ] || return 1
    IFS= read -r _ira_val < "$_ira_path" 2>/dev/null
    printf '%s' "$_ira_val"
}

_ir_name_is_virtual() {
    case "$1" in
        lo|br-*|bridge*|veth*|docker*|tun*|tap*|dummy*|bond*|sit*|ip6tnl*|gre*|ppp*|wanv[0-9]*|ifb*)
            return 0
            ;;
        *.[0-9]|*.[0-9][0-9]|*.[0-9][0-9][0-9]|*.[0-9][0-9][0-9][0-9])
            return 0
            ;;
    esac
    return 1
}

gadnet_iface_is_wireless() {
    _iriw_dir="$(_ir_net_dir)/$1"
    [ -d "$_iriw_dir/wireless" ] && return 0
    [ -e "$_iriw_dir/phy80211" ] && return 0
    return 1
}

gadnet_iface_is_wired() {
    _iriwd_name="$1"
    _ir_name_is_virtual "$_iriwd_name" && return 1
    gadnet_iface_is_wireless "$_iriwd_name" && return 1
    [ -d "$(_ir_net_dir)/$_iriwd_name" ] || return 1
    [ "$(_ir_read_attr "$(_ir_net_dir)/$_iriwd_name/type")" = "1" ] || return 1
    return 0
}

gadnet_iface_bus_class() {
    _irbc_link="$(_ir_net_dir)/$1/device"
    [ -e "$_irbc_link" ] || { echo "unknown"; return 0; }
    _irbc_path=$(readlink -f "$_irbc_link" 2>/dev/null) || _irbc_path=""
    [ -n "$_irbc_path" ] || { echo "unknown"; return 0; }
    case "$_irbc_path" in
        *usb*) echo "usb" ;;
        *pci*) echo "pci" ;;
        *)     echo "builtin" ;;
    esac
}

_ir_bus_rank() {
    case "$1" in
        builtin) echo 0 ;;
        pci)     echo 1 ;;
        usb)     echo 2 ;;
        *)       echo 3 ;;
    esac
}

_ir_pad16() {
    _irp_v="$1"
    while [ ${#_irp_v} -lt 16 ]; do
        _irp_v="0$_irp_v"
    done
    printf '%s' "$_irp_v"
}

_ir_sort_key() {
    _irsk_name="$1"
    _irsk_rank=$(_ir_bus_rank "$(gadnet_iface_bus_class "$_irsk_name")")
    _irsk_num="${_irsk_name##*[!0-9]}"
    _irsk_base="${_irsk_name%"$_irsk_num"}"
    printf '%s %s %s %s\n' "$_irsk_rank" "$_irsk_base" "$(_ir_pad16 "${_irsk_num:-0}")" "$_irsk_name"
}

gadnet_iface_enumerate_wired() {
    _ire_netdir="$(_ir_net_dir)"
    [ -d "$_ire_netdir" ] || return 0
    _ire_keys=""
    for _ire_path in "$_ire_netdir"/*; do
        [ -e "$_ire_path" ] || continue
        _ire_name="${_ire_path##*/}"
        _ir_valid_ifname "$_ire_name" || continue
        gadnet_iface_is_wired "$_ire_name" || continue
        _ire_keys="${_ire_keys}$(_ir_sort_key "$_ire_name")
"
    done
    [ -n "$_ire_keys" ] || return 0
    printf '%s' "$_ire_keys" | sort | while read -r _ _ _ _ire_out; do
        [ -n "$_ire_out" ] && printf '%s\n' "$_ire_out"
    done
}

gadnet_iface_enumerate_wireless() {
    _irew_netdir="$(_ir_net_dir)"
    [ -d "$_irew_netdir" ] || return 0
    for _irew_path in "$_irew_netdir"/*; do
        [ -e "$_irew_path" ] || continue
        _irew_name="${_irew_path##*/}"
        _ir_valid_ifname "$_irew_name" || continue
        _ir_name_is_virtual "$_irew_name" && continue
        gadnet_iface_is_wireless "$_irew_name" || continue
        printf '%s\n' "$_irew_name"
    done | sort
}

_ir_wan_candidates() {
    _irwc_wired="$1"
    _irwc_out=""
    for _irwc_pref in ${WAN_PROBE_PREFERRED:-end0 eth0}; do
        for _irwc_w in $_irwc_wired; do
            [ "$_irwc_w" = "$_irwc_pref" ] || continue
            _ir_word_in_list "$_irwc_pref" "${WAN_PROBE_EXCLUDE:-}" && continue
            _ir_word_in_list "$_irwc_pref" "$_irwc_out" || \
                _irwc_out="${_irwc_out:+$_irwc_out }$_irwc_pref"
        done
    done
    for _irwc_w in $_irwc_wired; do
        _ir_word_in_list "$_irwc_w" "${WAN_PROBE_EXCLUDE:-}" && continue
        _ir_word_in_list "$_irwc_w" "$_irwc_out" || \
            _irwc_out="${_irwc_out:+$_irwc_out }$_irwc_w"
    done
    printf '%s' "$_irwc_out"
}

_ir_word_in_list() {
    _irwil_needle="$1"
    [ -n "$_irwil_needle" ] || return 1
    for _irwil_w in $2; do
        [ "$_irwil_w" = "$_irwil_needle" ] && return 0
    done
    return 1
}

_ir_has_carrier() {
    [ "$(_ir_read_attr "$(_ir_net_dir)/$1/carrier")" = "1" ]
}

_ir_raise_for_carrier() {
    command -v ip >/dev/null 2>&1 || return 0
    _irrc_raised=""
    for _irrc_if in $1; do
        [ -n "$(_ir_read_attr "$(_ir_net_dir)/$_irrc_if/carrier")" ] && continue
        ip link set dev "$_irrc_if" addrgenmode none 2>/dev/null || true
        ip link set dev "$_irrc_if" up 2>/dev/null || continue
        _irrc_raised="${_irrc_raised:+$_irrc_raised }$_irrc_if"
    done
    [ -n "$_irrc_raised" ] || return 0
    _irrc_max="${WAN_CARRIER_WAIT_SECONDS:-3}"
    case "$_irrc_max" in ""|*[!0-9]*) _irrc_max=3 ;; esac
    [ "$_irrc_max" -le 10 ] || _irrc_max=10
    _irrc_waited=0
    while :; do
        _irrc_all=true
        for _irrc_if in $_irrc_raised; do
            _ir_has_carrier "$_irrc_if" || { _irrc_all=false; break; }
        done
        [ "$_irrc_all" = "true" ] && break
        [ "$_irrc_waited" -lt "$_irrc_max" ] || break
        sleep 1
        _irrc_waited=$((_irrc_waited + 1))
    done
    _ir_log "Raised $_irrc_raised to read carrier (${_irrc_waited}s)"
    return 0
}

_ir_recorded_wan_mac() {
    for _irrw_tok in ${PORT_ROLE_PINS:-}; do
        [ "${_irrw_tok#*=}" = "wan" ] || continue
        printf '%s' "${_irrw_tok%%=*}" | tr 'ABCDEF' 'abcdef'
        return 0
    done
    printf '%s' "${IFACE_SAVED_WAN_MAC:-}" | tr 'ABCDEF' 'abcdef'
}

_ir_port_with_mac() {
    [ -n "$1" ] || return 0
    for _irpm_w in $(gadnet_iface_enumerate_wired); do
        if [ "$(gadnet_iface_mac "$_irpm_w")" = "$1" ]; then
            printf '%s' "$_irpm_w"
            return 0
        fi
    done
    return 0
}

_ir_wait_for_recorded_wan() {
    [ "${IFACE_BOOT_RESOLVE:-0}" = "1" ] || return 0
    _irww_mac=$(_ir_recorded_wan_mac)
    [ -n "$_irww_mac" ] || return 0
    [ -z "$(_ir_port_with_mac "$_irww_mac")" ] || return 0
    _irww_max="${WAN_LATE_ADAPTER_WAIT_SECONDS:-15}"
    case "$_irww_max" in ""|*[!0-9]*) _irww_max=15 ;; esac
    [ "$_irww_max" -le 60 ] || _irww_max=60
    _ir_log "Recorded WAN $_irww_mac not present yet - waiting up to ${_irww_max}s"
    _irww_waited=0
    while [ "$_irww_waited" -lt "$_irww_max" ]; do
        sleep 1
        _irww_waited=$((_irww_waited + 1))
        if [ -n "$(_ir_port_with_mac "$_irww_mac")" ]; then
            _ir_log "Recorded WAN $_irww_mac appeared after ${_irww_waited}s"
            return 0
        fi
    done
    _ir_warn "Recorded WAN $_irww_mac did not appear within ${_irww_max}s"
    return 0
}

_ir_valid_ifname() {
    case "$1" in
        ""|.|..|*/*|*..*|*[!A-Za-z0-9_.@-]*) return 1 ;;
    esac
    [ ${#1} -le 15 ]
}

_ir_q() {
    case "$1" in
        *\'*)
            _irq_rest="$1"
            _irq_out=""
            while :; do
                case "$_irq_rest" in
                    *\'*)
                        _irq_out="${_irq_out}${_irq_rest%%\'*}'\\''"
                        _irq_rest="${_irq_rest#*\'}"
                        ;;
                    *)
                        _irq_out="${_irq_out}${_irq_rest}"
                        break
                        ;;
                esac
            done
            printf "'%s'" "$_irq_out"
            ;;
        *) printf "'%s'" "$1" ;;
    esac
}

# ---------------------------------------------------------------------------
# Port role pins (admin.gadnet Ports page)
# ---------------------------------------------------------------------------
#
# PORT_ROLE_PINS="<mac>=<role> ..." with role wan | wan2 | lan | trunk | off |
# zone:<id>. Keyed by MAC because a USB adapter is eth1 on one boot and
# enx<mac> on the next. The web process writes it (api/network/ports/); this
# resolver honours it at boot.

gadnet_iface_mac() {
    _irm_mac=$(_ir_read_attr "$(_ir_net_dir)/$1/address") || _irm_mac=""
    _irm_mac=$(printf '%s' "$_irm_mac" | tr 'ABCDEF' 'abcdef')
    # A cloned WAN MAC (WAN_MAC_CLONE) replaces the address the port is known
    # by; WAN_PORT_MAC remembers the real one so its pins still match.
    if [ -n "${WAN_MAC_CLONE:-}" ] && [ -n "${WAN_PORT_MAC:-}" ] &&
       [ "$_irm_mac" = "$(printf '%s' "$WAN_MAC_CLONE" | tr 'ABCDEF' 'abcdef')" ]; then
        _irm_mac=$(printf '%s' "$WAN_PORT_MAC" | tr 'ABCDEF' 'abcdef')
    fi
    printf '%s' "$_irm_mac"
}

# The device that carries the address of WAN port $1 in role $2 (active |
# standby): ppp0 / ppp1 for PPPoE, wanv<id> for an operator VLAN, otherwise
# the port. The provider's settings (WAN_MODE, WAN_VLAN_ID) belong to the port
# WAN_PRIMARY_MAC; any other WAN port is the spare link (WAN2_MODE: plain
# DHCP or static). Firewall rules name the active one. Mirrors
# scripts/lib/wan-stanza.sh gadnet_wan_l3_of.
gadnet_iface_wan_l3() {
    [ -n "$1" ] || return 0
    _irwl_pri=$(printf '%s' "${WAN_PRIMARY_MAC:-}" | tr 'ABCDEF' 'abcdef')
    if [ -n "$_irwl_pri" ] && [ "$(gadnet_iface_mac "$1")" != "$_irwl_pri" ]; then
        printf '%s' "$1"
        return 0
    fi
    case "${WAN_MODE:-dhcp}" in
        pppoe)
            [ "${2:-active}" = standby ] && printf 'ppp1' || printf 'ppp0'
            return 0
            ;;
    esac
    case "${WAN_VLAN_ID:-}" in
        ""|*[!0-9]*) printf '%s' "$1" ;;
        *) printf 'wanv%s' "$WAN_VLAN_ID" ;;
    esac
}

# Prints the pinned role of <iface>, or nothing.
gadnet_iface_pinned_role() {
    [ -n "${PORT_ROLE_PINS:-}" ] || return 0
    _irpr_mac=$(gadnet_iface_mac "$1")
    [ -n "$_irpr_mac" ] || return 0
    for _irpr_tok in $PORT_ROLE_PINS; do
        _irpr_k=$(printf '%s' "${_irpr_tok%%=*}" | tr 'ABCDEF' 'abcdef')
        [ "$_irpr_k" = "$_irpr_mac" ] || continue
        case "${_irpr_tok#*=}" in
            wan|wan2|lan|trunk|off) printf '%s' "${_irpr_tok#*=}" ;;
            zone:*) printf 'zone' ;;
        esac
        return 0
    done
    return 0
}

# Native (untagged) side of an extra trunk from PORT_TRUNK_CONFIG
# ("<mac>=native:<lan|none|zone>;tagged:..."), or nothing when the port has no
# entry - then it is the zone manager's VLAN base and serves br-lan.
gadnet_iface_trunk_native() {
    [ -n "${PORT_TRUNK_CONFIG:-}" ] || return 0
    _irtn_mac=$(gadnet_iface_mac "$1")
    [ -n "$_irtn_mac" ] || return 0
    for _irtn_tok in $PORT_TRUNK_CONFIG; do
        _irtn_k=$(printf '%s' "${_irtn_tok%%=*}" | tr 'ABCDEF' 'abcdef')
        [ "$_irtn_k" = "$_irtn_mac" ] || continue
        _irtn_v="${_irtn_tok#*=}"
        _irtn_v="${_irtn_v#native:}"
        printf '%s' "${_irtn_v%%;*}"
        return 0
    done
    return 0
}

# After setup, a port nobody has approved stays out of every role: a port
# that joined br-lan by itself would be a new way into the LAN that the admin
# never saw. Only active once the pins have been seeded (the first Stage 2
# start records the ports that already exist), so an update never strands a
# port that was serving clients before this feature existed. PORT_PINS_SEEDED
# marks a seeding that found nothing to pin - a router set up over Wi-Fi with
# a dark or no wired port - which used to leave the gate off for good, so the
# first switch plugged in later became the WAN or joined br-lan at the next
# boot with no approval.
_ir_approval_gate_active() {
    [ -n "${PORT_ROLE_PINS:-}" ] || [ "${PORT_PINS_SEEDED:-false}" = "true" ] ||
        return 1
    [ "${PORT_NEW_REQUIRE_APPROVAL:-true}" = "true" ] || return 1
    [ -e "${SETUP_COMPLETE_MARKER:-/etc/gadnet/.setup-complete}" ] || return 1
    return 0
}

# 0 when PORT_ROLE_PINS names an uplink (`wan` or `wan2`), present or not.
# An absent pinned adapter is a router whose WAN is unplugged, not a router
# without one (NP-40).
_ir_has_uplink_pin() {
    for _irhu_tok in ${PORT_ROLE_PINS:-}; do
        case "${_irhu_tok#*=}" in wan|wan2) return 0 ;; esac
    done
    return 1
}

# 0 when the legacy name pin WAN_INTERFACE may still choose the WAN: no `wan`
# pin exists and the named port has no pin of its own and is not waiting for
# approval (NP-27). Ports are pinned by MAC; a USB name swap must never make
# a LAN adapter the uplink because system.conf still names it.
_ir_wan_name_pin_usable() {
    for _irwn_tok in ${PORT_ROLE_PINS:-}; do
        [ "${_irwn_tok#*=}" = "wan" ] && return 1
    done
    [ -z "$(gadnet_iface_pinned_role "$1")" ] || return 1
    ! _ir_word_in_list "$1" "$PENDING_INTERFACES"
}

# Boot only (NP-40): the previous boot's stanza may have put the cloned WAN MAC
# on whatever adapter now carries the old port name. A port that carries the
# clone while its permanent address is not WAN_PORT_MAC gets that address
# back, before any MAC is read - gadnet_iface_mac would otherwise take it for
# the WAN port. Mirrors _restore_macs in gadnet-wan-switch.sh.
_ir_restore_stray_clone() {
    [ "${IFACE_BOOT_RESOLVE:-0}" = "1" ] || return 0
    _irsc_clone=$(printf '%s' "${WAN_MAC_CLONE:-}" | tr 'ABCDEF' 'abcdef')
    _irsc_port=$(printf '%s' "${WAN_PORT_MAC:-}" | tr 'ABCDEF' 'abcdef')
    [ -n "$_irsc_clone" ] || return 0
    command -v ethtool >/dev/null 2>&1 || return 0
    for _irsc_path in "$(_ir_net_dir)"/*; do
        _irsc_n="${_irsc_path##*/}"
        _ir_valid_ifname "$_irsc_n" || continue
        _ir_name_is_virtual "$_irsc_n" && continue
        _irsc_a=$(_ir_read_attr "$_irsc_path/address" | tr 'ABCDEF' 'abcdef')
        [ "$_irsc_a" = "$_irsc_clone" ] || continue
        _irsc_perm=$(ethtool -P "$_irsc_n" 2>/dev/null |
            sed -n 's/^Permanent address:[[:space:]]*//p' | tr 'ABCDEF' 'abcdef')
        case "$_irsc_perm" in
            [0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]) ;;
            *) _ir_warn "$_irsc_n carries the WAN clone and has no readable permanent address"; continue ;;
        esac
        [ "$_irsc_perm" != "00:00:00:00:00:00" ] || continue
        [ "$_irsc_perm" != "$_irsc_port" ] || continue
        [ "$_irsc_perm" != "$_irsc_a" ] || continue
        ip link set dev "$_irsc_n" down 2>/dev/null || true
        if ip link set dev "$_irsc_n" address "$_irsc_perm" 2>/dev/null; then
            _ir_warn "$_irsc_n carried the WAN clone $_irsc_clone - permanent $_irsc_perm restored"
        else
            _ir_warn "$_irsc_n carries the WAN clone $_irsc_clone - could not restore $_irsc_perm"
        fi
    done
    return 0
}

# ---------------------------------------------------------------------------
# WAN probing
# ---------------------------------------------------------------------------

# Prints "<iface> <state>" for the winning candidate, or "" when none has a
# carrier. States: carrier+dhcp+inet | carrier+dhcp | carrier-nodhcp | none
#
# A failed egress check does NOT reject a candidate. An uplink behind double
# NAT, or one that is up but temporarily offline, is still the right WAN;
# rejecting it hides the only uplink the router has.
gadnet_iface_probe_wan() {
    _irpw_candidates="${1:-}"
    _irpw_carrier_to="${WAN_PROBE_CARRIER_TIMEOUT_SEC:-8}"
    _irpw_dhcp_to="${WAN_PROBE_DHCP_TIMEOUT_SEC:-12}"
    _irpw_budget="${WAN_PROBE_TOTAL_BUDGET_SEC:-45}"
    _irpw_spent=0
    _irpw_fallback=""

    for _irpw_if in $_irpw_candidates; do
        [ "$_irpw_spent" -lt "$_irpw_budget" ] || {
            _ir_warn "WAN probe budget (${_irpw_budget}s) exhausted before $_irpw_if"
            break
        }

        ip link set "$_irpw_if" up 2>/dev/null || continue

        _irpw_waited=0
        while [ "$_irpw_waited" -lt "$_irpw_carrier_to" ]; do
            _ir_has_carrier "$_irpw_if" && break
            sleep 1
            _irpw_waited=$((_irpw_waited + 1))
        done
        _irpw_spent=$((_irpw_spent + _irpw_waited))

        if ! _ir_has_carrier "$_irpw_if"; then
            _ir_log "  $_irpw_if: no carrier"
            continue
        fi

        # Carrier is enough to make this a usable WAN even if DHCP fails.
        [ -n "$_irpw_fallback" ] || _irpw_fallback="$_irpw_if"

        if command -v udhcpc >/dev/null 2>&1 &&
           udhcpc -i "$_irpw_if" -n -q -t "$_irpw_dhcp_to" >/dev/null 2>&1; then
            _irpw_spent=$((_irpw_spent + _irpw_dhcp_to))
            if _ir_probe_egress; then
                printf '%s carrier+dhcp+inet' "$_irpw_if"
                return 0
            fi
            if [ "${WAN_PROBE_REQUIRE_INTERNET:-false}" = "true" ]; then
                _ir_warn "  $_irpw_if: lease but no egress, and WAN_PROBE_REQUIRE_INTERNET=true"
                continue
            fi
            printf '%s carrier+dhcp' "$_irpw_if"
            return 0
        fi
        _irpw_spent=$((_irpw_spent + _irpw_dhcp_to))
        _ir_log "  $_irpw_if: carrier but no DHCP lease"
    done

    if [ -n "$_irpw_fallback" ]; then
        printf '%s carrier-nodhcp' "$_irpw_fallback"
        return 0
    fi
    return 1
}

_ir_probe_egress() {
    for _irpe_ip in ${CONNECTIVITY_CHECK_IPS:-1.1.1.1 8.8.8.8}; do
        ping -c 1 -W 3 "$_irpe_ip" >/dev/null 2>&1 && return 0
    done
    return 1
}

# ---------------------------------------------------------------------------
# Detection confidence
# ---------------------------------------------------------------------------

_ir_uptime_seconds() {
    _iru_up=""
    if [ -r /proc/uptime ]; then
        read -r _iru_up _ < /proc/uptime 2>/dev/null || _iru_up=""
    fi
    # Integer part only; POSIX sh has no float arithmetic.
    printf '%s' "${_iru_up%%.*}"
}

# A wired set that is empty EARLY in the boot may simply be a USB adapter that
# has not finished enumerating on the RP1 controller. That - and only that -
# is when a caller may fall back to a previously saved value.
_ir_detect_status() {
    _irds_wired="$1"
    _irds_wireless="$2"

    if [ -z "$_irds_wired" ] && [ -z "$_irds_wireless" ]; then
        echo "failed"
        return 0
    fi
    if [ -n "$_irds_wired" ]; then
        echo "ok"
        return 0
    fi

    _irds_grace="${IFACE_USB_SETTLE_GRACE_SEC:-20}"
    _irds_up=$(_ir_uptime_seconds)
    if [ -n "$_irds_up" ] && [ "$_irds_up" -lt "$_irds_grace" ] 2>/dev/null; then
        echo "partial"
        return 0
    fi
    if [ -d "${GADNET_SYSFS_ROOT}/bus/usb/drivers_probe" ]; then
        echo "partial"
        return 0
    fi
    echo "ok"
}

# ---------------------------------------------------------------------------
# Role resolution
# ---------------------------------------------------------------------------

# Sets and exports:
#   WAN_IFACE LAN_INTERFACES ALL_INTERFACES WIRED_INTERFACES
#   WIRELESS_INTERFACES SETUP_AP_INTERFACE
#   IFACE_DETECT_STATUS IFACE_TOPOLOGY WAN_STATE LAN_COUNT
#
# Always returns 0. There is no hardware configuration this router refuses to
# boot on; a topology it cannot use is reported, not fatal.
gadnet_iface_resolve_roles() {
    _irrr_mode="${1:---no-probe}"

    _ir_restore_stray_clone
    _ir_wait_for_recorded_wan

    WIRED_INTERFACES=$(gadnet_iface_enumerate_wired | tr '\n' ' ')
    WIRED_INTERFACES="${WIRED_INTERFACES% }"
    WIRELESS_INTERFACES=$(gadnet_iface_enumerate_wireless | tr '\n' ' ')
    WIRELESS_INTERFACES="${WIRELESS_INTERFACES% }"

    IFACE_DETECT_STATUS=$(_ir_detect_status "$WIRED_INTERFACES" "$WIRELESS_INTERFACES")

    # The Setup AP radio is reserved for hostapd and is never a LAN member -
    # hostapd attaches it to br-lan itself via `bridge=br-lan`.
    if [ -z "${SETUP_AP_INTERFACE:-}" ]; then
        for _irrr_w in $WIRELESS_INTERFACES; do
            SETUP_AP_INTERFACE="$_irrr_w"
            break
        done
    fi

    WAN_IFACE=""
    WAN_STATE="none"
    _irrr_reserved=""

    # Split the wired ports by pin. ELIGIBLE = may carry a role; UNPINNED =
    # eligible and still decided automatically (the only WAN candidates).
    PENDING_INTERFACES=""
    DISABLED_INTERFACES=""
    ZONE_INTERFACES=""
    STANDBY_WAN_IFACE=""
    TRUNK_INTERFACE=""
    _irrr_eligible=""
    _irrr_unpinned=""
    _irrr_pinned_wan=""
    _irrr_pinned_lan=""
    _irrr_gate=false
    _ir_approval_gate_active && _irrr_gate=true
    for _irrr_w in $WIRED_INTERFACES; do
        _irrr_role=$(gadnet_iface_pinned_role "$_irrr_w")
        case "$_irrr_role" in
            off)
                DISABLED_INTERFACES="${DISABLED_INTERFACES:+$DISABLED_INTERFACES }$_irrr_w"
                continue
                ;;
            wan)
                if [ -n "$_irrr_pinned_wan" ]; then
                    # A second port matching a wan pin (cheap adapters that
                    # share a MAC, or a hand-edited pin list): it used to stay
                    # eligible and was bridged into br-lan, since only the
                    # first one is kept out of the LAN. Hold it back instead.
                    _ir_warn "Port $_irrr_w also matches a WAN pin - left unused"
                    DISABLED_INTERFACES="${DISABLED_INTERFACES:+$DISABLED_INTERFACES }$_irrr_w"
                    continue
                fi
                _irrr_pinned_wan="$_irrr_w"
                ;;
            wan2)
                # Spare uplink (failover): up, never bridged, never the WAN
                # unless the monitor swaps the pins.
                [ -n "$STANDBY_WAN_IFACE" ] || STANDBY_WAN_IFACE="$_irrr_w"
                continue
                ;;
            zone)
                # Access port of a zone: the API attaches it to that zone's
                # bridge once the zones exist. Never br-lan, not even at boot.
                ZONE_INTERFACES="${ZONE_INTERFACES:+$ZONE_INTERFACES }$_irrr_w"
                continue
                ;;
            lan|trunk)
                if [ "$_irrr_role" = "trunk" ]; then
                    _irrr_native=$(gadnet_iface_trunk_native "$_irrr_w")
                    case "$_irrr_native" in
                        "")
                            [ -z "$TRUNK_INTERFACE" ] && TRUNK_INTERFACE="$_irrr_w"
                            ;;
                        lan) ;;
                        *)
                            # Extra trunk whose untagged side is a zone or
                            # nothing: the API owns it, br-lan must not.
                            ZONE_INTERFACES="${ZONE_INTERFACES:+$ZONE_INTERFACES }$_irrr_w"
                            continue
                            ;;
                    esac
                fi
                _irrr_pinned_lan="${_irrr_pinned_lan:+$_irrr_pinned_lan }$_irrr_w"
                ;;
            *)
                if [ "$_irrr_gate" = "true" ]; then
                    PENDING_INTERFACES="${PENDING_INTERFACES:+$PENDING_INTERFACES }$_irrr_w"
                    continue
                fi
                _irrr_unpinned="${_irrr_unpinned:+$_irrr_unpinned }$_irrr_w"
                ;;
        esac
        _irrr_eligible="${_irrr_eligible:+$_irrr_eligible }$_irrr_w"
    done

    _irrr_candidates=$(_ir_wan_candidates "$_irrr_unpinned")
    # The port the previous boot used as WAN (by MAC) goes first, so a modem
    # on a USB adapter keeps the uplink instead of being bridged into br-lan
    # because WAN_PROBE_PREFERRED names the built-in port (NP-17).
    _irrr_recorded=$(_ir_port_with_mac "$(_ir_recorded_wan_mac)")
    if [ -n "$_irrr_recorded" ] && _ir_word_in_list "$_irrr_recorded" "$_irrr_candidates"; then
        _irrr_reordered="$_irrr_recorded"
        for _irrr_c in $_irrr_candidates; do
            [ "$_irrr_c" = "$_irrr_recorded" ] && continue
            _irrr_reordered="$_irrr_reordered $_irrr_c"
        done
        _irrr_candidates="$_irrr_reordered"
    else
        _irrr_recorded=""
    fi
    _irrr_wired_count=0
    for _irrr_w in $_irrr_eligible; do
        _irrr_wired_count=$((_irrr_wired_count + 1))
    done
    # One port and no radio: that port is the only way to the admin UI and
    # stays a LAN port whatever it was before (see the single-port branch).
    if [ "$_irrr_wired_count" -lt 2 ] && [ -z "$WIRELESS_INTERFACES" ]; then
        _irrr_recorded=""
    fi

    if [ -n "${WAN_INTERFACE:-}" ] && ! _ir_valid_ifname "$WAN_INTERFACE"; then
        _ir_warn "Ignoring WAN_INTERFACE: not a valid interface name"
    fi
    if [ -n "${WAN_INTERFACE:-}" ] && _ir_valid_ifname "$WAN_INTERFACE" &&
       [ -d "$(_ir_net_dir)/${WAN_INTERFACE}" ] &&
       ! gadnet_iface_is_wired "$WAN_INTERFACE"; then
        # A radio (it would turn the Setup AP into the uplink) or anything
        # else that is not a wired port.
        _ir_warn "Ignoring WAN_INTERFACE=$WAN_INTERFACE: not a wired port"
    elif [ -n "${WAN_INTERFACE:-}" ] && _ir_valid_ifname "$WAN_INTERFACE" &&
       { _ir_word_in_list "$WAN_INTERFACE" "$DISABLED_INTERFACES" ||
         _ir_word_in_list "$WAN_INTERFACE" "$ZONE_INTERFACES" ||
         _ir_word_in_list "$WAN_INTERFACE" "$STANDBY_WAN_IFACE"; }; then
        # The admin's pin on the Ports page (off, a zone, the spare uplink)
        # outranks a name left in system.conf.
        _ir_warn "Ignoring WAN_INTERFACE=$WAN_INTERFACE: the port has another role"
    elif [ -n "${WAN_INTERFACE:-}" ] && _ir_valid_ifname "$WAN_INTERFACE" &&
       [ -d "$(_ir_net_dir)/${WAN_INTERFACE}" ] &&
       ! _ir_wan_name_pin_usable "$WAN_INTERFACE"; then
        _ir_warn "Ignoring WAN_INTERFACE=$WAN_INTERFACE: ports are pinned by MAC on the Ports page"
    fi
    if [ -n "${WAN_INTERFACE:-}" ] && _ir_valid_ifname "$WAN_INTERFACE" &&
       [ -d "$(_ir_net_dir)/${WAN_INTERFACE}" ] &&
       gadnet_iface_is_wired "$WAN_INTERFACE" &&
       ! _ir_word_in_list "$WAN_INTERFACE" "$DISABLED_INTERFACES $ZONE_INTERFACES $STANDBY_WAN_IFACE" &&
       _ir_wan_name_pin_usable "$WAN_INTERFACE"; then
        # The legacy name pin: Stage 1 and devices without MAC pins only.
        WAN_IFACE="$WAN_INTERFACE"
        WAN_STATE="pinned"
    elif [ -n "$_irrr_pinned_wan" ]; then
        WAN_IFACE="$_irrr_pinned_wan"
        WAN_STATE="pinned"
    elif [ -n "$STANDBY_WAN_IFACE" ]; then
        # The pinned WAN adapter is missing but the spare uplink is here: it
        # carries the traffic for this boot (NP-02). The pins are not
        # rewritten - when the adapter returns, the next boot uses it again.
        _ir_warn "Pinned WAN port absent - spare uplink $STANDBY_WAN_IFACE is the WAN for this boot"
        WAN_IFACE="$STANDBY_WAN_IFACE"
        WAN_STATE="standby-promoted"
        STANDBY_WAN_IFACE=""
    elif [ -z "$_irrr_unpinned" ]; then
        # Every eligible port has an admin-chosen LAN role. A port still waiting
        # for approval may become the uplink, and only when it has a cable: a
        # router without a WAN cannot even tell the admin a port is waiting,
        # and the WAN side is outside every zone, so this opens nothing.
        # Only on a router with no uplink pin at all, and only while role
        # auto-detection is on (NP-40): an absent pinned WAN adapter (a USB
        # modem unplugged over a reboot) must not hand the uplink to whatever
        # unapproved port has a cable.
        if [ -z "$PENDING_INTERFACES" ]; then
            :
        elif _ir_has_uplink_pin; then
            _ir_warn "Pinned WAN port absent - waiting ports stay unapproved: $PENDING_INTERFACES"
        elif [ "${IFACE_ROLE_AUTO_DETECT:-true}" != "true" ]; then
            _ir_warn "Role auto-detection disabled (IFACE_ROLE_AUTO_DETECT=false) - waiting ports stay unapproved"
        else
            _ir_raise_for_carrier "$PENDING_INTERFACES"
            for _irrr_w in $PENDING_INTERFACES; do
                _ir_has_carrier "$_irrr_w" || continue
                WAN_IFACE="$_irrr_w"
                WAN_STATE="carrier-unapproved"
                break
            done
        fi
        if [ -n "$WAN_IFACE" ]; then
            _irrr_left=""
            for _irrr_w in $PENDING_INTERFACES; do
                [ "$_irrr_w" = "$WAN_IFACE" ] && continue
                _irrr_left="${_irrr_left:+$_irrr_left }$_irrr_w"
            done
            PENDING_INTERFACES="$_irrr_left"
        fi
    elif [ "${IFACE_ROLE_AUTO_DETECT:-true}" != "true" ]; then
        _ir_warn "Role auto-detection disabled (IFACE_ROLE_AUTO_DETECT=false) and no WAN_INTERFACE pin"
    elif [ "$_irrr_wired_count" -ge 2 ]; then
        # Two or more ports: one of them is the uplink even with the cable
        # unplugged right now. This keeps the dual-NIC baseboard behaving
        # exactly as it did before role resolution existed.
        if [ "$_irrr_mode" = "--probe" ]; then
            _irrr_probe=$(gadnet_iface_probe_wan "$_irrr_candidates") || _irrr_probe=""
        else
            _irrr_probe=""
        fi
        if [ -n "$_irrr_probe" ]; then
            WAN_IFACE="${_irrr_probe%% *}"
            WAN_STATE="${_irrr_probe#* }"
        else
            _ir_raise_for_carrier "$_irrr_candidates"
            for _irrr_c in $_irrr_candidates; do
                if _ir_has_carrier "$_irrr_c"; then
                    WAN_IFACE="$_irrr_c"
                    WAN_STATE="carrier-nodhcp"
                    break
                fi
            done
            if [ -z "$WAN_IFACE" ]; then
                for _irrr_c in $_irrr_candidates; do
                    WAN_IFACE="$_irrr_c"
                    WAN_STATE="nocarrier"
                    break
                done
            fi
        fi
    elif [ "$_irrr_wired_count" -eq 1 ]; then
        _irrr_only="$_irrr_candidates"
        [ -n "$_irrr_only" ] || _irrr_only="$_irrr_unpinned"
        if [ -n "$WIRELESS_INTERFACES" ]; then
            # The radio can carry the LAN, so the single port is free to be the
            # uplink - but only if something is actually plugged into it.
            if [ "$_irrr_mode" = "--probe" ]; then
                _irrr_probe=$(gadnet_iface_probe_wan "$_irrr_only") || _irrr_probe=""
            elif _ir_raise_for_carrier "$_irrr_only" && _ir_has_carrier "$_irrr_only"; then
                _irrr_probe="$_irrr_only carrier-nodhcp"
            else
                _irrr_probe=""
            fi
            if [ -n "$_irrr_probe" ]; then
                WAN_IFACE="${_irrr_probe%% *}"
                WAN_STATE="${_irrr_probe#* }"
            else
                # Dark port, radio available: hold it back rather than bridging
                # it. The operator plugs the uplink into this port later, and a
                # port already enslaved to br-lan would put the WAN inside the
                # LAN - the DHCP server would answer on the uplink and Zero
                # Trust isolation would have a hole through the bridge.
                _irrr_reserved="$_irrr_only"
            fi
        elif [ "${SINGLE_NIC_NO_WIFI_ROLE:-lan}" = "wan" ]; then
            WAN_IFACE="$_irrr_only"
            WAN_STATE="nocarrier"
            _ir_raise_for_carrier "$_irrr_only"
            _ir_has_carrier "$_irrr_only" && WAN_STATE="carrier-nodhcp"
        fi
        # Otherwise the port stays a LAN port: with no radio and no second
        # port, making it the uplink would leave no way to reach the admin UI.
    fi

    # LAN = every wired port that is not the WAN, plus every radio that is not
    # the Setup AP. Word-wise, so eth1 never eats eth10.
    if [ -n "${LAN_INTERFACES_PIN:-}" ]; then
        # The operator's list replaces the derived set, but never puts an
        # uplink, a spare uplink, an unused, zone or unapproved port into
        # br-lan (NP-21).
        LAN_INTERFACES=""
        for _irrr_w in $LAN_INTERFACES_PIN; do
            [ "$_irrr_w" = "$WAN_IFACE" ] && continue
            [ "$_irrr_w" = "$_irrr_pinned_wan" ] && continue
            [ "$_irrr_w" = "$STANDBY_WAN_IFACE" ] && continue
            [ "$_irrr_w" = "$_irrr_reserved" ] && continue
            [ -n "$_irrr_recorded" ] && [ "$_irrr_w" = "$_irrr_recorded" ] && continue
            _ir_word_in_list "$_irrr_w" "$DISABLED_INTERFACES $ZONE_INTERFACES $PENDING_INTERFACES" && continue
            _ir_word_in_list "$_irrr_w" "$LAN_INTERFACES" && continue
            LAN_INTERFACES="${LAN_INTERFACES:+$LAN_INTERFACES }$_irrr_w"
        done
    else
        LAN_INTERFACES=""
        for _irrr_w in $_irrr_eligible; do
            [ "$_irrr_w" = "$WAN_IFACE" ] && continue
            [ "$_irrr_w" = "$_irrr_reserved" ] && continue
            # A second port pinned as WAN while another one won (WAN_INTERFACE
            # name pin): never bridge an uplink into the LAN.
            [ "$_irrr_w" = "$_irrr_pinned_wan" ] && continue
            # Nor the unpinned port the previous boot used as WAN (NP-17).
            [ -n "$_irrr_recorded" ] && [ "$_irrr_w" = "$_irrr_recorded" ] && continue
            LAN_INTERFACES="${LAN_INTERFACES:+$LAN_INTERFACES }$_irrr_w"
        done
        for _irrr_w in $WIRELESS_INTERFACES; do
            [ "$_irrr_w" = "${SETUP_AP_INTERFACE:-}" ] && continue
            LAN_INTERFACES="${LAN_INTERFACES:+$LAN_INTERFACES }$_irrr_w"
        done
    fi

    LAN_COUNT=0
    for _irrr_w in $LAN_INTERFACES; do
        LAN_COUNT=$((LAN_COUNT + 1))
    done

    ALL_INTERFACES="$WIRED_INTERFACES"
    for _irrr_w in $WIRELESS_INTERFACES; do
        ALL_INTERFACES="${ALL_INTERFACES:+$ALL_INTERFACES }$_irrr_w"
    done

    IFACE_TOPOLOGY=$(_ir_topology "$_irrr_wired_count")
    WAN_L3_IFACE=$(gadnet_iface_wan_l3 "$WAN_IFACE" active)
    STANDBY_WAN_L3_IFACE=$(gadnet_iface_wan_l3 "$STANDBY_WAN_IFACE" standby)

    export WAN_IFACE LAN_INTERFACES ALL_INTERFACES WIRED_INTERFACES
    export WIRELESS_INTERFACES SETUP_AP_INTERFACE
    export IFACE_DETECT_STATUS IFACE_TOPOLOGY WAN_STATE LAN_COUNT
    export PENDING_INTERFACES DISABLED_INTERFACES TRUNK_INTERFACE ZONE_INTERFACES WAN_L3_IFACE
    export STANDBY_WAN_IFACE STANDBY_WAN_L3_IFACE
    return 0
}

_ir_topology() {
    _irt_wired="$1"
    if [ -z "$WIRED_INTERFACES" ] && [ -z "$WIRELESS_INTERFACES" ]; then
        echo "none"
    elif [ -n "$WAN_IFACE" ] && [ "$_irt_wired" -ge 2 ]; then
        echo "wan+lan"
    elif [ -n "$WAN_IFACE" ] && [ -n "$WIRELESS_INTERFACES" ]; then
        echo "wan+wifi"
    elif [ -n "$WAN_IFACE" ]; then
        echo "wan-only"
    elif [ -n "$LAN_INTERFACES" ]; then
        echo "lan-only"
    else
        echo "wifi-only"
    fi
}

# ---------------------------------------------------------------------------
# The conf file
# ---------------------------------------------------------------------------

# KEY='value' with the value quoted for a file root sources (NP-21).
_ir_conf_line() {
    printf '%s=%s
' "$1" "$(_ir_q "$2")"
}

# Atomic: a truncated authoritative file is worse than a stale one, and the
# previous `cat >` implementation left exactly that behind when a boot was
gadnet_iface_write_conf() {
    _iriwc_dir="${GADNET_IFACE_CONF%/*}"
    [ -d "$_iriwc_dir" ] || mkdir -p "$_iriwc_dir" 2>/dev/null || {
        _ir_warn "Cannot create $_iriwc_dir - interface roles not persisted"
        return 1
    }
    _iriwc_tmp="${GADNET_IFACE_CONF}.tmp.$$"
    _iriwc_ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo "unknown")
    _iriwc_wan_mac=""
    [ -n "${WAN_IFACE:-}" ] && _iriwc_wan_mac=$(gadnet_iface_mac "$WAN_IFACE")

    {
        echo "# GADNET interface roles - generated, do not edit by hand."
        echo "# Written by scripts/lib/interface-roles.sh."
        echo "#"
        echo "# An empty LAN_INTERFACES with IFACE_DETECT_STATUS=ok is authoritative:"
        echo "# it means there are no wired LAN ports, not that detection failed."
        echo "# Never substitute a default for it."
        _ir_conf_line IFACE_SCHEMA "${GADNET_IFACE_SCHEMA}"
        _ir_conf_line IFACE_DETECT_STATUS "${IFACE_DETECT_STATUS:-failed}"
        _ir_conf_line IFACE_DETECT_SOURCE "${IFACE_DETECT_SOURCE:-resolver}"
        _ir_conf_line IFACE_DETECT_TS "${_iriwc_ts}"
        _ir_conf_line IFACE_TOPOLOGY "${IFACE_TOPOLOGY:-none}"
        _ir_conf_line WAN_IFACE "${WAN_IFACE:-}"
        _ir_conf_line WAN_MAC "${_iriwc_wan_mac}"
        _ir_conf_line WAN_STATE "${WAN_STATE:-none}"
        _ir_conf_line WAN_L3_IFACE "${WAN_L3_IFACE:-}"
        _ir_conf_line STANDBY_WAN_IFACE "${STANDBY_WAN_IFACE:-}"
        _ir_conf_line STANDBY_WAN_L3_IFACE "${STANDBY_WAN_L3_IFACE:-}"
        _ir_conf_line LAN_INTERFACES "${LAN_INTERFACES:-}"
        _ir_conf_line LAN_COUNT "${LAN_COUNT:-0}"
        _ir_conf_line WIRED_INTERFACES "${WIRED_INTERFACES:-}"
        _ir_conf_line WIRELESS_INTERFACES "${WIRELESS_INTERFACES:-}"
        _ir_conf_line SETUP_AP_INTERFACE "${SETUP_AP_INTERFACE:-}"
        _ir_conf_line ALL_INTERFACES "${ALL_INTERFACES:-}"
        _ir_conf_line PENDING_INTERFACES "${PENDING_INTERFACES:-}"
        _ir_conf_line DISABLED_INTERFACES "${DISABLED_INTERFACES:-}"
        _ir_conf_line TRUNK_INTERFACE "${TRUNK_INTERFACE:-}"
        _ir_conf_line ZONE_INTERFACES "${ZONE_INTERFACES:-}"
    } > "$_iriwc_tmp" 2>/dev/null || {
        rm -f "$_iriwc_tmp" 2>/dev/null || true
        _ir_warn "Failed to stage $GADNET_IFACE_CONF"
        return 1
    }

    chmod 644 "$_iriwc_tmp" 2>/dev/null || true
    if ! mv -f "$_iriwc_tmp" "$GADNET_IFACE_CONF" 2>/dev/null; then
        rm -f "$_iriwc_tmp" 2>/dev/null || true
        _ir_warn "Failed to install $GADNET_IFACE_CONF"
        return 1
    fi
    return 0
}

gadnet_iface_report_topology() {
    _irrt_msg="topology=${IFACE_TOPOLOGY:-unknown} wan=${WAN_IFACE:-none} (${WAN_STATE:-none})"
    _irrt_msg="$_irrt_msg lan=${LAN_INTERFACES:-none} ap=${SETUP_AP_INTERFACE:-none}"
    _irrt_msg="$_irrt_msg status=${IFACE_DETECT_STATUS:-unknown}"
    [ -n "${PENDING_INTERFACES:-}" ] && _irrt_msg="$_irrt_msg pending=${PENDING_INTERFACES}"
    [ -n "${DISABLED_INTERFACES:-}" ] && _irrt_msg="$_irrt_msg off=${DISABLED_INTERFACES}"
    case "${IFACE_TOPOLOGY:-}" in
        none)
            _ir_warn "No usable network interface found - $_irrt_msg"
            ;;
        *)
            _ir_log "$_irrt_msg"
            ;;
    esac
    return 0
}
