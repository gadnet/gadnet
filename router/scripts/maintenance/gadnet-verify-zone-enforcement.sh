#!/bin/sh

set -u

_fail=0
_checked=0

_err() { printf 'FAIL: %s\n' "$*"; _fail=$((_fail + 1)); }
_ok()  { printf 'ok:   %s\n' "$*"; }

NFT_SKELETON="${NFT_SKELETON:-/opt/gadnet/scripts/deployment/nftables/gadnet.nft}"
_skeleton_dispatch() {
    awk -v ch="$1" '$1 == "add" && $2 == "rule" && $3 == "inet" && $4 == "gadnet" && $5 == ch && $6 == "jump" { printf "%s ", $7 }' \
        "$NFT_SKELETON" 2>/dev/null
}

_conf_value() {
    sed -n "s/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}$1=\"\{0,1\}\([A-Za-z0-9._-]*\)\"\{0,1\}[[:space:]]*\$/\2/p" \
        "${GADNET_SYSTEM_CONF:-/etc/gadnet/system.conf}" 2>/dev/null | tail -n 1
}

_nft_comment_rules() {
    nft list table inet gadnet 2>/dev/null | awk -v re="$1" '
        $1 == "chain" { c = $2; next }
        /comment "/ {
            if (match($0, /comment "[^"]*"/)) {
                cm = substr($0, RSTART + 9, RLENGTH - 10)
                if (cm ~ re) { sub(/^[ \t]+/, ""); print c ": " $0 }
            }
        }'
}

_verify_nft_dispatch() {
    _listing=$(nft list chain inet gadnet "$1" 2>/dev/null) || { _err "base chain inet gadnet $1 missing"; return; }
    _got=$(printf '%s\n' "$_listing" | awk '$1 == "jump" { printf "%s ", $2 }')
    if [ "${_got% }" = "$2" ]; then
        _ok "inet gadnet $1 dispatches every owner chain once, in the skeleton order"
    else
        _err "inet gadnet $1 dispatch differs from the skeleton:"
        printf '        expected: %s\n        actual:   %s\n' "$2" "${_got% }"
        printf '      Reload the skeleton: rc-service iptables-base restart\n'
    fi
    if printf '%s\n' "$_listing" | grep -q 'policy drop;'; then
        _ok "inet gadnet $1 policy is drop"
    else
        _err "inet gadnet $1 policy is not drop - Zero Trust inverted"
    fi
}

_verify_nft() {
    if ! nft list tables >/dev/null 2>&1; then
        printf 'UNDETERMINED: cannot read nftables (run as root)\n'
        exit 2
    fi
    _checked=$((_checked + 1))
    if ! nft list table inet gadnet >/dev/null 2>&1; then
        _err "FIREWALL_BACKEND=nftables but table inet gadnet is not loaded - no firewall"
        printf '\n%s checks run, %s failure(s)\n' "${_checked}" "${_fail}"
        exit 1
    fi
    _checked=$((_checked + 2))
    _exp_fwd=$(_skeleton_dispatch forward)
    _exp_in=$(_skeleton_dispatch input)
    if [ -z "${_exp_fwd}" ] || [ -z "${_exp_in}" ]; then
        printf 'UNDETERMINED: skeleton %s unreadable - cannot judge the dispatch order\n' "$NFT_SKELETON"
        exit 2
    fi
    _verify_nft_dispatch forward "${_exp_fwd% }"
    _verify_nft_dispatch input "${_exp_in% }"

    _checked=$((_checked + 1))
    _legacy=$(nft list tables 2>/dev/null | awk '$1 == "table" && $3 !~ /^gadnet/ { print $2 " " $3 }' \
        | grep -E '^(ip|ip6|bridge|arp) (filter|nat|mangle|raw|security)$' || true)
    if [ -n "${_legacy}" ]; then
        _err "legacy iptables-nft tables are loaded next to inet gadnet:"
        printf '%s\n' "${_legacy}" | sed 's/^/        /'
    else
        _ok "no legacy iptables-nft tables beside the native ones"
    fi

    _checked=$((_checked + 1))
    _bw=$(_nft_comment_rules '^gadnet:post_admin:boot_window_permit$')
    if [ -n "${_bw}" ]; then
        if [ "${_uptime}" -lt "${_BOOT_GRACE_SECONDS}" ]; then
            _ok "boot-window permit still present but uptime ${_uptime}s < ${_BOOT_GRACE_SECONDS}s grace"
        else
            _err "boot-window permit still installed after ${_uptime}s uptime:"
            printf '%s\n' "${_bw}" | sed 's/^/        /'
            printf '      Find its handle with: nft -a list table inet gadnet | grep boot_window_permit\n'
        fi
    else
        _ok "no boot-window permit"
    fi

    _checked=$((_checked + 1))
    if [ -f /etc/gadnet/.setup-complete ]; then
        _pa=$(_nft_comment_rules '^gadnet:(first_boot|setup_mode|setup_ap):lan_permissive$|^gadnet:iptables_zones:(deferred_permissive|base_absent_failsafe)$')
        if [ -n "${_pa}" ]; then
            _err "pre-admin / failsafe permit(s) still installed with an admin configured:"
            printf '%s\n' "${_pa}" | sed 's/^/        /'
        else
            _ok "no pre-admin permit survives the admin flag"
        fi
    else
        _ok "pre-admin stage (no /etc/gadnet/.setup-complete) — LAN permits are expected here"
    fi

    if [ -f /etc/gadnet/.setup-complete ] && [ "$(_conf_value ARP_PINNING_ENABLED)" != "false" ]; then
        _checked=$((_checked + 1))
        if nft list chain bridge gadnet_br br_forward 2>/dev/null | awk '$1 == "jump" { print $2; exit }' | grep -qx GADNET_ARP_PIN; then
            _ok "GADNET_ARP_PIN dispatched first from bridge gadnet_br br_forward"
        else
            _err "GADNET_ARP_PIN is not the first dispatch of bridge gadnet_br br_forward"
        fi
    fi

    printf '\n%s checks run, %s failure(s)\n' "${_checked}" "${_fail}"
    [ "${_fail}" -eq 0 ] || exit 1
    exit 0
}

if ! command -v nft >/dev/null 2>&1; then
    printf 'UNDETERMINED: nft not found\n'
    exit 2
fi
_BOOT_GRACE_SECONDS="${BOOT_GRACE_SECONDS:-300}"
_uptime=$(awk '{printf "%d", $1}' /proc/uptime 2>/dev/null || echo 0)
_verify_nft
