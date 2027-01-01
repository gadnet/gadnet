#!/bin/sh

NFT_SKELETON="${NFT_SKELETON:-/opt/gadnet/scripts/deployment/nftables/gadnet.nft}"
NFT_STATE_DIR="/run/gadnet-fw"
NFT_LAST_GOOD_DIR="/run/gadnet-fw/last-good"

_FB_SYSTEM_CONF="/etc/gadnet/system.conf"
_FB_MARKER_DEFAULT="/run/gadnet-firewall-backend"

_fb_conf_value() {
    sed -n "s/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}$1=[\"']\{0,1\}\([A-Za-z0-9._/-]*\)[\"']\{0,1\}[[:space:]]*$/\2/p" \
        "${2:-$_FB_SYSTEM_CONF}" 2>/dev/null | tail -n 1
}

_fb_normalise_configured() {
    case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in
        iptables) echo "firewall: FIREWALL_BACKEND=iptables is retired; using nftables" >&2 ;;
    esac
    echo nftables
}

firewall_backend_configured_in() {
    _fb_normalise_configured "$(_fb_conf_value FIREWALL_BACKEND "$1")"
}

firewall_backend_configured() {
    if [ -n "${FIREWALL_BACKEND:-}" ]; then
        _fb_normalise_configured "$FIREWALL_BACKEND"
    else
        firewall_backend_configured_in "$_FB_SYSTEM_CONF"
    fi
}

nft_capable() {
    _NFT_CAPABLE_WHY=""
    if [ ! -x /usr/sbin/nft ] && [ ! -x /sbin/nft ] && ! command -v nft >/dev/null 2>&1; then
        _NFT_CAPABLE_WHY="nft is not installed"
        return 1
    fi
}

dnsmasq_has_nftset() {
    _nc_dm=$(command -v dnsmasq 2>/dev/null) || _nc_dm=/usr/sbin/dnsmasq
    case "$("$_nc_dm" --version 2>/dev/null)" in
        *no-nftset*) return 1 ;;
        *" nftset"*) return 0 ;;
    esac
    return 1
}

FIREWALL_DEGRADED_FILE=/run/gadnet-firewall-degraded
firewall_degraded_clear() { rm -f "$FIREWALL_DEGRADED_FILE"; }
firewall_degraded_add() {
    [ ! -L "$FIREWALL_DEGRADED_FILE" ] || rm -f "$FIREWALL_DEGRADED_FILE"
    printf '%s\n' "$1" >> "$FIREWALL_DEGRADED_FILE" && chmod 0644 "$FIREWALL_DEGRADED_FILE"
}

firewall_backend_decide() {
    if ! nft_capable; then
        echo "firewall: nftables unavailable ($_NFT_CAPABLE_WHY)" >&2
        return 1
    fi
    echo nftables
}

firewall_backend_marker_path() {
    _fbm_p="${FIREWALL_BACKEND_MARKER_PATH:-}"
    [ -n "$_fbm_p" ] || _fbm_p=$(_fb_conf_value FIREWALL_BACKEND_MARKER_PATH)
    case "$_fbm_p" in
        */..*|*/./*|*/) _fbm_p="" ;;
        /?*) printf '%s' "$_fbm_p" | grep -Eq '^/[A-Za-z0-9._/-]+$' || _fbm_p="" ;;
        *) _fbm_p="" ;;
    esac
    printf '%s\n' "${_fbm_p:-$_FB_MARKER_DEFAULT}"
}

firewall_backend_record() {
    case "$1" in
        nftables) ;;
        *) echo "firewall: refusing to record engine '$1' (only nftables is supported)" >&2; return 1 ;;
    esac
    if [ "$(id -u 2>/dev/null)" != 0 ]; then
        echo "firewall: only root records the engine" >&2
        return 1
    fi
    _fbw_m=$(firewall_backend_marker_path)
    _fbw_d=$(dirname "$_fbw_m")
    if [ -L "$_fbw_m" ] || [ -d "$_fbw_m" ]; then
        echo "firewall: $_fbw_m is a symlink or a directory - refusing" >&2
        return 1
    fi
    if [ ! -d "$_fbw_d" ] || [ -L "$_fbw_d" ] || [ "$(stat -c %u "$_fbw_d" 2>/dev/null)" != 0 ]; then
        echo "firewall: $_fbw_d is not a root-owned directory - refusing" >&2
        return 1
    fi
    _fbw_t=$(mktemp "$_fbw_d/.gadnet-firewall-backend.XXXXXX") || return 1
    if printf '%s\n' "$1" > "$_fbw_t" && chmod 0644 "$_fbw_t" \
        && mv -f "$_fbw_t" "$_fbw_m"; then
        return 0
    fi
    rm -f "$_fbw_t"
    echo "firewall: could not record the engine in $_fbw_m" >&2
    return 1
}

firewall_backend() {
    echo nftables
}

_nft_root_dir() {
    if [ -L "$1" ]; then
        echo "nft: $1 is a symlink - refusing" >&2
        return 1
    fi
    if [ ! -d "$1" ]; then
        ( umask 077; mkdir "$1" ) 2>/dev/null || [ -d "$1" ] || return 1
        [ ! -L "$1" ] || return 1
    fi
    if [ "$(stat -c %u "$1" 2>/dev/null)" != "0" ]; then
        echo "nft: $1 is not owned by root - refusing" >&2
        return 1
    fi
    chmod 700 "$1" 2>/dev/null || return 1
}

nft_state_init() {
    _nft_root_dir "$NFT_STATE_DIR" && _nft_root_dir "$NFT_LAST_GOOD_DIR"
}

nft_tmpfile() {
    nft_state_init || return 1
    mktemp "$NFT_STATE_DIR/${1}.XXXXXX"
}

nft_apply_with_skeleton() {
    _nas_name="$1"
    _nas_rules="$2"
    _nas_tx=$(nft_tmpfile "${_nas_name}.tx") || {
        echo "nft: no safe staging directory ($NFT_STATE_DIR)" >&2
        return 1
    }
    if [ ! -r "$NFT_SKELETON" ]; then
        rm -f "$_nas_tx"
        echo "nft: skeleton $NFT_SKELETON missing" >&2
        return 1
    fi
    cat "$NFT_SKELETON" "$_nas_rules" > "$_nas_tx" || return 1
    if nft -f "$_nas_tx"; then
        mv -f "$_nas_tx" "$NFT_LAST_GOOD_DIR/${_nas_name}.nft" 2>/dev/null || rm -f "$_nas_tx"
        return 0
    fi
    echo "nft: transaction ${_nas_name} rejected, nothing applied" >&2
    rm -f "$_nas_tx"
    if [ -r "$NFT_LAST_GOOD_DIR/${_nas_name}.nft" ]; then
        nft -f "$NFT_LAST_GOOD_DIR/${_nas_name}.nft" >/dev/null 2>&1 || true
    fi
    return 1
}

nft_drop_iptables_tables() {
    for _ndt in "ip filter" "ip nat" "ip mangle" "ip raw" "ip security" \
                "ip6 filter" "ip6 nat" "ip6 mangle" "ip6 raw" "ip6 security" \
                "bridge filter" "bridge nat" "arp filter"; do
        # shellcheck disable=SC2086
        nft list table $_ndt >/dev/null 2>&1 && nft delete table $_ndt >/dev/null 2>&1
    done
    return 0
}

nft_rate() {
    _nrt_n="${1%%/*}"
    _nrt_u="${1#*/}"
    case "$_nrt_n" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_nrt_n" != "$1" ] || return 1
    case "$_nrt_u" in
        s|sec|second) _nrt_u=second ;;
        m|min|minute) _nrt_u=minute ;;
        h|hour) _nrt_u=hour ;;
        d|day) _nrt_u=day ;;
        *) return 1 ;;
    esac
    printf '%s/%s' "$_nrt_n" "$_nrt_u"
}

nft_uint() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    printf '%s' "$1"
}

nft_portspec() {
    case "$1" in
        ''|*[!0-9:]*|:*|*:|*:*:*) return 1 ;;
    esac
    printf '%s' "$1" | tr ':' '-'
}

nft_portset() {
    _nps_out=""
    _nps_n=0
    for _nps_p in $(printf '%s' "$1" | tr ',' ' '); do
        _nps_p=$(nft_portspec "$_nps_p") || return 1
        case " $_nps_out " in *" $_nps_p "*) continue ;; esac
        _nps_out="${_nps_out:+$_nps_out }$_nps_p"
        _nps_n=$((_nps_n + 1))
    done
    [ "$_nps_n" -gt 0 ] || return 1
    if [ "$_nps_n" -eq 1 ]; then
        printf '%s' "$_nps_out"
    else
        printf '{ %s }' "$(printf '%s' "$_nps_out" | sed 's/ /, /g')"
    fi
}

nft_ifname_ok() {
    printf '%s' "$1" | grep -Eq '^[A-Za-z0-9_.@-]{1,15}$'
}

nft_is_ipv4() {
    printf '%s
' "$1" | awk -F. '
        NF == 4 { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]{1,3}$/ || $i + 0 > 255) exit 1; ok = 1 }
        END { exit !ok }'
}

nft_is_ipv4_cidr() {
    case "$1" in
        */*)
            nft_is_ipv4 "${1%/*}" || return 1
            nft_uint "${1#*/}" >/dev/null || return 1
            [ "${1#*/}" -le 32 ]
            ;;
        *) nft_is_ipv4 "$1" ;;
    esac
}

nft_is_mac() {
    printf '%s' "$1" | grep -Eq '^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$'
}

nft_delete_rules_by_comment() {
    _ndc_n=0
    for _ndc_h in $(nft -a list chain "$1" "$2" "$3" 2>/dev/null | awk -v re="$4" '
        /comment "/ && /# handle [0-9]+$/ {
            c = $0; sub(/^.*comment "/, "", c); sub(/".*$/, "", c)
            if (c ~ re) print $NF
        }'); do
        nft delete rule "$1" "$2" "$3" handle "$_ndc_h" 2>/dev/null && _ndc_n=$((_ndc_n + 1))
    done
    echo "$_ndc_n"
}
