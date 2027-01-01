#!/bin/bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
_network_lib_dir="${SCRIPT_DIR}/../lib"
case "${SCRIPT_DIR}" in
    */router/scripts/network) _network_lib_dir="${SCRIPT_DIR%/router/scripts/network}/scripts/lib" ;;
esac
if [ -f "$_network_lib_dir/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "$_network_lib_dir/load-system-conf.sh"
    load_system_conf 2>/dev/null || true
fi

DNSMASQ_FALLBACK="/run/gadnet-dnsmasq-fallback.servers"
DNSMASQ_CONF="/etc/dnsmasq.conf"
RESOLVER_PORT="${UNBOUND_RESOLVER_PORT:-5354}"
FRONT_PORT="${UNBOUND_FRONT_PORT:-5335}"
FRONT_IP="${ROUTER_IP:-192.168.1.1}"
FRONT_FAILOPEN_MARK="${DNS_FRONT_FAILOPEN_MARKER:-/var/run/gadnet/dns-front-failopen}"
LOG_TAG="gadnet-dns-watchdog"
DNS_WATCHDOG_STATUS="${DNS_WATCHDOG_STATUS:-/run/gadnet-dns-watchdog.status}"
DNS_WATCHDOG_INCIDENT="${DNS_WATCHDOG_INCIDENT:-/run/gadnet-dns-watchdog.incident}"
WD_FRONT_PROBE=not_probed
WD_RESOLVER_PROBE=not_probed
WD_FRONT_ACTION=none

FALLBACK_DNS_PRIMARY="${DNS_FALLBACK_PRIMARY:-8.8.8.8}"
FALLBACK_DNS_SECONDARY="${DNS_FALLBACK_SECONDARY:-1.1.1.1}"
FALLBACK_ENABLED="${DNS_FALLBACK_ENABLED:-true}"

log_message() {
    local level="$1"
    local message="$2"
    logger -t "$LOG_TAG" -p "daemon.${level}" "$message"
}

check_unbound() {
    if ! pgrep -x unbound >/dev/null 2>&1; then
        log_message "warning" "Unbound process not running"
        return 1
    fi

    local answer
    if ! answer=$(dig -r @127.0.0.1 -p "$RESOLVER_PORT" google.com. A +short +time=2 +tries=1 2>/dev/null) ||
        ! grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' <<< "$answer"; then
        log_message "warning" "Unbound resolver did not return an A record on port $RESOLVER_PORT"
        return 1
    fi

    return 0
}

NFT_DNS_CHAIN="GADNET_DNS_DNAT"

front_redirect_active() {
    nft list chain inet gadnet "$NFT_DNS_CHAIN" 2>/dev/null \
        | grep -E 'dns_policy_front|force-router-dns' \
        | grep -F "to ${FRONT_IP}:${FRONT_PORT} " >/dev/null
    return $?
}

nft_retarget_commands() {
    local from="$1" to="$2" ip_re
    ip_re=$(printf '%s' "$FRONT_IP" | sed 's/\./\\./g')
    sed -n -e "/comment \"gadnet:dns_policy_front\"\\|comment \"F16\.C1 force-router-dns\( v6\)\?\"/{
s/\(dnat ip to ${ip_re}\):${from} /\1:${to} /
s/\(dnat ip6 to \[[0-9A-Fa-f:.]*\]\):${from} /\1:${to} /
s/\(redirect to \):${from} /\1:${to} /
t changed
b
:changed
p
}" | awk -v chain="$NFT_DNS_CHAIN" '
    {
        if (!match($0, /[[:blank:]]+# handle [0-9]+[[:blank:]]*$/)) {
            invalid = 1
            next
        }
        body = substr($0, 1, RSTART - 1)
        sub(/^[[:blank:]]+/, "", body)
        handle = substr($0, RSTART)
        sub(/^[[:blank:]]+# handle /, "", handle)
        sub(/[[:blank:]]+$/, "", handle)
        replacements[++count] = "replace rule inet gadnet " chain " handle " handle " " body
        if (body ~ /comment "gadnet:dns_policy_front"/)
            policy_changed = 1
    }
    END {
        if (invalid) exit 1
        if (policy_changed)
            for (i = 1; i <= count; i++) print replacements[i]
    }'
}

nft_retarget_front_rules() {
    local from="$1" to="$2" listing commands
    listing=$(nft -a list chain inet gadnet "$NFT_DNS_CHAIN" 2>/dev/null) || {
        log_message "err" "Could not read ${NFT_DNS_CHAIN} - client DNS rules not retargeted ${from} -> ${to}"
        return 1
    }
    if ! grep -Fq 'comment "gadnet:dns_policy_front"' <<< "$listing"; then
        return 2
    fi
    commands=$(nft_retarget_commands "$from" "$to" <<< "$listing") || {
        log_message "err" "Could not prepare replacements for ${NFT_DNS_CHAIN}"
        return 1
    }
    [ -n "$commands" ] || return 0
    if ! nft -f - <<< "$commands"; then
        log_message "err" "Could not retarget client DNS rules ${from} -> ${to} (nft rejected, chain unchanged)"
        return 1
    fi
}

check_front() {
    local answer attempt
    for attempt in 1 2; do
        if answer=$(dig -r @"$FRONT_IP" -p "$FRONT_PORT" localhost. A +short +time=3 +tries=2 2>/dev/null) &&
            grep -Fxq '127.0.0.1' <<< "$answer"; then
            WD_FRONT_PROBE=responded
            return 0
        fi
        [ "$attempt" -ne 1 ] || sleep 5
    done
    WD_FRONT_PROBE=no_response
    return 1
}

retarget_front_rules() {
    nft_retarget_front_rules "$1" "$2"
}

prepare_watchdog_lock() {
    local directory="${1%/*}"
    [ ! -L "$directory" ] || return 1
    if [ ! -d "$directory" ]; then
        ( umask 077; mkdir -- "$directory" ) 2>/dev/null || [ -d "$directory" ] || return 1
    fi
    [ ! -L "$directory" ] && [ "$(stat -c '%u:%a' "$directory")" = "0:700" ] || return 1
    [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; }
}

publish_front_failopen_marker() {
    local staged
    staged=$(mktemp "${LOCKFILE%/*}/front-failopen.XXXXXX") || return 1
    if date -u '+%Y-%m-%dT%H:%M:%SZ' > "$staged" &&
        chmod 644 "$staged" &&
        mv -fT -- "$staged" "$FRONT_FAILOPEN_MARK"; then
        return 0
    fi
    rm -f -- "$staged"
    return 1
}

watch_front() {
    local status enabled="${DNS_POLICY_FRONT_ENABLED:-true}"
    if [ ! -L "$FRONT_FAILOPEN_MARK" ] && [ -f "$FRONT_FAILOPEN_MARK" ]; then
        case "${enabled,,}" in
            true|yes|on|1) ;;
            *) WD_FRONT_ACTION=withdrawn; rm -f "$FRONT_FAILOPEN_MARK"; return 0 ;;
        esac
        if check_front; then
            if retarget_front_rules 53 "$FRONT_PORT"; then
                WD_FRONT_ACTION=restored
                rm -f "$FRONT_FAILOPEN_MARK"
                log_message "info" "Policy front answers again - client DNS back through DNS rules"
            else
                status=$?
                if [ "$status" -eq 2 ]; then
                    WD_FRONT_ACTION=withdrawn
                    rm -f "$FRONT_FAILOPEN_MARK"
                else
                    WD_FRONT_ACTION=retarget_failed
                fi
            fi
        fi
        return 0
    fi
    front_redirect_active || return 0
    check_front && return 0

    log_message "warning" "Policy front not answering on ${FRONT_IP}:${FRONT_PORT} - restarting unbound"
    rc-service unbound restart >/dev/null 2>&1 || true
    sleep 2
    check_front && return 0

    status=0
    retarget_front_rules "$FRONT_PORT" 53 || status=$?
    case "$status" in
        0) WD_FRONT_ACTION=fell_back ;;
        3) WD_FRONT_ACTION=partial_fail_open ;;
        2) WD_FRONT_ACTION=withdrawn; return 0 ;;
        *) WD_FRONT_ACTION=retarget_failed; return 0 ;;
    esac
    if ! mkdir -p "$(dirname "$FRONT_FAILOPEN_MARK")" ||
        ! publish_front_failopen_marker; then
        log_message "err" "Client DNS fallback applied, but its recovery marker could not be published"
        return 1
    fi
    if [ "$status" -eq 0 ]; then
        log_message "err" "Policy front down - client DNS failed open to dnsmasq: NO DNS block list or policy applies until it recovers"
    else
        log_message "err" "Policy front down - IPv4 client DNS failed open, IPv6 rules could not be switched"
    fi
}

publish_fallback_servers() {
    local desired="$1" staged signalled="${LOCKFILE%/*}/fallback-signalled"
    if [ -z "$desired" ] && [ ! -e "$DNSMASQ_FALLBACK" ] && [ ! -e "$signalled" ]; then
        return 0
    fi
    if ! grep -Fxq "servers-file=$DNSMASQ_FALLBACK" "$DNSMASQ_CONF"; then
        log_message "warning" "Reloadable fallback is missing from dnsmasq configuration"
        return 1
    fi
    [ ! -L "$DNSMASQ_FALLBACK" ] && { [ ! -e "$DNSMASQ_FALLBACK" ] || [ -f "$DNSMASQ_FALLBACK" ]; } || return 1
    staged=$(mktemp "${DNSMASQ_FALLBACK}.XXXXXX") || return 1
    if ! printf '%s' "$desired" > "$staged"; then
        rm -f -- "$staged"
        return 1
    fi
    if cmp -s "$staged" "$DNSMASQ_FALLBACK" && cmp -s "$staged" "$signalled"; then
        rm -f -- "$staged"
        return 0
    fi
    if ! chmod 644 "$staged" || ! mv -fT -- "$staged" "$DNSMASQ_FALLBACK"; then
        rm -f -- "$staged"
        return 1
    fi
    if ! rc-service dnsmasq reload 2>/dev/null; then
        log_message "warning" "Dnsmasq fallback reload failed; will retry"
        return 1
    fi
    printf '%s' "$desired" > "$signalled" || return 1
    log_message "info" "Dnsmasq signalled to reload its fallback upstreams"
    if [ -n "$desired" ]; then
        rc-service unbound-resolver restart >/dev/null 2>&1 ||
            log_message "err" "Failed to restart unbound-resolver"
    fi
}

main() {
    watch_front

    case "$(printf '%s' "$FALLBACK_ENABLED" | tr '[:upper:]' '[:lower:]')" in
        false|0|no|off)
            WD_RESOLVER_PROBE=disabled
            publish_fallback_servers ""
            return 0
            ;;
    esac

    if check_unbound; then
        WD_RESOLVER_PROBE=responded
        publish_fallback_servers ""
    else
        WD_RESOLVER_PROBE=no_response
        local fallback_servers address
        for address in "$FALLBACK_DNS_PRIMARY" "$FALLBACK_DNS_SECONDARY"; do
            if ! [[ "$address" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ || "$address" =~ ^[[:xdigit:].:]*:[[:xdigit:].:]+$ ]]; then
                log_message "err" "A configured fallback DNS server is not an IP literal"
                return 1
            fi
        done
        printf -v fallback_servers 'server=%s\nserver=%s\n' "$FALLBACK_DNS_PRIMARY" "$FALLBACK_DNS_SECONDARY"
        publish_fallback_servers "$fallback_servers"
    fi
}

record_watchdog_status() {
    local outcome=completed marker=absent timestamp temporary
    [ "$1" -eq 0 ] || outcome=failed
    if [ -L "$FRONT_FAILOPEN_MARK" ]; then
        marker=unknown
    elif [ -f "$FRONT_FAILOPEN_MARK" ]; then
        marker=present
    elif [ -e "$FRONT_FAILOPEN_MARK" ]; then
        marker=unknown
    fi
    timestamp=$(date +%s) || return 1
    [[ "$timestamp" =~ ^[1-9][0-9]{0,11}$ ]] || return 1
    temporary=$(mktemp "${DNS_WATCHDOG_STATUS}.XXXXXX") || return 1
    if ! printf '1 %s %s %s %s %s %s\n' "$timestamp" "$outcome" \
        "$WD_FRONT_PROBE" "$WD_RESOLVER_PROBE" "$WD_FRONT_ACTION" "$marker" > "$temporary" ||
        ! chmod 0644 "$temporary" || ! mv -fT -- "$temporary" "$DNS_WATCHDOG_STATUS"; then
        rm -f -- "$temporary"
        return 1
    fi
}

record_watchdog_incident() {
    local timestamp previous started kind ended=0 closure=open temporary
    local shape='^1 ([1-9][0-9]{0,11}) (fell_back|partial_fail_open) (0|[1-9][0-9]{0,11}) (open|restored|withdrawn|marker_cleared)$'
    timestamp=$(date +%s) || return 1
    [[ "$timestamp" =~ ^[1-9][0-9]{0,11}$ ]] || return 1
    [ ! -L "$DNS_WATCHDOG_INCIDENT" ] || return 1
    case "$WD_FRONT_ACTION" in
        fell_back|partial_fail_open)
            started=$timestamp
            kind=$WD_FRONT_ACTION
            ;;
        *)
            [ -f "$DNS_WATCHDOG_INCIDENT" ] || return 0
            IFS= read -r -n 128 previous < "$DNS_WATCHDOG_INCIDENT" || return 1
            [[ "$previous" =~ $shape ]] || return 1
            [ "${BASH_REMATCH[3]}:${BASH_REMATCH[4]}" = 0:open ] || return 0
            started=${BASH_REMATCH[1]}
            kind=${BASH_REMATCH[2]}
            [ "$timestamp" -ge "$started" ] || return 1
            case "$WD_FRONT_ACTION" in
                restored|withdrawn) closure=$WD_FRONT_ACTION ;;
                *)
                    [ ! -L "$FRONT_FAILOPEN_MARK" ] &&
                        [ ! -e "$FRONT_FAILOPEN_MARK" ] || return 0
                    closure=marker_cleared
                    ;;
            esac
            ended=$timestamp
            ;;
    esac
    temporary=$(mktemp "${DNS_WATCHDOG_INCIDENT}.XXXXXX") || return 1
    if ! printf '1 %s %s %s %s\n' "$started" "$kind" "$ended" "$closure" > "$temporary" ||
        ! chmod 0644 "$temporary" || ! mv -fT -- "$temporary" "$DNS_WATCHDOG_INCIDENT"; then
        rm -f -- "$temporary"
        return 1
    fi
}

finish_watchdog() {
    local outcome=$1
    record_watchdog_status "$outcome" 2>/dev/null || true
    record_watchdog_incident 2>/dev/null || true
}

LOCKFILE="/run/gadnet-dns-watchdog/run.lock"
if ! prepare_watchdog_lock "$LOCKFILE"; then
    log_message "err" "DNS watchdog lock path is unavailable or unsafe"
    exit 1
fi
exec 9>>"$LOCKFILE"
if ! flock -n 9; then
    log_message "debug" "Another watchdog run is in progress - skipping"
    exit 0
fi

trap 'finish_watchdog "$?"' EXIT
main "$@"
