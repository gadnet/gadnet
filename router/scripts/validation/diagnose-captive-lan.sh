#!/bin/sh

set -u

CLIENT_IP="${1:-}"
CLIENT_MAC="${2:-}"

_ENV_BR_LAN="${BR_LAN:-}"
_ENV_ROUTER_IP="${ROUTER_IP:-}"

_DIAG_SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
_VALIDATION_LIB_DIR="${_DIAG_SCRIPT_DIR}/../../lib"
case "${_DIAG_SCRIPT_DIR}" in
    */router/scripts/validation) _VALIDATION_LIB_DIR="${_DIAG_SCRIPT_DIR}/../../../scripts/lib" ;;
esac
if [ -f "${_VALIDATION_LIB_DIR}/load-system-conf.sh" ]; then
    # shellcheck source=../../../scripts/lib/load-system-conf.sh
    . "${_VALIDATION_LIB_DIR}/load-system-conf.sh"
    load_system_conf >/dev/null 2>&1 || true
fi

BR_LAN="${_ENV_BR_LAN:-${BRIDGE_LAN:-br-lan}}"
ROUTER_IP="${_ENV_ROUTER_IP:-${ROUTER_IP:-192.168.1.1}}"
LOG_DIR="${LOG_DIR:-/var/log/gadnet}"
OUT="$(mktemp /tmp/gadnet-captive-diag-XXXXXX.txt)"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

say() { printf "%b%s%b\n" "$2" "$1" "$NC"; }

_fw_chain() {
    nft -a list chain inet gadnet "$1" 2>/dev/null || echo "(chain absent)"
}
DIAG_NFT_TABLE="gadnet_diag"
hdr() { printf "\n%b== %s ==%b\n" "$BLUE" "$1" "$NC"; }

{
    echo "GADNET LAN captive diagnostics — $(date -Iseconds)"
    echo "Host: $(hostname), Kernel: $(uname -r)"
    echo

    hdr "1) Resolve target client"
    if [ -z "$CLIENT_IP" ]; then
        CLIENT_IP=$(ip -4 neigh show dev "$BR_LAN" 2>/dev/null \
            | awk -v r="$ROUTER_IP" '$1 != r && $1 ~ /^[0-9]+\./ {print $1; exit}')
    fi
    if [ -z "$CLIENT_IP" ]; then
        say "No client IP on $BR_LAN — nothing to diagnose." "$YELLOW"
        say "Pass CLIENT_IP as \$1 if you know the lease." "$YELLOW"
        exit 0
    fi
    echo "CLIENT_IP = $CLIENT_IP"
    if [ -z "$CLIENT_MAC" ]; then
        CLIENT_MAC=$(ip neigh show "$CLIENT_IP" dev "$BR_LAN" 2>/dev/null | awk '{print $5}')
        DNSMASQ_LEASES="${DNSMASQ_LEASE_FILE:-/var/lib/misc/dnsmasq.leases}"
        [ -z "$CLIENT_MAC" ] && CLIENT_MAC=$(awk -v ip="$CLIENT_IP" \
            '$3==ip {print $2; exit}' "$DNSMASQ_LEASES" 2>/dev/null)
    fi
    echo "CLIENT_MAC = ${CLIENT_MAC:-<unknown>}"

    hdr "2) L2 presence (bridge FDB + ARP)"
    echo "-- bridge fdb show br $BR_LAN (filter MAC) --"
    [ -n "$CLIENT_MAC" ] && bridge fdb show br "$BR_LAN" 2>/dev/null | grep -i "$CLIENT_MAC" || echo "(MAC not in FDB)"
    echo "-- ip neigh show dev $BR_LAN --"
    ip neigh show dev "$BR_LAN"
    echo "-- bridge link show --"
    bridge link show

    hdr "3) iptables-zones service state"
    rc-service iptables-zones status 2>&1 | sed 's/^/    /'
    echo "-- last SIGTERM / iptables-zones events in /var/log/messages --"
    grep -E 'iptables-zones|SIGTERM|caught' /var/log/messages 2>/dev/null | tail -10 || echo "(no matches)"

    hdr "4) FORWARD chain (Bravo-relevant counters)"
    _fw_chain forward
    echo
    echo "-- GADNET_ZONES_FORWARD (iptables-zones, incl. setup-mode permits) --"
    _fw_chain GADNET_ZONES_FORWARD
    echo
    echo "-- GADNET_BASE_FORWARD_PRE (iptables-base, before the zone accepts) --"
    _fw_chain GADNET_BASE_FORWARD_PRE
    echo
    echo "-- GADNET_BASE_FORWARD (iptables-base; the skeleton ends forward in LOG_FORWARD_DROP) --"
    _fw_chain GADNET_BASE_FORWARD
    echo
    echo "-- ZONE_TRUSTED (covers 192.168.1.11-50, where pre-admin clients land) --"
    _fw_chain ZONE_TRUSTED
    echo
    echo "-- MAC_IP_PINNING (MAC spoof guard for pinned leases) --"
    _fw_chain MAC_IP_PINNING
    echo
    echo "-- LOG_FORWARD_DROP (catch-all for unmatched forward traffic) --"
    _fw_chain LOG_FORWARD_DROP

    hdr "5) NAT (captive portal redirects)"
    for _c in prerouting GADNET_DNS_DNAT GADNET_SETUP_AP_PREROUTING GADNET_CAPTIVE_DNAT GADNET_ZONES_PREROUTING GADNET_PREROUTING; do
        echo "-- $_c --"
        _fw_chain "$_c"
    done

    hdr "6) br_netfilter / conntrack state"
    echo "bridge-nf-call-iptables = $(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || echo '?')"
    echo "bridge-nf-call-ip6tables = $(cat /proc/sys/net/bridge/bridge-nf-call-ip6tables 2>/dev/null || echo '?')"
    echo "-- conntrack -S (summary) --"
    conntrack -S 2>/dev/null || echo "(conntrack tool not available)"
    echo "-- conntrack entries for $CLIENT_IP --"
    conntrack -L 2>/dev/null | grep -F "$CLIENT_IP" | head -20 || echo "(none)"

    hdr "7) Port 80 / 8443 listeners"
    ss -tlnp 2>/dev/null | awk 'NR==1 || $4 ~ /:(80|8080|8443)$/'
    echo
    echo "-- local HTTP probe --"
    curl -sS -o /dev/null -w 'http://%{url_effective} %{http_code} %{time_total}s\n' \
        --max-time 3 http://127.0.0.1/ 2>&1
    curl -sS -o /dev/null -w 'http://%{url_effective} %{http_code} %{time_total}s\n' \
        --max-time 3 "http://${ROUTER_IP}/" 2>&1
    curl -skS -o /dev/null -w 'https://%{url_effective} %{http_code} %{time_total}s\n' \
        --max-time 3 "https://${ROUTER_IP}:8443/health" 2>&1

    hdr "8) Live ICMP trace"
    echo "Inserting temporary LOG rule in FORWARD. Run ping from the client now."
    printf 'table inet %s {\n chain diag_fwd {\n  type filter hook forward priority filter - 5; policy accept;\n  meta l4proto { icmp, ipv6-icmp } log prefix "DIAG-ICMP: " level warn\n }\n}\n' \
        "$DIAG_NFT_TABLE" | nft -f - 2>/dev/null
    trap 'nft delete table inet "$DIAG_NFT_TABLE" 2>/dev/null' EXIT INT TERM

    echo
    echo "router → client (5 echo): ping -c 5 -W 1 $CLIENT_IP"
    ping -c 5 -W 1 "$CLIENT_IP" 2>&1 | tail -8

    echo
    echo "Waiting 8s for any inbound client pings ... (run: ping ${ROUTER_IP} on the client)"
    sleep 8

    hdr "9) Kernel drop / MAC spoof log tail"
    dmesg -T 2>/dev/null | grep -E 'DIAG-ICMP|IPT-FORWARD-DROP|IPT-INPUT-DROP|MAC_SPOOF|ZONE_DEFAULT_DENY' \
        | tail -40 || echo "(no kernel log matches)"

    hdr "10) FORWARD counters after ping test"
    nft list table inet gadnet 2>/dev/null | grep -E '^[[:space:]]*chain |packets [1-9]' | head -60

    hdr "Summary"
    IN_FDB=$([ -n "$CLIENT_MAC" ] && bridge fdb show br "$BR_LAN" 2>/dev/null | grep -qi "$CLIENT_MAC" && echo yes || echo no)
    ARP_STATE=$(ip neigh show "$CLIENT_IP" dev "$BR_LAN" 2>/dev/null | awk '{print $NF}' | head -1)
    echo "Client in bridge FDB : $IN_FDB"
    echo "ARP state for $CLIENT_IP : ${ARP_STATE:-none}"
    if [ "$IN_FDB" = "no" ]; then
        say "Verdict: client is NOT on the LAN link right now." "$YELLOW"
        say "  -> Check physical cable / port, Windows network profile, WiFi auto-connect." "$YELLOW"
    elif [ "${ARP_STATE:-}" = "FAILED" ]; then
        say "Verdict: client in FDB but does not answer ARP from router." "$RED"
        say "  -> Likely Windows firewall dropping ARP / ICMP, or L3 NIC not bound." "$RED"
    else
        say "Verdict: review DIAG-ICMP entries above — they pinpoint the dropping chain." "$BLUE"
    fi
    echo
    echo "Full diagnostic saved to: $OUT"
} 2>&1 | tee "$OUT"
