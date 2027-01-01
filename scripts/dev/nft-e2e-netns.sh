#!/bin/sh
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

to_docker_path() {
    case "$1" in
        /[a-zA-Z]/*) printf '%s:%s' "$(printf '%s' "$1" | cut -c2 | tr 'a-z' 'A-Z')" "$(printf '%s' "$1" | cut -c3-)" ;;
        *) printf '%s' "$1" ;;
    esac
}

MSYS_NO_PATHCONV=1 docker run --rm -i --privileged -e NFT_E2E_DUMP -e NFT_E2E_IPV6_ONLY -e NFT_E2E_VLAN_ONLY \
    -v "$(to_docker_path "$ROOT/scripts"):/opt/gadnet/scripts:ro" \
    -v "$(to_docker_path "$ROOT/router/system"):/opt/gadnet/router/system:ro" \
    -v "$(to_docker_path "$ROOT/config"):/src/config:ro" \
    alpine:3.24 sh -s <<'INNER'
set -u
export GADNET_PACKET_PROBE_ISOLATED=1
export NFT_SKELETON=/opt/gadnet/router/system/nftables/gadnet.nft
# dnsmasq-dnssec-nftset: the image's dnsmasq. iptables only plants the tables
# an older release leaves behind.
attempt=1
until apk add -q nftables iproute2 iproute2-tc netcat-openbsd iptables ebtables dnsmasq-dnssec-nftset python3 >/dev/null; do
    [ "$attempt" -lt 3 ] || { echo "apk add failed after 3 attempts"; exit 99; }
    attempt=$((attempt + 1))
    sleep 2
done

PASS=0
FAIL=0
RESULTS=""
record() {  # <PASS|FAIL> <name>
    RESULTS="${RESULTS}$(printf '%-4s  %s' "$1" "$2")
"
    if [ "$1" = PASS ]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
}
check() {  # <name> <command...>  - PASS when the command succeeds
    _n="$1"; shift
    if "$@" >/dev/null 2>&1; then record PASS "$_n"; else record FAIL "$_n"; fi
}
check_not() {  # <name> <command...>  - PASS when the command fails
    _n="$1"; shift
    if "$@" >/dev/null 2>&1; then record FAIL "$_n"; else record PASS "$_n"; fi
}

# ---------------- topology ----------------
ip link add br-lan type bridge
ip link set br-lan up
ip addr add 192.168.1.1/24 dev br-lan
ip -6 addr add fd00:1::1/64 dev br-lan nodad
mkclient() {  # <ns> <ipv4> [ipv6]
    ip netns add "$1"
    ip link add "v$1" type veth peer name eth0 netns "$1"
    ip link set "v$1" master br-lan up
    ip -n "$1" link set lo up
    ip -n "$1" link set eth0 up
    ip -n "$1" addr add "$2/24" dev eth0
    [ -z "${3:-}" ] || ip -n "$1" -6 addr add "$3/64" dev eth0 nodad
    ip -n "$1" route add default via 192.168.1.1
}
mkclient c1 192.168.1.20 fd00:1::20
mkclient cadm 192.168.1.5
mkclient cgst 192.168.1.60
mkclient ciso 192.168.1.210
ip netns add wan
ip link add wan0 type veth peer name eth0 netns wan
ip link set wan0 up
ip addr add 20.0.0.2/24 dev wan0
ip -n wan link set lo up
ip -n wan link set eth0 up
ip -n wan addr add 20.0.0.1/24 dev eth0
ip -n wan route add 192.168.1.0/24 via 20.0.0.2
# A link-local host behind the WAN (RFC-IP-01): the router has a route to it,
# so only the firewall keeps a LAN packet from being forwarded there.
ip -n wan addr add 169.254.9.9/32 dev eth0
ip route add 169.254.9.9/32 via 20.0.0.1 dev wan0
BRNF=no
[ -e /proc/sys/net/bridge/bridge-nf-call-iptables ] && BRNF=yes

# Listeners on the router and behind it.
for p in 22 80 443 853 8080 8443 8444 8445 8446 9999; do
    nc -lk "$p" >/dev/null 2>&1 &
    nc -6 -lk "$p" >/dev/null 2>&1 &
done
ip netns exec wan nc -lk 80 >/dev/null 2>&1 &
ip netns exec wan nc -lk 853 >/dev/null 2>&1 &
ip netns exec c1 nc -lk 80 >/dev/null 2>&1 &
sleep 1

tcp() {  # <ns> <host> <port>  - succeeds when the TCP handshake completes
    ip netns exec "$1" nc -z -w 2 "$2" "$3"
}
tcp_refused_fast() {  # <ns> <host> <port> - closed by a RST/ICMP, not a timeout
    _t0=$(date +%s)
    ip netns exec "$1" nc -z -w 3 "$2" "$3" && return 1
    [ $(( $(date +%s) - _t0 )) -lt 2 ]
}
ping4() { ip netns exec "$1" ping -c 1 -W 2 "$2"; }
ping6() { ip netns exec "$1" ping -6 -c 1 -W 2 "$2"; }

# ---------------- router config ----------------
mkdir -p /etc/gadnet /var/lib/gadnet /run/gadnet
cp /src/config/system.conf /etc/gadnet/system.conf
printf '\nexport FIREWALL_BACKEND="nftables"\n' >> /etc/gadnet/system.conf
printf 'WAN_IFACE=wan0\n' > /etc/gadnet/network-interfaces.conf
touch /etc/gadnet/.first-boot-completed

cat > /tmp/openrc-stubs.sh <<'STUBS'
ebegin() { echo " * $*"; }
einfo() { echo " * $*"; }
ewarn() { echo " * WARN: $*"; }
eerror() { echo " * ERROR: $*"; }
eend() { return "${1:-0}"; }
RC_SVCNAME=iptables-base
STUBS
INIT=/opt/gadnet/router/system/init.d/iptables-base
run_base() {  # [env assignments...] - runs start(), output to /tmp/start.log
    env "$@" sh -c ". /tmp/openrc-stubs.sh; . $INIT; start" > /tmp/start.log 2>&1
}
rules_in() { nft list chain inet gadnet "$1" 2>/dev/null | grep -c 'comment "'; }

MARKER=/run/gadnet-firewall-backend
marker_is() { [ "$(cat "$MARKER" 2>/dev/null)" = "$1" ]; }

# Focused reproducer for WAN link-local control and IPv6 fragmentation.
if [ "${NFT_E2E_IPV6_ONLY:-0}" = 1 ]; then
    run_base || { cat /tmp/start.log; exit 99; }
    python3 /opt/gadnet/scripts/dev/ipv6-base-packet-probe.py nftables || FAIL=$((FAIL + 1))
    exit "$FAIL"
fi
if [ "${NFT_E2E_VLAN_ONLY:-0}" = 1 ]; then
    run_base || { cat /tmp/start.log; exit 99; }
    python3 /opt/gadnet/scripts/dev/vlan-base-packet-probe.py nftables || FAIL=$((FAIL + 1))
    exit "$FAIL"
fi

# ================= Stage 1 =================
check "S0 dnsmasq has nftset compiled in" sh -c 'dnsmasq --version | grep -q " nftset"'
check "S1 start() succeeds (nft mode)" run_base
check "S1 marker records nftables" marker_is nftables
[ "$FAIL" -eq 0 ] || sed 's/^/    /' /tmp/start.log | tail -30
check "S1 inet gadnet table loaded" nft list table inet gadnet
check "S1 GADNET_BR_BASE filled (rogue DHCP)" sh -c 'nft list chain bridge gadnet_br GADNET_BR_BASE | grep -q br_002'
check "S1 GADNET_BR_BASE drops tagged frames" sh -c 'nft list chain bridge gadnet_br GADNET_BR_BASE | grep -q br_vlan'
check "S1 GADNET_ARP_BASE filled" sh -c 'nft list chain arp gadnet_arp GADNET_ARP_BASE | grep -q arp_002'
# SVZ-04: replies are accepted on every non-WAN interface, and the router-IP
# spoof guard sits above that accept so it can match.
check "S1 ARP spoof guard precedes the reply accept" sh -c 'nft list chain arp gadnet_arp GADNET_ARP_BASE | awk "/arp_004/ {g=NR} /arp_002/ {a=NR} END {exit !(g && a && g < a)}"'
check_not "S1 no ARP reply drop on non-WAN" sh -c 'nft list chain arp gadnet_arp GADNET_ARP_BASE | grep -q arp_003'
check "S1 applied record says pre_admin" grep -q '^mode=pre_admin' /run/gadnet/iptables-base.applied
check "S1 LAN ping router" ping4 c1 192.168.1.1
check "S1 LAN -> router :8443 open" tcp c1 192.168.1.1 8443
check "S1 LAN -> router :80 open" tcp c1 192.168.1.1 80
check "S1 LAN -> router :8444 cert probe open" tcp c1 192.168.1.1 8444
check "S1 LAN -> router :22 open (rate-limited)" tcp c1 192.168.1.1 22
check "S1 LAN -> router :443 fast REJECT" tcp_refused_fast c1 192.168.1.1 443
check_not "S1 LAN -> router :9999 dropped" tcp c1 192.168.1.1 9999
check "S1 LAN -> router v6 :8443 open" tcp c1 fd00:1::1 8443
check "S1 LAN ping6 router" ping6 c1 fd00:1::1
check "S1 LAN -> WAN host :80 forwarded" tcp c1 20.0.0.1 80
check_not "S1 LAN -> link-local via WAN not forwarded (RFC 3927)" tcp c1 169.254.9.9 80
check "S1 bogon drops logged (RFC 1812)" sh -c 'nft list chain inet gadnet GADNET_BASE_INPUT | grep -q "IPT-BOGON-DROP"'
# Setup-mode fast-fail must run ahead of the br-lan permit: Private DNS
# (DoT) may not leave the LAN past the setup DNS hijack (review 2026-10-08).
check_not "S1 LAN -> WAN :853 (DoT) rejected" tcp c1 20.0.0.1 853
check "S1 LAN ping WAN host" ping4 c1 20.0.0.1
check_not "S1 WAN -> router :8443 dropped" tcp wan 20.0.0.2 8443
check_not "S1 WAN -> router :22 dropped" tcp wan 20.0.0.2 22
check_not "S1 WAN -> LAN client :80 dropped" tcp wan 192.168.1.20 80
check "S1 IPv6 WAN control and fragment packets" python3 /opt/gadnet/scripts/dev/ipv6-base-packet-probe.py nftables

# Rogue DHCP: an OFFER-shaped datagram (UDP sport 67) between two LAN
# clients crosses the bridge forward hook and must die there.
ip netns exec cgst sh -c 'nc -u -l 68 > /tmp/dhcp.rx 2>/dev/null &'
sleep 0.3
ip netns exec c1 sh -c 'echo OFFER | nc -u -w 1 -p 67 192.168.1.60 68' >/dev/null 2>&1 || :
ip netns exec c1 sh -c 'echo PLAIN | nc -u -w 1 -p 5000 192.168.1.60 68' >/dev/null 2>&1 || :
sleep 0.5
check_not "S1 rogue DHCP sport 67 client->client dropped (bridge)" grep -q OFFER /tmp/dhcp.rx
check "S1 same path, other source port, delivered (control)" grep -q PLAIN /tmp/dhcp.rx

# Owner-chain content must survive a restart; the base must not stack.
nft add rule inet gadnet PUSH_EGRESS ip daddr 198.51.100.7 counter accept comment '"e2e:owner"'
_b1=$(rules_in GADNET_BASE_INPUT)
run_base
run_base
check "S1 restart x2: owner rule in PUSH_EGRESS survives" sh -c 'nft list chain inet gadnet PUSH_EGRESS | grep -q e2e:owner'
check "S1 restart x2: GADNET_BASE_INPUT not duplicated ($_b1 rules)" test "$(rules_in GADNET_BASE_INPUT)" -eq "$_b1"
check "S1 restart x2: dispatch has one jump per owner" test "$(nft list chain inet gadnet input | grep -c 'jump GADNET_BASE_INPUT')" -eq 1

# iptables-zones' failsafe (loaded when it found no inet gadnet) is removed
# by the next successful base start; other zones rules stay.
nft add rule inet gadnet GADNET_ZONES_FORWARD_LATE iifname br-lan counter accept comment '"gadnet:iptables_zones:base_absent_failsafe"'
nft add rule inet gadnet GADNET_ZONES_INPUT meta nfproto ipv4 counter accept comment '"gadnet:iptables_zones:base_absent_failsafe"'
nft add rule inet gadnet GADNET_ZONES_FORWARD_LATE ip daddr 198.51.100.9 counter accept comment '"e2e:zones_keep"'
run_base
check "S1 zones failsafe rules removed by base start" sh -c '! nft list table inet gadnet | grep -q base_absent_failsafe'
check "S1 other zones rules survive the failsafe cleanup" sh -c 'nft list chain inet gadnet GADNET_ZONES_FORWARD_LATE | grep -q e2e:zones_keep'
check_not "S1 WAN -> router :9999 still dropped after failsafe cleanup" tcp wan 20.0.0.2 9999
nft flush chain inet gadnet GADNET_ZONES_FORWARD_LATE

# A rejected transaction leaves the previous ruleset in place, and start()
# succeeds degraded: gadnet and dnsmasq-gadnet-setup `need` iptables-base, so a
# failure here took the whole router down (2026-10-13). Nothing is recorded
# as applied, so the next restart tries the rendered ruleset again.
cp "$NFT_SKELETON" /tmp/bad.nft
echo 'add rule inet gadnet GADNET_BASE_INPUT this is not nft' >> /tmp/bad.nft
check "S1 broken ruleset: start() succeeds degraded" run_base NFT_SKELETON=/tmp/bad.nft
check_not "S1 broken ruleset: not recorded as applied" test -f /run/gadnet/iptables-base.applied
check "S1 broken ruleset: last-good still loaded" sh -c 'nft list chain inet gadnet GADNET_BASE_INPUT | grep -q v4in_001'
check "S1 broken ruleset: owner rule still there" sh -c 'nft list chain inet gadnet PUSH_EGRESS | grep -q e2e:owner'
check "S1 broken ruleset: LAN still reaches :8443" tcp c1 192.168.1.1 8443
check_not "S1 broken ruleset: WAN still dropped" tcp wan 20.0.0.2 8443

# ================= Stage 2 =================
touch /etc/gadnet/.setup-complete
check "S2 start() succeeds (nft mode)" run_base
check "S2 applied record says post_admin" grep -q '^mode=post_admin' /run/gadnet/iptables-base.applied
check "S2 admin range -> :8443 open" tcp cadm 192.168.1.1 8443
check "S2 admin range -> :22 open" tcp cadm 192.168.1.1 22
check_not "S2 guest range -> :8443 dropped" tcp cgst 192.168.1.1 8443
check_not "S2 guest range -> :22 dropped" tcp cgst 192.168.1.1 22
check "S2 guest range -> :80 onboarding open" tcp cgst 192.168.1.1 80
check "S2 guest range -> :8445 browser API open" tcp cgst 192.168.1.1 8445
check "S2 guest range -> :8446 browser gateway open" tcp cgst 192.168.1.1 8446
check_not "S2 guest range -> :8444 probe closed (Stage 1 only)" tcp cgst 192.168.1.1 8444
check "S2 isolation range -> :8443 portal open" tcp ciso 192.168.1.1 8443
check_not "S2 DoH closed before the zone gate is installed" tcp c1 192.168.1.1 443
check_not "S2 IPv6 DoH closed without an IPv6 zone gate" tcp c1 fd00:1::1 443
nft add rule inet gadnet GADNET_ENC_DNS iifname br-lan ip saddr 192.168.1.5 tcp dport 443 counter accept
check "S2 DoH reaches the enabled zone" tcp cadm 192.168.1.1 443
check_not "S2 DoH stays closed for the guest zone" tcp cgst 192.168.1.1 443
nft flush chain inet gadnet GADNET_ENC_DNS
check_not "S2 DoH closes after the zone gate is cleared" tcp cadm 192.168.1.1 443
check_not "S2 LAN v6 -> :8443 dropped (admin over v6 unsupported)" tcp c1 fd00:1::1 8443
check "S2 boot-window permit present" sh -c '{ nft list chain inet gadnet GADNET_BASE_FORWARD_PRE; nft list chain inet gadnet GADNET_BASE_FORWARD; } 2>/dev/null | grep -q boot_window_permit'
check "S2 LAN -> WAN forwarded through the boot-window permit" tcp c1 20.0.0.1 80
check_not "S2 WAN -> router :8443 dropped" tcp wan 20.0.0.2 8443
[ -z "${NFT_E2E_DUMP:-}" ] || nft list ruleset > /tmp/ruleset.s2
check "S2 owner rule survived the stage change" sh -c 'nft list chain inet gadnet PUSH_EGRESS | grep -q e2e:owner'

# boot-window-cleanup in nft mode: removes the base permit and the zones'
# deferred permit, by comment, and forwarding then has no permit left.
nft add rule inet gadnet GADNET_ZONES_FORWARD iifname br-lan counter accept comment '"gadnet:iptables_zones:deferred_permissive"'
_bw=$(sh -c '. /tmp/openrc-stubs.sh; . /opt/gadnet/router/system/init.d/boot-window-cleanup; _bwc_load_nft && _bwc_nft_teardown' 2>/dev/null)
check "S2 boot-window-cleanup removed 2 permits (got ${_bw:-none})" test "${_bw:-0}" -eq 2
check_not "S2 LAN -> WAN dropped once the permits are gone" tcp c1 20.0.0.1 80
check "S2 LAN -> router :80 still open after cleanup" tcp cgst 192.168.1.1 80

# The late permit chains sit after GADNET_BASE_FORWARD: base must not end the
# forward chain, or iptables-zones' / setup-ap's late lan_permissive would be
# unreachable. LOG_FORWARD_DROP is the skeleton's last jump.
nft add rule inet gadnet GADNET_ZONES_FORWARD_LATE iifname br-lan counter accept comment '"e2e:late"'
check "S2 GADNET_ZONES_FORWARD_LATE permit reached (LAN -> WAN)" tcp c1 20.0.0.1 80
check_not "S2 late permit is LAN-only (WAN -> LAN still dropped)" tcp wan 192.168.1.20 80
check "S2 GADNET_BASE_FORWARD has no jump to LOG_FORWARD_DROP" sh -c '! nft list chain inet gadnet GADNET_BASE_FORWARD | grep -q "jump LOG_FORWARD_DROP"'
nft flush chain inet gadnet GADNET_ZONES_FORWARD_LATE
check_not "S2 late permit gone -> LAN -> WAN dropped again" tcp c1 20.0.0.1 80

# Emergency ruleset (rendered ruleset rejected, no last-good): router stays
# reachable from the LAN, never from the WAN.
nft flush ruleset
sh -c ". /tmp/openrc-stubs.sh; . $INIT; WAN_IFACE=wan0; _ib_nft_emergency post_admin" >/dev/null 2>&1
check "EM emergency: LAN -> router :8443 open" tcp cadm 192.168.1.1 8443
check_not "EM emergency: WAN -> router :8443 dropped" tcp wan 20.0.0.2 8443
check_not "EM emergency: LAN -> WAN not forwarded post-admin" tcp c1 20.0.0.1 80
nft flush ruleset
sh -c ". /tmp/openrc-stubs.sh; . $INIT; WAN_IFACE=wan0; _ib_nft_emergency pre_admin" >/dev/null 2>&1
check "EM emergency pre-admin: LAN -> WAN forwarded" tcp c1 20.0.0.1 80
check "EM emergency pre-admin: WAN masqueraded (rule 90 gateway)" sh -c 'nft list chain inet gadnet postrouting | grep -q "oifname \"wan0\" masquerade"'

# Broken skeleton (corrupt file / bad OTA): the emergency path must not depend
# on it. The standalone ruleset keeps the WAN closed and, pre-admin, the LAN
# a working gateway (rule 90).
printf 'add table inet gadnet\nthis is not nft\n' > /tmp/broken-skeleton.nft
nft flush ruleset
sh -c ". /tmp/openrc-stubs.sh; . $INIT; NFT_SKELETON=/tmp/broken-skeleton.nft; WAN_IFACE=wan0; _ib_nft_emergency pre_admin" >/dev/null 2>&1
check "EMX broken skeleton: inet gadnet loaded anyway" nft list table inet gadnet
check "EMX broken skeleton: LAN -> router :8443 open" tcp c1 192.168.1.1 8443
check_not "EMX broken skeleton: WAN -> router :8443 dropped" tcp wan 20.0.0.2 8443
check "EMX broken skeleton pre-admin: LAN -> WAN forwarded" tcp c1 20.0.0.1 80
rm -f /tmp/broken-skeleton.nft
nft flush ruleset
sh -c ". /tmp/openrc-stubs.sh; . $INIT; NFT_SKELETON=/nonexistent/gadnet.nft; WAN_IFACE=wan0; _ib_nft_emergency post_admin" >/dev/null 2>&1
check "EMX missing skeleton: inet gadnet loaded anyway" nft list table inet gadnet
check_not "EMX missing skeleton post-admin: WAN -> router :8443 dropped" tcp wan 20.0.0.2 8443
check_not "EMX missing skeleton post-admin: LAN -> WAN not forwarded" tcp c1 20.0.0.1 80

# ================= update from an iptables release =================
# system.conf still says iptables and the old engine's tables are loaded: the
# start runs nftables and removes them, so no old rule keeps deciding packets.
sed -i 's/^export FIREWALL_BACKEND="nftables"$/export FIREWALL_BACKEND="iptables"/' /etc/gadnet/system.conf
iptables -A INPUT -p tcp --dport 8443 -j DROP
ip6tables -A FORWARD -j DROP
check "HO old iptables rule blocks the panel (control)" sh -c '! ip netns exec cadm nc -z -w 2 192.168.1.1 8443'
check "HO FIREWALL_BACKEND=iptables: start() succeeds" run_base
check "HO inet gadnet loaded" nft list table inet gadnet
check_not "HO ip filter dropped" nft list table ip filter
check_not "HO ip6 filter dropped" nft list table ip6 filter
check "HO admin range -> :8443 open" tcp cadm 192.168.1.1 8443
check "HO marker records nftables" marker_is nftables
sed -i 's/^export FIREWALL_BACKEND="iptables"$/export FIREWALL_BACKEND="nftables"/' /etc/gadnet/system.conf

# ================= engine selection and marker =================
# (a) No FIREWALL_BACKEND in system.conf at all: the default is nftables.
cp /etc/gadnet/system.conf /tmp/system.conf.full
sed -i '/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}FIREWALL_BACKEND=/d' /etc/gadnet/system.conf
check "DA key absent from system.conf" sh -c '! grep -q "FIREWALL_BACKEND=" /etc/gadnet/system.conf'
check "DA key absent: start() succeeds" run_base
check "DA key absent: inet gadnet loaded" nft list table inet gadnet
check_not "DA key absent: no ip filter (iptables) table" nft list table ip filter
check "DA key absent: marker records nftables" marker_is nftables
check "DA key absent: admin range -> :8443 open" tcp cadm 192.168.1.1 8443
cp /tmp/system.conf.full /etc/gadnet/system.conf

# (d) The marker: a regular file, 0644, root:root - and a symlink planted at
# its path is neither followed by the writer nor trusted by the readers.
check "DD marker is a regular file, 0644, root:root" sh -c "[ ! -L $MARKER ] && [ \"\$(stat -c '%F %a %u %g' $MARKER)\" = 'regular file 644 0 0' ]"
check "DD marker is not group/world writable" sh -c "[ -z \"\$(find $MARKER -perm -g+w -o -perm -o+w)\" ]"
rm -f "$MARKER" /tmp/marker-victim
: > /tmp/marker-victim
ln -s /tmp/marker-victim "$MARKER"
run_base || :
check "DD symlink at marker path: start() still loads the firewall" nft list table inet gadnet
check "DD symlink at marker path: record refused in the log" grep -q 'symlink' /tmp/start.log
check "DD symlink at marker path: link target untouched" sh -c '[ ! -s /tmp/marker-victim ]'
check "DD symlink at marker path: still a symlink" test -L "$MARKER"
rm -f "$MARKER" /tmp/marker-victim
check "DD non-root cannot record the engine" sh -c "su nobody -s /bin/sh -c '. /opt/gadnet/scripts/lib/nft-common.sh; firewall_backend_record nftables' 2>&1 | grep -q 'only root records'"
check_not "DD non-root attempt left no marker" test -e "$MARKER"
run_base || :
check "DD marker rewritten after the symlink is gone" marker_is nftables

# ================= starts that cannot load the full ruleset (SB-05) =================
# Forwarding is on and services listen before this service runs, so no failure
# may leave the router without rules. DEG: what the panel reads.
DEG=/run/gadnet-firewall-degraded
wan_up() {  # what a link down took away
    ip link set wan0 up
    ip route replace 169.254.9.9/32 via 20.0.0.1 dev wan0
}
wan_closed() { ! tcp wan 20.0.0.2 8443 && ! tcp wan 20.0.0.2 22 && ! tcp wan 192.168.1.20 80; }
check "SB control: WAN reaches :8443 with no rules" sh -c 'nft flush ruleset; ip netns exec wan nc -z -w 2 20.0.0.2 8443'

# br-lan down at boot: nothing in the kernel yet.
nft flush ruleset
ip link set br-lan down
check_not "BR br-lan down: start() still fails, so it is retried" run_base
check "BR br-lan down: inet gadnet loaded" nft list table inet gadnet
check "BR br-lan down: WAN closed" wan_closed
check "BR br-lan down: the panel is told" grep -qx emergency "$DEG"
ip link set br-lan up
ip -6 addr replace fd00:1::1/64 dev br-lan nodad
check "BR br-lan back, not restarted yet: panel reachable from the LAN" tcp cadm 192.168.1.1 8443
check "BR br-lan back: iptables-zones asks for the base again" sh -c '
    . /tmp/openrc-stubs.sh; . /opt/gadnet/router/system/init.d/iptables-zones
    log_timing() { :; }; rc-service() { echo "$*" > /tmp/zones-asked; }
    _ensure_base_ruleset; grep -q "iptables-base start" /tmp/zones-asked'
check "BR br-lan back: start() succeeds" run_base
check_not "BR br-lan back: nothing degraded" test -e "$DEG"
check_not "BR br-lan back: emergency rules gone" sh -c 'nft list table inet gadnet | grep -q base:emergency'

# br-lan down on a running router: the loaded ruleset stays.
ip link set br-lan down
check_not "BP br-lan down on restart: start() fails" run_base
check "BP previous ruleset kept" sh -c 'nft list chain inet gadnet GADNET_BASE_INPUT | grep -q v4in_001'
check "BP the panel is told" grep -qx previous "$DEG"
check "BP WAN closed" wan_closed
ip link set br-lan up
ip -6 addr replace fd00:1::1/64 dev br-lan nodad

# br-lan without an address.
nft flush ruleset
ip addr del 192.168.1.1/24 dev br-lan
check_not "BA br-lan without IPv4: start() fails" run_base
check "BA WAN closed" wan_closed
ip addr add 192.168.1.1/24 dev br-lan

# A role file with a name that is not an interface name.
nft flush ruleset
cp /etc/gadnet/network-interfaces.conf /tmp/ifaces.conf
echo "WAN_IFACE='wan0;x'" > /etc/gadnet/network-interfaces.conf
check "IF bad WAN name: start() succeeds degraded" run_base
check "IF bad WAN name: WAN closed" wan_closed
check "IF bad WAN name: panel reachable from the LAN" tcp cadm 192.168.1.1 8443
check "IF bad WAN name: the panel is told" grep -qx emergency "$DEG"
cp /tmp/ifaces.conf /etc/gadnet/network-interfaces.conf

# No staging directory (NFT_STATE_DIR planted as a link).
nft flush ruleset
ln -sfn /tmp /run/bad-state
check "ST unsafe staging: start() succeeds degraded" run_base NFT_STATE_DIR=/run/bad-state
check "ST unsafe staging: WAN closed" wan_closed

# dnsmasq without nftset: the whole ruleset loads, only domain rules do nothing.
apk del -q dnsmasq-dnssec-nftset >/dev/null 2>&1
apk add -q dnsmasq >/dev/null 2>&1
check "DC stock dnsmasq reports no-nftset" sh -c 'dnsmasq --version | grep -q "no-nftset"'
check "DC stock dnsmasq: start() succeeds" run_base
check "DC stock dnsmasq: full base ruleset" sh -c 'nft list chain inet gadnet GADNET_BASE_INPUT | grep -q v4in_001'
check "DC stock dnsmasq: the panel is told" grep -qx dnsmasq_no_nftset "$DEG"
check "DC stock dnsmasq: WAN closed" wan_closed
apk del -q dnsmasq >/dev/null 2>&1
check "DC no dnsmasq: start() succeeds" run_base
check "DC no dnsmasq: WAN closed" wan_closed
apk add -q dnsmasq-dnssec-nftset >/dev/null 2>&1

# No nft at all: nothing can filter, so no routing and no uplink.
nft flush ruleset
NFT_BIN=$(command -v nft)
mv "$NFT_BIN" "$NFT_BIN.hidden"
check_not "DB nft hidden: start() fails" run_base
check "DB nft hidden: IPv4 forwarding off" grep -qx 0 /proc/sys/net/ipv4/ip_forward
check "DB nft hidden: IPv6 forwarding off" grep -qx 0 /proc/sys/net/ipv6/conf/all/forwarding
check "DB nft hidden: uplink down" sh -c 'ip link show wan0 | grep -q "state DOWN"'
check "DB nft hidden: WAN closed" wan_closed
check "DB nft hidden: LAN still reaches the router" ping4 cadm 192.168.1.1
mv "$NFT_BIN.hidden" "$NFT_BIN"
wan_up
check "DB nft back: start() succeeds" run_base
check "DB nft back: forwarding on" grep -qx 1 /proc/sys/net/ipv4/ip_forward
check_not "DB nft back: nothing degraded" test -e "$DEG"
check "DB nft back: admin range -> :8443 open" tcp cadm 192.168.1.1 8443
check "DB nft back: WAN closed" wan_closed

# First boot before Stage 2: deferred, as before.
nft flush ruleset
mv /etc/gadnet/.first-boot-completed /tmp/fbc
check_not "FB first boot: start() defers to Stage 2" run_base
check_not "FB first boot: no ruleset loaded" nft list table inet gadnet
mv /tmp/fbc /etc/gadnet/.first-boot-completed

echo
echo "br_netfilter in this kernel: $BRNF"
echo "------------------------------------------------------------"
printf '%s' "$RESULTS"
echo "------------------------------------------------------------"
echo "PASS: $PASS  FAIL: $FAIL"
[ "$FAIL" -eq 0 ] || { echo "--- last start() log ---"; tail -40 /tmp/start.log; }
[ ! -f /tmp/ruleset.s2 ] || { echo "--- Stage 2 ruleset ---"; cat /tmp/ruleset.s2; }
exit "$FAIL"
INNER
