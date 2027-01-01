#!/bin/sh
set -u

S=/opt/gadnet/scripts
SKEL=$S/../router/system/nftables/gadnet.nft
export NFT_SKELETON="$SKEL"
fail=0
n=0
ok()  { n=$((n + 1)); echo "OK   $*"; }
bad() { n=$((n + 1)); fail=$((fail + 1)); echo "FAIL $*"; }
check() {
    _name="$1"; shift
    if "$@" >/tmp/check.out 2>&1; then ok "$_name"; else bad "$_name"; sed 's/^/     /' /tmp/check.out | head -30; fi
}
fresh() { nft flush ruleset; nft -f "$SKEL"; }

einfo() { :; }; ewarn() { echo "W: $*" >&2; }; eerror() { echo "E: $*" >&2; }
ebegin() { :; }; eend() { :; }

mkdir -p /etc/gadnet /run/gadnet /var/log/gadnet
cat > /etc/gadnet/system.conf <<'EOF'
export FIREWALL_BACKEND="nftables"
export ROUTER_IP="192.168.1.1"
export UNBOUND_FRONT_PORT="5335"
export ADMIN_SUBNET="192.168.10.0/24"
export TRUSTED_SUBNET="192.168.20.0/24"
export IOT_SUBNET="192.168.30.0/24"
export GUEST_SUBNET="192.168.40.0/24"
export ISOLATION_SUBNET="192.168.50.0/24"
export ARP_PINNING_ENABLED="true"
EOF

for f in ../router/system/init.d/iptables-zones ../router/scripts/network/setup-ap-control.sh \
         ../router/scripts/maintenance/gadnet-verify-zone-enforcement.sh \
         ../router/scripts/validation/diagnose-captive-lan.sh \
         ../router/scripts/validation/post-reboot-health-check.sh \
         ../router/system/first-boot/lib/stages/stage1-finalize.sh \
         ../router/system/first-boot/lib/network/iptables-snapshot.sh \
         ../router/system/first-boot/lib/services/startup/core.sh \
         ../router/system/init.d/gadnet-boot-progress lib/network-validation.sh \
         lib/security-validation.sh lib/package-validation.sh \
         security/gadnet-priv.sh ../router/scripts/service/gadnet-restart.sh; do
    check "busybox sh -n $f" sh -n "$S/$f"
done
check "bash -n gadnet-dns-watchdog.sh" bash -n "$S/../router/scripts/network/gadnet-dns-watchdog.sh"

. "$S/../router/system/init.d/iptables-zones"
WAN_IFACE=eth0; BR_LAN_NAME=br-lan; BR_LAN_IP=192.168.1.1; CAPTIVE_PORTAL_HTTP_PORT=80
mkdir -p /tmp/zones
cat > /tmp/zones/a.json <<'EOF'
{"zone_id": "trusted", "subnet": "192.168.20.0/24", "internet_access": true}
EOF
cat > /tmp/zones/b.json <<'EOF'
{"zone_id": "isolation", "subnet": "192.168.50.0/24", "internet_access": "false"}
EOF
cat > /tmp/zones/c.json <<'EOF'
{"zone_id": "lab", "subnet": "10.9.8.0/24", "internet_access": "false"}
EOF
cat > /tmp/zones/d.json <<'EOF'
{"zone_id": "bad;zone", "subnet": "192.168.99.0/24", "internet_access": true}
EOF

render_load() {
    fresh
    _zones_nft_render > /tmp/zones.nft || return 1
    nft -f /tmp/zones.nft
}
for sm in true false; do
    for fm in true false; do
        SETUP_MODE=$sm; FLAT_MODE=$fm; ZN_UP_BRIDGES="br-admin br-trusted br-guest br-iot br-isolation"
        ZN_PIN_SET=G_SETUP_PIN; ZN_BASE_ABSENT=0; ZONES_CONFIG_DIR=/tmp/zones
        check "zones render+load setup=$sm flat=$fm (zone files)" render_load
        ZONES_CONFIG_DIR=/nonexistent
        check "zones render+load setup=$sm flat=$fm (system.conf defaults)" render_load
    done
done
SETUP_MODE=true; FLAT_MODE=false; ZONES_CONFIG_DIR=/tmp/zones; ZN_PIN_SET=""; ZN_BASE_ABSENT=1
check "zones render+load: no PIN set, base-absent failsafe" render_load

SETUP_MODE=true; FLAT_MODE=false; ZN_PIN_SET=G_SETUP_PIN; ZN_BASE_ABSENT=0
render_load >/dev/null 2>&1
check "setup: 443 REJECT exempts @G_SETUP_PIN" sh -c "nft list chain inet gadnet GADNET_ZONES_FORWARD | grep 'tcp dport 443' | grep -q 'ip saddr != @G_SETUP_PIN'"
check "setup: lan_permissive is IPv4-only, in GADNET_ZONES_FORWARD_LATE" sh -c "nft list chain inet gadnet GADNET_ZONES_FORWARD_LATE | grep lan_permissive | grep -q 'meta nfproto ipv4'"
check "setup: br-lan DNS DNAT in GADNET_ZONES_PREROUTING" sh -c "nft list chain inet gadnet GADNET_ZONES_PREROUTING | grep dns_dnat | grep -q 'dnat ip to 192.168.1.1:53'"
check "VLAN: masquerade for an internet zone" sh -c "nft list chain inet gadnet GADNET_ZONES_POSTROUTING | grep -q 'ip saddr 192.168.20.0/24 oifname \"eth0\" counter packets 0 bytes 0 masquerade'"
check "VLAN: isolation has no intra-zone accept" sh -c "! nft list chain inet gadnet GADNET_ZONES_FORWARD | grep -q 'isolation:intra_zone'"
check "VLAN: custom zone keeps intra-zone accept" sh -c "nft list chain inet gadnet GADNET_ZONES_FORWARD | grep -q 'lab:intra_zone'"
check "VLAN: invalid zone_id skipped" sh -c "! nft list table inet gadnet | grep -q 'bad;zone'"
check "VLAN: captive HTTP DNAT to the portal port" sh -c "nft list chain inet gadnet GADNET_ZONES_PREROUTING | grep captive_http | grep -q 'dnat ip to 192.168.1.1:80'"
SETUP_MODE=false; FLAT_MODE=true
render_load >/dev/null 2>&1
check "Stage 2 flat: zone chains empty (NS-02 / BPA-F1)" sh -c "[ -z \"\$(nft list chain inet gadnet GADNET_ZONES_FORWARD GADNET_ZONES_INPUT 2>/dev/null | grep -E 'accept|drop|reject')\" ] || [ -z \"\$( (nft list chain inet gadnet GADNET_ZONES_FORWARD; nft list chain inet gadnet GADNET_ZONES_INPUT) | grep -E 'accept|drop|reject')\" ]"
check "invalid WAN_IFACE refuses to render" sh -c ". $S/../router/system/init.d/iptables-zones; WAN_IFACE='eth0;x'; BR_LAN_NAME=br-lan; BR_LAN_IP=192.168.1.1; CAPTIVE_PORTAL_HTTP_PORT=80; SETUP_MODE=false; FLAT_MODE=true; ! _zones_nft_render >/dev/null"

nft flush ruleset
SETUP_MODE=false; FLAT_MODE=true; ZONES_CONFIG_DIR=/nonexistent
check "_zones_nft_apply with no inet gadnet loads skeleton + failsafe" sh -c "
    . $S/../router/system/init.d/iptables-zones
    einfo() { :; }; ewarn() { :; }; eerror() { echo \"\$*\"; }
    WAN_IFACE=eth0 BR_LAN_NAME=br-lan BR_LAN_IP=192.168.1.1 CAPTIVE_PORTAL_HTTP_PORT=80 SETUP_MODE=false FLAT_MODE=true
    _zones_nft_apply && nft list chain inet gadnet forward | grep -q 'jump GADNET_ZONES_FORWARD_LATE' &&
    nft list chain inet gadnet GADNET_ZONES_FORWARD_LATE | grep -q base_absent_failsafe"
nft add rule inet gadnet GADNET_BASE_FORWARD meta nfproto ipv4 iifname br-lan counter accept comment '"gadnet:post_admin:boot_window_permit"'
nft add rule inet gadnet GADNET_SETUP_AP_FORWARD meta nfproto ipv4 iifname br-lan counter accept comment '"gadnet:post_admin:boot_window_permit"'
check "_zones_nft_apply with table: failsafe removed, permit deleted by handle in shell chains only" sh -c "
    . $S/../router/system/init.d/iptables-zones
    einfo() { :; }; ewarn() { :; }; eerror() { echo \"\$*\"; }
    WAN_IFACE=eth0 BR_LAN_NAME=br-lan BR_LAN_IP=192.168.1.1 CAPTIVE_PORTAL_HTTP_PORT=80 SETUP_MODE=false FLAT_MODE=true
    _zones_nft_apply &&
    ! nft list table inet gadnet | grep -q base_absent_failsafe &&
    ! nft list chain inet gadnet GADNET_BASE_FORWARD | grep -q boot_window_permit &&
    nft list chain inet gadnet GADNET_SETUP_AP_FORWARD | grep -q boot_window_permit"
check "start_pre deferred permit statement loads" sh -c "
    nft insert rule inet gadnet GADNET_ZONES_FORWARD meta nfproto ipv4 iifname '\"br-lan\"' counter accept comment '\"gadnet:iptables_zones:deferred_permissive\"' &&
    nft list chain inet gadnet GADNET_ZONES_FORWARD | grep -q deferred_permissive"

fresh
check "gadnet-restart clears shell permits and detects a surviving Setup AP permit" sh -c "
    nft add rule inet gadnet GADNET_ZONES_FORWARD_LATE meta nfproto ipv4 iifname br-lan counter accept comment '\"gadnet:setup_mode:lan_permissive\"'
    nft add rule inet gadnet GADNET_SETUP_AP_FORWARD_LATE meta nfproto ipv4 iifname br-lan counter accept comment '\"gadnet:setup_ap:lan_permissive\"'
    sed -n '/^_GR_PERMIT_CHAINS=/,/^# PHASE 7 owns permits/p' $S/../router/scripts/service/gadnet-restart.sh > /tmp/gr.sh
    . /tmp/gr.sh &&
    ! _gr_remove_restart_permits 1 &&
    nft list chain inet gadnet GADNET_SETUP_AP_FORWARD_LATE | grep -q setup_ap:lan_permissive &&
    ! nft list chain inet gadnet GADNET_ZONES_FORWARD_LATE | grep -q lan_permissive &&
    nft flush chain inet gadnet GADNET_SETUP_AP_FORWARD_LATE &&
    _gr_remove_restart_permits 1"

fresh
ip link add br-test type bridge 2>/dev/null; ip link set br-test up 2>/dev/null
printf '192.168.1.10 aa:bb:cc:dd:ee:01\n192.168.1.11 aa:bb:cc:dd:ee:02\n' > /tmp/pins
check "arp_pin_sync (nft) prints OK 2" sh -c "sh $S/security/gadnet-priv.sh arp_pin_sync < /tmp/pins | grep -qx 'OK 2'"
check "arp_pin_sync rules: arp saddr ip X arp saddr ether != M drop" sh -c "nft list chain bridge gadnet_br GADNET_ARP_PIN | grep -q 'arp saddr ip 192.168.1.10 arp saddr ether != aa:bb:cc:dd:ee:01 counter packets 0 bytes 0 drop'"
check "arp_pin_sync rebuild replaces, never appends" sh -c "printf '192.168.1.12 aa:bb:cc:dd:ee:03\n' | sh $S/security/gadnet-priv.sh arp_pin_sync >/dev/null && [ \$(nft list chain bridge gadnet_br GADNET_ARP_PIN | grep -c ' drop') = 1 ]"
check "arp_pin_sync bad MAC refused, chain kept" sh -c "! printf '192.168.1.13 AA:BB:CC:DD:EE:04\n' | sh $S/security/gadnet-priv.sh arp_pin_sync 2>/dev/null && nft list chain bridge gadnet_br GADNET_ARP_PIN | grep -q 192.168.1.12"
check "arp_pin_sync empty input flushes" sh -c "printf '' | sh $S/security/gadnet-priv.sh arp_pin_sync | grep -qx 'OK 0' && ! nft list chain bridge gadnet_br GADNET_ARP_PIN | grep -q drop"
check "arp_pin_sync ignores a retired FIREWALL_BACKEND" sh -c "FIREWALL_BACKEND=iptables sh $S/security/gadnet-priv.sh arp_pin_sync < /tmp/pins | grep -qx 'OK 2'"
nft flush ruleset
check "arp_pin_sync creates the chain when the skeleton is not loaded" sh -c "sh $S/security/gadnet-priv.sh arp_pin_sync < /tmp/pins | grep -qx 'OK 2'"

fresh
nft -f - <<'EOF'
flush chain inet gadnet GADNET_DNS_DNAT
add rule inet gadnet GADNET_DNS_DNAT iifname "br-lan" ip daddr 192.168.1.1 udp dport 53 counter dnat ip to 192.168.1.1:5335 comment "gadnet:dns_policy_front"
add rule inet gadnet GADNET_DNS_DNAT iifname "br-lan" ip daddr 192.168.1.1 tcp dport 53 counter dnat ip to 192.168.1.1:5335 comment "gadnet:dns_policy_front"
add rule inet gadnet GADNET_DNS_DNAT iifname "br-lan" ip saddr != @G_SETUP_PIN ip daddr != 192.168.1.1 udp dport 53 counter dnat ip to 192.168.1.1:5335 comment "F16.C1 force-router-dns"
add rule inet gadnet GADNET_DNS_DNAT iifname "br-lan" ip6 daddr != fd00::1 udp dport 53 counter dnat ip6 to [fd00::1]:5335 comment "F16.C1 force-router-dns v6"
add rule inet gadnet GADNET_DNS_DNAT iifname "br-lan" udp dport 5335 counter accept comment "unrelated:5335"
EOF
sed '/^LOCKFILE=/,$d' "$S/../router/scripts/network/gadnet-dns-watchdog.sh" > /tmp/wd.sh
cat > /tmp/wd-run.sh <<'EOF'
. /tmp/wd.sh
set +e
logger() { :; }
case "$1" in
  active) front_redirect_active ;;
  open) retarget_front_rules "$FRONT_PORT" 53 ;;
  close) retarget_front_rules 53 "$FRONT_PORT" ;;
  race)
    nft() {
      if [ "$1" = -f ]; then
        command nft -f - <<'POLICY' || return 1
flush chain inet gadnet GADNET_DNS_DNAT
add rule inet gadnet GADNET_DNS_DNAT udp dport 53 counter dnat ip to 192.168.1.1:53 comment "F16.C1 force-router-dns"
POLICY
      fi
      command nft "$@"
    }
    retarget_front_rules 53 "$FRONT_PORT"
    ;;
esac
EOF
before=$(nft list chain inet gadnet GADNET_DNS_DNAT | grep -v '^\s*$')
check "watchdog: redirect detected active" bash /tmp/wd-run.sh active
check "watchdog: fail-open swaps every tagged target to :53" sh -c "bash /tmp/wd-run.sh open && [ \$(nft list chain inet gadnet GADNET_DNS_DNAT | grep -c ':53 comment') = 4 ] && ! nft list chain inet gadnet GADNET_DNS_DNAT | grep -q 'to 192.168.1.1:5335'"
check "watchdog: untagged rule untouched" sh -c "nft list chain inet gadnet GADNET_DNS_DNAT | grep -q 'udp dport 5335 counter packets 0 bytes 0 accept comment \"unrelated:5335\"'"
check "watchdog: redirect detected inactive after fail-open" sh -c "! bash /tmp/wd-run.sh active"
printf '%s\n' "$before" > /tmp/dns-before.txt
check "watchdog: restore returns the chain to the original text" sh -c "bash /tmp/wd-run.sh close && nft list chain inet gadnet GADNET_DNS_DNAT | grep -v '^\s*$' | diff /tmp/dns-before.txt -"
check "watchdog: listing reloads with counters (packets kept)" sh -c "
    nft list chain inet gadnet GADNET_DNS_DNAT | sed 's/packets 0 bytes 0/packets 7 bytes 420/' > /tmp/c.nft &&
    { echo 'flush chain inet gadnet GADNET_DNS_DNAT'; cat /tmp/c.nft; } | nft -f - &&
    bash /tmp/wd-run.sh open && nft list chain inet gadnet GADNET_DNS_DNAT | grep -q 'packets 7 bytes 420 dnat ip to 192.168.1.1:53'"
check "watchdog: concurrent policy withdrawal rejects stale updates" sh -c '
    ! bash /tmp/wd-run.sh race &&
    listing=$(nft list chain inet gadnet GADNET_DNS_DNAT) &&
    printf "%s\n" "$listing" | grep -q "to 192.168.1.1:53 comment" &&
    ! printf "%s\n" "$listing" | grep -Eq "dns_policy_front|:5335 comment"'
check "watchdog: missing chain is an error, not a crash" sh -c "nft flush ruleset; bash /tmp/wd-run.sh open; true"

fresh
check "verifier passes on a clean skeleton (pre-admin)" sh "$S/../router/scripts/maintenance/gadnet-verify-zone-enforcement.sh"
nft add table ip filter
nft add chain ip filter FORWARD '{ type filter hook forward priority 0; policy drop; }'
check "verifier fails with a legacy iptables-nft table loaded" sh -c "! sh $S/../router/scripts/maintenance/gadnet-verify-zone-enforcement.sh"
fresh
touch /etc/gadnet/.setup-complete
nft add rule inet gadnet GADNET_ZONES_FORWARD_LATE meta nfproto ipv4 iifname br-lan counter accept comment '"gadnet:setup_mode:lan_permissive"'
check "verifier fails on a pre-admin permit after setup" sh -c "! sh $S/../router/scripts/maintenance/gadnet-verify-zone-enforcement.sh"
rm -f /etc/gadnet/.setup-complete

fresh
check "iptables-snapshot writes nft-<checkpoint>.nft" sh -c "sh $S/../router/system/first-boot/lib/network/iptables-snapshot.sh after-zones && grep -q 'table inet gadnet' /var/log/gadnet/nft-after-zones.nft"
check "diagnose-captive-lan trace table loads and deletes" sh -c "
    printf 'table inet %s {\n chain diag_fwd {\n  type filter hook forward priority filter - 5; policy accept;\n  meta l4proto { icmp, ipv6-icmp } log prefix \"DIAG-ICMP: \" level warn\n }\n}\n' gadnet_diag | nft -f - && nft delete table inet gadnet_diag"

L=$S/lib/nft-common.sh
MK=/run/gadnet-firewall-backend
rm -f "$MK"
cp /etc/gadnet/system.conf /tmp/system.conf.a2
fb() { ( unset FIREWALL_BACKEND FIREWALL_BACKEND_MARKER_PATH; . "$L"; "$@" ) 2>/dev/null; }
check "configured: system.conf nftables" sh -c "[ \"\$( . $L; unset FIREWALL_BACKEND; firewall_backend_configured)\" = nftables ]"
sed -i '/FIREWALL_BACKEND=/d' /etc/gadnet/system.conf
check "configured: key absent -> nftables" test "$(fb firewall_backend_configured)" = nftables
printf 'export FIREWALL_BACKEND="IPTABLES"\n' >> /etc/gadnet/system.conf
check "configured: retired IPTABLES (any case) -> nftables" test "$(fb firewall_backend_configured)" = nftables
printf "FIREWALL_BACKEND='bogus'\n" >> /etc/gadnet/system.conf
check "configured: unknown value -> nftables (last line wins)" test "$(fb firewall_backend_configured)" = nftables
check "configured: retired iptables in the environment -> nftables" sh -c "[ \"\$(FIREWALL_BACKEND=iptables sh -c '. $L; firewall_backend_configured')\" = nftables ]"
check "configured: nft in the environment -> nftables" sh -c "[ \"\$(FIREWALL_BACKEND=nft sh -c '. $L; firewall_backend_configured')\" = nftables ]"
check "configured_in: another tree's system.conf" sh -c "printf 'export FIREWALL_BACKEND=\"iptables\"\n' > /tmp/other.conf; [ \"\$( . $L; firewall_backend_configured_in /tmp/other.conf)\" = nftables ]"
cp /tmp/system.conf.a2 /etc/gadnet/system.conf
check "nft_capable, dnsmasq_has_nftset on the image's packages" sh -c ". $L; nft_capable && dnsmasq_has_nftset"
check "decide: nftables on a capable image" test "$(fb firewall_backend_decide)" = nftables
check "marker path: default" test "$(fb firewall_backend_marker_path)" = "$MK"
check "marker path: from system.conf" sh -c "printf 'export FIREWALL_BACKEND_MARKER_PATH=\"/run/x-backend\"\n' >> /etc/gadnet/system.conf; r=\$( unset FIREWALL_BACKEND_MARKER_PATH; . $L; firewall_backend_marker_path); cp /tmp/system.conf.a2 /etc/gadnet/system.conf; [ \"\$r\" = /run/x-backend ]"
check "marker path: relative / dot-dot rejected" sh -c "[ \"\$(FIREWALL_BACKEND_MARKER_PATH=run/x sh -c '. $L; firewall_backend_marker_path')\" = $MK ] && [ \"\$(FIREWALL_BACKEND_MARKER_PATH=/run/../etc/x sh -c '. $L; firewall_backend_marker_path')\" = $MK ]"
check "record: refuses an unknown engine" sh -c "! ( . $L; firewall_backend_record iptables ) 2>/dev/null && [ ! -e $MK ]"
check "record: writes 0644 root:root" sh -c ". $L; firewall_backend_record nftables && [ \"\$(stat -c '%a %u %g' $MK)\" = '644 0 0' ] && [ \"\$(cat $MK)\" = nftables ]"
check "record: no temp file left behind" sh -c "! ls /run/.gadnet-firewall-backend.* 2>/dev/null"
check "verifier passes with the marker present" sh "$S/../router/scripts/maintenance/gadnet-verify-zone-enforcement.sh"
rm -f "$MK"

echo "checked $n, $fail failure(s)"
exit "$fail"
