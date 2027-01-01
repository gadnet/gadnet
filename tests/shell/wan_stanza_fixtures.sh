#!/bin/sh

LIB="${1:-scripts/lib}"
FAILED=0
# shellcheck disable=SC1090
. "$LIB/wan-stanza.sh"

has() {
    case "$2" in
        *"$3"*) echo "  PASS  $1" ;;
        *) echo "  FAIL  $1 (missing: $3)"; FAILED=$((FAILED + 1)) ;;
    esac
}
lacks() {
    case "$2" in
        *"$3"*) echo "  FAIL  $1 (unexpected: $3)"; FAILED=$((FAILED + 1)) ;;
        *) echo "  PASS  $1" ;;
    esac
}

out=$(WAN_MODE=dhcp gadnet_wan_stanza eth0)
has "dhcp" "$out" "iface eth0 inet dhcp"
lacks "dhcp-no-vlan" "$out" "type vlan"

out=$(WAN_MODE=static WAN_STATIC_ADDRESS=198.51.100.7/29 WAN_STATIC_GATEWAY=198.51.100.1 gadnet_wan_stanza eth0)
has "static-addr" "$out" "address 198.51.100.7"
has "static-mask" "$out" "netmask 255.255.255.248"
has "static-gw" "$out" "gateway 198.51.100.1"

out=$(WAN_MODE=dhcp WAN_VLAN_ID=35 gadnet_wan_stanza enx00e04c680001)
has "vlan-dev" "$out" "iface wanv35 inet dhcp"
has "vlan-create" "$out" "ip link add link enx00e04c680001 name wanv35 type vlan id 35"
has "vlan-raw-manual" "$out" "iface enx00e04c680001 inet manual"
has "vlan-cleanup" "$out" "post-down ip link del wanv35"

out=$(WAN_MODE=pppoe WAN_VLAN_ID=35 WAN_MAC_CLONE=02:11:22:33:44:55 WAN_PORT_MAC=aa:aa:aa:aa:aa:01 gadnet_wan_stanza eth0)
has "pppoe-iface" "$out" "iface ppp0 inet manual"
has "pppoe-up" "$out" "up /usr/sbin/pppd call gadnet-wan"
has "pppoe-vlan-under" "$out" "name wanv35 type vlan id 35"
has "clone-before-vlan" "$out" "ip link set eth0 address 02:11:22:33:44:55; fi"
has "clone-only-on-its-port" "$out" 'pre-up if [ "$(cat /sys/class/net/eth0/address)" = aa:aa:aa:aa:aa:01 ]; then'

peers=$(WAN_PPPOE_USER=user@isp WAN_PPPOE_PASSWORD=S3cretValue9 gadnet_wan_pppoe_peers wanv35)
has "peers-plugin" "$peers" "plugin pppoe.so"
has "peers-nic" "$peers" "nic-wanv35"
has "peers-unit" "$peers" "unit 0"
has "peers-mtu-default" "$peers" "mtu 1492"
has "peers-user" "$peers" 'user "user@isp"'
lacks "peers-no-password" "$peers" "S3cretValue9"
lacks "peers-no-peerdns" "$peers" "usepeerdns"

out=$(WAN2_MODE=dhcp gadnet_wan_stanza eth1 backup standby)
has "standby-dhcp-manual" "$out" "iface eth1 inet manual"
has "standby-dhcp-script" "$out" "-s /opt/gadnet/scripts/network/wan-standby-udhcpc.sh"
lacks "standby-dhcp-no-dhcp-method" "$out" "inet dhcp"

out=$(WAN2_MODE=static WAN2_STATIC_ADDRESS=192.0.2.10/24 WAN2_STATIC_GATEWAY=192.0.2.1 gadnet_wan_stanza eth1 backup standby)
has "standby-static-addr" "$out" "ip addr replace 192.0.2.10/24 dev eth1"
lacks "standby-static-no-gateway" "$out" "gateway"

out=$(WAN_MODE=pppoe WAN_VLAN_ID=35 gadnet_wan_stanza eth0 primary standby)
has "standby-pppoe-ppp1" "$out" "iface ppp1 inet manual"
has "standby-pppoe-peers" "$out" "pppd call gadnet-wan-standby"

out=$(WAN_MODE=pppoe WAN_VLAN_ID=35 WAN_MAC_CLONE=02:11:22:33:44:55 WAN2_MODE=dhcp gadnet_wan_stanza eth1 backup active)
has "backup-active-dhcp" "$out" "iface eth1 inet dhcp"
lacks "backup-no-vlan" "$out" "wanv35"
lacks "backup-no-clone" "$out" "02:11:22:33:44:55"

peers=$(WAN_PPPOE_USER=u gadnet_wan_pppoe_peers wanv35 standby)
has "standby-peers-unit" "$peers" "unit 1"
has "standby-peers-noroute" "$peers" "nodefaultroute"
lacks "standby-peers-no-replace" "$peers" "replacedefaultroute"

has "profile-primary" "$(WAN_PRIMARY_MAC=AA:AA:AA:AA:AA:01 gadnet_wan_profile_of aa:aa:aa:aa:aa:01)" "primary"
has "profile-backup" "$(WAN_PRIMARY_MAC=aa:aa:aa:aa:aa:01 gadnet_wan_profile_of aa:aa:aa:aa:aa:02)" "backup"

echo "== NP-26: system.conf values never reach root ifupdown unchecked =="
refused() {
    if [ "$2" -ne 0 ]; then echo "  PASS  $1"; else echo "  FAIL  $1 (rendered)"; FAILED=$((FAILED + 1)); fi
}
out=$(WAN_MODE=static WAN_STATIC_ADDRESS='198.51.100.7/29;touch /tmp/x' gadnet_wan_stanza eth0 2>/dev/null); rc=$?
refused "np26-static-addr-refused" "$rc"
lacks "np26-static-addr-not-emitted" "$out" "touch"
out=$(WAN_MODE=static WAN_STATIC_ADDRESS=198.51.100.7/29 WAN_STATIC_GATEWAY='198.51.100.1 && reboot' gadnet_wan_stanza eth0 2>/dev/null); rc=$?
refused "np26-gateway-refused" "$rc"
out=$(WAN2_MODE=static WAN2_STATIC_ADDRESS='192.0.2.10/24|id' gadnet_wan_stanza eth1 backup standby 2>/dev/null); rc=$?
refused "np26-wan2-addr-refused" "$rc"
out=$(WAN_MODE='dhcp;id' gadnet_wan_stanza eth0 2>/dev/null); rc=$?
refused "np26-mode-refused" "$rc"
out=$(WAN_VLAN_ID=5000 gadnet_wan_stanza eth0 2>/dev/null); rc=$?
refused "np26-vlan-range-refused" "$rc"
out=$(WAN_MODE=pppoe WAN_PPPOE_MTU='1492;id' gadnet_wan_stanza eth0 2>/dev/null); rc=$?
refused "np26-mtu-refused-for-pppoe" "$rc"
out=$(gadnet_wan_stanza 'eth0;id' 2>/dev/null); rc=$?
refused "np26-port-name-refused" "$rc"
out=$(WAN_MODE=dhcp WAN_MAC_CLONE='02:11:22:33:44:55;reboot' WAN_PORT_MAC=aa:aa:aa:aa:aa:01 gadnet_wan_stanza eth0 2>/dev/null)
has "np26-bad-clone-dropped-renders" "$out" "iface eth0 inet dhcp"
lacks "np26-bad-clone-not-emitted" "$out" "reboot"
out=$(WAN_MODE=dhcp WAN_MAC_CLONE=02:11:22:33:44:55 gadnet_wan_stanza eth0 2>/dev/null)
lacks "np26-clone-without-port-mac-dropped" "$out" "02:11:22:33:44:55"
out=$(WAN_MODE=dhcp WAN_MAC_CLONE=03:11:22:33:44:55 WAN_PORT_MAC=aa:aa:aa:aa:aa:01 gadnet_wan_stanza eth0 2>/dev/null)
lacks "np26-multicast-clone-dropped" "$out" "03:11:22:33:44:55"
out=$(WAN_MODE=dhcp WAN_STATIC_ADDRESS='junk;id' gadnet_wan_stanza eth0 2>/dev/null)
has "np26-unused-static-addr-ignored" "$out" "iface eth0 inet dhcp"
out=$(DEFAULT_HOSTNAME='gw;reboot' gadnet_wan_stanza eth0 2>/dev/null)
has "np26-hostname-fallback" "$out" "hostname gadnet"
out=$(DEFAULT_HOSTNAME=gadnet.lan gadnet_wan_stanza eth0 2>/dev/null)
has "np26-hostname-kept" "$out" "hostname gadnet.lan"

echo "== NP-31: peers files follow the resolved port =="
PEERS_DIR="${TMPDIR:-/tmp}/gadnet-peers-fixture.$$"
rm -rf "$PEERS_DIR"
gadnet_iface_mac() { case "$1" in eth2) echo aa:aa:aa:aa:aa:03 ;; *) echo aa:aa:aa:aa:aa:09 ;; esac; }
msg=$(WAN_MODE=pppoe WAN_PPPOE_USER=u@isp WAN_PRIMARY_MAC=aa:aa:aa:aa:aa:03 gadnet_wan_write_peers "$PEERS_DIR" eth1 eth2)
has "np31-peers-msg" "$msg" "nic-eth2"
has "np31-peers-active" "$(cat "$PEERS_DIR/gadnet-wan" 2>/dev/null)" "nic-eth2"
has "np31-peers-standby" "$(cat "$PEERS_DIR/gadnet-wan-standby" 2>/dev/null)" "nic-eth2"
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) ;;
    *) has "np31-peers-mode" "$(ls -l "$PEERS_DIR/gadnet-wan" | cut -c1-10)" "-rw-------" ;;
esac
msg=$(WAN_MODE=pppoe WAN_PPPOE_USER='u";reboot' gadnet_wan_write_peers "$PEERS_DIR" eth3 ""); rc=$?
refused "np31-bad-user-refused" "$rc"
has "np31-bad-user-keeps-old" "$(cat "$PEERS_DIR/gadnet-wan")" "nic-eth2"
msg=$(WAN_MODE=pppoe WAN_PPPOE_USER=u@isp WAN_PPPOE_MTU=1500 WAN_PRIMARY_MAC=aa:aa:aa:aa:aa:03 gadnet_wan_write_peers "$PEERS_DIR" eth1 eth2)
has "pppoe01-stored-1500-dialled-as-1492" "$(cat "$PEERS_DIR/gadnet-wan")" "mtu 1492"
lacks "pppoe01-no-1500" "$(cat "$PEERS_DIR/gadnet-wan")" "1500"
has "pppoe01-logged" "$msg" "using 1492"
msg=$(WAN_MODE=dhcp gadnet_wan_write_peers "$PEERS_DIR" eth3 ""); rc=$?
has "np31-dhcp-no-op" "$rc:$(cat "$PEERS_DIR/gadnet-wan")" "0:"
rm -rf "$PEERS_DIR"

has "netmask-24" "$(gadnet_wan_netmask 24)" "255.255.255.0"
has "netmask-31" "$(gadnet_wan_netmask 31)" "255.255.255.254"

if [ "$FAILED" -eq 0 ]; then
    echo "ALL WAN STANZA FIXTURES PASS"
    exit 0
fi
echo "$FAILED FIXTURE(S) FAILED"
exit 1
