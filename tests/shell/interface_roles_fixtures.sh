#!/bin/sh

LIB="${1:-scripts/lib/interface-roles.sh}"
ROOT="${2:-${TMPDIR:-/tmp}/gadnet-iface-fixtures}"
FAILED=0

mkfixture() {
    rm -rf "$ROOT"
    mkdir -p "$ROOT/class/net"
}

add_wired() {
    _d="$ROOT/class/net/$1"
    mkdir -p "$_d"
    echo 1 > "$_d/type"
    echo "$3" > "$_d/carrier"
    [ -n "${4:-}" ] && echo "$4" > "$_d/address"
    case "$2" in
        usb)
            mkdir -p "$ROOT/devices/platform/axi/pcie/usb1/1-1"
            ln -sf "$ROOT/devices/platform/axi/pcie/usb1/1-1" "$_d/device"
            ;;
        pci)
            mkdir -p "$ROOT/devices/platform/axi/pci0000_00/0000_00_00_0"
            ln -sf "$ROOT/devices/platform/axi/pci0000_00/0000_00_00_0" "$_d/device"
            ;;
        *)
            mkdir -p "$ROOT/devices/platform/soc/nic"
            ln -sf "$ROOT/devices/platform/soc/nic" "$_d/device"
            ;;
    esac
}

add_wired_down() {
    add_wired "$@"
    rm -f "$ROOT/class/net/$1/carrier"
    echo "$3" > "$ROOT/class/net/$1/.cable"
}

ip() {
    echo "ip $*" >> "$ROOT/ip.log"
    if [ "$1" = "link" ] && [ "$2" = "set" ] && [ "$3" = "dev" ] && [ "$5" = "up" ]; then
        [ -f "$ROOT/class/net/$4/.cable" ] && cp "$ROOT/class/net/$4/.cable" "$ROOT/class/net/$4/carrier"
    fi
    if [ "$1" = "link" ] && [ "$2" = "set" ] && [ "$3" = "dev" ] && [ "$5" = "address" ]; then
        echo "$6" > "$ROOT/class/net/$4/address"
    fi
    return 0
}

sleep() {
    echo "sleep $*" >> "$ROOT/sleep.log"
    if [ -n "${LATE_ADD:-}" ]; then
        # shellcheck disable=SC2086
        add_wired $LATE_ADD
        LATE_ADD=""
    fi
    return 0
}

add_wireless() {
    _d="$ROOT/class/net/$1"
    mkdir -p "$_d/wireless"
    echo 1 > "$_d/type"
    echo 0 > "$_d/carrier"
}

add_virtual() {
    _d="$ROOT/class/net/$1"
    mkdir -p "$_d"
    echo "${2:-1}" > "$_d/type"
    echo 0 > "$_d/carrier"
}

run() {
    (
        GADNET_SYSFS_ROOT="$ROOT"
        GADNET_IFACE_CONF="$ROOT/iface.conf"
        export GADNET_SYSFS_ROOT GADNET_IFACE_CONF
        unset WAN_INTERFACE LAN_INTERFACES_PIN SETUP_AP_INTERFACE WAN_PROBE_EXCLUDE
        SINGLE_NIC_NO_WIFI_ROLE="${SINGLE_NIC_NO_WIFI_ROLE:-lan}"
        IFACE_USB_SETTLE_GRACE_SEC=0
        export SINGLE_NIC_NO_WIFI_ROLE IFACE_USB_SETTLE_GRACE_SEC
        # shellcheck disable=SC1090
        . "$LIB"
        gadnet_iface_resolve_roles --no-probe 2>/dev/null
        echo "topology=$IFACE_TOPOLOGY|status=$IFACE_DETECT_STATUS|wan=$WAN_IFACE|lan=$LAN_INTERFACES|ap=$SETUP_AP_INTERFACE|wired=$WIRED_INTERFACES"
    )
}

run_pins() {
    (
        GADNET_SYSFS_ROOT="$ROOT"
        GADNET_IFACE_CONF="$ROOT/iface.conf"
        export GADNET_SYSFS_ROOT GADNET_IFACE_CONF
        unset WAN_INTERFACE LAN_INTERFACES_PIN SETUP_AP_INTERFACE WAN_PROBE_EXCLUDE
        [ -n "${T_WAN_INTERFACE:-}" ] && WAN_INTERFACE="$T_WAN_INTERFACE"
        [ -n "${T_LAN_PIN:-}" ] && LAN_INTERFACES_PIN="$T_LAN_PIN"
        WAN_CARRIER_WAIT_SECONDS="${WAN_CARRIER_WAIT_SECONDS:-0}"
        export WAN_INTERFACE LAN_INTERFACES_PIN WAN_CARRIER_WAIT_SECONDS
        export IFACE_BOOT_RESOLVE IFACE_SAVED_WAN_MAC WAN_LATE_ADAPTER_WAIT_SECONDS
        if [ "${MARKER:-0}" = "1" ]; then
            : > "$ROOT/setup-complete"
        else
            rm -f "$ROOT/setup-complete"
        fi
        SETUP_COMPLETE_MARKER="$ROOT/setup-complete"
        IFACE_USB_SETTLE_GRACE_SEC=0
        export SETUP_COMPLETE_MARKER IFACE_USB_SETTLE_GRACE_SEC PORT_ROLE_PINS PORT_TRUNK_CONFIG
        export PORT_PINS_SEEDED IFACE_ROLE_AUTO_DETECT
        export WAN_MODE WAN_VLAN_ID WAN_MAC_CLONE WAN_PORT_MAC WAN_PRIMARY_MAC
        # shellcheck disable=SC1090
        . "$LIB"
        gadnet_iface_resolve_roles --no-probe 2>/dev/null
        _l3=""
        [ "$WAN_L3_IFACE" != "$WAN_IFACE" ] && _l3="$WAN_L3_IFACE"
        echo "wan=$WAN_IFACE|lan=$LAN_INTERFACES|pending=$PENDING_INTERFACES|off=$DISABLED_INTERFACES|trunk=$TRUNK_INTERFACE${ZONE_INTERFACES:+|zone=$ZONE_INTERFACES}${_l3:+|l3=$_l3}${STANDBY_WAN_IFACE:+|standby=$STANDBY_WAN_IFACE/$STANDBY_WAN_L3_IFACE}"
    )
}

check() {
    _name="$1"
    _want="$2"
    _got="$3"
    if [ "$_want" = "$_got" ]; then
        echo "  PASS  $_name"
    else
        echo "  FAIL  $_name"
        echo "        want: $_want"
        echo "        got:  $_got"
        FAILED=$((FAILED + 1))
    fi
}

echo "== dual-NIC baseboard (must behave exactly as before) =="
mkfixture
add_wired end0 pci 1
add_wired eth1 usb 1
add_wired eth2 usb 0
add_wireless wlan0
add_virtual lo 772
add_virtual br-lan
check "dual-nic" \
    "topology=wan+lan|status=ok|wan=end0|lan=eth1 eth2|ap=wlan0|wired=end0 eth1 eth2" \
    "$(run)"

echo "== numeric-aware ordering: eth1 must not swallow eth10 =="
mkfixture
add_wired eth0 pci 1
add_wired eth1 usb 0
add_wired eth2 usb 0
add_wired eth10 usb 0
check "eth10-survives" \
    "topology=wan+lan|status=ok|wan=eth0|lan=eth1 eth2 eth10|ap=|wired=eth0 eth1 eth2 eth10" \
    "$(run)"

echo "== bare Pi, no cable, radio present =="
mkfixture
add_wired end0 pci 0
add_wireless wlan0
check "wifi-only" \
    "topology=wifi-only|status=ok|wan=|lan=|ap=wlan0|wired=end0" \
    "$(run)"

echo "== bare Pi, cable in the built-in NIC =="
mkfixture
add_wired end0 pci 1
add_wireless wlan0
check "wan+wifi" \
    "topology=wan+wifi|status=ok|wan=end0|lan=|ap=wlan0|wired=end0" \
    "$(run)"

echo "== USB adapter under its predictable name =="
mkfixture
add_wired enx001122334455 usb 1
add_wireless wlan0
check "enx-as-wan" \
    "topology=wan+wifi|status=ok|wan=enx001122334455|lan=|ap=wlan0|wired=enx001122334455" \
    "$(run)"

echo "== built-in outranks USB for the uplink =="
mkfixture
add_wired end0 pci 1
add_wired enxAABBCCDDEEFF usb 1
add_wireless wlan0
check "builtin-outranks-usb" \
    "topology=wan+lan|status=ok|wan=end0|lan=enxAABBCCDDEEFF|ap=wlan0|wired=end0 enxAABBCCDDEEFF" \
    "$(run)"

echo "== one USB NIC and no radio: admin reachability wins =="
mkfixture
add_wired enx001122334455 usb 1
check "lan-only" \
    "topology=lan-only|status=ok|wan=|lan=enx001122334455|ap=|wired=enx001122334455" \
    "$(run)"

echo "== same hardware, operator asked for an uplink instead =="
mkfixture
add_wired enx001122334455 usb 1
check "wan-only" \
    "topology=wan-only|status=ok|wan=enx001122334455|lan=|ap=|wired=enx001122334455" \
    "$(SINGLE_NIC_NO_WIFI_ROLE=wan run)"

echo "== radio only, no wired port at all =="
mkfixture
add_wireless wlan0
check "radio-only" \
    "topology=wifi-only|status=ok|wan=|lan=|ap=wlan0|wired=" \
    "$(run)"

echo "== nothing usable: reported, never fatal =="
mkfixture
add_virtual lo 772
add_virtual br-lan
check "none" \
    "topology=none|status=failed|wan=|lan=|ap=|wired=" \
    "$(run)"

echo "== bridges, veth, ifb and VLAN children are never ports =="
mkfixture
add_wired eth0 pci 1
add_wired eth1 usb 0
add_virtual eth1.100
add_virtual br-guest
add_virtual veth0
add_virtual ifb0
add_virtual ifb-lan
check "virtual-excluded" \
    "topology=wan+lan|status=ok|wan=eth0|lan=eth1|ap=|wired=eth0 eth1" \
    "$(run)"

echo "== an authoritative empty LAN set is written as empty, not defaulted =="
mkfixture
add_wired end0 pci 0
add_wireless wlan0
CONF_OUT=$(
    GADNET_SYSFS_ROOT="$ROOT" GADNET_IFACE_CONF="$ROOT/iface.conf" \
    IFACE_USB_SETTLE_GRACE_SEC=0 \
    sh -c '. "$1"; gadnet_iface_resolve_roles --no-probe 2>/dev/null; gadnet_iface_write_conf; cat "$GADNET_IFACE_CONF"' _ "$LIB"
)
case "$CONF_OUT" in
    *"LAN_INTERFACES=''"*) LAN_LINE="empty" ;;
    *) LAN_LINE="NOT-EMPTY" ;;
esac
case "$CONF_OUT" in
    *"IFACE_DETECT_STATUS='ok'"*) STATUS_LINE="ok" ;;
    *) STATUS_LINE="NOT-OK" ;;
esac
check "conf-authoritative-empty" "empty/ok" "$LAN_LINE/$STATUS_LINE"

case "$CONF_OUT" in
    *eth1*) check "conf-no-phantom" "clean" "PHANTOM-eth1" ;;
    *) check "conf-no-phantom" "clean" "clean" ;;
esac

echo "== port pins: a USB adapter chosen as the uplink (MAC, any case) =="
mkfixture
add_wired end0 pci 1 aa:aa:aa:aa:aa:01
add_wired enx00e04c680001 usb 1 00:e0:4c:68:00:01
check "pin-usb-wan"     "wan=enx00e04c680001|lan=end0|pending=|off=|trunk="     "$(PORT_ROLE_PINS="00:E0:4C:68:00:01=wan" run_pins)"

echo "== port pins: an unused port joins nothing =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
check "pin-off"     "wan=eth0|lan=|pending=|off=eth1|trunk="     "$(PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=off" run_pins)"

echo "== port pins: after setup an unapproved port waits =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
add_wired eth2 usb 1 aa:aa:aa:aa:aa:03
check "pin-gate-pending"     "wan=eth0|lan=eth1|pending=eth2|off=|trunk="     "$(MARKER=1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"

echo "== port pins: before setup the same port serves the LAN =="
check "pin-stage1-open"     "wan=eth0|lan=eth1 eth2|pending=|off=|trunk="     "$(MARKER=0 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"

echo "== port pins: LAN-pinned ports are never picked as the uplink =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
check "pin-lan-never-wan"     "wan=|lan=eth0 eth1|pending=|off=|trunk=eth1"     "$(MARKER=1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=lan aa:aa:aa:aa:aa:02=trunk" run_pins)"

echo "== zones on ports: access and extra trunks never join br-lan =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
add_wired eth2 usb 1 aa:aa:aa:aa:aa:03
add_wired eth3 usb 1 aa:aa:aa:aa:aa:04
add_wired eth4 usb 1 aa:aa:aa:aa:aa:05
check "zone-ports" \
    "wan=eth0|lan=eth3 eth4|pending=|off=|trunk=eth4|zone=eth1 eth2" \
    "$(MARKER=1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=zone:iot aa:aa:aa:aa:aa:03=trunk aa:aa:aa:aa:aa:04=trunk aa:aa:aa:aa:aa:05=trunk" PORT_TRUNK_CONFIG="aa:aa:aa:aa:aa:03=native:guest;tagged:iot/30 aa:aa:aa:aa:aa:04=native:lan;tagged:iot/30" run_pins)"

echo "== WAN over an operator VLAN, PPPoE, and a cloned MAC =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
add_virtual wanv35
add_virtual ppp0 512
check "wan-vlan" \
    "wan=eth0|lan=eth1|pending=|off=|trunk=|l3=wanv35" \
    "$(MARKER=1 WAN_VLAN_ID=35 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"
check "wan-pppoe-over-vlan" \
    "wan=eth0|lan=eth1|pending=|off=|trunk=|l3=ppp0" \
    "$(MARKER=1 WAN_MODE=pppoe WAN_VLAN_ID=35 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"
echo "02:11:22:33:44:55" > "$ROOT/class/net/eth0/address"
check "wan-mac-clone-keeps-identity" \
    "wan=eth0|lan=eth1|pending=|off=|trunk=" \
    "$(MARKER=1 WAN_MAC_CLONE=02:11:22:33:44:55 WAN_PORT_MAC=aa:aa:aa:aa:aa:01 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"

echo "== spare uplink: primary PPPoE active, LTE port on standby =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
add_wired eth2 usb 1 aa:aa:aa:aa:aa:03
check "failover-normal" \
    "wan=eth0|lan=eth2|pending=|off=|trunk=|l3=ppp0|standby=eth1/eth1" \
    "$(MARKER=1 WAN_MODE=pppoe WAN_PRIMARY_MAC=aa:aa:aa:aa:aa:01 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=wan2 aa:aa:aa:aa:aa:03=lan" run_pins)"

echo "== spare uplink carrying the traffic, provider link on standby =="
check "failover-swapped" \
    "wan=eth1|lan=eth2|pending=|off=|trunk=|standby=eth0/ppp1" \
    "$(MARKER=1 WAN_MODE=pppoe WAN_PRIMARY_MAC=aa:aa:aa:aa:aa:01 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan2 aa:aa:aa:aa:aa:02=wan aa:aa:aa:aa:aa:03=lan" run_pins)"

echo "== port pins: no uplink at all, an unapproved port with a cable takes it =="
mkfixture
add_wired_down eth0 pci 0 aa:aa:aa:aa:aa:01
add_wired_down eth1 usb 1 aa:aa:aa:aa:aa:02
add_wired_down eth2 usb 0 aa:aa:aa:aa:aa:03
check "pin-gate-orphan-uplink"     "wan=eth1|lan=eth0|pending=eth2|off=|trunk="     "$(MARKER=1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=lan" run_pins)"
IPLOG=$(tr '\n' ';' < "$ROOT/ip.log")
check "np02-raise-order" \
    "ip link set dev eth1 addrgenmode none;ip link set dev eth1 up;ip link set dev eth2 addrgenmode none;ip link set dev eth2 up;" \
    "$IPLOG"

echo "== port pins: no pins yet means no gate (an update strands nothing) =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
check "pin-unseeded-no-gate"     "wan=eth0|lan=eth1|pending=|off=|trunk="     "$(MARKER=1 PORT_ROLE_PINS="" run_pins)"

echo "== set up over Wi-Fi only: seeded with nothing to pin still holds new ports back =="
mkfixture
add_wireless wlan0
add_wired eth0 builtin 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
check "wifi-only-seeded-gate"     "wan=eth0|lan=|pending=eth1|off=|trunk="     "$(MARKER=1 PORT_ROLE_PINS="" PORT_PINS_SEEDED=true run_pins)"
mkfixture
add_wireless wlan0
add_wired eth0 builtin 0 aa:aa:aa:aa:aa:01
check "wifi-only-seeded-dark-port"     "wan=|lan=|pending=eth0|off=|trunk="     "$(MARKER=1 PORT_ROLE_PINS="" PORT_PINS_SEEDED=true run_pins)"
check "wifi-only-unseeded-stage1"     "wan=|lan=|pending=|off=|trunk="     "$(MARKER=0 PORT_ROLE_PINS="" PORT_PINS_SEEDED=true run_pins)"

echo "== two ports matching one WAN pin: the second is held back, never bridged =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
add_wired eth2 usb 1 aa:aa:aa:aa:aa:02
check "dup-wan-pin-not-bridged"     "wan=eth1|lan=eth0|pending=|off=eth2|trunk="     "$(MARKER=1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=lan aa:aa:aa:aa:aa:02=wan" run_pins)"

echo "== WAN_INTERFACE naming a radio or a port with another role is ignored =="
mkfixture
add_wireless wlan0
add_wired eth0 builtin 1 aa:aa:aa:aa:aa:01
check "wan-interface-radio-ignored"     "wan=eth0|lan=|pending=|off=|trunk="     "$(MARKER=0 PORT_ROLE_PINS="" T_WAN_INTERFACE=wlan0 run_pins)"
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
check "wan-interface-off-port-ignored"     "wan=eth0|lan=|pending=|off=eth1|trunk="     "$(MARKER=1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=off" T_WAN_INTERFACE=eth1 run_pins)"

echo "== NP-02: dark links at boot, the cabled one becomes the uplink =="
mkfixture
add_wired_down eth0 pci 0 aa:aa:aa:aa:aa:01
add_wired_down eth1 usb 1 aa:aa:aa:aa:aa:02
check "np02-down-links-carrier" \
    "wan=eth1|lan=eth0|pending=|off=|trunk=" \
    "$(MARKER=0 PORT_ROLE_PINS="" run_pins)"

echo "== NP-02: pinned WAN adapter missing, the spare uplink takes over =="
mkfixture
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
add_wired eth2 usb 1 aa:aa:aa:aa:aa:03
check "np02-wan2-promoted" \
    "wan=eth1|lan=eth2|pending=|off=|trunk=" \
    "$(MARKER=1 WAN_MODE=pppoe WAN_PRIMARY_MAC=aa:aa:aa:aa:aa:01 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=wan2 aa:aa:aa:aa:aa:03=lan" run_pins)"
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
check "np02-wan-back-spare-standby" \
    "wan=eth0|lan=eth2|pending=|off=|trunk=|l3=ppp0|standby=eth1/eth1" \
    "$(MARKER=1 WAN_MODE=pppoe WAN_PRIMARY_MAC=aa:aa:aa:aa:aa:01 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=wan2 aa:aa:aa:aa:aa:03=lan" run_pins)"

echo "== NP-17: the recorded USB WAN enumerates late; boot waits for it =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth2 usb 0 aa:aa:aa:aa:aa:03
check "np17-late-adapter-waited" \
    "wan=eth1|lan=eth0 eth2|pending=|off=|trunk=" \
    "$(LATE_ADD="eth1 usb 1 aa:aa:aa:aa:aa:02" IFACE_BOOT_RESOLVE=1 IFACE_SAVED_WAN_MAC=AA:AA:AA:AA:AA:02 WAN_LATE_ADAPTER_WAIT_SECONDS=15 MARKER=0 PORT_ROLE_PINS="" run_pins)"
check "np17-waited-once" "sleep 1" "$(cat "$ROOT/sleep.log")"

echo "== NP-17: the recorded WAN never appears; the wait is bounded =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth2 usb 0 aa:aa:aa:aa:aa:03
check "np17-late-adapter-absent" \
    "wan=eth0|lan=eth2|pending=|off=|trunk=" \
    "$(IFACE_BOOT_RESOLVE=1 IFACE_SAVED_WAN_MAC=aa:aa:aa:aa:aa:02 WAN_LATE_ADAPTER_WAIT_SECONDS=3 MARKER=0 PORT_ROLE_PINS="" run_pins)"
check "np17-bounded" "3" "$(wc -l < "$ROOT/sleep.log" | tr -d ' ')"
rm -f "$ROOT/sleep.log"
run_pins >/dev/null
check "np17-no-wait-outside-boot" "absent" "$([ -f "$ROOT/sleep.log" ] && echo present || echo absent)"

echo "== NP-17: the recorded WAN is dark - held back, never bridged =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 0 aa:aa:aa:aa:aa:02
add_wired eth2 usb 1 aa:aa:aa:aa:aa:03
check "np17-recorded-not-bridged" \
    "wan=eth0|lan=eth2|pending=|off=|trunk=" \
    "$(IFACE_BOOT_RESOLVE=1 IFACE_SAVED_WAN_MAC=aa:aa:aa:aa:aa:02 MARKER=0 PORT_ROLE_PINS="" run_pins)"
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
check "np17-recorded-preferred" \
    "wan=eth1|lan=eth0 eth2|pending=|off=|trunk=" \
    "$(IFACE_SAVED_WAN_MAC=aa:aa:aa:aa:aa:02 MARKER=0 PORT_ROLE_PINS="" run_pins)"

echo "== NP-17: one port and no radio stays the LAN even if it was the WAN =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
check "np17-single-port-stays-lan" \
    "wan=|lan=eth0|pending=|off=|trunk=" \
    "$(IFACE_SAVED_WAN_MAC=aa:aa:aa:aa:aa:01 MARKER=0 PORT_ROLE_PINS="" run_pins)"

echo "== NP-21: LAN_INTERFACES_PIN never bridges wan/off/zone/pending ports =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
add_wired eth2 usb 1 aa:aa:aa:aa:aa:03
add_wired eth3 usb 1 aa:aa:aa:aa:aa:04
add_wired eth4 usb 1 aa:aa:aa:aa:aa:05
check "np21-lan-pin-filtered" \
    "wan=eth0|lan=eth3|pending=eth4|off=eth1|trunk=|zone=eth2" \
    "$(T_LAN_PIN="eth0 eth1 eth2 eth3 eth4 eth3" MARKER=1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=off aa:aa:aa:aa:aa:03=zone:iot aa:aa:aa:aa:aa:04=lan" run_pins)"

echo "== NP-21: WAN_INTERFACE cannot walk out of /sys/class/net =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
check "np21-wan-interface-dotdot" \
    "wan=eth0|lan=eth1|pending=|off=|trunk=" \
    "$(T_WAN_INTERFACE=".." MARKER=0 PORT_ROLE_PINS="" run_pins)"
check "np21-wan-interface-slash" \
    "wan=eth0|lan=eth1|pending=|off=|trunk=" \
    "$(T_WAN_INTERFACE="eth1/../eth1" MARKER=0 PORT_ROLE_PINS="" run_pins)"
check "np21-wan-interface-valid" \
    "wan=eth1|lan=eth0|pending=|off=|trunk=" \
    "$(T_WAN_INTERFACE="eth1" MARKER=0 PORT_ROLE_PINS="" run_pins)"

echo "== NP-21: the role file root sources quotes every value =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
EVIL="x'; touch '$ROOT/pwned'; '"
QUOTED=$(
    GADNET_SYSFS_ROOT="$ROOT" GADNET_IFACE_CONF="$ROOT/iface.conf" \
    IFACE_USB_SETTLE_GRACE_SEC=0 SETUP_AP_INTERFACE="$EVIL" \
    sh -c '. "$1"; gadnet_iface_resolve_roles --no-probe 2>/dev/null; gadnet_iface_write_conf; SETUP_AP_INTERFACE=""; . "$GADNET_IFACE_CONF"; printf "%s|%s" "$SETUP_AP_INTERFACE" "$WAN_MAC"' _ "$LIB"
)
check "np21-quote-roundtrip" "$EVIL|" "$QUOTED"
check "np21-quote-no-exec" "absent" "$([ -e "$ROOT/pwned" ] && echo present || echo absent)"
QUOTED=$(
    GADNET_SYSFS_ROOT="$ROOT" GADNET_IFACE_CONF="$ROOT/iface.conf" \
    IFACE_USB_SETTLE_GRACE_SEC=0 SINGLE_NIC_NO_WIFI_ROLE=wan \
    sh -c '. "$1"; gadnet_iface_resolve_roles --no-probe 2>/dev/null; gadnet_iface_write_conf; WAN_MAC=""; . "$GADNET_IFACE_CONF"; printf "%s|%s" "$WAN_IFACE" "$WAN_MAC"' _ "$LIB"
)
check "np17-role-file-records-wan-mac" "eth0|aa:aa:aa:aa:aa:01" "$QUOTED"

echo "== NP-03: the WAN stanza follows the resolved port, idempotently =="
NF_LIB_DIR=$(dirname "$LIB")
NF_HOME=$(cd "$NF_LIB_DIR/../.." && pwd)
nf_run() {
    (
        GADNET_HOME="$NF_HOME"
        GADNET_SYSFS_ROOT="$ROOT"
        GADNET_IFACE_CONF="$ROOT/iface.conf"
        NETWORK_INTERFACES_FILE="$ROOT/interfaces"
        IFACE_USB_SETTLE_GRACE_SEC=0
        WAN_CARRIER_WAIT_SECONDS=0
        export GADNET_HOME GADNET_SYSFS_ROOT GADNET_IFACE_CONF NETWORK_INTERFACES_FILE
        export IFACE_USB_SETTLE_GRACE_SEC WAN_CARRIER_WAIT_SECONDS PORT_ROLE_PINS
        log() { :; }
        info() { :; }
        warn() { :; }
        error() { :; }
        debug() { :; }
        ifdown() {
            if grep -qx "auto $1" "$NETWORK_INTERFACES_FILE"; then
                echo "ifdown $1 old-file" >> "$ROOT/if.log"
            else
                echo "ifdown $1 NEW-FILE" >> "$ROOT/if.log"
            fi
        }
        ifup() { echo "ifup $1" >> "$ROOT/if.log"; }
        pkill() { :; }
        # shellcheck disable=SC1091
        . "$NF_LIB_DIR/network-functions.sh" || exit 9
        gadnet_iface_resolve_roles --no-probe 2>/dev/null
        NETIF_ROLES_RESOLVED=1
        export NETIF_ROLES_RESOLVED NETIF_WAN_RESTART
        configure_network_interfaces >/dev/null 2>&1 || exit 8
        echo "changed=$GADNET_NETIF_CHANGED|wan=$GADNET_WAN_STANZA_CHANGED|auto=$(_nf_auto_ifaces "$NETWORK_INTERFACES_FILE" | tr '\n' ' ')"
    )
}
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
add_wired eth2 usb 1 aa:aa:aa:aa:aa:03
printf '%s\n' "auto lo" "iface lo inet loopback" "" "auto eth1" "iface eth1 inet dhcp" "" \
    "# ============================================================================" \
    "iface br-lan inet manual" > "$ROOT/interfaces"
PINS="aa:aa:aa:aa:aa:03=wan aa:aa:aa:aa:aa:01=lan aa:aa:aa:aa:aa:02=lan"
check "np03-renamed-port" "changed=1|wan=1|auto=eth2 " \
    "$(NETIF_WAN_RESTART=1 PORT_ROLE_PINS="$PINS" nf_run)"
check "np03-down-before-rewrite" "ifdown eth1 old-file;ifup eth2;" \
    "$(tr '\n' ';' < "$ROOT/if.log")"
check "np03-no-stale-stanza" "0" "$(grep -c 'iface eth1' "$ROOT/interfaces")"
rm -f "$ROOT/if.log"
check "np03-idempotent" "changed=0|wan=0|auto=eth2 " \
    "$(NETIF_WAN_RESTART=1 PORT_ROLE_PINS="$PINS" nf_run)"
check "np03-idempotent-no-bounce" "absent" "$([ -f "$ROOT/if.log" ] && echo present || echo absent)"
sed 's/^# Topology: .*/# Topology: something-else/' "$ROOT/interfaces" > "$ROOT/interfaces.t" &&
    mv "$ROOT/interfaces.t" "$ROOT/interfaces"
check "np03-comment-only" "changed=1|wan=0|auto=eth2 " \
    "$(NETIF_WAN_RESTART=1 PORT_ROLE_PINS="$PINS" nf_run)"
check "np03-comment-only-no-bounce" "absent" "$([ -f "$ROOT/if.log" ] && echo present || echo absent)"
PINS2="aa:aa:aa:aa:aa:02=wan aa:aa:aa:aa:aa:01=lan aa:aa:aa:aa:aa:03=lan"
check "np03-switch-helper-contract" "changed=1|wan=1|auto=eth1 " \
    "$(NETIF_WAN_RESTART=0 PORT_ROLE_PINS="$PINS2" nf_run)"
check "np03-switch-helper-no-bounce" "absent" "$([ -f "$ROOT/if.log" ] && echo present || echo absent)"

echo "== NP-26: a value the renderer refuses keeps the interfaces file =="
cp "$ROOT/interfaces" "$ROOT/interfaces.before"
NP26=$(WAN_MODE=static WAN_STATIC_ADDRESS='198.51.100.7/29;id' PORT_ROLE_PINS="$PINS2" nf_run; echo "rc=$?")
check "np26-render-refused" "rc=8" "$NP26"
check "np26-file-kept" "same" "$(cmp -s "$ROOT/interfaces" "$ROOT/interfaces.before" && echo same || echo changed)"
check "np26-no-staging-left" "0" "$(find "$ROOT" -maxdepth 1 -name 'interfaces.tmp*' | wc -l | tr -d ' ')"

echo "== NP-26: a port name that is not an interface name is never enumerated =="
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired 'eth1;id' usb 1 aa:aa:aa:aa:aa:02
check "np26-bad-ifname-skipped" "wan=|lan=eth0|pending=|off=|trunk=" "$(MARKER=0 PORT_ROLE_PINS="" run_pins)"

echo "== NP-27: WAN_INTERFACE never outranks MAC pins =="
mkfixture
add_wired eth0 usb 1 aa:aa:aa:aa:aa:02
add_wired eth1 usb 1 aa:aa:aa:aa:aa:01
check "np27-name-swap-lan-pinned" \
    "wan=eth1|lan=eth0|pending=|off=|trunk=" \
    "$(MARKER=1 T_WAN_INTERFACE=eth0 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"
check "np27-name-swap-stage1" \
    "wan=eth1|lan=eth0|pending=|off=|trunk=" \
    "$(MARKER=0 T_WAN_INTERFACE=eth0 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:01
add_wired eth1 usb 1 aa:aa:aa:aa:aa:02
check "np27-pending-name-ignored" \
    "wan=eth0|lan=|pending=eth1|off=|trunk=" \
    "$(MARKER=1 T_WAN_INTERFACE=eth1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan" run_pins)"
mkfixture
add_wired eth0 pci 1 aa:aa:aa:aa:aa:02
check "np27-absent-wan-name-ignored" \
    "wan=|lan=eth0|pending=|off=|trunk=" \
    "$(MARKER=1 T_WAN_INTERFACE=eth0 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"

echo "== NP-40: an absent pinned WAN is not 'no WAN at all' =="
mkfixture
add_wired_down eth0 pci 1 aa:aa:aa:aa:aa:02
add_wired_down eth1 usb 1 aa:aa:aa:aa:aa:03
check "np40-absent-wan-no-takeover" \
    "wan=|lan=eth0|pending=eth1|off=|trunk=" \
    "$(MARKER=1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"
check "np40-absent-wan2-no-takeover" \
    "wan=|lan=eth0|pending=eth1|off=|trunk=" \
    "$(MARKER=1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:04=wan2 aa:aa:aa:aa:aa:02=lan" run_pins)"
check "np40-auto-detect-off-no-takeover" \
    "wan=|lan=eth0|pending=eth1|off=|trunk=" \
    "$(MARKER=1 IFACE_ROLE_AUTO_DETECT=false PORT_ROLE_PINS="aa:aa:aa:aa:aa:02=lan" run_pins)"
check "np40-no-uplink-pin-still-takes" \
    "wan=eth1|lan=eth0|pending=|off=|trunk=" \
    "$(MARKER=1 PORT_ROLE_PINS="aa:aa:aa:aa:aa:02=lan" run_pins)"

echo "== NP-40: the WAN clone left on a renamed adapter is taken off at boot =="
ethtool() {
    [ "$1" = "-P" ] || return 1
    echo "Permanent address: $(cat "$ROOT/class/net/$2/.perm")"
}
mkfixture
add_wired eth0 usb 1 02:11:22:33:44:55
echo aa:aa:aa:aa:aa:02 > "$ROOT/class/net/eth0/.perm"
add_wired eth1 usb 1 aa:aa:aa:aa:aa:01
echo aa:aa:aa:aa:aa:01 > "$ROOT/class/net/eth1/.perm"
check "np40-stray-clone-resolved" \
    "wan=eth1|lan=eth0|pending=|off=|trunk=" \
    "$(IFACE_BOOT_RESOLVE=1 MARKER=1 WAN_MAC_CLONE=02:11:22:33:44:55 WAN_PORT_MAC=aa:aa:aa:aa:aa:01 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"
check "np40-stray-clone-restored" "aa:aa:aa:aa:aa:02" "$(cat "$ROOT/class/net/eth0/address")"
mkfixture
add_wired eth0 usb 1 aa:aa:aa:aa:aa:02
echo aa:aa:aa:aa:aa:02 > "$ROOT/class/net/eth0/.perm"
add_wired eth1 usb 1 02:11:22:33:44:55
echo aa:aa:aa:aa:aa:01 > "$ROOT/class/net/eth1/.perm"
check "np40-own-clone-kept" \
    "wan=eth1|lan=eth0|pending=|off=|trunk=" \
    "$(IFACE_BOOT_RESOLVE=1 MARKER=1 WAN_MAC_CLONE=02:11:22:33:44:55 WAN_PORT_MAC=aa:aa:aa:aa:aa:01 PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan" run_pins)"
check "np40-own-clone-untouched" "0" "$(cat "$ROOT/ip.log" 2>/dev/null | grep -c address)"
unset -f ethtool

echo
if [ "$FAILED" -eq 0 ]; then
    echo "ALL RESOLVER FIXTURES PASS"
    exit 0
fi
echo "$FAILED FIXTURE(S) FAILED"
exit 1
