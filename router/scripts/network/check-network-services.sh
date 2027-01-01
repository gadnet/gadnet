#!/bin/sh

set -e

echo "=========================================="
echo "GADNET Network Services Diagnostic"
echo "=========================================="
echo ""

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

PASS=0
WARN=0
FAIL=0

pass() {
    printf '%b %s\n' "${GREEN}✓${NC}" "$1"
    PASS=$((PASS+1))
}

warn() {
    printf '%b %s\n' "${YELLOW}⚠${NC}" "$1"
    WARN=$((WARN+1))
}

fail() {
    printf '%b %s\n' "${RED}✗${NC}" "$1"
    FAIL=$((FAIL+1))
}

echo "=== STEP 1: OpenRC Service Files ===="
echo ""

if [ -f "/etc/init.d/bridge-interfaces" ]; then
    pass "bridge-interfaces service file exists"
    if [ -x "/etc/init.d/bridge-interfaces" ]; then
        pass "  bridge-interfaces is executable"
    else
        fail "  bridge-interfaces is NOT executable (run: chmod +x /etc/init.d/bridge-interfaces)"
    fi
else
    fail "bridge-interfaces service file NOT found at /etc/init.d/bridge-interfaces"
    echo "  Fix: cp router/system/init.d/bridge-interfaces /etc/init.d/"
fi

if [ -f "/etc/init.d/gadnet" ]; then
    pass "gadnet service file exists"
    if [ -x "/etc/init.d/gadnet" ]; then
        pass "  gadnet is executable"
    else
        fail "  gadnet is NOT executable (run: chmod +x /etc/init.d/gadnet)"
    fi
else
    warn "gadnet service file NOT found at /etc/init.d/gadnet"
    echo "  This is OK if you haven't deployed yet"
fi

echo ""
echo "=== STEP 2: Service Auto-Start (Runlevel) ===="
echo ""

if rc-update show default 2>/dev/null | grep -q "bridge-interfaces"; then
    pass "bridge-interfaces is enabled in default runlevel"
else
    fail "bridge-interfaces is NOT enabled in default runlevel"
    echo "  Fix: rc-update add bridge-interfaces default"
fi

if rc-update show default 2>/dev/null | grep -q "gadnet"; then
    pass "gadnet is enabled in default runlevel"
else
    warn "gadnet is NOT enabled in default runlevel"
    echo "  This is OK if you haven't deployed yet"
    echo "  Fix: rc-update add gadnet default"
fi

echo ""
echo "=== STEP 3: Service Status (Current) ===="
echo ""

if ! command -v rc-service >/dev/null 2>&1; then
    warn "rc-service command not found (not on OpenRC system?)"
fi

if command -v rc-service >/dev/null 2>&1; then
    if rc-service bridge-interfaces status 2>/dev/null | grep -q "started"; then
        pass "bridge-interfaces service is RUNNING"
    else
        warn "bridge-interfaces service is NOT running"
        echo "  Status: $(rc-service bridge-interfaces status 2>&1)"
        echo "  Start: rc-service bridge-interfaces start"
    fi
fi

if command -v rc-service >/dev/null 2>&1; then
    if rc-service gadnet status 2>/dev/null | grep -q "started"; then
        pass "gadnet service is RUNNING"
    else
        warn "gadnet service is NOT running"
        echo "  This is OK if you haven't started the app yet"
    fi
fi

echo ""
echo "=== STEP 4: Physical Network Interfaces ===="
echo ""

if ip link show eth0 >/dev/null 2>&1; then
    pass "eth0 (WAN) interface exists"
    if ip link show eth0 | grep -q "state UP"; then
        pass "  eth0 is UP"
    else
        warn "  eth0 is DOWN"
    fi
else
    warn "eth0 (WAN) interface NOT found"
fi

if ip link show eth1 >/dev/null 2>&1; then
    pass "eth1 (LAN) interface exists"
    if ip link show eth1 | grep -q "state UP"; then
        pass "  eth1 is UP"
    else
        warn "  eth1 is DOWN (will be brought UP by bridge-interfaces)"
    fi
else
    fail "eth1 (LAN) interface NOT found"
    echo "  This is the USB 2.5Gb HAT interface - check if HAT is connected"
    echo "  HAT may take 5-30 seconds to appear after boot"
fi

if ip link show eth2 >/dev/null 2>&1; then
    pass "eth2 (LAN) interface exists"
    if ip link show eth2 | grep -q "state UP"; then
        pass "  eth2 is UP"
    else
        warn "  eth2 is DOWN (will be brought UP by bridge-interfaces)"
    fi
else
    warn "eth2 (LAN) interface NOT found"
    echo "  This is optional - some HATs only have 1 port"
fi

WLAN_IFACE=""
for _wif in /sys/class/net/wl*; do
    [ -e "$_wif" ] || continue
    WLAN_IFACE=${_wif##*/}
    break
done
if [ -n "$WLAN_IFACE" ]; then
    pass "$WLAN_IFACE (WiFi) interface exists"
    if ip link show "$WLAN_IFACE" | grep -q "state UP\|UNKNOWN"; then
        pass "  $WLAN_IFACE is UP"
    else
        warn "  $WLAN_IFACE is DOWN"
        echo "  Should be brought UP by the gadnet service start_pre() (prepare_wifi_interface)"
    fi

    if [ -d "/sys/class/net/$WLAN_IFACE/wireless" ] || [ -d "/sys/class/net/$WLAN_IFACE/phy80211" ]; then
        pass "  $WLAN_IFACE has wireless capability"
    fi
else
    fail "No WiFi interface (wlan*) found"
    echo "  Check: lsmod | grep brcmfmac"
    echo "  Check: rfkill list"
    echo "  WiFi may be disabled in /boot/config.txt"
fi

echo ""
echo "=== STEP 5: Bridge Interfaces ===="
echo ""

for bridge in br-lan br-isolation br-trusted br-iot; do
    if ip link show "$bridge" >/dev/null 2>&1; then
        pass "$bridge exists"

        if ip link show "$bridge" | grep -q "state UP\|UNKNOWN"; then
            pass "  $bridge is UP"
        else
            warn "  $bridge is DOWN"
        fi

        BRIDGE_IP=$(ip -4 addr show "$bridge" 2>/dev/null | grep "inet " | awk '{print $2}')
        if [ -n "$BRIDGE_IP" ]; then
            pass "  $bridge has IP: $BRIDGE_IP"
        else
            warn "  $bridge has NO IP address"
        fi

        if [ "$bridge" = "br-lan" ]; then
            MEMBERS=$(brctl show br-lan 2>/dev/null | tail -n +2 | awk '{if(NF>1) print $NF}' | tr '\n' ' ')
            if [ -n "$MEMBERS" ]; then
                pass "  br-lan members: $MEMBERS"
            else
                warn "  br-lan has NO members (eth1/eth2 should be added)"
            fi
        fi
    else
        fail "$bridge does NOT exist"
        echo "  Should be created by bridge-interfaces service"
    fi
done

echo ""
echo "=== STEP 6: VLAN Interfaces ===="
echo ""

for vlan in eth1.10 eth1.20 eth1.30 eth1.99; do
    if ip link show "$vlan" >/dev/null 2>&1; then
        pass "$vlan exists (created by gadnet app)"
    else
        warn "$vlan does NOT exist yet"
        echo "  This is OK - VLANs are created by gadnet app after startup"
    fi
done

echo ""
echo "=== STEP 7: Kernel Modules ===="
echo ""

if [ -d /sys/module/bridge ]; then
    pass "bridge kernel module is loaded"
else
    fail "bridge kernel module is NOT loaded"
    echo "  Fix: modprobe bridge"
fi

if [ -d /sys/module/8021q ]; then
    pass "8021q (VLAN) kernel module is loaded"
else
    warn "8021q (VLAN) kernel module is NOT loaded"
    echo "  Fix: modprobe 8021q (loaded automatically by gadnet)"
fi

if [ -n "$WLAN_IFACE" ]; then
    _rtl_loaded=0
    for _mod in /sys/module/rtl8*; do
        [ -e "$_mod" ] && { _rtl_loaded=1; break; }
    done
    if [ -d /sys/module/brcmfmac ] || [ -d /sys/module/iwlwifi ] || [ "$_rtl_loaded" -eq 1 ]; then
        pass "WiFi driver module is loaded"
    else
        warn "No WiFi driver module detected"
        echo "  Check: lsmod | grep -E 'brcmfmac|iwlwifi|rtl8'"
    fi
fi

echo ""
echo "=== STEP 8: Configuration Files ===="
echo ""

if [ -f "/etc/gadnet/network-interfaces.conf" ]; then
    pass "/etc/gadnet/network-interfaces.conf exists"
    echo "  Content:"
    grep -E "^(WAN|LAN)" /etc/gadnet/network-interfaces.conf 2>/dev/null | sed 's/^/    /'
else
    warn "/etc/gadnet/network-interfaces.conf NOT found"
    echo "  Created by first-boot setup or network detection"
fi

if [ -f "/etc/gadnet/wifi-control.conf" ]; then
    pass "/etc/gadnet/wifi-control.conf exists (legacy, optional)"
fi

echo ""
echo "=========================================="
echo "SUMMARY"
echo "=========================================="
echo ""
printf '%bPASS:%b %s\n' "$GREEN" "$NC" "$PASS"
printf '%bWARN:%b %s\n' "$YELLOW" "$NC" "$WARN"
printf '%bFAIL:%b %s\n' "$RED" "$NC" "$FAIL"
echo ""

if [ $FAIL -eq 0 ] && [ $WARN -eq 0 ]; then
    echo "✓ All checks PASSED - network services are properly configured!"
    exit 0
elif [ $FAIL -eq 0 ]; then
    echo "⚠ All critical checks passed, but there are warnings"
    echo "  Review warnings above and fix if needed"
    exit 0
else
    echo "✗ Some checks FAILED - network auto-start may not work properly"
    echo "  Run: ./scripts/network/fix-network-autostart.sh to fix automatically"
    exit 1
fi
