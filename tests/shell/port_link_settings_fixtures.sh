#!/bin/sh

LIB="${1:-scripts/lib}"
ROOT="${2:-${TMPDIR:-/tmp}/gadnet-pls}"
FAILED=0

rm -rf "$ROOT"
mkdir -p "$ROOT/class/net"
for spec in "eth0 aa:aa:aa:aa:aa:01" "eth1 AA:AA:AA:AA:AA:02" "eth2 aa:aa:aa:aa:aa:03"; do
    set -- $spec
    mkdir -p "$ROOT/class/net/$1"
    echo 1 > "$ROOT/class/net/$1/type"
    echo "$2" > "$ROOT/class/net/$1/address"
done

LOG="$ROOT/calls"
: > "$LOG"
cat > "$ROOT/fake-ip" <<'EOS'
#!/bin/sh
echo "ip $*" >> "$CALL_LOG"
EOS
cat > "$ROOT/fake-ethtool" <<'EOS'
#!/bin/sh
echo "ethtool $*" >> "$CALL_LOG"
EOS
chmod +x "$ROOT/fake-ip" "$ROOT/fake-ethtool"

(
    GADNET_SYSFS_ROOT="$ROOT"
    GADNET_PLS_IP="$ROOT/fake-ip"
    GADNET_PLS_ETHTOOL="$ROOT/fake-ethtool"
    CALL_LOG="$LOG"
    export GADNET_SYSFS_ROOT GADNET_PLS_IP GADNET_PLS_ETHTOOL CALL_LOG
    PORT_LINK_SETTINGS="aa:aa:aa:aa:aa:01=mtu:9000 aa:aa:aa:aa:aa:02=link:100-full,mtu:1492 aa:aa:aa:aa:aa:03=mtu:99999,link:bogus"
    # shellcheck disable=SC1090
    . "$LIB/interface-roles.sh"
    # shellcheck disable=SC1090
    . "$LIB/port-link-settings.sh"
    gadnet_port_apply_link_settings 2>/dev/null
)

check() {
    if grep -qx "$2" "$LOG"; then
        echo "  PASS  $1"
    else
        echo "  FAIL  $1 (missing: $2)"
        FAILED=$((FAILED + 1))
    fi
}

check "mtu-applied" "ip link set eth0 mtu 9000"
check "mac-case-insensitive" "ip link set eth1 mtu 1492"
check "100-full-forced" "ethtool -s eth1 autoneg off speed 100 duplex full"
if grep -q "eth2" "$LOG"; then
    echo "  FAIL  invalid-values-ignored"
    FAILED=$((FAILED + 1))
else
    echo "  PASS  invalid-values-ignored"
fi

if [ "$FAILED" -eq 0 ]; then
    echo "ALL PORT LINK FIXTURES PASS"
    exit 0
fi
echo "$FAILED FIXTURE(S) FAILED"
cat "$LOG"
exit 1
