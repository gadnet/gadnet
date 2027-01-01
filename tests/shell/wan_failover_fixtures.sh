#!/bin/sh

REPO="${1:-.}"
ROOT="${2:-${TMPDIR:-/tmp}/gadnet-failover}"
FAILED=0
rm -rf "$ROOT"
mkdir -p "$ROOT/bin" "$ROOT/run/gadnet-fw" "$ROOT/run/gadnet" "$ROOT/etc/gadnet" \
    "$ROOT/var/lib/gadnet/ports" "$ROOT/sys/class/net/eth0" "$ROOT/sys/class/net/eth1"
echo "aa:aa:aa:aa:aa:01" > "$ROOT/sys/class/net/eth0/address"
echo "aa:aa:aa:aa:aa:02" > "$ROOT/sys/class/net/eth1/address"
ROLES="$ROOT/etc/gadnet/network-interfaces.conf"
STATUS="$ROOT/var/lib/gadnet/ports/wan-failover.status"
REQ="$ROOT/run/gadnet/wan-switch.request"

cat > "$ROOT/bin/ping" <<'EOS'
#!/bin/sh
dev=""
while [ "$#" -gt 0 ]; do [ "$1" = -I ] && { dev="$2"; shift; }; shift; done
echo "$dev" >> "$GADNET_TEST_ROOT/ping.log"
grep -qx "$dev" "$GADNET_TEST_ROOT/up"
EOS
cat > "$ROOT/bin/ip" <<'EOS'
#!/bin/sh
echo "ip $*" >> "$GADNET_TEST_ROOT/ip.log"
if [ "$1 $2 $3 $4 $5" = "-4 -o addr show dev" ] && [ -f "$GADNET_TEST_ROOT/addr/$6" ]; then
    echo "2: $6    inet $(cat "$GADNET_TEST_ROOT/addr/$6")/24 brd 198.51.100.255 scope global $6"
fi
exit 0
EOS
mkdir -p "$ROOT/addr"
echo "198.51.100.7" > "$ROOT/addr/eth0"
cat > "$ROOT/bin/flock" <<'EOS'
#!/bin/sh
[ "$2" = 8 ] && [ -e "$GADNET_TEST_ROOT/switch-busy" ] && exit 1
exit 0
EOS
printf '#!/bin/sh\nexit 0\n' > "$ROOT/bin/logger"
printf '#!/bin/sh\necho "conntrack $*" >> "$GADNET_TEST_ROOT/ct.log"\n' > "$ROOT/bin/conntrack"

mkdir -p "$ROOT/repo/scripts/network" "$ROOT/repo/scripts/lib"
cp "$REPO/router/scripts/network/gadnet-wan-failover.sh" "$ROOT/repo/scripts/network/"
cat > "$ROOT/repo/scripts/network/gadnet-wan-switch.sh" <<'EOS'
#!/bin/sh
# Fake helper: started with a cleared environment - only PATH and
# GADNET_TEST_ROOT may arrive.
R="$GADNET_TEST_ROOT"
env > "$R/helper-env"
req="$R/run/gadnet/wan-switch.request"
echo attempt >> "$R/attempts"
[ -e "$R/helper-refuse" ] && exit 75
cat "$req" >> "$R/requests"
nonce=$(sed -n 's/^NONCE=//p' "$req")
if grep -q '^PINS=.*aa:aa:aa:aa:aa:02=wan\( \|$\)' "$req"; then
    printf "WAN_IFACE='eth1'\nSTANDBY_WAN_IFACE='eth0'\n" > "$R/etc/gadnet/network-interfaces.conf"
    echo 'PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan2 aa:aa:aa:aa:aa:02=wan"' > "$R/pins.conf"
else
    printf "WAN_IFACE='eth0'\nSTANDBY_WAN_IFACE='eth1'\n" > "$R/etc/gadnet/network-interfaces.conf"
    echo 'PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=wan2"' > "$R/pins.conf"
fi
rm -f "$req"
printf 'RESULT=ok\nNONCE=%s\n' "$nonce" > "$R/var/lib/gadnet/ports/wan-switch.result"
exit 0
EOS
chmod +x "$ROOT/bin/"* "$ROOT/repo/scripts/network/gadnet-wan-switch.sh"
printf "WAN_IFACE='eth0'\nSTANDBY_WAN_IFACE='eth1'\n" > "$ROLES"
echo 'PORT_ROLE_PINS="aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=wan2"' > "$ROOT/pins.conf"
echo "1.1.1.1" > "$ROOT/run/gadnet-fw/wan-standby.gw"
for d in eth0 eth1; do
    mkdir -p "$ROOT/proc/sys/net/ipv4/conf/$d"
    echo 1 > "$ROOT/proc/sys/net/ipv4/conf/$d/rp_filter"
done
: > "$ROOT/requests"

cat > "$ROOT/system.conf" <<EOS
WAN_FAILOVER_ENABLED=true
WAN_FAILOVER_FAIL_COUNT=2
WAN_FAILOVER_RECOVER_COUNT=3
WAN_FAILOVER_HOLD_SECONDS=0
WAN_FAILOVER_RUN_SECONDS=0
WAN_FAILOVER_CHECK_IPS="1.1.1.1"
WAN_PRIMARY_MAC=aa:aa:aa:aa:aa:01
GADNET_FAILOVER_HELPER="$ROOT/evil-helper"
PORT_WAN_FAILOVER_STATUS_PATH="$ROOT/evil-status"
WAN_FAILOVER_STATE_DIR="$ROOT/evil-state"
PORT_WAN_SWITCH_RUN_DIR="$ROOT/evil-run"
GADNET_SYSFS_ROOT="$ROOT/evil-sys"
GADNET_FAILOVER_PING="$ROOT/evil-helper"
EOS
printf '#!/bin/sh\ntouch "%s/evil-ran"\n' "$ROOT" > "$ROOT/evil-helper"
chmod +x "$ROOT/evil-helper"
cat > "$ROOT/repo/scripts/lib/load-system-conf.sh" <<EOS
load_system_conf() { set -a; . "$ROOT/system.conf"; . "$ROOT/pins.conf"; set +a; }
EOS
sed -n '/^load_role_conf() {/,/^}/p' "$REPO/scripts/lib/load-system-conf.sh" \
    >> "$ROOT/repo/scripts/lib/load-system-conf.sh"

run() {
    PATH="$ROOT/bin:$PATH" GADNET_TEST_ROOT="$ROOT" \
        sh "$ROOT/repo/scripts/network/gadnet-wan-failover.sh"
}
swaps() { grep -c '^PINS=' "$ROOT/requests"; }
attempts() { [ -f "$ROOT/attempts" ] && grep -c . "$ROOT/attempts" || echo 0; }
check() {
    if [ "$2" = "$3" ]; then echo "  PASS  $1"; else echo "  FAIL  $1 (want $2, got $3)"; FAILED=$((FAILED + 1)); fi
}
yes_no() { if [ -e "$1" ]; then echo yes; else echo no; fi; }

printf 'eth0\neth1\n' > "$ROOT/up"
run; run
check "healthy-no-swap" 0 "$(swaps)"
check "standby-loose-rp" 2 "$(cat "$ROOT/proc/sys/net/ipv4/conf/eth1/rp_filter")"
check "active-strict-rp" 1 "$(cat "$ROOT/proc/sys/net/ipv4/conf/eth0/rp_filter")"
check "status-fixed-path" yes "$(yes_no "$STATUS")"

printf 'eth1\n' > "$ROOT/up"
run
check "one-failure-waits" 0 "$(swaps)"
run
check "failover-after-two" 1 "$(swaps)"
check "failover-pins" "PINS=aa:aa:aa:aa:aa:01=wan2 aa:aa:aa:aa:aa:02=wan" "$(grep '^PINS=' "$ROOT/requests" | tail -n 1)"
check "failover-auto-confirm" "AUTO_CONFIRM=1" "$(grep '^AUTO_CONFIRM=' "$ROOT/requests" | tail -n 1)"
check "nat-flushed-old-address" "conntrack -D --src-nat --reply-dst 198.51.100.7" "$(tail -n 1 "$ROOT/ct.log" 2>/dev/null)"
check "nat-no-global-flush" no "$(grep -qx 'conntrack -D --src-nat' "$ROOT/ct.log" && echo yes || echo no)"
check "status-on-backup" "ON_BACKUP=true" "$(run >/dev/null; grep '^ON_BACKUP=' "$STATUS")"
check "roles-follow-rp" "1/2" "$(cat "$ROOT/proc/sys/net/ipv4/conf/eth1/rp_filter")/$(cat "$ROOT/proc/sys/net/ipv4/conf/eth0/rp_filter")"
check "swap-recorded" yes "$(grep -q '^LAST_SWAP_AT=[1-9]' "$STATUS" && echo yes || echo no)"

check "conf-helper-ignored" no "$(yes_no "$ROOT/evil-ran")"
check "conf-status-ignored" no "$(yes_no "$ROOT/evil-status")"
check "conf-state-ignored" no "$(yes_no "$ROOT/evil-state")"
check "conf-run-dir-ignored" no "$(yes_no "$ROOT/evil-run")"
check "helper-env-cleared" "no" "$(grep -q '^WAN_FAILOVER_ENABLED=' "$ROOT/helper-env" && echo yes || echo no)"

printf 'eth0\n' > "$ROOT/up"
printf '' > "$ROOT/up"
run; run; run
check "both-down-no-swap" 1 "$(swaps)"

printf 'eth0\neth1\n' > "$ROOT/up"
run; run
check "recovery-waits" 1 "$(swaps)"
run
check "failback" 2 "$(swaps)"
check "failback-pins" "PINS=aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=wan2" "$(grep '^PINS=' "$ROOT/requests" | tail -n 1)"

: > "$ROOT/ct.log"
HOLDF="$ROOT/var/lib/gadnet-wan/wan-failover.hold"
_swap_at=$(sed -n 's/^LAST_SWAP_AT=//p' "$HOLDF")
touch "$ROOT/helper-refuse"
printf 'eth1\n' > "$ROOT/up"
_att=$(attempts)
run; run
check "refused-attempted" $((_att + 1)) "$(attempts)"
check "refused-no-nat-flush" "" "$(cat "$ROOT/ct.log")"
check "refused-request-removed" no "$(yes_no "$REQ")"
check "refused-keeps-swap-time" "$_swap_at" "$(sed -n 's/^LAST_SWAP_AT=//p' "$HOLDF")"
check "refused-no-swap" 2 "$(swaps)"
rm -f "$ROOT/helper-refuse"

rm -f "$ROOT/run/gadnet-fw/wan-failover.state" "$HOLDF"
: > "$ROOT/run/gadnet-wan-switch.lock"
touch "$ROOT/switch-busy"
: > "$ROOT/ping.log"
_att=$(attempts)
run; run; run
check "busy-lock-no-probe" "" "$(cat "$ROOT/ping.log")"
check "busy-lock-no-swap" "$_att" "$(attempts)"
rm -f "$ROOT/switch-busy"
echo "NONCE=0123456789abcdef0123456789abcdef" > "$REQ"
run; run; run
check "pending-request-no-probe" "" "$(cat "$ROOT/ping.log")"
check "pending-request-kept" "NONCE=0123456789abcdef0123456789abcdef" "$(cat "$REQ")"
rm -f "$REQ"

printf 'eth0\neth1\n' > "$ROOT/up"
rm -f "$ROOT/run/gadnet-fw/wan-failover.state" "$HOLDF"
run
sed -i 's/^WAN_FAILOVER_HOLD_SECONDS=0/WAN_FAILOVER_HOLD_SECONDS=3600/' "$ROOT/system.conf"
printf 'eth1\n' > "$ROOT/up"
echo "LAST_SWAP_AT=$(date +%s)" > "$HOLDF"
_n=$(swaps)
run; run; run
check "hold-time" "$_n" "$(swaps)"
echo "LAST_ATTEMPT_AT=$(date +%s)" > "$HOLDF"
run; run; run
check "hold-time-after-attempt" "$_n" "$(swaps)"

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) echo "  SKIP  hold-dir-private (no POSIX modes)" ;;
    *) check "hold-dir-private" 700 "$(stat -c %a "$ROOT/var/lib/gadnet-wan")" ;;
esac
sed -i 's/^WAN_FAILOVER_HOLD_SECONDS=3600/WAN_FAILOVER_HOLD_SECONDS=100/' "$ROOT/system.conf"
echo "WAN_FAILOVER_HOLD_MAX_SECONDS=1000" >> "$ROOT/system.conf"
hold() { printf 'LAST_SWAP_AT=0\nLAST_ATTEMPT_AT=%s\nSWAP_STREAK=%s\n' "$1" "$2" > "$HOLDF"; }
streak() { sed -n 's/^SWAP_STREAK=//p' "$HOLDF"; }
fail_active() {
    if grep -qx "WAN_IFACE='eth0'" "$ROLES"; then printf 'eth1\n'; else printf 'eth0\n'; fi > "$ROOT/up"
    rm -f "$ROOT/run/gadnet-fw/wan-failover.state"
}
fail_active
hold $(( $(date +%s) - 150 )) 2
_n=$(swaps)
run; run
check "backoff-doubled-hold" "$_n" "$(swaps)"
fail_active
hold $(( $(date +%s) - 150 )) 1
run; run
check "backoff-base-hold-swaps" $((_n + 1)) "$(swaps)"
check "backoff-streak-grows" 2 "$(streak)"
fail_active
run; run
check "hold-survives-reboot" $((_n + 1)) "$(swaps)"
fail_active
hold $(( $(date +%s) - 2000 )) 5
run; run
check "backoff-capped-at-max" $((_n + 2)) "$(swaps)"
check "backoff-streak-resets" 1 "$(streak)"
fail_active
hold $(( $(date +%s) + 10000 )) 1
run; run
check "clock-back-no-swap" $((_n + 2)) "$(swaps)"
check "clock-back-clamped" yes "$([ "$(sed -n 's/^LAST_ATTEMPT_AT=//p' "$HOLDF")" -le "$(date +%s)" ] && echo yes || echo no)"
_n=$(swaps)

check "publish-no-tmp-in-ports" "" "$(find "$ROOT/var/lib/gadnet/ports" -mindepth 1 -name '.*')"

sed -i 's/^WAN_FAILOVER_ENABLED=true/WAN_FAILOVER_ENABLED=false/' "$ROOT/system.conf"
rm -f "$ROOT/run/gadnet-fw/wan-failover.state" "$HOLDF"
run; run; run
check "disabled" "$_n" "$(swaps)"

sed -i 's/^WAN_FAILOVER_ENABLED=false/WAN_FAILOVER_ENABLED=true/' "$ROOT/system.conf"
echo "GADNET_TEST_ROOT=\"$ROOT/evil-root\"" >> "$ROOT/system.conf"
rm -f "$STATUS"
run
check "conf-test-root-refused" no "$(yes_no "$STATUS")"
check "conf-test-root-no-dirs" no "$(yes_no "$ROOT/evil-root")"

if [ "$FAILED" -eq 0 ]; then
    echo "ALL FAILOVER FIXTURES PASS"
    exit 0
fi
echo "$FAILED FIXTURE(S) FAILED"
exit 1
