#!/bin/sh
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

to_docker_path() {
    case "$1" in
        /[a-zA-Z]/*) printf '%s:%s' "$(printf '%s' "$1" | cut -c2 | tr 'a-z' 'A-Z')" "$(printf '%s' "$1" | cut -c3-)" ;;
        *) printf '%s' "$1" ;;
    esac
}

MSYS_NO_PATHCONV=1 docker run --rm -i \
    -v "$(to_docker_path "$ROOT/scripts"):/src/scripts:ro" \
    alpine:3.24 sh -s <<'INNER'
set -u
apk add -q dnsmasq iptables >/dev/null 2>&1 || { echo "apk add failed"; exit 99; }

# The library refuses files another account could write, and a bind mount
# keeps the host's owner: work on a root-owned copy.
mkdir -p /opt/gadnet
cp -r /src/scripts /opt/gadnet/scripts
chown -R root:root /opt/gadnet && chmod -R go-w /opt/gadnet

PASS=0
FAIL=0
RESULTS=""
record() {
    RESULTS="${RESULTS}$(printf '%-4s  %s' "$1" "$2")
"
    if [ "$1" = PASS ]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
}
check() { _n="$1"; shift; if "$@" >/dev/null 2>&1; then record PASS "$_n"; else record FAIL "$_n"; fi; }
check_not() { _n="$1"; shift; if "$@" >/dev/null 2>&1; then record FAIL "$_n"; else record PASS "$_n"; fi; }

FLAG=/run/gadnet/update-reboot-required
STATE=/var/lib/gadnet/updates/state.json
mkdir -p /etc/gadnet /run/gadnet /var/lib/gadnet/updates
printf 'export FIREWALL_BACKEND="iptables"\n' > /etc/gadnet/system.conf
printf 'export FIREWALL_BACKEND="iptables"\n' > /tmp/factory.conf
phase() { printf '{\n  "phase": "%s",\n  "target_version": "0.1.36"\n}\n' "$1" > "$STATE"; }
# This device predates the bundled security packages, which also need the
# image's base libraries: only the BIND floors here, the current list has its
# own tests.
printf 'bind-libs>=9.20.30-r0\nbind-tools>=9.20.30-r0\n' > /tmp/security.conf
run() { ( export RR_FACTORY_CONF=/tmp/factory.conf RR_SECURITY_FILE=/tmp/security.conf; . /opt/gadnet/scripts/lib/release-requirements.sh; release_requirements_run ) >/dev/null 2>&1; }

check_not "seed: nftables absent" apk info -e nftables
check_not "seed: nftset dnsmasq absent" apk info -e dnsmasq-dnssec-nftset

phase idle
run
check_not "outside an update: nothing installed" apk info -e nftables
check_not "outside an update: no reboot request" test -e "$FLAG"

phase restarting
run
check "OTA: nftables installed" apk info -e nftables
check "OTA: dnsmasq replaced by its nftset build" apk info -e dnsmasq-dnssec-nftset
check "OTA: dnsmasq has nftset compiled in" sh -c 'dnsmasq --version | grep -q " nftset"'
check "OTA: world keeps the new packages" sh -c 'grep -qx nftables /etc/apk/world && grep -qx dnsmasq-dnssec-nftset /etc/apk/world'
check "OTA: reboot requested for packages" grep -q '^reason=packages' "$FLAG"
check "OTA: reboot request moves the engine" grep -qx 'firewall_backend=nftables' "$FLAG"
check "OTA: system.conf untouched until the reboot" grep -q 'FIREWALL_BACKEND="iptables"' /etc/gadnet/system.conf

rm -f "$FLAG"
run
check "next OTA, packages present: engine-only request" grep -qx 'reason=firewall_engine' "$FLAG"

rm -f "$FLAG"
printf 'export FIREWALL_BACKEND="nftables"\n' > /tmp/factory.conf
run
check "iptables set by the operator: retired, moves too" grep -qx 'firewall_backend=nftables' "$FLAG"

rm -f "$FLAG"
printf 'export FIREWALL_BACKEND="iptables"\n' > /tmp/factory.conf
printf 'export FIREWALL_BACKEND="nftables"\n' > /etc/gadnet/system.conf
run
check_not "already on nftables: no request" test -e "$FLAG"

rm -f "$FLAG"
ln -s /etc/shadow "$FLAG"
printf 'export FIREWALL_BACKEND="iptables"\n' > /etc/gadnet/system.conf
cp /etc/shadow /tmp/shadow.before
run
check "planted link: the target is untouched" cmp -s /etc/shadow /tmp/shadow.before
check "planted link: replaced by a regular file" sh -c "[ -f '$FLAG' ] && [ ! -L '$FLAG' ]"

printf '%s' "$RESULTS"
echo "------------------------------------------------------------"
echo "PASS: $PASS  FAIL: $FAIL"
exit "$FAIL"
INNER
