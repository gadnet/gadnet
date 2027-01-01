#!/bin/sh
set -eu

if [ "${1:-}" != --inside ]; then
    repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
    exec docker run --rm -v "$repo:/src:ro" "${ALPINE_IMAGE:-alpine:3.24}" \
        sh /src/scripts/dev/priv-split-container-check.sh --inside
fi

apk add -q --no-progress doas >/dev/null
addgroup -S gadnet
adduser -S -D -H -G gadnet -s /bin/sh gadnet
adduser -S -D -H -G gadnet -s /sbin/nologin gadnet-worker
adduser -S -D -H -G gadnet -s /sbin/nologin gadnet-enforcer
mkdir -p /opt/gadnet/scripts/security /etc/gadnet/ca /etc/gadnet/release-keys \
    /etc/dnsmasq.d /etc/unbound/conf.d /var/lib/unbound/rpz /var/lib/dhcp /etc/hostapd
cp /src/scripts/security/gadnet-priv.sh /opt/gadnet/scripts/security/
chmod 755 /opt/gadnet/scripts/security/gadnet-priv.sh
tr -d '\r' < /src/scripts/deployment/doas.conf > /etc/doas.conf
chmod 600 /etc/doas.conf
doas -C /etc/doas.conf
echo secret > /etc/hostapd/hostapd.conf
echo key > /etc/gadnet/ca/root_ca.key
echo '1 aa:bb:cc:dd:ee:ff' > /var/lib/dhcp/dhcpd.leases
adduser -S -D -H unbound 2>/dev/null || true
AUDIT=/tmp/syslog
syslogd -O "$AUDIT"

pass=0; fail=0
as() {
    user=$1; shift
    su -s /bin/sh "$user" -c 'exec doas /opt/gadnet/scripts/security/gadnet-priv.sh "$@"' -- sh "$@"
}
mode() { printf 'export GADNET_PRIV_SPLIT_MODE="%s"\n' "$1" > /etc/gadnet/system.conf; }
ok() {
    label=$1; shift
    if echo data | as "$@" >/tmp/out 2>&1; then pass=$((pass + 1)); echo "PASS $label"
    else fail=$((fail + 1)); echo "FAIL $label: $(cat /tmp/out)"; fi
}
no() {
    label=$1; shift
    if echo data | as "$@" >/tmp/out 2>&1; then fail=$((fail + 1)); echo "FAIL $label: it ran"
    elif grep -q 'may not run' /tmp/out; then pass=$((pass + 1)); echo "PASS refused: $label"
    else fail=$((fail + 1)); echo "FAIL $label: $(cat /tmp/out)"; fi
}

mode enforce
W=gadnet-worker; E=gadnet-enforcer
ok "worker writes a CRL" $W write /etc/gadnet/ca/root_ca.crl
ok "worker sets its mode" $W chmod 644 /etc/gadnet/ca/root_ca.crl
ok "worker sets its owner" $W chown root:gadnet /etc/gadnet/ca/root_ca.crl
no "worker writes a legacy release key" $W write /etc/gadnet/release-keys/.k.tmp
no "worker moves into legacy release-keys" $W move /etc/gadnet/release-keys/.k.tmp /etc/gadnet/release-keys/k
ok "worker reads the leases" $W read /var/lib/dhcp/dhcpd.leases
no "worker overwrites a CA key" $W write /etc/gadnet/ca/root_ca.key
no "worker reads a CA key" $W read /etc/gadnet/ca/root_ca.key
no "worker reads the Wi-Fi password" $W read /etc/hostapd/hostapd.conf
no "worker switches its own limits off" $W write /etc/gadnet/system.conf
no "worker writes an unbound config" $W write /etc/unbound/conf.d/x.conf
no "worker powers the router off" $W poweroff
no "worker starts the federation signer" $W fed_signer
no "worker captures traffic" $W tls_capture eth0 dual
no "worker takes a link down" $W ip link set eth0 down
ok "worker reads links" $W ip link show
ln -s /etc/gadnet /etc/dnsmasq.d/sub
no "worker goes through a symlink" $W write /etc/dnsmasq.d/sub/x.conf

echo zone > /var/tmp/z.rpz
ok "enforcer moves an RPZ in" $E move /var/tmp/z.rpz /var/lib/unbound/rpz/z.rpz
ok "enforcer owns the RPZ tree" $E chown root:gadnet -R /var/lib/unbound/rpz
ok "enforcer writes dnsmasq.d" $E write /etc/dnsmasq.d/x.conf
ok "enforcer removes it" $E remove -f /etc/dnsmasq.d/x.conf
no "enforcer writes a legacy release key" $E write /etc/gadnet/release-keys/k
no "enforcer writes system.conf" $E write /etc/gadnet/system.conf
no "enforcer reboots" $E reboot
no "enforcer scans with nmap" $E nmap -sn 192.168.1.1

ok "the web account is not limited" gadnet write /etc/gadnet/web.conf

mode observe
ok "observe runs an unlisted call" $E write /etc/gadnet/ca/root_ca.crl
sleep 1
if grep -q 'OBSERVE: gadnet-enforcer is not listed for: write' "$AUDIT"; then
    pass=$((pass + 1)); echo "PASS observe logs it"
else
    fail=$((fail + 1)); echo "FAIL observe logs it"
fi
mode nonsense
ok "an unknown mode observes" $E write /etc/gadnet/ca/root_ca.crl

echo "SUMMARY: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
