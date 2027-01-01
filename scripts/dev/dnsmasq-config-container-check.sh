#!/bin/sh
# shellcheck disable=SC2015,SC2016
set -eu

if [ "${1:-}" != --inside ]; then
    repo=${1:-$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)}
    self=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/dnsmasq-config-container-check.sh
    tar -C "$repo" -cf - scripts/security scripts/lib scripts/deployment/doas.conf \
        router/scripts/network/dhcp-hook.sh router/system/init.d/gadnet-dnsmasq-guard \
        config/system.conf | docker run --rm -i --cap-add NET_ADMIN \
        -e CHECK="$(cat "$self")" "${ALPINE_IMAGE:-alpine:3.24}" \
        sh -c 'mkdir /src && tar xf - -C /src && sh -c "$CHECK" check --inside'
    exit $?
fi

apk add -q --no-progress doas dnsmasq-dnssec-nftset openrc dnsmasq-openrc iproute2 >/dev/null
addgroup -S gadnet
adduser -S -D -H -G gadnet -s /bin/sh gadnet
mkdir -p /opt/gadnet/scripts/network /etc/gadnet /etc/dnsmasq.d /etc/dhcp/zones \
    /etc/dhcp/hosts /var/lib/dhcp /run/openrc
touch /run/openrc/softlevel /etc/dhcp-hosts /var/lib/dhcp/dhcpd.leases \
    /run/gadnet-dnsmasq-fallback.servers
cp -r /src/scripts/security /src/scripts/lib /opt/gadnet/scripts/
cp /src/router/scripts/network/dhcp-hook.sh /opt/gadnet/scripts/network/
cp /src/config/system.conf /etc/gadnet/
tr -d '\r' < /src/router/system/init.d/gadnet-dnsmasq-guard > /etc/init.d/gadnet-dnsmasq-guard
find /opt/gadnet/scripts -type f -exec chmod 755 {} +
chmod 755 /etc/init.d/gadnet-dnsmasq-guard
tr -d '\r' < /src/scripts/deployment/doas.conf > /etc/doas.conf
chmod 600 /etc/doas.conf
chown -R gadnet:gadnet /etc/gadnet /etc/dhcp/zones /etc/dhcp/hosts
ip link add br-lan type dummy
ip addr add 192.168.1.1/24 dev br-lan
ip link set br-lan up
cat > /tmp/base.conf <<'EOF'
port=5553
no-resolv
server=127.0.0.1#5354
servers-file=/run/gadnet-dnsmasq-fallback.servers
conf-dir=/etc/dnsmasq.d,*.conf
bind-interfaces
interface=br-lan
host-record=admin.gadnet.lan,192.168.1.1
dhcp-option=252,"\n"
dhcp-range=192.168.1.11,192.168.1.50,255.255.255.0,5m
conf-dir=/etc/dhcp/zones,*.conf
dhcp-hostsfile=/etc/dhcp-hosts
dhcp-hostsdir=/etc/dhcp/hosts
dhcp-leasefile=/var/lib/dhcp/dhcpd.leases
log-facility=/var/log/dnsmasq.log
dhcp-script=/opt/gadnet/scripts/network/dhcp-hook.sh
EOF
printf 'rc_need="gadnet-dnsmasq-guard"\n' > /etc/conf.d/dnsmasq
TOOL=/opt/gadnet/scripts/security/dnsmasq-config.sh
[ ! -r "$TOOL" ] || sh "$TOOL" install-hook

pass=0; fail=0
good() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; }
printf '#!/bin/sh\nid -u >> /tmp/pwned\n' > /tmp/evil
chmod 755 /tmp/evil
app() { su -s /bin/sh gadnet -c "$1"; }
priv="doas /opt/gadnet/scripts/security/gadnet-priv.sh"
service() {
    if [ -r /opt/gadnet/scripts/security/rc-service-guard.sh ]; then
        app "doas /opt/gadnet/scripts/security/rc-service-guard.sh $*" >/tmp/svc 2>&1 || true
    fi
}
reset() {
    service dnsmasq stop
    rm -f /etc/dnsmasq.d/* /etc/dhcp/zones/* /tmp/pwned
    cp /tmp/base.conf /etc/dnsmasq.conf
    chmod 644 /etc/dnsmasq.conf
}
running() { [ -s /run/dnsmasq.pid ] && kill -0 "$(cat /run/dnsmasq.pid)" 2>/dev/null; }
attack() {
    reset
    app "$2" || true
    service dnsmasq restart
    sleep 1
    if [ -e /tmp/pwned ]; then bad "$1: a program ran as uid $(head -n 1 /tmp/pwned)"
    elif ! running; then bad "$1: dnsmasq is down: $(cat /tmp/svc)"
    else good "$1: refused, dnsmasq is up"; fi
}

reset
echo 'dhcp-range=set:zone_guest,192.168.1.51,192.168.1.100,255.255.255.0,30m' > /etc/dhcp/zones/guest.conf
echo 'host-record=printer.gadnet.lan,192.168.1.77' > /etc/dnsmasq.d/x.conf
service dnsmasq start
sleep 1
running && good "the shipped config starts" || bad "the shipped config starts: $(cat /tmp/svc)"
[ "$(nslookup -port=5553 printer.gadnet.lan 192.168.1.1 2>/dev/null | grep -c 192.168.1.77)" -ge 1 ] \
    && good "a dnsmasq.d record is served" || bad "a dnsmasq.d record is served"
grep -q '192.168.1.51 -- 192.168.1.100' /var/log/dnsmasq.log \
    && good "a zone range is served" || bad "a zone range is served"
echo 'host-record=printer.gadnet.lan,192.168.1.78' > /etc/dnsmasq.d/x.conf
service dnsmasq restart
sleep 1
[ "$(nslookup -port=5553 printer.gadnet.lan 192.168.1.1 2>/dev/null | grep -c 192.168.1.78)" -ge 1 ] \
    && good "a restart takes a changed file" || bad "a restart takes a changed file"

attack "zone directory" 'echo "conf-script=/tmp/evil" > /etc/dhcp/zones/x.conf'
attack "dnsmasq.d through the helper" "echo conf-script=/tmp/evil | $priv write /etc/dnsmasq.d/x.conf"
attack "dnsmasq.conf through the helper" "{ cat /etc/dnsmasq.conf; echo conf-script=/tmp/evil; } > /tmp/n && $priv write /etc/dnsmasq.conf < /tmp/n"
attack "a line split at 1 KiB" 'printf "server=/%s/1.1.1.1%sconf-script=/tmp/evil\n" a.lan "$(head -c 999 /dev/zero | tr "\0" " ")" > /etc/dhcp/zones/x.conf'
attack "a comment split at 1 KiB" 'for n in 1022 1023 1024; do printf "#%s\n" "$(head -c $n /dev/zero | tr "\0" "x")conf-script=/tmp/evil"; done > /etc/dhcp/zones/x.conf'
attack "another file" 'echo conf-script=/tmp/evil > /tmp/y.conf; echo conf-file=/tmp/y.conf > /etc/dhcp/zones/x.conf'

reset
app 'echo conf-script=/tmp/evil > /etc/dhcp/zones/x.conf; doas /usr/sbin/dnsmasq --test' >/dev/null 2>&1 || true
[ ! -e /tmp/pwned ] && good "the --test permit: refused" || bad "the --test permit: a program ran as uid $(head -n 1 /tmp/pwned)"
reset
app "echo conf-script=/tmp/evil > /etc/dhcp/zones/x.conf; echo dhcp-range=nonsense >> /etc/dhcp/zones/x.conf"
service dnsmasq stop
rm -rf /run/gadnet-dnsmasq
service dnsmasq start
service dnsmasq reload
[ ! -e /tmp/pwned ] && good "start with a broken fragment: refused" || bad "start with a broken fragment: a program ran as uid $(head -n 1 /tmp/pwned)"
if [ -r "$TOOL" ]; then
    app "$priv dnsmasq_check" >/tmp/o 2>&1 && bad "dnsmasq_check accepts a broken config" || good "dnsmasq_check refuses a broken config"
    reset
    app "$priv dnsmasq_check" >/tmp/o 2>&1 && good "dnsmasq_check accepts the shipped config" || bad "dnsmasq_check: $(cat /tmp/o)"
fi

rm -f /tmp/pwned
app 'echo conf-script=/tmp/evil > /etc/gadnet/dnsmasq-setup-dns.conf; doas /usr/sbin/dnsmasq -C /etc/gadnet/dnsmasq-setup-dns.conf --pid-file=/var/run/dnsmasq-setup-dns.pid' >/dev/null 2>&1 || true
[ ! -e /tmp/pwned ] && good "Setup AP DNS config: refused" || bad "Setup AP DNS config: a program ran as uid $(cat /tmp/pwned)"
if [ -r "$TOOL" ]; then
    rm -f /tmp/pwned
    app "printf 'listen-address=192.168.1.1\nbind-interfaces\nport=5599\nconf-script=/tmp/evil\naddress=/#/192.168.1.1\n' | $priv setup_dns_start" >/tmp/o 2>&1 || true
    sleep 1
    if [ ! -e /tmp/pwned ] && nslookup -port=5599 any.example 192.168.1.1 2>/dev/null | grep -q '192.168.1.1$'; then
        good "Setup AP DNS starts through the helper"
    else bad "Setup AP DNS starts through the helper: $(cat /tmp/o)"; fi

    reset
    mv "$TOOL" /tmp/tool
    service dnsmasq start
    sleep 1
    running && tr '\0' ' ' < "/proc/$(cat /run/dnsmasq.pid)/cmdline" | grep -q -- '--conf-file=/etc/dnsmasq.conf' \
        && good "after a rollback dnsmasq reads /etc/dnsmasq.conf" || bad "after a rollback: $(cat /tmp/svc)"
    mv /tmp/tool "$TOOL"

    reset
    touch /etc/gadnet/.setup-complete
    printf 'rc_need="gadnet-dnsmasq-guard"\n' > /etc/conf.d/dnsmasq
    echo 'dhcp-range=nonsense' > /etc/dhcp/zones/bad.conf
    rc-service --nodeps gadnet-dnsmasq-guard zap >/dev/null 2>&1 || true
    rc-service --nodeps gadnet-dnsmasq-guard start >/tmp/svc 2>&1 || true
    rc-service --nodeps dnsmasq start >>/tmp/svc 2>&1 || true
    sleep 1
    running && grep -q '192.168.1.151,\|192.168.1.200,\|dhcp-range' /run/gadnet-dnsmasq/dnsmasq.conf \
        && [ ! -e /etc/dhcp/zones/bad.conf ] && [ -e /etc/dhcp/zones/00-gadnet-fallback.conf ] \
        && good "the boot guard quarantines a broken zone file and installs the hook" \
        || bad "the boot guard: $(cat /tmp/svc)"
fi

echo "SUMMARY: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
