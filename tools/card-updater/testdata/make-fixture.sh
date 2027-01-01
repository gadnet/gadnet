#!/bin/bash
set -euo pipefail
umask 022

out="${1:?usage: make-fixture.sh <out.img> [--fresh]}"
fresh="${2:-}"
work="$(mktemp -d "${TMPDIR:-/tmp}/gadnet-card-fixture.XXXXXX")"
[ "$(stat -c %a "$work")" = 700 ] || { echo "fixture staging must preserve POSIX modes" >&2; exit 1; }
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/ovl/etc/gadnet/certs" "$work/ovl/opt/gadnet/config" "$work/root/etc/gadnet/ca"     "$work/root/data/encrypted/mlkem" "$work/root/var/lib/gadnet/history/ai-usage" "$work/root/var/lib/dhcp"
printf 'gadnet.lan\n' >"$work/ovl/etc/hostname"
cat >"$work/ovl/etc/gadnet/system.conf" <<'CONF'
export GADNET_VERSION="0.1.50"
export GADNET_FRONTEND_VERSION="0.1.50"
export UPDATE_MANIFEST_URL="https://updates.example.invalid/v1/manifest.json"
export FIREWALL_BACKEND="iptables"
CONF
printf 'export FIREWALL_BACKEND="iptables"
' >"$work/ovl/opt/gadnet/config/system.conf.factory"
printf '0123456789abcdef0123456789abcdef
' >"$work/ovl/etc/machine-id"
printf 'gadnet:x:100:101::/opt/gadnet:/bin/sh\n' >"$work/ovl/etc/passwd"
: >"$work/ovl/etc/gadnet/.first-boot-completed"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$work/ovl/etc/gadnet/certs/device-identity.key" \
    -out "$work/ovl/etc/gadnet/certs/device-identity.pem" \
    -subj "/CN=gadnet-test-device" -days 30 2>/dev/null
tar -czf "$work/gadnet.lan.apkovl.tar.gz" -C "$work/ovl" etc opt

printf 'secret-passphrase' >"$work/root/etc/gadnet/ca/.keypass"
chmod 600 "$work/root/etc/gadnet/ca/.keypass"
printf 'PRIVATE KEY PEM\n' >"$work/root/data/encrypted/backup-slhdsa-priv.pem"
printf 'PUBLIC KEY PEM\n' >"$work/root/data/encrypted/backup-slhdsa-pub.pem"
chmod 640 "$work/root/data/encrypted/backup-slhdsa-priv.pem"
printf 'ENCRYPTED ML-KEM KEY
' >"$work/root/data/encrypted/mlkem/x3dh-identity.key"
printf '{"day":"2026-10-18"}
' >"$work/root/var/lib/gadnet/history/ai-usage/2026-10-18.jsonl"
printf '1760000000 aa:bb:cc:dd:ee:ff 10.20.0.15 phone *
' >"$work/root/var/lib/dhcp/dhcpd.leases"
chmod 700 "$work/root/data/encrypted" "$work/root/data/encrypted/mlkem"
chmod 640 "$work/root/data/encrypted/mlkem/x3dh-identity.key"
chmod 750 "$work/root/var/lib/gadnet/history" "$work/root/var/lib/gadnet/history/ai-usage"
chmod 660 "$work/root/var/lib/dhcp/dhcpd.leases"

truncate -s 400M "$out"
printf 'label: dos\nstart=2048, size=524288, type=c\nstart=526336, type=83\n' | sfdisk -q "$out"
truncate -s 256M "$work/p1.img"
mkfs.vfat -F 32 -n BOOT "$work/p1.img" >/dev/null
printf 'console=tty1 root=UUID=x\n' >"$work/cmdline.txt"
: >"$work/.gadnet-provisioned"
printf 'VERIFIER PUB\n' >"$work/apkovl-pubkey.slhdsa.pem"
mcopy -i "$work/p1.img" "$work/cmdline.txt" ::/cmdline.txt
if [[ "$fresh" == --fresh ]]; then
    rm -rf "$work/root"/*
    for name in first-boot first-boot-stage2 root localmount overlay-check mount-boot-media gadnet-initd-sync gadnet-update-recover gadnet bridge-interfaces iptables-base iptables-zones redis unbound unbound-resolver gadnet-worker gadnet-enforcer gadnet-browser-gateway; do
        mkdir -p "$work/root/etc/init.d"
        printf '#!/sbin/openrc-run\n' >"$work/root/etc/init.d/$name"
        chmod 0755 "$work/root/etc/init.d/$name"
    done
    library_src="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../router/system/first-boot/lib" && pwd)"
    while IFS= read -r rel; do
        target="$work/root/opt/gadnet/scripts/deployment/first-boot/lib/$rel"
        mkdir -p "$(dirname "$target")"
        printf '#!/bin/bash\n' >"$target"
        chmod 0755 "$target"
    done < <(cd "$library_src" && find . -type f -name '*.sh')
    mkdir -p "$work/root/etc/runlevels/boot"
    for name in first-boot root localmount overlay-check mount-boot-media gadnet-initd-sync gadnet-update-recover; do
        ln -s "/etc/init.d/$name" "$work/root/etc/runlevels/boot/$name"
    done
    for rel in deployment/first-boot/first-boot-stage1.sh deployment/first-boot/first-boot-stage2.sh deployment/first-boot/lib/system/partition-expand.sh lib/offline-restore.sh lib/card-restore.sh lib/runtime-permissions.sh lib/privileged-tree.sh lib/apkovl_migrate.py lib/release-default-migrations.conf; do
        target="$work/root/opt/gadnet/scripts/$rel"
        mkdir -p "$(dirname "$target")"
        printf '#!/bin/bash\n' >"$target"
        chmod 0755 "$target"
    done
    truncate -s 143M "$work/p2.img"
    fakeroot sh -c 'chown -R 0:0 "$1"; mkfs.ext4 -q -L rootfs -d "$1" "$2"' fixture "$work/root" "$work/p2.img"
    dd if="$work/p1.img" of="$out" bs=1M seek=1 conv=notrunc status=none
    dd if="$work/p2.img" of="$out" bs=1M seek=257 conv=notrunc status=none
    echo "$out"
    exit 0
fi
mcopy -i "$work/p1.img" "$work/gadnet.lan.apkovl.tar.gz" ::/gadnet.lan.apkovl.tar.gz
mcopy -i "$work/p1.img" "$work/.gadnet-provisioned" ::/.gadnet-provisioned
mmd -i "$work/p1.img" ::/gadnet
mcopy -i "$work/p1.img" "$work/apkovl-pubkey.slhdsa.pem" ::/gadnet/apkovl-pubkey.slhdsa.pem
truncate -s 143M "$work/p2.img"
PATH="$PATH:/sbin:/usr/sbin" fakeroot sh -c '
    r="$1"
    chown -R 0:0 "$r"
    chown 100:101 "$r/data/encrypted" "$r/data/encrypted/mlkem"
    chown 0:101 "$r/data/encrypted/mlkem/x3dh-identity.key" "$r/data/encrypted/backup-slhdsa-priv.pem"
    chown -R 100:101 "$r/var/lib/gadnet/history"
    chown 0:102 "$r/var/lib/dhcp/dhcpd.leases"
    mkfs.ext4 -q -L rootfs -d "$r" "$2"
' fixture "$work/root" "$work/p2.img"
dd if="$work/p1.img" of="$out" bs=1M seek=1 conv=notrunc status=none
dd if="$work/p2.img" of="$out" bs=1M seek=257 conv=notrunc status=none
echo "$out"
