#!/bin/sh
set -eu
old=${1:?usage: release-bundled-apk-e2e.sh OLD_SIGNED_APK_CACHE}
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
docker run --rm --platform linux/arm64 \
    -v "$root/scripts/lib:/release:ro" \
    -v "$root/image/build-lib/security-backports/nmap/packet-regression.nse:/probe.nse:ro" \
    -v "$old:/old:ro" alpine:3.24 sh -ec '
cp /old/keys/*.pub /etc/apk/keys/
apk add --no-cache /old/aarch64/rclone-1.75.2-r2.apk \
    "nmap=7.99-r0" "nmap-nselibs=7.99-r0" "nmap-scripts=7.99-r0" >/dev/null
mkdir -p /case
cp -R /release/security-apk /case/bundle
chown -R root:root /case/bundle
printf "%s\n" "rclone>=1.76.0-r2" "nmap>=7.99-r1" \
    "nmap-nselibs>=7.99-r1" "nmap-scripts>=7.99-r1" > /case/requirements
export RR_SECURITY_FILE=/case/requirements RR_BUNDLED_SECURITY_DIR=/case/bundle
export RR_APK_KEYS_DIR=/case/keys RR_APK_ROLLBACK_DIR=/case/rollback
. /release/release-requirements.sh
apk info -v | sort > /case/before
printf X | dd of=/case/bundle/rclone-1.76.0-r2.apk bs=1 seek=200 conv=notrunc 2>/dev/null
if release_security_requirements; then echo "Tampered bytes accepted" >&2; exit 1; fi
test ! -d /case/keys && test ! -d /case/rollback
apk info -v | sort > /case/after
cmp /case/before /case/after
# Even a changed checksum receipt cannot authorize a broken APK signature.
(cd /case/bundle && sha256sum ./*.apk keys/*.pub > SHA256SUMS)
if release_security_requirements; then echo "Broken signature accepted" >&2; exit 1; fi
test ! -d /case/keys && test ! -d /case/rollback
apk info -v | sort > /case/after
cmp /case/before /case/after
cp /release/security-apk/rclone-1.76.0-r2.apk /case/bundle/
cp /release/security-apk/SHA256SUMS /case/bundle/
ln -s /etc/passwd /case/bundle/unexpected-link
if release_security_requirements; then echo "Linked payload accepted" >&2; exit 1; fi
rm /case/bundle/unexpected-link
# Repair only one missing package first: unrelated packages stay installed at
# their current versions rather than being needlessly reinstalled/downgraded.
cp /case/requirements /case/all-requirements
printf "%s\n" "rclone>=1.76.0-r2" > /case/requirements
release_security_requirements
apk info -e "rclone>=1.76.0-r2"
apk info -e "nmap=7.99-r0"
cp /case/all-requirements /case/requirements
release_security_requirements
test "$RR_SECURITY_CHANGED" = 1
for spec in $(cat /case/requirements); do apk info -e "$spec"; done
release_security_requirements
test "$RR_SECURITY_CHANGED" = 0
(cd /case/rollback && sha256sum ./*.apk) > /case/rollback-sums
for file in /case/rollback/*.apk; do
    cmp "$file" "/release/security-apk/${file##*/}"
    apk verify --keys-dir /case/keys "$file"
done
mkdir /case/input /case/output
printf "backup integrity\n" > /case/input/probe
rclone copy /case/input /case/output --config /dev/null
cmp /case/input/probe /case/output/probe
timeout 20 nmap --script /probe.nse -sn 127.0.0.1 > /case/nmap.log
grep -F "GADNET packet parser regression passed" /case/nmap.log
echo "Signed package transition, tamper refusal, rollback archives and idempotence passed"
'
