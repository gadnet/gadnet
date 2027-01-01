#!/bin/sh
# Build pinned upstream Alpine recipes against the stable image's ABI.
# Only public APK keys leave the disposable builder container.
set -eu
apk add --no-cache alpine-sdk sudo doas >/dev/null
apk update >/dev/null
abuild-keygen -a -n
cp /root/.abuild/*.pub /etc/apk/keys/
mkdir -p /build /out/aarch64 /out/keys
cp -R /recipes/py3-filelock /recipes/py3-urllib3 /recipes/py3-pip /recipes/cups /recipes/curl /recipes/alsa-lib /recipes/hostapd /recipes/wpa_supplicant /recipes/glib /recipes/sqlite /recipes/rclone /recipes/nmap /build/
export JOBS=4 MAKEFLAGS=-j4
if [ "$#" -eq 0 ]; then
    set -- py3-pip rclone nmap py3-filelock py3-urllib3 cups curl alsa-lib hostapd wpa_supplicant glib sqlite
fi
for recipe do
    (cd "/build/$recipe" && abuild -F -r)
done
find /root/packages -type f -name '*.apk' -exec cp '{}' /out/aarch64/ ';'
cp /root/.abuild/*.pub /out/keys/
apk index -o /out/aarch64/APKINDEX.tar.gz /out/aarch64/*.apk
# shellcheck source=/dev/null
. /root/.abuild/abuild.conf
abuild-sign -k "$PACKAGER_PRIVKEY" /out/aarch64/APKINDEX.tar.gz
(cd /out && find aarch64 keys -type f -print | sort | xargs sha256sum > SHA256SUMS)
