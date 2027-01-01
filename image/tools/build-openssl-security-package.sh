#!/bin/sh
set -eu
test "$(apk --print-arch)" = aarch64
case "$(cat /etc/alpine-release)" in 3.24.*) ;; *) exit 1 ;; esac
project_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
. "$project_root/image/config/openssl-security.conf"
work_root=${OPENSSL_SECURITY_WORK_DIR:-/tmp/gadnet-openssl-security}
key=$(readlink -f "${OPENSSL_SECURITY_SIGNING_KEY:?Set OPENSSL_SECURITY_SIGNING_KEY}")
public_key="$project_root/image/config/security-patches/gadnet-openssl-security.rsa.pub"
printf '%s  %s\n' "$OPENSSL_SECURITY_KEY_SHA256" "$public_key" | sha256sum -c -
openssl rsa -in "$key" -pubout 2>/dev/null | cmp - "$public_key"
recipe_dir="$work_root/aports/gadnet/openssl"
output="$project_root/scripts/deployment/.cache/openssl-security/$OPENSSL_SECURITY_VERSION"
mkdir -p "$recipe_dir" "$output/aarch64"
cp "$project_root/image/build-lib/openssl-security/"* "$recipe_dir/"
cp "$public_key" /etc/apk/keys/
ABUILD_USERDIR=$(mktemp -d "$work_root/signing.XXXXXX")
export ABUILD_USERDIR
trap 'rm -rf -- "$ABUILD_USERDIR"' EXIT
key_name=${public_key##*/}
signing_key="$ABUILD_USERDIR/${key_name%.pub}"
ln -s "$key" "$signing_key"
cp "$public_key" "$signing_key.pub"
printf 'PACKAGER_PRIVKEY="%s"\nJOBS=2\n' "$signing_key" > "$ABUILD_USERDIR/abuild.conf"
export JOBS=2 MAKEFLAGS=-j2
cd "$recipe_dir"
abuild -F -r -P "$work_root/packages"
cp "$work_root/packages/gadnet/aarch64/"*.apk "$output/aarch64/"
cp "$public_key" "$output/aarch64/"
apk add --no-network --upgrade \
    "$output/aarch64/openssl-$OPENSSL_SECURITY_VERSION.apk" \
    "$output/aarch64/libcrypto3-$OPENSSL_SECURITY_VERSION.apk" \
    "$output/aarch64/libssl3-$OPENSSL_SECURITY_VERSION.apk" \
    "$output/aarch64/openssl-dev-$OPENSSL_SECURITY_VERSION.apk"
cc -Wno-deprecated-declarations "$recipe_dir/security-regression.c" \
    -lcrypto -o "$output/aarch64/security-regression"
timeout 20 "$output/aarch64/security-regression"
(cd "$project_root/image/build-lib/openssl-security" && \
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1) \
    > "$output/aarch64/RECIPE_SHA256"
cd "$output/aarch64"
sha256sum ./*.apk ./security-regression ./RECIPE_SHA256 > SHA256SUMS
printf 'Built OpenSSL security packages: %s\n' "$output/aarch64"
