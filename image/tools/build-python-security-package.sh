#!/bin/sh
set -eu
test "$(apk --print-arch)" = aarch64 || { printf 'Alpine aarch64 is required\n' >&2; exit 1; }
case "$(cat /etc/alpine-release)" in
    3.24.*) ;;
    *) printf 'Alpine 3.24 is required\n' >&2; exit 1 ;;
esac
project_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
. "$project_root/image/config/python-security.conf"
work_root=${PYTHON_SECURITY_WORK_DIR:-/tmp/gadnet-python-security}
output_root="$project_root/scripts/deployment/.cache/python-security/$PYTHON_SECURITY_VERSION"
recipe_dir="$work_root/aports/gadnet/python3"
key=${PYTHON_SECURITY_SIGNING_KEY:-$work_root/signing/gadnet-python-security.rsa}
test -f "$key" || { printf 'Missing APK signing key: %s\n' "$key" >&2; exit 1; }
mkdir -p "$recipe_dir" "$work_root/signing" "$output_root/aarch64"
public_key="$project_root/image/config/security-patches/gadnet-python-security.rsa.pub"
printf '%s  %s\n' "$PYTHON_SECURITY_KEY_SHA256" "$public_key" | sha256sum -c -
openssl rsa -in "$key" -pubout 2>/dev/null | cmp - "$public_key"
cp "$public_key" "$key.pub"
curl -fsSL "https://raw.githubusercontent.com/alpinelinux/aports/$PYTHON_SECURITY_APORTS_COMMIT/main/python3/APKBUILD" -o "$recipe_dir/APKBUILD.upstream"
printf '%s  %s\n' "$PYTHON_SECURITY_RECIPE_SHA256" "$recipe_dir/APKBUILD.upstream" | sha256sum -c -
for file in externally-managed musl-find_library.patch; do
    curl -fsSL "https://raw.githubusercontent.com/alpinelinux/aports/$PYTHON_SECURITY_APORTS_COMMIT/main/python3/$file" -o "$recipe_dir/$file"
done
cp "$project_root/image/config/security-patches/CVE-2026-119170.patch" "$recipe_dir/"
printf '%s  %s\n' "$PYTHON_SECURITY_PATCH_SHA256" "$recipe_dir/CVE-2026-119170.patch" | sha256sum -c -
python3 - "$recipe_dir" <<'PY'
import hashlib
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
text = (root / 'APKBUILD.upstream').read_text()
assert 'pkgver=3.14.10\n' in text and 'pkgrel=1\n' in text
text = text.replace('pkgver=3.14.10\n', 'pkgver=3.14.10_p1\n_upstreamver=3.14.10\n', 1)
text = text.replace('pkgrel=1\n', 'pkgrel=0\n', 1)
text = text.replace('Python-$pkgver', 'Python-$_upstreamver')
text = text.replace('/ftp/python/$pkgver/', '/ftp/python/$_upstreamver/')
text = text.replace('\tmusl-find_library.patch\n', '\tmusl-find_library.patch\n\tCVE-2026-119170.patch\n', 1)
digest = hashlib.sha512((root / 'CVE-2026-119170.patch').read_bytes()).hexdigest()
head, tail = text.rsplit('\n"', 1)
text = head + '\n' + digest + '  CVE-2026-119170.patch\n"' + tail
# Preserve Alpine's PGO/LTO build, and run the affected crypto test suites.
text += '\ncheck() {\n make quicktest QUICKTESTOPTS="" TESTOPTS="-j2 test_hashlib test_hmac test_ssl"\n}\n'
(root / 'APKBUILD').write_text(text)
PY
export ABUILD_USERDIR="$work_root/signing"
printf 'PACKAGER_PRIVKEY="%s"\nJOBS=4\n' "$key" > "$ABUILD_USERDIR/abuild.conf"
cp "$public_key" /etc/apk/keys/
cd "$recipe_dir"
abuild -F -r -P "$work_root/packages"
cp "$work_root/packages/gadnet/aarch64/"*.apk "$output_root/aarch64/"
cp "$public_key" "$output_root/aarch64/"
cd "$output_root/aarch64"
sha256sum ./*.apk > SHA256SUMS
printf 'Built security packages: %s\n' "$output_root/aarch64"
