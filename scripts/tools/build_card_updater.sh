#!/bin/bash
set -euo pipefail

version="${1:?usage: build_card_updater.sh <version> [out dir]}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
src="$root/tools/card-updater"
out="${2:-$root/scripts/deployment/build/card-updater/$version}"
offline_image="${GADNET_OFFLINE_IMAGE:-$out/gadnet-alpine-rpi5.img.gz}"

command -v go >/dev/null 2>&1 || { echo "build_card_updater.sh: go is not installed" >&2; exit 1; }
for tool in python3 sfdisk mkfs.vfat mcopy mmd mkfs.ext4 fakeroot openssl; do
    command -v "$tool" >/dev/null 2>&1 || { echo "build_card_updater.sh: $tool is required (build under Linux/WSL)" >&2; exit 1; }
done
[[ "$version" == --check-requirements ]] && exit 0
[[ "$version" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$ ]] || { echo "bad version: $version" >&2; exit 1; }

if [[ -n "${GADNET_OFFLINE_IMAGE:-}" || -f "$offline_image" ]]; then
    [[ -f "$offline_image" && -r "${GADNET_SLHDSA_SIGN_KEY:-}" ]] ||
        { echo "An offline build requires the factory image and a readable GADNET_SLHDSA_SIGN_KEY" >&2; exit 1; }
else
    offline_image=""
fi

cp "$root/config/release-public-key-slhdsa.pem" "$src/internal/release/anchor.pem"
cp "$root/router/api/static/images/gadnet-logo-192x192.png" "$src/internal/server/ui/logo.png"

mkdir -p "$out"
out="$(cd "$out" && pwd)"
numeric="$(printf '%s' "$version" | grep -oE '^[0-9]+(\.[0-9]+){0,3}' || echo 0)"
while [[ "$(tr -cd . <<<"$numeric" | wc -c)" -lt 3 ]]; do numeric+=".0"; done
fixtures="$(mktemp -d)"
trap 'rm -f "$src"/rsrc_windows_*.syso; rm -rf "$fixtures"' EXIT
bash "$src/testdata/make-fixture.sh" "$fixtures/old.img"
bash "$src/testdata/make-fixture.sh" "$fixtures/factory.img" --fresh
export GADNET_OLD_CARD_FIXTURE="$fixtures/old.img"
export GADNET_CARD_FIXTURE="$fixtures/factory.img"
(
    cd "$src"
    go run github.com/tc-hib/go-winres@v0.3.3 simply --arch amd64,arm64 --manifest cli --admin \
        --icon internal/server/ui/logo.png --product-name "GADNET Card Updater" \
        --file-description "GADNET Card Updater" --original-filename gadnet-card-updater.exe \
        --product-version "$version" --file-version "$numeric"
    libraries="$(cd "$root/router/system/first-boot/lib" && find . -type f -name '*.sh' | LC_ALL=C sort | sed 's#^./##' | paste -sd, -)"
    [[ -n "$libraries" ]] || { echo "Stage 1/2 library inventory is empty" >&2; exit 1; }
    go vet ./...
    go test -ldflags "-X gadnet.lan/card-updater/internal/card.firstBootLibraries=$libraries" ./...
    for target in windows/amd64 windows/arm64 darwin/arm64 darwin/amd64 linux/amd64 linux/arm64; do
        goos="${target%/*}" goarch="${target#*/}"
        name="gadnet-card-updater-${goos/darwin/macos}-$goarch"
        subsystem=""
        if [[ "$goos" == windows ]]; then
            name+=".exe"
            subsystem="-H=windowsgui"
        fi
        echo "  $name"
        GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath \
            -ldflags "-s -w -buildid= $subsystem -X main.version=$version -X gadnet.lan/card-updater/internal/card.firstBootLibraries=$libraries" -o "$out/$name" .
    done
)
(cd "$out" && sha256sum -t gadnet-card-updater-* >SHA256SUMS)
python3 "$root/scripts/tools/card_updater_build_info.py" record --root "$root" --output "$out" --version "$version"
python3 "$root/scripts/tools/card_updater_build_info.py" verify --root "$root" --output "$out" --version "$version"
if [[ -n "$offline_image" ]]; then
    python3 "$root/scripts/tools/build_offline_package.py" "${GADNET_OFFLINE_VERSION:-$version}" \
        "$offline_image" "${offline_image%.img.gz}.bmap" "$out" \
        --public-key "$root/config/release-public-key-slhdsa.pem"
fi
echo "GADNET Card Updater $version -> $out"
