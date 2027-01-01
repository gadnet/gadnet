#!/usr/bin/env bash
set -euo pipefail

version=${1:?usage: github_release_assets.sh <version> <output-dir>}
out=${2:?usage: github_release_assets.sh <version> <output-dir>}
key=${GADNET_SLHDSA_SIGN_KEY:?GADNET_SLHDSA_SIGN_KEY must name the release key}
root=$(cd "$(dirname "$0")/../.." && pwd)
image=${GADNET_IMAGE:-$root/scripts/deployment/build/gadnet-alpine-rpi5.img.gz}
artifacts=${GADNET_ARTIFACTS:-$root/artifacts}
public=$root/config/release-public-key-slhdsa.pem
part_size=${GADNET_PART_SIZE:-1900M}
limit=$((2 * 1024 * 1024 * 1024))
name=gadnet-$version-rpi5.img.xz

[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Bad version: $version" >&2; exit 2; }
if [[ -d $out && -n $(ls -A "$out") ]]; then
    echo "$out is not empty" >&2
    exit 2
fi
mkdir -p "$out"

echo "Checking the signature of the build"
openssl pkeyutl -verify -pubin -inkey "$public" -rawin -in "$image.sha256" -sigfile "$image.sha256.slhdsa.sig"
(cd "$(dirname "$image")" && sha256sum --quiet -c "$(basename "$image").sha256")

echo "Packing $name"
gzip -dc "$image" | xz -T0 -6 > "$out/$name"
if (($(stat -c %s "$out/$name") >= limit)); then
    split -b "$part_size" --numeric-suffixes=1 -a 1 "$out/$name" "$out/$name.part"
    rm "$out/$name"
fi

cp "$public" "$out/release-public-key-slhdsa.pem"
for sbom in "sbom-$version.json" "sbom-alpine-$version.json" "sbom-python-$version.json" "sbom-pwa-$version.json"; do
    cp "$artifacts/$sbom" "$out/"
done

(cd "$out" && sha256sum -- * > ../SHA256SUMS.$$ && mv ../SHA256SUMS.$$ SHA256SUMS)
openssl pkeyutl -sign -inkey "$key" -rawin -in "$out/SHA256SUMS" -out "$out/SHA256SUMS.slhdsa.sig"

echo "Checking the finished files"
openssl pkeyutl -verify -pubin -inkey "$public" -rawin -in "$out/SHA256SUMS" -sigfile "$out/SHA256SUMS.slhdsa.sig"
(cd "$out" && sha256sum --quiet -c SHA256SUMS)
cmp <(cat "$out/$name"* | xz -dc -T0) <(gzip -dc "$image")
ls -l "$out"
echo "OK: the files give back the tested image"
