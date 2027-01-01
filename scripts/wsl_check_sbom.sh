#!/bin/bash
set -u
cd "$(dirname "$0")/.." || exit 1
echo '--- sha256 ---'
sha256sum artifacts/sbom-*.json
echo '--- metadata ---'
for f in artifacts/sbom-python-*.json artifacts/sbom-pwa-*.json; do
    [ -e "$f" ] || continue
    echo "== $(basename "$f") =="
    jq '{ts: .metadata.timestamp, hash: (.metadata.properties[]? | select(.name=="gadnet:source-sha256") | .value), components: (.components | length), serial: .serialNumber}' "$f"
done
