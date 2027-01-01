#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export PROJECT_ROOT
OUTPUT_DIR="${OUTPUT_DIR:-$PROJECT_ROOT/scripts/deployment/build}"

# shellcheck source=release/publishing/release-publish.sh
source "$SCRIPT_DIR/release-publish.sh"

[[ "${1:-}" == "--resume" && -n "${2:-}" ]] || {
    echo "usage: $0 --resume <version>" >&2
    exit 2
}
version="$2"
work="$OUTPUT_DIR/release-$version"
us_repo="${GADNET_UPDATE_SERVER_REPO:-$PROJECT_ROOT/../gadnet-strona/update-server}"
chan_dir="$us_repo/releases/$GADNET_PUBLISH_CHANNEL"

_rp_manifest_versions "$chan_dir/manifest.json" | grep -qx "$version" || {
    echo "ERROR: $version is not in the local manifest - nothing signed to resume" >&2
    exit 1
}
if _rp_public_page_ok "$version"; then
    echo "OK: $version is already live on ${GADNET_VPS_HOST} - nothing to resume"
    publish_remove_upload_archive "$version" "$work"
    exit 0
fi

publish_upload_changed "$version" "$chan_dir" "$work"
for _ in 1 2 3 4 5 6; do
    if _rp_public_page_ok "$version"; then
        echo "OK: $version is live on ${GADNET_VPS_HOST}"
        publish_remove_upload_archive "$version" "$work"
        exit 0
    fi
    sleep 5
done
echo "ERROR: installed, but the public page does not show $version yet" >&2
exit 1
