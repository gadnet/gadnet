#!/bin/sh

set -eu

if [ -z "${MAXMIND_LICENSE_KEY:-}" ]; then
    echo "Error: MAXMIND_LICENSE_KEY environment variable is required." >&2
    echo "Get a free license key at: https://www.maxmind.com/en/geolite2/signup" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DEST_DIR="${GEOIP_DEST_DIR:-$PROJECT_ROOT/data/geoip}"
URL="https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country&license_key=${MAXMIND_LICENSE_KEY}&suffix=tar.gz"

mkdir -p "$DEST_DIR"

WORK_DIR=$(mktemp -d -t geoip.XXXXXX)
trap 'rm -rf "$WORK_DIR"' EXIT INT TERM

echo "Downloading GeoLite2-Country database..."
wget -q -O "$WORK_DIR/db.tar.gz" "$URL"

echo "Extracting..."
tar -xzf "$WORK_DIR/db.tar.gz" -C "$WORK_DIR"

MMDB_SRC=$(find "$WORK_DIR" -maxdepth 3 -type f -name 'GeoLite2-Country.mmdb' | head -n 1)
if [ -z "$MMDB_SRC" ]; then
    echo "Error: GeoLite2-Country.mmdb not found in archive." >&2
    exit 1
fi

cp "$MMDB_SRC" "$DEST_DIR/"

echo "GeoLite2-Country.mmdb installed to $DEST_DIR/"
ls -lh "$DEST_DIR/GeoLite2-Country.mmdb"
