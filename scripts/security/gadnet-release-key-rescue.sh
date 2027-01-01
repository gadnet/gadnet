#!/bin/sh

set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "gadnet-release-key-rescue: must be run as root" >&2
    exit 1
fi

if [ "$#" -ne 3 ]; then
    echo "Usage: $0 <payload-keyset.json> <keyset.json.slhdsa.sig> <sha256-fingerprint>" >&2
    exit 2
fi

HELPER="${GADNET_HOME:-/opt/gadnet}/scripts/security/release-keyset-verify.py"
KEYSET_DIR="/etc/gadnet-release-keys/keys"
ANCHOR_PATH="/etc/gadnet-release-keys/release-public-key-slhdsa.pem"
ROOT_PYTHON="${UPDATE_ROOT_PYTHON:-/usr/bin/python3}"
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"

exec "$ROOT_PYTHON" -I "$HELPER" rescue \
    "$KEYSET_DIR" "$ANCHOR_PATH" "$1" "$2" "$3" "$OPENSSL_BIN"
