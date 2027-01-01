#!/bin/sh

set -eu

ALGORITHM="SLH-DSA-SHA2-128s"

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)
PUBLIC_KEY="${REPO_ROOT}/config/release-public-key-slhdsa.pem"

die() {
    echo "ERROR: $*" >&2
    exit 1
}

PRIVATE_KEY="${1:-}"
if [ -z "$PRIVATE_KEY" ]; then
    echo "usage: $0 <private-key-output-path>" >&2
    echo "" >&2
    echo "  The path must be OUTSIDE ${REPO_ROOT}." >&2
    echo "  Store the result on offline media; it signs every release." >&2
    exit 2
fi

case "$PRIVATE_KEY" in
    /*) ;;
    *) PRIVATE_KEY="$(pwd)/${PRIVATE_KEY}" ;;
esac

case "$PRIVATE_KEY" in
    "${REPO_ROOT}"/*)
        die "refusing to write the private key inside the repository (${PRIVATE_KEY})"
        ;;
esac

[ -e "$PRIVATE_KEY" ] && die "private key already exists at ${PRIVATE_KEY} - refusing to overwrite"
[ -e "$PUBLIC_KEY" ] && die "public key already exists at ${PUBLIC_KEY} - rotation is a separate, documented procedure (docs/security/release-signing.md)"

command -v openssl >/dev/null 2>&1 || die "openssl not found"

if ! openssl list -signature-algorithms 2>/dev/null | grep -qi 'SLH-DSA-SHA2-128s'; then
    die "this OpenSSL does not offer ${ALGORITHM} (needs OpenSSL >= 3.5 with SLH-DSA enabled)"
fi

umask 077
mkdir -p "$(dirname "$PRIVATE_KEY")"

echo "Generating ${ALGORITHM} release key pair..."
openssl genpkey -algorithm "$ALGORITHM" -out "$PRIVATE_KEY" \
    || die "key generation failed"
chmod 600 "$PRIVATE_KEY"

openssl pkey -in "$PRIVATE_KEY" -pubout -out "$PUBLIC_KEY" \
    || die "could not derive the public half"
chmod 644 "$PUBLIC_KEY"

SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT INT TERM

printf 'gadnet release key self-test\n' > "${SCRATCH}/payload.bin"

openssl pkeyutl -sign -inkey "$PRIVATE_KEY" -rawin \
    -in "${SCRATCH}/payload.bin" -out "${SCRATCH}/payload.sig" \
    || die "self-test signing failed"

openssl pkeyutl -verify -pubin -inkey "$PUBLIC_KEY" -rawin \
    -in "${SCRATCH}/payload.bin" -sigfile "${SCRATCH}/payload.sig" >/dev/null \
    || die "self-test verification failed - the pair is unusable by the device path"

printf 'tampered\n' > "${SCRATCH}/bad.bin"
if openssl pkeyutl -verify -pubin -inkey "$PUBLIC_KEY" -rawin \
        -in "${SCRATCH}/bad.bin" -sigfile "${SCRATCH}/payload.sig" >/dev/null 2>&1; then
    die "self-test NEGATIVE case passed verification - refusing to ship this key"
fi

echo ""
echo "Public key  : ${PUBLIC_KEY}"
echo "Private key : ${PRIVATE_KEY}  (mode 600)"
echo ""
echo "Next steps:"
echo "  1. Move the private key to offline media. It never returns to this host."
echo "  2. git add config/release-public-key-slhdsa.pem"
echo "  3. Rebuild the image - rpi-configuration.sh now finds the trust anchor."
echo ""
echo "See docs/security/release-signing.md for signing releases and rotation."
