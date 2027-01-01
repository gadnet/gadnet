#!/bin/sh

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)
SYSTEM_CONF="${REPO_ROOT}/config/system.conf"

die() {
    echo "ERROR: $*" >&2
    exit 1
}

FLEET_ID="${1:-}"
if [ -z "$FLEET_ID" ]; then
    [ -f "$SYSTEM_CONF" ] || die "config/system.conf not found and no fleet id given"
    FLEET_ID=$(sed -n 's/^export UPDATE_FLEET_ID="\([^"]*\)".*/\1/p' "$SYSTEM_CONF" \
        | head -n 1)
    [ -n "$FLEET_ID" ] || die "UPDATE_FLEET_ID is not set in config/system.conf"
fi

case "$FLEET_ID" in
    *[!a-zA-Z0-9._-]*) die "fleet id '${FLEET_ID}' may use only a-z A-Z 0-9 . _ -" ;;
    ''|.|..) die "fleet id '${FLEET_ID}' is not a usable filename" ;;
esac

PRIVATE_DIR="${REPO_ROOT}/config/fleet"
PUBLIC_DIR="${REPO_ROOT}/config/fleet-keys"
PRIVATE_KEY="${PRIVATE_DIR}/${FLEET_ID}.key"
PUBLIC_KEY="${PUBLIC_DIR}/${FLEET_ID}.pem"

command -v openssl >/dev/null 2>&1 || die "openssl not found in PATH"

if [ -e "$PRIVATE_KEY" ]; then
    die "${PRIVATE_KEY} already exists.
  Devices already imaged with this fleet id verify against the matching public
  key. To rotate, pick a NEW fleet id (bump UPDATE_FLEET_ID in system.conf),
  which keeps the old key serving existing routers until you retire it by
  deleting its .pem from the server's FLEET_KEYS_DIR."
fi

mkdir -p "$PRIVATE_DIR" "$PUBLIC_DIR"
chmod 700 "$PRIVATE_DIR"

umask 077
openssl genpkey -algorithm ED25519 -out "$PRIVATE_KEY" \
    || die "key generation failed"
chmod 600 "$PRIVATE_KEY"

if command -v stat >/dev/null 2>&1; then
    key_mode=$(stat -c '%a' "$PRIVATE_KEY" 2>/dev/null \
        || stat -f '%Lp' "$PRIVATE_KEY" 2>/dev/null || echo "")
    case "$key_mode" in
        ''|600|400) ;;
        *)
            echo "" >&2
            echo "WARNING: ${PRIVATE_KEY} is mode ${key_mode}, not 600." >&2
            echo "  chmod did not take. This filesystem ignores permissions -" >&2
            echo "  typically a Windows drive mounted in WSL (/mnt/c) or a" >&2
            echo "  network share. The fleet private key is readable by every" >&2
            echo "  user and process on this machine." >&2
            echo "" >&2
            echo "  For a key that will ship in real hardware, generate it on a" >&2
            echo "  native filesystem instead - inside WSL that means \$HOME," >&2
            echo "  not /mnt/c - and copy the .pem half out afterwards." >&2
            echo "" >&2
            ;;
    esac
fi

openssl pkey -in "$PRIVATE_KEY" -pubout -out "$PUBLIC_KEY" \
    || die "public key extraction failed"
chmod 644 "$PUBLIC_KEY"

SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT INT TERM

printf 'gadnet fleet key self-test\n' > "${SCRATCH}/payload.bin"

openssl pkeyutl -sign -inkey "$PRIVATE_KEY" -rawin \
    -in "${SCRATCH}/payload.bin" -out "${SCRATCH}/payload.sig" \
    || die "self-test signing failed"

openssl pkeyutl -verify -pubin -inkey "$PUBLIC_KEY" -rawin \
    -in "${SCRATCH}/payload.bin" -sigfile "${SCRATCH}/payload.sig" >/dev/null \
    || die "self-test verification failed - the pair is unusable"

printf 'tampered\n' > "${SCRATCH}/bad.bin"
if openssl pkeyutl -verify -pubin -inkey "$PUBLIC_KEY" -rawin \
        -in "${SCRATCH}/bad.bin" -sigfile "${SCRATCH}/payload.sig" >/dev/null 2>&1; then
    die "self-test NEGATIVE case passed verification - refusing to ship this key"
fi

echo ""
echo "Fleet id    : ${FLEET_ID}"
echo "Private key : ${PRIVATE_KEY}  (mode ${key_mode:-?}, gitignored, goes into the image)"
echo "Public key  : ${PUBLIC_KEY}  (goes to the update server)"
echo ""
echo "Next steps:"
echo "  1. git add config/fleet-keys/${FLEET_ID}.pem"
echo "  2. Copy that same .pem to the update server's FLEET_KEYS_DIR"
echo "     (default: config/fleet-keys/ next to server.conf), then set"
echo "     REQUIRE_DEVICE_IDENTITY=true and reload it."
echo "  3. Rebuild the image - rpi-configuration.sh bakes the private half in."
echo ""
echo "Until step 2 is done, leave REQUIRE_DEVICE_IDENTITY=false: the server"
echo "refuses to start with the gate on and no fleet key, which is the loud"
echo "version of redirecting your whole fleet to the homepage."
