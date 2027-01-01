#!/bin/sh
#
# prepare-update-system.sh - one command that produces every input the signed
# update system needs, on both sides, and keeps the two repositories agreeing.
#
# WHY ONE SCRIPT
#
# The update system is two halves in two repositories that share four files
# and three configuration values by hand-copying:
#
#   release public key   router: config/release-public-key-slhdsa.pem
#                        server: config/release-public-key-slhdsa.pem
#   fleet public key     router: config/fleet-keys/<id>.pem
#                        server: config/fleet-keys/<id>.pem
#   fleet PRIVATE key    router: config/fleet/<id>.key   (baked into the image)
#   fleet id             router: UPDATE_FLEET_ID  == server: <id>.pem filename
#   server domain        router: UPDATE_MANIFEST_URL host == server: DOMAIN
#
# Every one of those can drift silently, and every drift has the same symptom:
# a fleet that gets 302 or "signature verification failed" on every check, with
# nothing in either repository looking wrong on its own. This script owns the
# copying, so drift is a failed --check rather than a support ticket.
#
# WHAT IT DOES (in order, each step idempotent)
#
#   1. release key   generate SLH-DSA-SHA2-128s pair if the router has no public
#                    key yet; the PRIVATE half goes to --release-key, which must
#                    be OUTSIDE the repository. Needs OpenSSL >= 3.5 - used in a
#                    container when the host's OpenSSL lacks SLH-DSA.
#   2. fleet key     generate the Ed25519 pair via gen-fleet-key.sh if absent.
#   3. system.conf   UPDATE_ENABLED, UPDATE_MANIFEST_URL, UPDATE_FLEET_ID.
#   4. server dir    copy both public keys, create the server's Ed25519
#                    identity key if absent, write config/server.conf if absent.
#   5. docker        build the update-server image; --save-image writes a
#                    tarball for a host that has no source checkout.
#   6. --check       everything above verified and nothing written. This is
#                    what build-alpine-image.sh runs before it bakes the image.
#
# Usage:
#   sh release/server/prepare-update-system.sh --domain updates.example.com \
#       --release-key /secure/release-slhdsa-priv.pem [--fleet-id gadnet-fleet-1] \
#       [--server-dir ../gadnet-strona/update-server] [--save-image out.tar.gz] \
#       [--no-docker]
#   sh release/server/prepare-update-system.sh --check
#
# Environment:
#   GADNET_UPDATE_SERVER_DIR   default for --server-dir
#   OPENSSL35_IMAGE            container used when the host lacks SLH-DSA
#                              (default alpine:3.24, openssl installed at run)
#   PREPARE_REPO_ROOT          override of the router repository root (tests)

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT="${PREPARE_REPO_ROOT:-$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)}"
SYSTEM_CONF="${REPO_ROOT}/config/system.conf"
ROUTER_PUBKEY="${REPO_ROOT}/config/release-public-key-slhdsa.pem"
FLEET_PRIVATE_DIR="${REPO_ROOT}/config/fleet"
FLEET_PUBLIC_DIR="${REPO_ROOT}/config/fleet-keys"
OPENSSL35_IMAGE="${OPENSSL35_IMAGE:-alpine:3.24}"

DOMAIN=""
FLEET_ID=""
SERVER_DIR="${GADNET_UPDATE_SERVER_DIR:-${REPO_ROOT}/../gadnet-strona/update-server}"
RELEASE_KEY=""
SAVE_IMAGE=""
IMAGE_TAG=""
NO_DOCKER=0
CHECK_ONLY=0
FAILURES=0
WARNINGS=0

usage() {
    sed -n '2,52p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

step() {
    echo ""
    echo "==> $*"
}

fail() {
    FAILURES=$((FAILURES + 1))
    echo "  FAIL $*" >&2
}

warn() {
    WARNINGS=$((WARNINGS + 1))
    echo "  WARN $*" >&2
}

ok() {
    echo "  ok   $*"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --domain)       DOMAIN="${2:-}"; shift 2 ;;
        --fleet-id)     FLEET_ID="${2:-}"; shift 2 ;;
        --server-dir)   SERVER_DIR="${2:-}"; shift 2 ;;
        --release-key)  RELEASE_KEY="${2:-}"; shift 2 ;;
        --save-image)   SAVE_IMAGE="${2:-}"; shift 2 ;;
        --image-tag)    IMAGE_TAG="${2:-}"; shift 2 ;;
        --no-docker)    NO_DOCKER=1; shift ;;
        --check)        CHECK_ONLY=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

[ -f "$SYSTEM_CONF" ] || die "config/system.conf not found under ${REPO_ROOT}"

conf_get() {
    sed -n "s/^export $1=\"\([^\"]*\)\".*/\1/p" "$SYSTEM_CONF" | head -n 1
}

conf_set() {
    _key="$1"
    _value="$2"
    _current=$(conf_get "$_key")
    if [ "$_current" = "$_value" ]; then
        ok "system.conf: ${_key} already ${_value}"
        return 0
    fi
    if ! grep -q "^export ${_key}=" "$SYSTEM_CONF"; then
        fail "system.conf has no 'export ${_key}=' line to update"
        return 1
    fi
    _tmp="${SYSTEM_CONF}.prepare.$$"
    awk -v key="$_key" -v value="$_value" '
        index($0, "export " key "=") == 1 { printf "export %s=\"%s\"\n", key, value; next }
        { print }
    ' "$SYSTEM_CONF" > "$_tmp" && mv "$_tmp" "$SYSTEM_CONF"
    ok "system.conf: ${_key} ${_current:-<unset>} -> ${_value}"
}

host_has_slhdsa() {
    openssl list -signature-algorithms 2>/dev/null | grep -qi 'SLH-DSA-SHA2-128s'
}

mount_path() {
    if command -v cygpath >/dev/null 2>&1; then
        cygpath -w "$1"
    else
        printf '%s' "$1"
    fi
}

ossl_in() {
    _dir="$1"
    shift
    if host_has_slhdsa; then
        (cd "$_dir" && openssl "$@")
    else
        command -v docker >/dev/null 2>&1 \
            || die "OpenSSL on this host lacks SLH-DSA and docker is not available to substitute"
        MSYS_NO_PATHCONV=1 docker run --rm -v "$(mount_path "$_dir"):/w" -w /w \
            "$OPENSSL35_IMAGE" sh -c \
            'command -v openssl >/dev/null 2>&1 || apk add --no-cache openssl >/dev/null 2>&1; exec openssl "$@"' \
            sh "$@"
    fi
}

sha() {
    sha256sum "$1" 2>/dev/null | cut -c1-64
}

run_check() {
    step "checking the update system inputs"

    _enabled=$(conf_get UPDATE_ENABLED)
    _url=$(conf_get UPDATE_MANIFEST_URL)
    _fleet=$(conf_get UPDATE_FLEET_ID)
    _enrollment=$(conf_get UPDATE_ENROLLMENT_ENABLED)

    if [ -f "$ROUTER_PUBKEY" ]; then
        ok "release public key present ($(sha "$ROUTER_PUBKEY" | cut -c1-16)...)"
    elif [ "$_enabled" = "true" ]; then
        fail "config/release-public-key-slhdsa.pem is missing and UPDATE_ENABLED=true: the image could never verify a release"
    else
        warn "config/release-public-key-slhdsa.pem is missing (updates are disabled, so tolerated)"
    fi

    case "$_url" in
        https://*/manifest.json) ok "UPDATE_MANIFEST_URL is https and names a manifest" ;;
        "") fail "UPDATE_MANIFEST_URL is unset" ;;
        *) fail "UPDATE_MANIFEST_URL must be https://<host>/.../manifest.json, got '${_url}'" ;;
    esac

    if [ "$_enrollment" = "true" ]; then
        ok "administrator-initiated enrollment enabled; no fleet key is required in the image"
    elif [ -z "$_fleet" ]; then
        fail "UPDATE_FLEET_ID is unset; the device could not name the key its attestation was signed with"
    else
        case "$_fleet" in
            *test*) warn "UPDATE_FLEET_ID='${_fleet}' names a TEST fleet - not for hardware you sell" ;;
            *) ok "UPDATE_FLEET_ID=${_fleet}" ;;
        esac
        _key="${FLEET_PRIVATE_DIR}/${_fleet}.key"
        _pem="${FLEET_PUBLIC_DIR}/${_fleet}.pem"
        if [ ! -f "$_pem" ]; then
            fail "fleet public key ${_pem} is missing (run without --check to generate)"
        elif [ ! -f "$_key" ]; then
            warn "fleet PRIVATE key ${_key} is absent: the image will boot but cannot prove itself to a server with the gate on"
        else
            _derived=$(openssl pkey -in "$_key" -pubout -outform DER 2>/dev/null | sha256sum | cut -c1-64)
            _committed=$(openssl pkey -pubin -in "$_pem" -outform DER 2>/dev/null | sha256sum | cut -c1-64)
            if [ -n "$_derived" ] && [ "$_derived" = "$_committed" ]; then
                ok "fleet key pair ${_fleet} is consistent"
            else
                fail "fleet public key ${_pem} does not belong to ${_key}"
            fi
        fi
    fi

    if [ -d "$SERVER_DIR" ]; then
        _spub="${SERVER_DIR}/config/release-public-key-slhdsa.pem"
        if [ -f "$ROUTER_PUBKEY" ] && [ -f "$_spub" ]; then
            if [ "$(sha "$ROUTER_PUBKEY")" = "$(sha "$_spub")" ]; then
                ok "server holds the same release public key"
            else
                fail "server config/release-public-key-slhdsa.pem differs from the router's - one side will refuse every release"
            fi
        fi
        if [ "$_enrollment" != "true" ] && [ -n "$_fleet" ] && [ -f "${FLEET_PUBLIC_DIR}/${_fleet}.pem" ]; then
            _sfleet="${SERVER_DIR}/config/fleet-keys/${_fleet}.pem"
            if [ ! -f "$_sfleet" ]; then
                fail "server has no config/fleet-keys/${_fleet}.pem - every router would be redirected"
            elif [ "$(sha "$_sfleet")" = "$(sha "${FLEET_PUBLIC_DIR}/${_fleet}.pem")" ]; then
                ok "server holds the same fleet public key"
            else
                fail "server config/fleet-keys/${_fleet}.pem differs from the router's"
            fi
        fi
        _sconf="${SERVER_DIR}/config/server.conf"
        if [ -f "$_sconf" ]; then
            _sdomain=$(sed -n 's/^DOMAIN=\(.*\)$/\1/p' "$_sconf" | head -n 1 | tr -d '"'"'")
            _uhost=$(printf '%s' "$_url" | sed -n 's#^https://\([^/]*\)/.*#\1#p')
            if [ -n "$_sdomain" ] && [ "$_sdomain" != "$_uhost" ]; then
                fail "server DOMAIN=${_sdomain} but the router polls ${_uhost}"
            elif [ -n "$_sdomain" ]; then
                ok "router polls the server's DOMAIN (${_sdomain})"
            fi
            if grep -q '^KEX_REQUIRED=true' "$_sconf"; then
                fail "server.conf sets KEX_REQUIRED=true: the router speaks no key exchange and would get 401 on every check"
            fi
        fi
    else
        warn "update-server checkout not found at ${SERVER_DIR}; cross-repository checks skipped"
    fi

    echo ""
    if [ "$FAILURES" -gt 0 ]; then
        echo "CHECK FAILED: ${FAILURES} problem(s), ${WARNINGS} warning(s)" >&2
        return 1
    fi
    echo "CHECK OK: ${WARNINGS} warning(s)"
}

if [ "$CHECK_ONLY" -eq 1 ]; then
    run_check
    exit $?
fi

[ -n "$DOMAIN" ] || die "--domain is required (the update server's public hostname)"
case "$DOMAIN" in
    *://*|*/*) die "--domain is a bare hostname, not a URL: ${DOMAIN}" ;;
esac
[ -n "$FLEET_ID" ] || FLEET_ID=$(conf_get UPDATE_FLEET_ID)
[ -n "$FLEET_ID" ] || die "no fleet id: pass --fleet-id or set UPDATE_FLEET_ID in system.conf"

step "release signing key (SLH-DSA-SHA2-128s)"
if [ -f "$ROUTER_PUBKEY" ]; then
    ok "public key already at config/release-public-key-slhdsa.pem"
    if [ -n "$RELEASE_KEY" ] && [ -f "$RELEASE_KEY" ]; then
        _scratch=$(mktemp -d)
        cp "$RELEASE_KEY" "${_scratch}/priv.pem"
        ossl_in "$_scratch" pkey -in priv.pem -pubout -out pub.pem >/dev/null 2>&1 \
            || die "could not read ${RELEASE_KEY} as an SLH-DSA private key"
        if [ "$(sha "${_scratch}/pub.pem")" = "$(sha "$ROUTER_PUBKEY")" ]; then
            ok "--release-key matches the committed public key"
        else
            rm -rf "$_scratch"
            die "--release-key ${RELEASE_KEY} does NOT match config/release-public-key-slhdsa.pem"
        fi
        rm -rf "$_scratch"
    fi
else
    [ -n "$RELEASE_KEY" ] || die "no release public key yet: pass --release-key <path OUTSIDE the repo> to generate the pair"
    case "$RELEASE_KEY" in
        /*|[A-Za-z]:*) ;;
        *) RELEASE_KEY="$(pwd)/${RELEASE_KEY}" ;;
    esac
    case "$RELEASE_KEY" in
        "${REPO_ROOT}"/*) die "refusing to write the release PRIVATE key inside the repository" ;;
    esac
    if [ -f "$RELEASE_KEY" ]; then
        echo "  deriving the public half from the existing ${RELEASE_KEY}"
        _scratch=$(mktemp -d)
        cp "$RELEASE_KEY" "${_scratch}/priv.pem"
    else
        echo "  generating a new pair; private half -> ${RELEASE_KEY}"
        _scratch=$(mktemp -d)
        ossl_in "$_scratch" genpkey -algorithm SLH-DSA-SHA2-128s -out priv.pem \
            || die "SLH-DSA key generation failed"
        umask 077
        mkdir -p "$(dirname "$RELEASE_KEY")"
        cp "${_scratch}/priv.pem" "$RELEASE_KEY"
        chmod 600 "$RELEASE_KEY"
        umask 022
    fi
    ossl_in "$_scratch" pkey -in priv.pem -pubout -out pub.pem \
        || die "could not derive the public half"
    printf 'gadnet release key self-test\n' > "${_scratch}/payload.bin"
    printf 'tampered\n' > "${_scratch}/bad.bin"
    ossl_in "$_scratch" pkeyutl -sign -inkey priv.pem -rawin -in payload.bin -out payload.sig \
        || die "self-test signing failed"
    ossl_in "$_scratch" pkeyutl -verify -pubin -inkey pub.pem -rawin -in payload.bin -sigfile payload.sig >/dev/null \
        || die "self-test verification failed - the pair is unusable"
    if ossl_in "$_scratch" pkeyutl -verify -pubin -inkey pub.pem -rawin -in bad.bin -sigfile payload.sig >/dev/null 2>&1; then
        die "self-test NEGATIVE case verified - refusing to ship this key"
    fi
    cp "${_scratch}/pub.pem" "$ROUTER_PUBKEY"
    chmod 644 "$ROUTER_PUBKEY"
    rm -rf "$_scratch"
    ok "public key written to config/release-public-key-slhdsa.pem (commit it)"
fi

step "fleet attestation key (Ed25519) - ${FLEET_ID}"
FLEET_KEY="${FLEET_PRIVATE_DIR}/${FLEET_ID}.key"
FLEET_PEM="${FLEET_PUBLIC_DIR}/${FLEET_ID}.pem"
if [ -f "$FLEET_KEY" ] && [ -f "$FLEET_PEM" ]; then
    ok "pair already present"
elif [ -f "$FLEET_KEY" ]; then
    mkdir -p "$FLEET_PUBLIC_DIR"
    openssl pkey -in "$FLEET_KEY" -pubout -out "$FLEET_PEM" || die "could not derive ${FLEET_PEM}"
    ok "public half derived from the existing private key"
else
    sh "${SCRIPT_DIR}/../../scripts/deployment/gen-fleet-key.sh" "$FLEET_ID" || die "gen-fleet-key.sh failed"
fi
case "$FLEET_ID" in
    *test*) warn "'${FLEET_ID}' is a TEST fleet id - fine for a test server, never for hardware you sell" ;;
esac

step "router configuration (config/system.conf)"
conf_set UPDATE_ENABLED "true"
conf_set UPDATE_MANIFEST_URL "https://${DOMAIN}/v1/manifest.json"
conf_set UPDATE_FLEET_ID "$FLEET_ID"

step "update-server checkout (${SERVER_DIR})"
[ -d "$SERVER_DIR" ] || die "update-server checkout not found; pass --server-dir or set GADNET_UPDATE_SERVER_DIR"
[ -f "${SERVER_DIR}/deploy/Dockerfile" ] || die "${SERVER_DIR} does not look like the update-server (no deploy/Dockerfile)"
mkdir -p "${SERVER_DIR}/config/fleet-keys"

if [ "$(sha "${SERVER_DIR}/config/release-public-key-slhdsa.pem")" = "$(sha "$ROUTER_PUBKEY")" ]; then
    ok "release public key already in sync"
else
    cp "$ROUTER_PUBKEY" "${SERVER_DIR}/config/release-public-key-slhdsa.pem"
    ok "release public key copied"
fi
if [ "$(sha "${SERVER_DIR}/config/fleet-keys/${FLEET_ID}.pem")" = "$(sha "$FLEET_PEM")" ]; then
    ok "fleet public key already in sync"
else
    cp "$FLEET_PEM" "${SERVER_DIR}/config/fleet-keys/${FLEET_ID}.pem"
    ok "fleet public key copied to config/fleet-keys/${FLEET_ID}.pem"
fi

IDENTITY="${SERVER_DIR}/config/server-identity-ed25519.pem"
if [ -f "$IDENTITY" ]; then
    ok "server identity key already exists (never regenerated: clients pin it)"
else
    umask 077
    openssl genpkey -algorithm ED25519 -out "$IDENTITY" || die "server identity key generation failed"
    chmod 600 "$IDENTITY"
    umask 022
    ok "server identity key generated (mode 600)"
fi

SERVER_CONF="${SERVER_DIR}/config/server.conf"
if [ -f "$SERVER_CONF" ]; then
    ok "config/server.conf exists - left untouched; --check verifies it agrees"
else
    cat > "$SERVER_CONF" <<EOF
# Written by release/server/prepare-update-system.sh on $(date -u +%Y-%m-%d).
# Every key is documented in server.conf.example; only the ones that decide
# whether a router can update are set here.
DOMAIN=${DOMAIN}
REQUIRE_DEVICE_IDENTITY=true
FLEET_KEYS_DIR=config/fleet-keys
# The router speaks no key exchange. true here answers 401 to the whole fleet.
KEX_REQUIRED=false
CHANNELS=stable
DEFAULT_CHANNEL=stable
EOF
    ok "config/server.conf written (gate on, KEX not required)"
fi

[ -f "${SERVER_DIR}/constraints.txt" ] \
    || warn "server has no constraints.txt - transitive dependencies are unpinned; run deploy/lock-requirements.sh"

if [ "$NO_DOCKER" -eq 0 ]; then
    step "update-server container image"
    command -v docker >/dev/null 2>&1 || die "docker not found (pass --no-docker to skip)"
    if [ -z "$IMAGE_TAG" ]; then
        _ver=$(sed -n 's/^version = "\([^"]*\)".*/\1/p' "${SERVER_DIR}/pyproject.toml" | head -n 1)
        IMAGE_TAG="gadnet-update-server:${_ver:-latest}"
    fi
    MSYS_NO_PATHCONV=1 docker build -q -f "${SERVER_DIR}/deploy/Dockerfile" -t "$IMAGE_TAG" "$SERVER_DIR" >/dev/null \
        || die "docker build failed"
    ok "built ${IMAGE_TAG}"
    if [ -n "$SAVE_IMAGE" ]; then
        docker save "$IMAGE_TAG" | gzip > "$SAVE_IMAGE" || die "docker save failed"
        ok "saved to ${SAVE_IMAGE} ($(du -h "$SAVE_IMAGE" | cut -f1))"
    fi
fi

run_check || die "the prepared inputs do not agree - see above"

cat <<EOF

Next:
  server   sh release/server/build-update-server-image.sh
             -> scripts/deployment/build/gadnet-update-server-${DOMAIN}-<version>.tar.gz
                (image + install.sh + both public keys + server.conf; unpack on the
                 host and run: sudo ./install-update-server.sh --email ops@${DOMAIN#*.})
           or by hand, from a copy of ${SERVER_DIR} on the host:
             sudo deploy/install.sh --domain ${DOMAIN} --email ops@${DOMAIN#*.} \\
                 --release-key ./config/release-public-key-slhdsa.pem \\
                 --fleet-key  ./config/fleet-keys/${FLEET_ID}.pem${IMAGE_TAG:+ --image ${IMAGE_TAG}}
           publish a release:
             GADNET_SLHDSA_SIGN_KEY=${RELEASE_KEY:-<private key>} python tools/publish_release.py \\
                 --channel stable --version <ver> --kind security --bundle api-<ver>.tar.gz
             sudo systemctl reload gadnet-update-server
  router   sudo bash image/build-alpine-image.sh
           (it runs this script with --check first and bakes in the release
            public key; new routers register through the administrator panel)
  commit   config/release-public-key-slhdsa.pem  config/fleet-keys/${FLEET_ID}.pem  config/system.conf
           NEVER config/fleet/*.key or the release private key.
EOF
