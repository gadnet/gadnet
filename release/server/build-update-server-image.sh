#!/bin/sh
#
# build-update-server-image.sh - build the deployable image of the update
# server, the way build-alpine-image.sh builds the router's.
#
# WHAT COMES OUT
#
#   scripts/deployment/build/gadnet-update-server-<domain>-<version>.tar.gz
#
# One archive that a Debian/Ubuntu host with nothing on it turns into a running
# update server with three commands (rozpakuj, sudo ./install-update-server.sh
# --email ..., curl /ready). Inside:
#
#   image/gadnet-update-server-<version>.tar.gz   the container (docker save)
#   deploy/                                       install.sh + nginx/systemd templates
#   config/release-public-key-slhdsa.pem          what the routers verify releases with
#   config/fleet-keys/<fleet-id>.pem              what makes the server ACCEPT the
#                                                 routers' device certificates
#   config/server.conf                            gate on, key exchange not required
#   install-update-server.sh                      generated: docker load + install.sh
#                                                 with every path and flag filled in
#   README-DEPLOY.txt, SHA256SUMS
#
# WHY IT LIVES IN THE ROUTER REPOSITORY
#
# The server accepts a router's certificate only if it holds the public half of
# the fleet key whose private half the router image bakes in, under the fleet
# id the router announces. Both of those are here - config/fleet/<id>.key and
# UPDATE_FLEET_ID in system.conf - so this is the only place a server image can
# be built that is guaranteed to match the router image built beside it. The
# domain comes from UPDATE_MANIFEST_URL for the same reason: the server is
# built for the host the routers actually poll.
#
# Everything is delegated to prepare-update-system.sh (keys, server.conf,
# --check) and to the server's own deploy/install.sh (the host). This script
# only assembles and verifies the archive.
#
# Usage:
#   sh release/server/build-update-server-image.sh
#       [--domain <host>]        default: host of UPDATE_MANIFEST_URL
#       [--fleet-id <id>]        default: UPDATE_FLEET_ID
#       [--server-dir <path>]    default: ../gadnet-strona/update-server
#       [--release-key <path>]   forwarded to prepare when no release key exists yet
#       [--output <dir>]         default: scripts/deployment/build
#       [--skip-image]           assemble without docker build/save (tests, no docker)
#       [--check-only]           run prepare --check and stop
#
# Environment:
#   GADNET_UPDATE_SERVER_DIR   default for --server-dir
#   PREPARE_REPO_ROOT          router repository root override (tests); the same
#                              variable prepare-update-system.sh honours

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
CHECKOUT_ROOT=$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)
REPO_ROOT="${PREPARE_REPO_ROOT:-$CHECKOUT_ROOT}"
SYSTEM_CONF="${REPO_ROOT}/config/system.conf"
PREPARE="${SCRIPT_DIR}/prepare-update-system.sh"

DOMAIN=""
FLEET_ID=""
SERVER_DIR="${GADNET_UPDATE_SERVER_DIR:-${REPO_ROOT}/../gadnet-strona/update-server}"
RELEASE_KEY=""
OUTPUT_DIR="${CHECKOUT_ROOT}/scripts/deployment/build"
SKIP_IMAGE=0
CHECK_ONLY=0

usage() {
    sed -n '2,50p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

step() {
    echo ""
    echo "==> $*"
}

ok() {
    echo "  ok   $*"
}

warn() {
    echo "  WARN $*" >&2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --domain)       DOMAIN="${2:-}"; shift 2 ;;
        --fleet-id)     FLEET_ID="${2:-}"; shift 2 ;;
        --server-dir)   SERVER_DIR="${2:-}"; shift 2 ;;
        --release-key)  RELEASE_KEY="${2:-}"; shift 2 ;;
        --output)       OUTPUT_DIR="${2:-}"; shift 2 ;;
        --skip-image)   SKIP_IMAGE=1; shift ;;
        --check-only)   CHECK_ONLY=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

[ -f "$SYSTEM_CONF" ] || die "config/system.conf not found under ${REPO_ROOT}"
[ -f "$PREPARE" ] || die "prepare-update-system.sh not found beside this script"
[ -d "$SERVER_DIR" ] || die "update-server checkout not found at ${SERVER_DIR}; pass --server-dir or set GADNET_UPDATE_SERVER_DIR"
[ -f "${SERVER_DIR}/deploy/install.sh" ] || die "${SERVER_DIR} has no deploy/install.sh - not the update-server checkout"

conf_get() {
    sed -n "s/^export $1=\"\([^\"]*\)\".*/\1/p" "$SYSTEM_CONF" | head -n 1
}

mount_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

step "reading the router's configuration"
if [ -z "$DOMAIN" ]; then
    _url=$(conf_get UPDATE_MANIFEST_URL)
    DOMAIN=$(printf '%s' "$_url" | sed -n 's#^https://\([^/]*\)/.*#\1#p')
    [ -n "$DOMAIN" ] || die "cannot derive a domain from UPDATE_MANIFEST_URL='${_url}'; pass --domain"
    ok "domain ${DOMAIN} (from UPDATE_MANIFEST_URL)"
else
    ok "domain ${DOMAIN} (from --domain)"
fi
[ -n "$FLEET_ID" ] || FLEET_ID=$(conf_get UPDATE_FLEET_ID)
[ -n "$FLEET_ID" ] || die "no fleet id: pass --fleet-id or set UPDATE_FLEET_ID"
ok "fleet ${FLEET_ID}"

VERSION=$(sed -n 's/^version = "\([^"]*\)".*/\1/p' "${SERVER_DIR}/pyproject.toml" | head -n 1)
[ -n "$VERSION" ] || die "cannot read version from ${SERVER_DIR}/pyproject.toml"
IMAGE_TAG="gadnet-update-server:${VERSION}"
ok "server version ${VERSION} -> ${IMAGE_TAG}"

if [ "$CHECK_ONLY" -eq 1 ]; then
    sh "$PREPARE" --check --server-dir "$SERVER_DIR"
    exit $?
fi

step "preparing both halves (prepare-update-system.sh)"
set -- --domain "$DOMAIN" --fleet-id "$FLEET_ID" --server-dir "$SERVER_DIR" --no-docker
[ -n "$RELEASE_KEY" ] && set -- "$@" --release-key "$RELEASE_KEY"
PREPARE_REPO_ROOT="$REPO_ROOT" sh "$PREPARE" "$@" \
    || die "prepare-update-system.sh failed - the router and server inputs do not agree"

BUNDLE_NAME="gadnet-update-server-${DOMAIN}-${VERSION}"
WORK="${OUTPUT_DIR}/${BUNDLE_NAME}"
ARCHIVE="${OUTPUT_DIR}/${BUNDLE_NAME}.tar.gz"
IMAGE_FILE="gadnet-update-server-${VERSION}.tar.gz"

rm -rf "$WORK"
mkdir -p "$WORK/image" "$WORK/deploy" "$WORK/config/fleet-keys" "$WORK/src/gadnet_update_server"

if [ "$SKIP_IMAGE" -eq 0 ]; then
    step "building ${IMAGE_TAG}"
    command -v docker >/dev/null 2>&1 || die "docker not found (pass --skip-image to assemble without it)"
    [ -f "${SERVER_DIR}/constraints.txt" ] \
        || warn "no constraints.txt in the server checkout - the image is not reproducible (deploy/lock-requirements.sh)"
    _label=""
    if git -C "$SERVER_DIR" rev-parse --short HEAD >/dev/null 2>&1; then
        _label="org.gadnet.source-rev=$(git -C "$SERVER_DIR" rev-parse --short HEAD)"
    fi
    MSYS_NO_PATHCONV=1 docker build -q -f "${SERVER_DIR}/deploy/Dockerfile" -t "$IMAGE_TAG" \
        ${_label:+--label "$_label"} "$SERVER_DIR" >/dev/null \
        || die "docker build failed"
    ok "built ${IMAGE_TAG}${_label:+ (${_label})}"
    docker save "$IMAGE_TAG" | gzip > "$WORK/image/${IMAGE_FILE}" || die "docker save failed"
    ok "saved image/${IMAGE_FILE} ($(du -h "$WORK/image/${IMAGE_FILE}" | cut -f1))"
else
    step "skipping the container image (--skip-image)"
    rmdir "$WORK/image"
    warn "the archive will carry no image; load or build ${IMAGE_TAG} on the host before installing"
fi

step "assembling ${BUNDLE_NAME}"

for f in install.sh harden-host.sh host-lib.sh Dockerfile compose.yml lock-requirements.sh \
         gadnet-update-server.service.template nginx-vhost.conf.template nginx-bootstrap.conf.template; do
    [ -f "${SERVER_DIR}/deploy/${f}" ] || die "missing ${SERVER_DIR}/deploy/${f}"
    cp "${SERVER_DIR}/deploy/${f}" "$WORK/deploy/${f}"
done
chmod 755 "$WORK/deploy/install.sh" "$WORK/deploy/harden-host.sh" "$WORK/deploy/lock-requirements.sh"
for f in install.sh harden-host.sh; do
    for lib in $(sed -n 's#^[.] .*/\([a-z-]*\.sh\)"$#\1#p' "$WORK/deploy/$f" | sort -u); do
        [ -f "$WORK/deploy/$lib" ] \
            || die "deploy/$f sources deploy/$lib but the archive has no copy - add it to the file list in this script"
    done
done
ok "deploy/ (install.sh, harden-host.sh, host-lib.sh, templates, Dockerfile, compose.yml)"

cp "${SERVER_DIR}/config/release-public-key-slhdsa.pem" "$WORK/config/"
cp "${SERVER_DIR}/config/fleet-keys/${FLEET_ID}.pem" "$WORK/config/fleet-keys/"
cp "${SERVER_DIR}/config/server.conf" "$WORK/config/"
ok "config/ (release public key, fleet public key ${FLEET_ID}, server.conf)"

cp "${SERVER_DIR}/src/gadnet_update_server/__init__.py" "$WORK/src/gadnet_update_server/__init__.py"

cat > "$WORK/install-update-server.sh" <<EOF
#!/bin/sh
# Generated by release/server/build-update-server-image.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)
#   domain  : ${DOMAIN}
#   fleet   : ${FLEET_ID}   (routers from this fleet are accepted; everyone else is redirected)
#   image   : ${IMAGE_TAG}
#
# Run as root on a clean Debian, Ubuntu or RHEL-family host, from this directory:
#   sudo ./install-update-server.sh --email ops@${DOMAIN#*.} --admin-cidr <your-ip>/32
# Every install.sh option is accepted and appended (e.g. --no-tls, --skip-dns-check,
# --no-harden, --harden-skip firewall).
set -eu
HERE=\$(CDPATH='' cd -- "\$(dirname -- "\$0")" && pwd)
IMAGE_TAR="\${HERE}/image/${IMAGE_FILE}"
if [ -f "\$IMAGE_TAR" ]; then
    echo "loading ${IMAGE_TAG} from image/${IMAGE_FILE} ..."
    docker load -i "\$IMAGE_TAR"
elif ! docker image inspect "${IMAGE_TAG}" >/dev/null 2>&1; then
    echo "ERROR: ${IMAGE_TAG} is neither in this archive nor on this host." >&2
    echo "       Build it from the update-server source tree, or rebuild this archive without --skip-image." >&2
    exit 1
fi
# Executed directly, never via 'sh': install.sh is a bash script, and on
# Debian/Ubuntu 'sh' is dash, which fails on it. The archive keeps it 0755
# so its own shebang picks the interpreter.
exec "\${HERE}/deploy/install.sh" \\
    --domain "${DOMAIN}" \\
    --release-key "\${HERE}/config/release-public-key-slhdsa.pem" \\
    --fleet-key "\${HERE}/config/fleet-keys/${FLEET_ID}.pem" \\
    --image "${IMAGE_TAG}" \\
    "\$@"
EOF
chmod 755 "$WORK/install-update-server.sh"
ok "install-update-server.sh (docker load + install.sh with every flag filled in)"

cat > "$WORK/README-DEPLOY.txt" <<EOF
GADNET update server - ${DOMAIN} - image ${IMAGE_TAG}
built $(date -u +%Y-%m-%d) for fleet ${FLEET_ID}

ON THE HOST (clean Debian, Ubuntu, RHEL, Rocky, AlmaLinux or Fedora; DNS for
${DOMAIN} pointing at it; ports 80/443 reachable from the internet)

  1. tar -xzf ${BUNDLE_NAME}.tar.gz && cd ${BUNDLE_NAME}
  2. sudo ./install-update-server.sh --email ops@${DOMAIN#*.} --admin-cidr <your-ip>/32
  3. curl -s http://127.0.0.1:8081/ready

Run step 2 from an SSH session that logs in with a KEY: the hardening switches
password logins off when it finds one in authorized_keys, and leaves them on
(and says so) when it does not.

WHAT THE INSTALLER DOES TO THE HOST (deploy/harden-host.sh, on by default)

  The distribution is detected from /etc/os-release; anything outside the
  Debian and RHEL families is refused by name. Then, each step idempotent:

  - firewall   default-deny inbound: 80/443, SSH (only from --admin-cidr when
               given), ICMP, DHCP replies. nftables on Debian/Ubuntu (plus a
               FORWARD rule shielding the container net from the L2 segment),
               ufw where it is already active, firewalld on the RHEL family.
  - ssh        sshd drop-in (CIS/Mozilla/dev-sec): verbose logging, no
               forwarding, SHA-1 MACs removed, tight auth limits; key-only when
               the installing account has a key, root login closed when that
               account is a non-root sudo user.
  - sudo       Defaults use_pty + /var/log/sudo.log.
  - fail2ban   sshd jail (aggressive, escalating bans) + a jail on the vhost's 429s.
  - updates    unattended security updates (no automatic reboot).
  - sysctl     network/kernel baseline (ip_forward and IPv6 untouched).
  - docker     daemon.json: live-restore + log rotation, only if absent.
  - journald   persistent capped journal, core dumps off, time sync present.

  --no-harden skips all of it; --harden-skip <step,...> skips some. Re-run
  deploy/harden-host.sh on its own at any time; --dry-run shows its plan.

The gate is ON from the first start: /v1 and /dist answer routers whose device
certificate carries an attestation signed by the ${FLEET_ID} fleet key, and
redirect everyone else to the website. That is what config/fleet-keys/${FLEET_ID}.pem
is for, and it is the SAME public key whose private half is baked into the router
image built from the same checkout (config/fleet/${FLEET_ID}.key).

WHAT THIS ARCHIVE DOES NOT CARRY, ON PURPOSE

  - the release SIGNING key: releases are signed offline and copied here signed
  - the fleet PRIVATE key: it ships inside the router image, never on a server
  - the server identity key: install.sh generates it on the host (keygen)

PUBLISHING A RELEASE (on the host, from the update-server source tree)

  export GADNET_SLHDSA_SIGN_KEY=/secure/release-slhdsa-priv.pem
  python tools/publish_release.py --channel stable --version <ver> --kind security --bundle api-<ver>.tar.gz
  sudo systemctl reload gadnet-update-server

Verify this archive: sha256sum -c SHA256SUMS
EOF
ok "README-DEPLOY.txt"

step "verifying the assembled archive"

for f in deploy/install.sh deploy/harden-host.sh deploy/host-lib.sh \
         deploy/nginx-vhost.conf.template deploy/gadnet-update-server.service.template \
         config/release-public-key-slhdsa.pem "config/fleet-keys/${FLEET_ID}.pem" config/server.conf \
         install-update-server.sh README-DEPLOY.txt; do
    [ -f "$WORK/$f" ] || die "archive is missing ${f}"
done
if [ "$SKIP_IMAGE" -eq 0 ] && [ ! -s "$WORK/image/${IMAGE_FILE}" ]; then
    die "archive is missing image/${IMAGE_FILE}"
fi
ok "every required file present"

if find "$WORK" -name '*.key' -o -name 'server-identity-*.pem' -o -name '*priv*.pem' | grep -q .; then
    die "a private key ended up in the archive - refusing to package it"
fi
ok "no private key material"

PREPARE_REPO_ROOT="$REPO_ROOT" sh "$PREPARE" --check --server-dir "$WORK" >/dev/null \
    || die "the archive does not agree with the router configuration (prepare --check against the archive failed)"
ok "prepare --check against the archive: the routers built from this checkout will be accepted"

command -v bash >/dev/null 2>&1 || die "bash is required to verify deploy/install.sh (the host needs it too)"
for f in install.sh harden-host.sh; do
    if ! _probe_err=$(bash "$WORK/deploy/$f" --help 2>&1 >/dev/null); then
        die "deploy/$f --help fails inside the archive: $(printf '%s' "$_probe_err" | tail -n 1)"
    fi
done
sh -n "$WORK/install-update-server.sh" || die "generated install-update-server.sh does not parse"
ok "install.sh, harden-host.sh and the generated wrapper parse"

step "packaging"
(cd "$WORK" && find . -type f ! -name SHA256SUMS | sed 's#^\./##' | sort | xargs sha256sum > SHA256SUMS)
ok "SHA256SUMS ($(wc -l < "$WORK/SHA256SUMS" | tr -d ' ') files)"
rm -f "$ARCHIVE"
(cd "$OUTPUT_DIR" && tar -czf "${BUNDLE_NAME}.tar.gz" "$BUNDLE_NAME") || die "tar failed"
rm -rf "$WORK"

cat <<EOF

Built: ${ARCHIVE}
  size   $(du -h "$ARCHIVE" | cut -f1)
  sha256 $(sha256sum "$ARCHIVE" | cut -c1-64)
  domain ${DOMAIN}   fleet ${FLEET_ID}   image ${IMAGE_TAG}

On the server (Debian, Ubuntu or RHEL family; from an SSH session that uses a key):
  scp ${BUNDLE_NAME}.tar.gz <host>:
  tar -xzf ${BUNDLE_NAME}.tar.gz && cd ${BUNDLE_NAME}
  sudo ./install-update-server.sh --email ops@${DOMAIN#*.} --admin-cidr <your-ip>/32

The router image built from this same checkout (sudo bash image/build-alpine-image.sh)
bakes in config/fleet/${FLEET_ID}.key and config/release-public-key-slhdsa.pem - the two
halves this archive was verified against.
EOF
