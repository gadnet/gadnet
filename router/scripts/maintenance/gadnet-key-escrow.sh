#!/bin/sh

set -u

TAG="gadnet-key-escrow"
ESCROW_FLAG="/var/lib/gadnet/escrow-completed"
ESCROW_LOG="/var/lib/gadnet/escrow-history.log"
FAILOVER_PATH="/var/lib/gadnet/audit-failover.jsonl"
AUDIT_FAILOVER_LIB="${AUDIT_FAILOVER_LIB:-/opt/gadnet/scripts/lib/audit-failover.sh}"
# shellcheck source=scripts/lib/audit-failover.sh
[ ! -r "$AUDIT_FAILOVER_LIB" ] || . "$AUDIT_FAILOVER_LIB"
MIN_PASSPHRASE_LEN=12

log()  { logger -t "$TAG" -- "$1"; }
fail() { logger -t "$TAG" -p user.err -- "$1"; }

usage() {
    cat <<USAGE
Usage:
  $0 --output <path-to-write-bundle>
  $0 --confirm
  $0 --invalidate

  --output     Read passphrase from stdin. Use "-" for encrypted stdout.
  --confirm    Mark escrow as completed (sets $ESCROW_FLAG).
  --invalidate Clear the completed flag (used after key rotation).

Exit codes:
  0   success
  1   bad arguments
  2   passphrase too short / missing
  3   gpg / tar failure
  4   missing source artefact
USAGE
}

emit_failover_event() {
    event_type="$1"
    severity="$2"
    detail_extra="$3"
    iso=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    audit_failover_append "$FAILOVER_PATH" "$(printf '{"event_type":"%s","severity":"%s","timestamp":"%s","details":{"finding":"BACKUP-CRIT-02"%s},"_failover_reason":"key_escrow"}' \
        "$event_type" "$severity" "$iso" "$detail_extra")" || true
}

if [ "$#" -lt 1 ]; then
    usage >&2
    exit 1
fi

case "$1" in
    --output)
        [ "$#" -ge 2 ] || { usage >&2; exit 1; }
        MODE="output"
        OUTPUT_PATH="$2"
        case "$OUTPUT_PATH" in
            -|/run/gadnet/*)
                ;;
            *)
                fail "error: --output path must live under /run/gadnet/ (got: $OUTPUT_PATH)"
                exit 1
                ;;
        esac
        ;;
    --confirm)
        MODE="confirm"
        ;;
    --invalidate)
        MODE="invalidate"
        ;;
    -h|--help)
        usage
        exit 0
        ;;
    *)
        usage >&2
        exit 1
        ;;
esac

_escrow_log_append() {
    _el_line="$1"
    _el_dir=$(dirname -- "$ESCROW_LOG")
    [ -L "$_el_dir" ] && return 1
    mkdir -p "$_el_dir" 2>/dev/null || true
    if [ -L "$ESCROW_LOG" ]; then
        log "WARNING: refusing symlinked escrow log $ESCROW_LOG"
        return 1
    fi
    _el_tmp=$(mktemp /var/lib/.gadnet-escrow-log.XXXXXX 2>/dev/null || mktemp 2>/dev/null) || return 1
    if [ -f "$ESCROW_LOG" ] && [ ! -L "$ESCROW_LOG" ]; then
        cat "$ESCROW_LOG" > "$_el_tmp" 2>/dev/null || :
    fi
    printf '%s\n' "$_el_line" >> "$_el_tmp"
    chmod 0600 "$_el_tmp" 2>/dev/null || true
    mv -fT "$_el_tmp" "$ESCROW_LOG" || { rm -f "$_el_tmp"; return 1; }
}

if [ "$MODE" = "confirm" ]; then
    mkdir -p "$(dirname -- "$ESCROW_FLAG")" 2>/dev/null || true
    iso=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    flag_tmp=$(mktemp /var/lib/.gadnet-escrow-confirm.XXXXXX) || exit 3
    if ! { printf '%s\n' "$iso" > "$flag_tmp" &&
        chmod 0644 "$flag_tmp" && mv -fT "$flag_tmp" "$ESCROW_FLAG"; }; then
        rm -f "$flag_tmp"
        exit 3
    fi
    _escrow_log_append "$iso confirm" || true
    log "escrow confirmed at $iso"
    emit_failover_event "backup_keys_escrowed" "low" ',"completed_at":"'"$iso"'"'
    exit 0
fi

if [ "$MODE" = "invalidate" ]; then
    iso=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    if [ -f "$ESCROW_FLAG" ]; then
        rm -f "$ESCROW_FLAG"
        _escrow_log_append "$iso invalidate" || true
        log "escrow invalidated at $iso (key rotation or manual override)"
        emit_failover_event "escrow_invalidated_by_rotation" "high" ',"invalidated_at":"'"$iso"'"'
    else
        log "no escrow flag to invalidate"
    fi
    exit 0
fi

for bin in tar gpg sha256sum; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        fail "error: required binary missing in PATH: $bin"
        exit 3
    fi
done

if [ -t 0 ]; then
    fail "error: refusing to read passphrase from a TTY (use stdin pipe)"
    exit 2
fi

read -r PASSPHRASE
if [ -z "${PASSPHRASE:-}" ]; then
    fail "error: passphrase is empty"
    exit 2
fi

PASS_LEN=$(printf '%s' "$PASSPHRASE" | wc -c | tr -d ' ')
if [ "$PASS_LEN" -lt "$MIN_PASSPHRASE_LEN" ]; then
    unset PASSPHRASE
    fail "error: passphrase below ${MIN_PASSPHRASE_LEN} characters"
    exit 2
fi

WORK="$(mktemp -d /run/gadnet-key-escrow.XXXXXX)" || exit 3
chmod 700 "$WORK"
trap 'unset PASSPHRASE; rm -rf "$WORK" 2>/dev/null || true' EXIT INT TERM HUP

STAGE="${WORK}/bundle"
mkdir -p "${STAGE}/etc/zt-keys" "${STAGE}/etc/gadnet/ca" "${STAGE}/etc/gadnet"

for src in /etc/zt-keys/.master.key /etc/zt-keys/.salt \
           /etc/gadnet/ca/root_ca.crt /etc/gadnet/ca/root_ca.key; do
    if [ ! -r "$src" ]; then
        unset PASSPHRASE
        fail "error: critical artefact missing or unreadable: $src"
        exit 4
    fi
    rel="${src#/}"
    cp -p "$src" "${STAGE}/${rel}" 2>/dev/null || {
        unset PASSPHRASE
        fail "error: failed to stage $src"
        exit 4
    }
done

BACKUP_SLHDSA_PRIV="${BACKUP_SLHDSA_PRIV_KEY_PATH:-/data/encrypted/backup-slhdsa-priv.pem}"
BACKUP_SLHDSA_PUB="${BACKUP_SLHDSA_PUB_KEY_PATH:-/data/encrypted/backup-slhdsa-pub.pem}"
for src in /etc/gadnet/backup-ssh-key /etc/gadnet/backup-known-hosts \
           /etc/gadnet/rclone.conf.enc /etc/gadnet/rclone.conf.key \
           /etc/gadnet/system.conf /etc/gadnet/config.env \
           /etc/gadnet/ca/.keypass \
           /etc/gadnet/ca/intermediate_ca.crt /etc/gadnet/ca/intermediate_ca.key \
           /etc/machine-id \
           "$BACKUP_SLHDSA_PRIV" "$BACKUP_SLHDSA_PUB"; do
    if [ -r "$src" ]; then
        rel="${src#/}"
        mkdir -p "${STAGE}/$(dirname -- "$rel")" 2>/dev/null || true
        cp -p "$src" "${STAGE}/${rel}" 2>/dev/null || true
    fi
done

for dir in /etc/gadnet/ca/pq /etc/gadnet-fedkey; do
    [ -d "$dir" ] && [ ! -L "$dir" ] || continue
    rel="${dir#/}"
    if ! { mkdir -p "${STAGE}/${rel}" && cp -Rp "$dir/." "${STAGE}/${rel}/"; }; then
        unset PASSPHRASE
        fail "error: failed to stage $dir"
        exit 4
    fi
done

if [ -r /etc/passwd ]; then
    grep -E '^(gadnet|root):' /etc/passwd > "${STAGE}/etc-passwd-filtered.txt" 2>/dev/null || true
fi
if [ -r /etc/group ]; then
    grep -E '^(gadnet|root|wheel):' /etc/group > "${STAGE}/etc-group-filtered.txt" 2>/dev/null || true
fi
if [ -r /etc/shadow ]; then
    grep -E '^(gadnet|root):' /etc/shadow > "${STAGE}/etc-shadow-filtered.txt" 2>/dev/null || true
    chmod 0600 "${STAGE}/etc-shadow-filtered.txt"
fi

HOSTNAME=$(cat /etc/hostname 2>/dev/null || hostname 2>/dev/null || echo "unknown")
ISO=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cat > "${STAGE}/MANIFEST.txt" <<EOF
GADNET Recovery Bundle
======================
hostname: $HOSTNAME
generated: $ISO
contents:
  etc/zt-keys/.master.key
  etc/zt-keys/.salt
  etc/gadnet/ca/root_ca.crt
  etc/gadnet/ca/root_ca.key
  etc/gadnet/backup-ssh-key      (if Tier-2 was configured)
  etc/gadnet/rclone.conf.enc     (if Tier-3 was configured)
  etc/gadnet/rclone.conf.key     (if Tier-3 was configured)
  etc/gadnet/system.conf
  etc/gadnet/config.env          (app secrets: encryption keys, JWT key)
  etc/gadnet/ca/.keypass         (passphrase of the encrypted CA keys)
  etc/gadnet/ca/intermediate_ca.crt + .key
  etc/gadnet/ca/pq/              (post-quantum CA, if enabled)
  etc/gadnet-fedkey/             (federation identity, if federation is used)
  etc/machine-id                 (master-key seal input)
  data/encrypted/backup-slhdsa-{priv,pub}.pem  (backup signing keypair)
  etc-passwd-filtered.txt
  etc-group-filtered.txt
  etc-shadow-filtered.txt

Restore procedure: docs/operations/disaster-recovery.md, Scenario C.

LIMITATION: etc/zt-keys/.master.key is SEALED to this Raspberry Pi's CPU
serial and /etc/machine-id. It unseals only on the same board with the
escrowed machine-id restored; on replacement hardware it cannot be opened.

PRIVATE KEYS ARE INSIDE THIS BUNDLE. The passphrase you typed during
escrow is the only thing protecting them. Store this file off the
router (cloud password manager, hardware token, paper printout of a
Shamir 2-of-3 split, etc.). Treat the bundle and the passphrase as
two-of-two custody.
EOF

ENCRYPTED="$WORK/bundle.tar.gz.gpg"
ARCHIVE="$WORK/bundle.tar.gz"
tar -C "$STAGE" -czf "$ARCHIVE" . || exit 3
gpg --batch --yes --quiet \
          --symmetric --cipher-algo AES256 \
          --s2k-mode 3 --s2k-count 65011712 --s2k-digest-algo SHA512 \
          --passphrase-fd 3 \
          -o "$ENCRYPTED" "$ARCHIVE" 3<<EOF
$PASSPHRASE
EOF
RC=$?

unset PASSPHRASE

if [ "$RC" -ne 0 ] || [ ! -s "$ENCRYPTED" ]; then
    fail "error: gpg encryption failed (exit $RC)"
    exit 3
fi

chmod 0600 "$ENCRYPTED" || exit 3
SIZE=$(stat -c '%s' "$ENCRYPTED" 2>/dev/null || echo 0)
SHA=$(sha256sum "$ENCRYPTED" | awk '{print $1}')
if [ "$OUTPUT_PATH" = "-" ]; then
    cat "$ENCRYPTED" || exit 3
else
    mkdir -p "$(dirname -- "$OUTPUT_PATH")" &&
        mv -fT "$ENCRYPTED" "$OUTPUT_PATH" || exit 3
fi

if [ -d "$(dirname -- "$ESCROW_LOG")" ]; then
    _escrow_log_append "$ISO output $OUTPUT_PATH sha256=$SHA size=$SIZE" || true
fi

log "escrow bundle generated: $OUTPUT_PATH ($SIZE bytes, sha256=$SHA)"
exit 0
