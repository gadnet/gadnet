#!/bin/sh
# (${REDIS_DBFILENAME}) and appendonlydir/ to an S3-compatible endpoint via

set -eu

TAG="gadnet-redis-backup-s3"
LOCK_DIR="/run/gadnet-backup"
LOCK="${LOCK_DIR}/redis-backup-s3.lock"
TMP_CONFIG=""
RCLONE_OUT=""
STAGE=""
LOCK_HELD=false
OFFSITE_RESULT=false

log()  { logger -t "$TAG" -- "$1"; }
fail() { logger -t "$TAG" -p user.err -- "$1"; }

cleanup() {
    if [ -n "$TMP_CONFIG" ]; then rm -f "$TMP_CONFIG" 2>/dev/null || true; fi
    if [ -n "$RCLONE_OUT" ]; then rm -f "$RCLONE_OUT" 2>/dev/null || true; fi
    if [ -n "$STAGE" ]; then rm -rf "$STAGE" 2>/dev/null || true; fi
    if [ "$LOCK_HELD" = true ]; then
        if command -v backup_status_offsite >/dev/null 2>&1; then
            backup_status_offsite "s3" "$OFFSITE_RESULT"
        fi
        rmdir "$LOCK" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi

REMOTE="${AUDIT_BACKUP_S3_REMOTE:-}"
if [ -z "$REMOTE" ]; then
    log "skip: AUDIT_BACKUP_S3_REMOTE not configured"
    exit 0
fi

[ ! -L "$LOCK_DIR" ] || { fail "error: refusing symlinked lock dir $LOCK_DIR"; exit 1; }
mkdir -p "$LOCK_DIR" 2>/dev/null || true
chmod 700 "$LOCK_DIR" 2>/dev/null || true
if ! mkdir "$LOCK" 2>/dev/null; then
    log "skip: another run holds $LOCK"
    exit 0
fi
LOCK_HELD=true
BACKUP_STATUS_LIB="${BACKUP_STATUS_LIB:-/opt/gadnet/scripts/lib/backup-status.sh}"
if [ -r "$BACKUP_STATUS_LIB" ]; then
    # shellcheck source=scripts/lib/backup-status.sh
    . "$BACKUP_STATUS_LIB"
fi

ENC_CONFIG="${AUDIT_BACKUP_S3_RCLONE_CONFIG:-/etc/gadnet/rclone.conf.enc}"
ENC_KEY="${AUDIT_BACKUP_S3_RCLONE_KEY:-/etc/gadnet/rclone.conf.key}"
REDIS_DATA_DIR="${REDIS_DATA_DIR:-/var/lib/redis}"
REDIS_CONF="${REDIS_CONF:-/etc/redis.conf}"

if [ ! -r "$ENC_CONFIG" ]; then
    fail "error: encrypted rclone config not readable at $ENC_CONFIG"
    exit 1
fi
if [ ! -r "$ENC_KEY" ]; then
    fail "error: rclone config key not readable at $ENC_KEY"
    exit 1
fi
if [ ! -d "$REDIS_DATA_DIR" ]; then
    fail "error: REDIS_DATA_DIR missing: $REDIS_DATA_DIR"
    exit 1
fi
if [ ! -r "$REDIS_CONF" ]; then
    fail "error: $REDIS_CONF not readable (need root + group=gadnet)"
    exit 1
fi
for bin in rclone openssl redis-cli logger awk sha256sum "${BACKUP_PYTHON:-python3}"; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        fail "error: required binary missing in PATH: $bin"
        exit 1
    fi
done

RCLONE_OUT=$(mktemp "${LOCK_DIR}/redis-backup-s3.out.XXXXXX")

# the RDB + appendonlydir into a private staging dir, write MANIFEST.json and
REDIS_SNAPSHOT_LIB="${REDIS_SNAPSHOT_LIB:-/opt/gadnet/scripts/lib/redis-snapshot.sh}"
if [ ! -r "$REDIS_SNAPSHOT_LIB" ]; then
    fail "error: $REDIS_SNAPSHOT_LIB missing"
    exit 1
fi
# shellcheck source=scripts/lib/redis-snapshot.sh
. "$REDIS_SNAPSHOT_LIB"

STAGING_ROOT="${BACKUP_STAGING_DIR:-/var/tmp/gadnet-backup}"
if ! mkdir -p "$STAGING_ROOT" || ! chmod 700 "$STAGING_ROOT"; then
    fail "error: cannot create staging dir $STAGING_ROOT"
    exit 1
fi
STAGE=$(mktemp -d "${STAGING_ROOT}/s3.XXXXXX") || {
    fail "error: mktemp in $STAGING_ROOT failed"
    exit 1
}

if ! redis_snapshot_stage "$STAGE"; then
    fail "snapshot staging failed - nothing uploaded today (next daily run will retry)"
    exit 0
fi
if ! redis_snapshot_seal "$STAGE" "s3"; then
    fail "manifest failed - nothing uploaded today (next daily run will retry)"
    exit 0
fi

TMP_CONFIG=$(umask 077 && mktemp "${LOCK_DIR}/redis-backup-s3.rclone.XXXXXX")
RCLONE_KEY=$(cat "$ENC_KEY")
export RCLONE_KEY
if ! openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -a -salt \
        -pass env:RCLONE_KEY \
        -in "$ENC_CONFIG" \
        -out "$TMP_CONFIG" 2>/dev/null; then
    unset RCLONE_KEY
    fail "error: failed to decrypt $ENC_CONFIG (wrong key, or corrupted)"
    exit 1
fi
unset RCLONE_KEY
chmod 600 "$TMP_CONFIG"

SNAPSHOT_DATE=$(date -u +%Y%m%d)
DEST="${REMOTE%/}/${SNAPSHOT_DATE}"
log "starting rclone copy: ${STAGE} -> ${DEST} (signed=${BACKUP_SIGNED})"

set +e
rclone sync --config "$TMP_CONFIG" \
       --transfers 2 --checkers 4 \
       --timeout 5m --contimeout 30s \
       --retries 2 --low-level-retries 3 \
       --no-update-modtime \
       --exclude "MANIFEST.json" --exclude "MANIFEST.json.slhdsa.sig" \
       "${STAGE}/" \
       "$DEST/" >"$RCLONE_OUT" 2>&1
RC1=$?

RC2=0
if [ "$RC1" -eq 0 ]; then
    rclone copyto --config "$TMP_CONFIG" \
           --timeout 1m --contimeout 30s \
           --retries 2 --low-level-retries 3 \
           --no-update-modtime \
           "${STAGE}/MANIFEST.json" \
           "$DEST/MANIFEST.json" >>"$RCLONE_OUT" 2>&1
    RC2=$?
fi

RC3=0
if [ "$RC1" -eq 0 ] && [ "$RC2" -eq 0 ] && [ -s "${STAGE}/MANIFEST.json.slhdsa.sig" ]; then
    rclone copyto --config "$TMP_CONFIG" \
           --timeout 1m --contimeout 30s \
           --retries 2 --low-level-retries 3 \
           --no-update-modtime \
           "${STAGE}/MANIFEST.json.slhdsa.sig" \
           "$DEST/MANIFEST.json.slhdsa.sig" >>"$RCLONE_OUT" 2>&1
    RC3=$?
elif [ "$RC1" -eq 0 ] && [ "$RC2" -eq 0 ]; then
    rclone deletefile --config "$TMP_CONFIG" \
           "$DEST/MANIFEST.json.slhdsa.sig" >>"$RCLONE_OUT" 2>&1 || true
fi
set -e

while IFS= read -r line; do
    log "rclone: $line"
done < "$RCLONE_OUT"

if [ "$RC1" -eq 0 ] && [ "$RC2" -eq 0 ] && [ "$RC3" -eq 0 ]; then
    OFFSITE_RESULT=true
    log "rclone copy completed successfully (signed=${BACKUP_SIGNED})"
else
    fail "rclone copy failed (data=$RC1, MANIFEST=$RC2, sig=$RC3; next daily run will retry)"
fi

exit 0
