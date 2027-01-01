#!/bin/sh

set -eu

TAG="gadnet-redis-backup-remote"
LOCK_DIR="/run/gadnet-backup"
LOCK="${LOCK_DIR}/redis-backup-remote.lock"
RSYNC_OUT=""
STAGE=""
LOCK_HELD=false
OFFSITE_RESULT=false

log()  { logger -t "$TAG" -- "$1"; }
fail() { logger -t "$TAG" -p user.err -- "$1"; }

cleanup() {
    if [ -n "$STAGE" ]; then rm -rf "$STAGE" 2>/dev/null || true; fi
    if [ "$LOCK_HELD" = true ]; then
        if command -v backup_status_offsite >/dev/null 2>&1; then
            backup_status_offsite "ssh" "$OFFSITE_RESULT"
        fi
        rmdir "$LOCK" 2>/dev/null || true
    fi
    rm -f "$RSYNC_OUT" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi

DEST="${AUDIT_BACKUP_DESTINATION:-}"
if [ -z "$DEST" ]; then
    log "skip: AUDIT_BACKUP_DESTINATION not configured"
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

SSH_KEY="${AUDIT_BACKUP_SSH_KEY:-/etc/gadnet/backup-ssh-key}"
KNOWN_HOSTS="${AUDIT_BACKUP_KNOWN_HOSTS:-/etc/gadnet/backup-known-hosts}"
REDIS_DATA_DIR="${REDIS_DATA_DIR:-/var/lib/redis}"
REDIS_PORT="${REDIS_PORT:-6379}"
REDIS_CONF="${REDIS_CONF:-/etc/redis.conf}"

if [ ! -r "$SSH_KEY" ]; then
    fail "error: SSH key not readable at $SSH_KEY"
    exit 1
fi
if [ ! -r "$KNOWN_HOSTS" ]; then
    fail "error: known_hosts not readable at $KNOWN_HOSTS"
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
for bin in rsync ssh redis-cli logger awk sha256sum "${BACKUP_PYTHON:-python3}"; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        fail "error: required binary missing in PATH: $bin"
        exit 1
    fi
done

RSYNC_OUT=$(mktemp "${LOCK_DIR}/redis-backup-remote.out.XXXXXX")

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
STAGE=$(mktemp -d "${STAGING_ROOT}/remote.XXXXXX") || {
    fail "error: mktemp in $STAGING_ROOT failed"
    exit 1
}

rm -f "${REDIS_DATA_DIR}/dump.rdb.sha256" "${REDIS_DATA_DIR}/appendonlydir/MANIFEST.sha256" 2>/dev/null || true

if ! redis_snapshot_stage "$STAGE"; then
    fail "snapshot staging failed - nothing sent this hour"
    exit 0
fi
if ! redis_snapshot_seal "$STAGE" "ssh"; then
    fail "manifest failed - nothing sent this hour"
    exit 0
fi

log "starting rsync: ${STAGE} -> ${DEST} (signed=${BACKUP_SIGNED})"

set +e
rsync -rtpz --delete-after --delay-updates \
      --partial-dir=.rsync-partial \
      --timeout=120 \
      -e "ssh -i $SSH_KEY -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$KNOWN_HOSTS -o BatchMode=yes -o ConnectTimeout=15" \
      "${STAGE}/" \
      "$DEST" >"$RSYNC_OUT" 2>&1
RC=$?
set -e

while IFS= read -r line; do
    log "rsync: $line"
done < "$RSYNC_OUT"

if [ "$RC" -eq 0 ]; then
    OFFSITE_RESULT=true
    log "rsync completed successfully (exit 0, signed=${BACKUP_SIGNED})"
else
    fail "rsync failed with exit $RC (next hourly run will retry)"
fi

exit 0
