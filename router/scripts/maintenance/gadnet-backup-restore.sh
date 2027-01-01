#!/bin/sh
# gadnet-backup-restore.sh - verify a backup, then (optionally) restore Redis from it
# Part of GADNET Alpine Linux System
#
# Until 2026-09-24 GADNET had no restore tooling at all: the off-device tiers
# uploaded snapshots, and getting one back meant hand-typing the commands in
# docs/operations/disaster-recovery.md - which checked SHA-256 sums but never
# the SLH-DSA signature. This script makes the signature check the gate:
# nothing is applied unless the snapshot verifies against a public key the
# operator trusts.
#
# Usage (as root on the router):
#   gadnet-backup-restore.sh verify <dir> [--pubkey PEM] [--allow-unsigned]
#   gadnet-backup-restore.sh redis  <dir> [--pubkey PEM] [--allow-unsigned]
#                                   [--rdb REL] [--aof REL] [--no-commit] [--yes]
#
# <dir> is a downloaded Tier-2/Tier-3 snapshot (MANIFEST.json at its top) or
# the local snapshot root (/media/mmcblk0p1/.gadnet-backup). Without --yes,
# `redis` verifies and prints the plan only.
#
# --pubkey defaults to BACKUP_SLHDSA_PUB_KEY_PATH. After a re-flash that is a
# NEW key, which cannot verify backups the old card signed: pass the public key
# you exported off-device (docs/security/backup-signing.md, "Key material").
# --allow-unsigned restores a snapshot nobody can authenticate; it never
# waives a signature that is present and INVALID.
#
# What `redis` restores: the Redis keyspace (audit trail, device registry,
# zones/policies held in Redis, admin credentials held in Redis). NOT the CA
# keys, config.env, the master key or /etc/gadnet - those come from the apkovl
# or the recovery bundle. Values the app encrypted are readable only with the
# same config.env / master key the backup was taken under.
#
# Exit: 0 ok, 1 integrity failure, 2 authenticity failure, 3 usage/env error,
#       4 restore step failed.

set -u

TAG="gadnet-backup-restore"

log()  { echo "[$TAG] $*" >&2; logger -t "$TAG" -- "$*" 2>/dev/null || true; }
die()  { echo "[$TAG] ERROR: $2" >&2; logger -t "$TAG" -p user.err -- "ERROR: $2" 2>/dev/null || true; exit "$1"; }

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi

REDIS_DATA_DIR="${REDIS_DATA_DIR:-/var/lib/redis}"
REDIS_DBFILENAME="${REDIS_DBFILENAME:-gadnet.rdb}"
REDIS_PORT="${REDIS_PORT:-6379}"
REDIS_CONF="${REDIS_CONF:-/etc/redis.conf}"
BACKUP_PYTHON="${BACKUP_PYTHON:-python3}"
BACKUP_MANIFEST_TOOL="${BACKUP_MANIFEST_TOOL:-/opt/gadnet/scripts/lib/backup_manifest.py}"
LBU_WRAPPER="${LBU_WRAPPER:-/usr/local/sbin/lbu-commit-wrapper.sh}"

usage() {
    sed -n '12,15p' "$0" | sed 's/^# \{0,1\}//'
}

[ "$#" -ge 2 ] || { usage >&2; exit 3; }
CMD="$1"
DIR="$2"
shift 2

PUBKEY="${BACKUP_SLHDSA_PUB_KEY_PATH:-/data/encrypted/backup-slhdsa-pub.pem}"
ALLOW_UNSIGNED=0
RDB_REL=""
AOF_REL=""
DO_COMMIT=1
YES=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --pubkey) [ "$#" -ge 2 ] || die 3 "--pubkey needs a path"; PUBKEY="$2"; shift 2 ;;
        --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
        --rdb) [ "$#" -ge 2 ] || die 3 "--rdb needs a path"; RDB_REL="$2"; shift 2 ;;
        --aof) [ "$#" -ge 2 ] || die 3 "--aof needs a path"; AOF_REL="$2"; shift 2 ;;
        --no-commit) DO_COMMIT=0; shift ;;
        --yes) YES=1; shift ;;
        *) die 3 "unknown option: $1" ;;
    esac
done

[ -d "$DIR" ] || die 3 "not a directory: $DIR"
command -v "$BACKUP_PYTHON" >/dev/null 2>&1 || die 3 "$BACKUP_PYTHON not found"
[ -r "$BACKUP_MANIFEST_TOOL" ] || die 3 "$BACKUP_MANIFEST_TOOL not readable"

verify_snapshot() {
    if [ "$ALLOW_UNSIGNED" -eq 1 ]; then
        log "WARNING: --allow-unsigned: authenticity is NOT required for this snapshot"
        "$BACKUP_PYTHON" "$BACKUP_MANIFEST_TOOL" verify "$DIR" --pubkey "$PUBKEY" --allow-unsigned
    else
        "$BACKUP_PYTHON" "$BACKUP_MANIFEST_TOOL" verify "$DIR" --pubkey "$PUBKEY"
    fi
}

safe_rel() {
    case "$1" in
        ''|/*|*..*) return 1 ;;
    esac
    return 0
}

case "$CMD" in
    verify)
        verify_snapshot
        rc=$?
        [ "$rc" -eq 0 ] && log "snapshot verified: $DIR"
        exit "$rc"
        ;;
    redis) : ;;
    *) usage >&2; exit 3 ;;
esac

verify_snapshot
rc=$?
[ "$rc" -eq 0 ] || die "$rc" "verification failed - nothing restored"

if [ -z "$RDB_REL" ]; then
    RDB_REL=$("$BACKUP_PYTHON" "$BACKUP_MANIFEST_TOOL" get "$DIR" redis_dbfilename 2>/dev/null) || RDB_REL=""
    [ -n "$RDB_REL" ] || RDB_REL="$REDIS_DBFILENAME"
fi
if [ -z "$AOF_REL" ]; then
    AOF_REL=$("$BACKUP_PYTHON" "$BACKUP_MANIFEST_TOOL" get "$DIR" redis_aof_dir 2>/dev/null) || AOF_REL=""
    [ -n "$AOF_REL" ] || AOF_REL="appendonlydir"
fi
safe_rel "$RDB_REL" || die 3 "unsafe --rdb path: $RDB_REL"
safe_rel "$AOF_REL" || die 3 "unsafe --aof path: $AOF_REL"

SRC_RDB="$DIR/$RDB_REL"
SRC_AOF="$DIR/$AOF_REL"
[ -f "$SRC_RDB" ] || SRC_RDB=""
[ -d "$SRC_AOF" ] || SRC_AOF=""
[ -n "$SRC_RDB" ] || [ -n "$SRC_AOF" ] || die 3 "neither $RDB_REL nor $AOF_REL/ in $DIR"

AOF_ON=0
grep -qE '^[[:space:]]*appendonly[[:space:]]+yes' "$REDIS_CONF" 2>/dev/null && AOF_ON=1
if [ "$AOF_ON" -eq 1 ] && [ -z "$SRC_AOF" ]; then
    die 3 "redis.conf has appendonly yes but the snapshot has no $AOF_REL/ - restore it with appendonly temporarily off, or pick a snapshot that carries the AOF"
fi

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
ASIDE_ROOT="${BACKUP_STAGING_DIR:-/var/tmp/gadnet-backup}"
ASIDE="${ASIDE_ROOT}/pre-restore-${STAMP}"
cat >&2 <<EOF
[$TAG] Restore plan (verified snapshot: $DIR)
  RDB   : ${SRC_RDB:-<none>}  ->  ${REDIS_DATA_DIR}/${REDIS_DBFILENAME}
  AOF   : ${SRC_AOF:-<none>}  ->  ${REDIS_DATA_DIR}/appendonlydir
  aside : current data moved to ${ASIDE}
  steps : stop gadnet(-worker) and redis, swap files, start redis and gadnet
  commit: $([ "$DO_COMMIT" -eq 1 ] && echo "lbu commit via $LBU_WRAPPER (else the next boot lays the OLD Redis back from the apkovl)" || echo "SKIPPED (--no-commit): the next boot restores the pre-restore Redis from the apkovl")
EOF
if [ "$YES" -ne 1 ]; then
    log "dry run - re-run with --yes to apply"
    exit 0
fi

svc() {
    if rc-service --exists "$2" 2>/dev/null; then
        rc-service "$2" "$1" >/dev/null 2>&1
    else
        return 0
    fi
}

if ! mkdir -p "$ASIDE_ROOT" || ! chmod 700 "$ASIDE_ROOT" || ! mkdir "$ASIDE"; then
    die 4 "cannot create $ASIDE - nothing stopped, nothing changed"
fi

start_all() {
    svc start redis
    svc start gadnet
    svc start gadnet-worker
}

restore_failed() {
    log "restore step failed - putting the previous data back"
    svc stop redis
    rm -rf "${REDIS_DATA_DIR:?}/${REDIS_DBFILENAME}" "${REDIS_DATA_DIR:?}/appendonlydir"
    if [ -e "$ASIDE/${REDIS_DBFILENAME}" ]; then
        mv "$ASIDE/${REDIS_DBFILENAME}" "${REDIS_DATA_DIR}/" \
            || log "ERROR: could not move $ASIDE/${REDIS_DBFILENAME} back - copy it by hand"
    fi
    if [ -e "$ASIDE/appendonlydir" ]; then
        mv "$ASIDE/appendonlydir" "${REDIS_DATA_DIR}/" \
            || log "ERROR: could not move $ASIDE/appendonlydir back - copy it by hand"
    fi
    start_all
    die 4 "$1"
}

log "stopping gadnet, gadnet-worker and redis"
svc stop gadnet-worker
svc stop gadnet
if ! svc stop redis; then
    svc start gadnet
    svc start gadnet-worker
    die 4 "could not stop redis - services restarted, nothing changed"
fi

if [ -e "${REDIS_DATA_DIR}/${REDIS_DBFILENAME}" ]; then
    mv "${REDIS_DATA_DIR}/${REDIS_DBFILENAME}" "$ASIDE/" \
        || restore_failed "could not move the current RDB aside"
fi
if [ -e "${REDIS_DATA_DIR}/appendonlydir" ]; then
    mv "${REDIS_DATA_DIR}/appendonlydir" "$ASIDE/" \
        || restore_failed "could not move the current appendonlydir aside"
fi

if [ -n "$SRC_RDB" ]; then
    cp "$SRC_RDB" "${REDIS_DATA_DIR}/${REDIS_DBFILENAME}" || restore_failed "copy of RDB failed"
fi
if [ -n "$SRC_AOF" ]; then
    cp -r "$SRC_AOF" "${REDIS_DATA_DIR}/appendonlydir" || restore_failed "copy of appendonlydir failed"
    rm -f "${REDIS_DATA_DIR}/appendonlydir/MANIFEST.sha256"
fi
chown -R redis:redis "${REDIS_DATA_DIR}/${REDIS_DBFILENAME}" "${REDIS_DATA_DIR}/appendonlydir" 2>/dev/null || true
chmod 0640 "${REDIS_DATA_DIR}/${REDIS_DBFILENAME}" 2>/dev/null || true

svc start redis || restore_failed "redis did not start on the restored data"
_pass=$(awk '/^[[:space:]]*requirepass[[:space:]]+/ { print $2; exit }' "$REDIS_CONF" 2>/dev/null)
_i=0
while [ "$_i" -lt 60 ]; do
    if REDISCLI_AUTH="$_pass" redis-cli -p "$REDIS_PORT" PING 2>/dev/null | grep -q PONG; then
        break
    fi
    _i=$((_i + 1))
    sleep 1
done
[ "$_i" -lt 60 ] || restore_failed "redis did not answer PING within 60s on the restored data"
_keys=$(REDISCLI_AUTH="$_pass" redis-cli -p "$REDIS_PORT" DBSIZE 2>/dev/null)
unset _pass
log "redis is up on the restored data (DBSIZE ${_keys:-?})"

svc start gadnet || log "WARN: gadnet did not start - check /var/log/gadnet"
svc start gadnet-worker || true

if [ "$DO_COMMIT" -eq 1 ]; then
    if [ -x "$LBU_WRAPPER" ]; then
        if "$LBU_WRAPPER" commit -d; then
            log "restore persisted to the apkovl"
        else
            log "WARN: lbu commit failed - run '$LBU_WRAPPER commit -d' before rebooting"
        fi
    else
        log "WARN: $LBU_WRAPPER missing - run 'lbu commit -d' before rebooting"
    fi
fi
log "done. Previous data kept in $ASIDE (delete it once the restore is confirmed)."
exit 0
