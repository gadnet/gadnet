#!/bin/sh

set -u

TAG="gadnet-backup-restore-smoketest"
SANDBOX_PORT=6390
SANDBOX_DIR="/run/gadnet-backup/smoketest"
SANDBOX_PID="${SANDBOX_DIR}/redis.pid"
SANDBOX_CONF="${SANDBOX_DIR}/redis.conf"
SANDBOX_LOG="${SANDBOX_DIR}/redis.log"
FAILOVER_PATH="/var/lib/gadnet/audit-failover.jsonl"
AUDIT_FAILOVER_LIB="${AUDIT_FAILOVER_LIB:-/opt/gadnet/scripts/lib/audit-failover.sh}"
# shellcheck source=scripts/lib/audit-failover.sh
[ ! -r "$AUDIT_FAILOVER_LIB" ] || . "$AUDIT_FAILOVER_LIB"
EXPECTED_AUDIT_FLOOR_DEFAULT=1

log()  { logger -t "$TAG" -- "$1"; }
fail() { LAST_FAIL="$1"; logger -t "$TAG" -p user.err -- "$1"; }

STATUS_ARMED=0
LAST_FAIL=""
EVENT_TYPE=""
MANIFEST_VERIFICATION=not_checked
SANDBOX_REDIS=not_checked
SNAPSHOT_ISO=""
SANDBOX_LOCK="${SANDBOX_DIR}.lock"
LOCK_HELD=false

cleanup() {
    [ "$LOCK_HELD" = true ] || return 0
    if [ "$STATUS_ARMED" = "1" ] && command -v backup_status_write >/dev/null 2>&1; then
        if [ "$EVENT_TYPE" = "backup_smoketest_passed" ]; then
            backup_status_write restore-test true "restore test passed" "$MANIFEST_VERIFICATION" "$SANDBOX_REDIS" "$SNAPSHOT_ISO"
        else
            backup_status_write restore-test false "${LAST_FAIL:-restore test did not complete}" "$MANIFEST_VERIFICATION" "$SANDBOX_REDIS" "$SNAPSHOT_ISO"
        fi
        STATUS_ARMED=0
    fi
    if [ -f "$SANDBOX_PID" ]; then
        sandbox_pid=$(cat "$SANDBOX_PID" 2>/dev/null || echo "")
        if [ -n "$sandbox_pid" ]; then
            kill -TERM "$sandbox_pid" 2>/dev/null || true
            sleep 1
            kill -KILL "$sandbox_pid" 2>/dev/null || true
        fi
    fi
    rm -rf "$SANDBOX_DIR" 2>/dev/null || true
    rmdir "$SANDBOX_LOCK" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi
if [ -f /etc/conf.d/gadnet-backup-smoketest ]; then
    # shellcheck disable=SC1091
    . /etc/conf.d/gadnet-backup-smoketest
fi

EXPECTED_AUDIT_FLOOR="${SMOKETEST_EXPECTED_AUDIT_FLOOR:-$EXPECTED_AUDIT_FLOOR_DEFAULT}"

REMOTE="${AUDIT_BACKUP_S3_REMOTE:-}"
if [ -z "$REMOTE" ]; then
    log "skip: AUDIT_BACKUP_S3_REMOTE not configured (no Tier-3 to test)"
    exit 0
fi
_lock_parent=$(dirname -- "$SANDBOX_LOCK")
[ ! -L "$_lock_parent" ] || { fail "refusing symlinked lock dir $_lock_parent"; exit 1; }
mkdir -p "$_lock_parent" 2>/dev/null || exit 1
chmod 700 "$_lock_parent" 2>/dev/null || true
if ! mkdir "$SANDBOX_LOCK" 2>/dev/null; then
    log "skip: another restore test holds the sandbox lock"
    exit 0
fi
LOCK_HELD=true
BACKUP_STATUS_LIB="${BACKUP_STATUS_LIB:-/opt/gadnet/scripts/lib/backup-status.sh}"
if [ -r "$BACKUP_STATUS_LIB" ]; then
    # shellcheck source=scripts/lib/backup-status.sh
    . "$BACKUP_STATUS_LIB"
fi
STATUS_ARMED=1

ENC_CONFIG="${AUDIT_BACKUP_S3_RCLONE_CONFIG:-/etc/gadnet/rclone.conf.enc}"
ENC_KEY="${AUDIT_BACKUP_S3_RCLONE_KEY:-/etc/gadnet/rclone.conf.key}"
TMP_CONFIG="${SANDBOX_DIR}/rclone.conf"

BACKUP_MANIFEST_TOOL="${BACKUP_MANIFEST_TOOL:-/opt/gadnet/scripts/lib/backup_manifest.py}"
BACKUP_PYTHON="${BACKUP_PYTHON:-python3}"

for bin in rclone openssl redis-server redis-cli logger awk "$BACKUP_PYTHON"; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        fail "error: required binary missing in PATH: $bin"
        exit 1
    fi
done

if [ ! -r "$ENC_CONFIG" ] || [ ! -r "$ENC_KEY" ]; then
    fail "error: rclone config not readable ($ENC_CONFIG / $ENC_KEY)"
    exit 1
fi

mkdir -p "$SANDBOX_DIR"
chmod 700 "$SANDBOX_DIR"

RCLONE_KEY=$(cat "$ENC_KEY")
export RCLONE_KEY
if ! openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -a -salt \
        -pass env:RCLONE_KEY \
        -in "$ENC_CONFIG" \
        -out "$TMP_CONFIG" 2>/dev/null; then
    unset RCLONE_KEY
    fail "error: failed to decrypt rclone config"
    exit 1
fi
unset RCLONE_KEY
chmod 600 "$TMP_CONFIG"

LATEST=$(rclone --config "$TMP_CONFIG" lsd "$REMOTE" 2>/dev/null \
    | awk '{print $NF}' | sort | tail -1)
if [ -z "$LATEST" ]; then
    fail "error: no snapshot prefixes found at $REMOTE"
    exit 1
fi

SOURCE="${REMOTE%/}/${LATEST}"
log "smoketest: latest snapshot is $SOURCE"

RESTORE_DIR="${SANDBOX_DIR}/restore"
mkdir -p "$RESTORE_DIR"
if ! rclone --config "$TMP_CONFIG" copy "$SOURCE/" "$RESTORE_DIR/" \
        --transfers 2 --checkers 4 --timeout 5m --contimeout 30s 2>>"$SANDBOX_LOG"; then
    fail "error: rclone copy failed"
    while IFS= read -r l; do log "rclone: $l"; done < "$SANDBOX_LOG" 2>/dev/null || true
    exit 1
fi

if [ ! -f "${RESTORE_DIR}/MANIFEST.json" ]; then
    fail "error: snapshot missing MANIFEST.json (Tier-3 wrote no manifest? gadnet-redis-backup-s3.sh < F4.3?)"
    exit 1
fi

MANIFEST_FAIL=0
MANIFEST_FAIL_REASON="manifest_sha_mismatch"

SLHDSA_PUB="${BACKUP_SLHDSA_PUB_KEY_PATH:-/data/encrypted/backup-slhdsa-pub.pem}"
if [ -r "$SLHDSA_PUB" ]; then
    set -- --pubkey "$SLHDSA_PUB"
    _verification_scope=signed
else
    log "warn: ${SLHDSA_PUB} not readable - manifest signature NOT verified (integrity only)"
    set -- --allow-unsigned
    _verification_scope=integrity_only
fi
"$BACKUP_PYTHON" "$BACKUP_MANIFEST_TOOL" verify "$RESTORE_DIR" "$@" \
    >>"$SANDBOX_LOG" 2>&1
_verify_rc=$?
case "$_verify_rc" in
    0)
        MANIFEST_VERIFICATION=$_verification_scope
        SNAPSHOT_ISO=$("$BACKUP_PYTHON" "$BACKUP_MANIFEST_TOOL" get "$RESTORE_DIR" snapshot_iso 2>/dev/null) || SNAPSHOT_ISO=""
        log "ok: snapshot files verified ($MANIFEST_VERIFICATION)"
        ;;
    2) MANIFEST_FAIL=1; MANIFEST_FAIL_REASON="manifest_signature_invalid_or_missing" ;;
    *) MANIFEST_FAIL=1; MANIFEST_FAIL_REASON="manifest_sha_mismatch" ;;
esac
if [ "$MANIFEST_FAIL" -ne 0 ]; then
    while IFS= read -r l; do log "verify: $l"; done < "$SANDBOX_LOG" 2>/dev/null || true
fi

SNAP_DBFILENAME=$("$BACKUP_PYTHON" "$BACKUP_MANIFEST_TOOL" get "$RESTORE_DIR" redis_dbfilename 2>/dev/null) \
    || SNAP_DBFILENAME="dump.rdb"
SNAP_APPENDFILENAME=$("$BACKUP_PYTHON" "$BACKUP_MANIFEST_TOOL" get "$RESTORE_DIR" redis_appendfilename 2>/dev/null) \
    || SNAP_APPENDFILENAME="appendonly.aof"
case "$SNAP_DBFILENAME/$SNAP_APPENDFILENAME" in
    /*|*/|*[!A-Za-z0-9._/-]*|*..*|*/*/*) MANIFEST_FAIL=1; MANIFEST_FAIL_REASON="manifest_bad_filename" ;;
esac

if [ "$MANIFEST_FAIL" -ne 0 ]; then
    MANIFEST_VERIFICATION=failed
    SNAPSHOT_ISO=""
    fail "error: MANIFEST.json verification FAILED (${MANIFEST_FAIL_REASON})"
    EVENT_TYPE="backup_smoketest_failed"
    DETAIL_REASON="$MANIFEST_FAIL_REASON"
    DETAIL_SOURCE="$SOURCE"
    EXPECTED_FLOOR="$EXPECTED_AUDIT_FLOOR"
    ACTUAL_COUNT=-1
else
    log "ok: MANIFEST.json SHA verification passed"

    SANDBOX_AUTH=$(openssl rand -hex 24)
    REDISCLI_AUTH="$SANDBOX_AUTH"
    export REDISCLI_AUTH
    cat > "$SANDBOX_CONF" <<EOF
port ${SANDBOX_PORT}
bind 127.0.0.1
dir ${RESTORE_DIR}
dbfilename ${SNAP_DBFILENAME}
appendonly yes
appendfilename ${SNAP_APPENDFILENAME}
appenddirname appendonlydir
daemonize yes
pidfile ${SANDBOX_PID}
logfile ${SANDBOX_LOG}
loglevel notice
protected-mode yes
requirepass ${SANDBOX_AUTH}
EOF

    redis-server "$SANDBOX_CONF" 2>>"$SANDBOX_LOG" || true

    i=0
    while [ "$i" -lt 20 ]; do
        if [ "$(redis-cli -p "$SANDBOX_PORT" PING 2>&1)" = PONG ]; then
            break
        fi
        i=$((i + 1))
        sleep 1
    done

    if [ "$i" -ge 20 ]; then
        SANDBOX_REDIS=failed
        fail "error: sandbox Redis did not become ready within 20s"
        EVENT_TYPE="backup_smoketest_failed"
        DETAIL_REASON="sandbox_redis_not_ready"
        DETAIL_SOURCE="$SOURCE"
        EXPECTED_FLOOR="$EXPECTED_AUDIT_FLOOR"
        ACTUAL_COUNT=-1
    else
        SANDBOX_REDIS=loaded
        scan_status="${SANDBOX_DIR}/scan.exit"
        ACTUAL_COUNT=$(
            { redis-cli -p "$SANDBOX_PORT" --scan --pattern 'audit:*' 2>/dev/null
                printf '%s\n' "$?" >"$scan_status"
            } | wc -l
        )
        if [ "$(cat "$scan_status" 2>/dev/null)" != "0" ]; then
            fail "error: sandbox Redis audit scan did not complete"
            EVENT_TYPE="backup_smoketest_failed"
            DETAIL_REASON="sandbox_audit_scan_failed"
            ACTUAL_COUNT=-1
        elif [ "$ACTUAL_COUNT" -ge "$EXPECTED_AUDIT_FLOOR" ]; then
            log "ok: $ACTUAL_COUNT audit:* keys (expected >= $EXPECTED_AUDIT_FLOOR)"
            EVENT_TYPE="backup_smoketest_passed"
            DETAIL_REASON="ok"
        else
            fail "error: audit:* key count $ACTUAL_COUNT below floor $EXPECTED_AUDIT_FLOOR"
            EVENT_TYPE="backup_smoketest_failed"
            DETAIL_REASON="audit_count_below_floor"
        fi
        DETAIL_SOURCE="$SOURCE"
        EXPECTED_FLOOR="$EXPECTED_AUDIT_FLOOR"
    fi
fi

ISO=$(date -u +%Y-%m-%dT%H:%M:%SZ)
case "$EVENT_TYPE" in
    backup_smoketest_passed) SEV="low" ;;
    *) SEV="high" ;;
esac
audit_failover_append "$FAILOVER_PATH" "$(printf '{"event_type":"%s","severity":"%s","timestamp":"%s","details":{"source":"%s","reason":"%s","expected_floor":%s,"actual_count":%s,"finding":"BACKUP-LOW-02"},"_failover_reason":"backup_smoketest"}' \
    "$EVENT_TYPE" "$SEV" "$ISO" "$DETAIL_SOURCE" "$DETAIL_REASON" "$EXPECTED_FLOOR" "$ACTUAL_COUNT")" || fail "warn: could not append event to $FAILOVER_PATH"

log "smoketest done: $EVENT_TYPE (reason=$DETAIL_REASON)"
exit 0
