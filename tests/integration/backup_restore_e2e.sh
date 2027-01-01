#!/bin/sh

set -eu

fail() { echo "E2E FAIL: $*" >&2; exit 1; }
ok()   { echo "E2E ok: $*"; }

apk add --no-cache openssl python3 redis coreutils tar gzip >/dev/null 2>&1 \
    || fail "apk add failed (network?)"

SRC=/src
WORK=/work
rm -rf "$WORK"; mkdir -p "$WORK"
cp -r "$SRC/scripts" "$WORK/scripts"
cp -r "$SRC/router/system/init.d" "$WORK/scripts/deployment/init.d"
mkdir -p "$WORK/scripts/deployment/maintenance"
cp "$SRC/router/scripts/maintenance/"*.sh "$WORK/scripts/deployment/maintenance/"
TOOL="$WORK/scripts/lib/backup_manifest.py"
export BACKUP_MANIFEST_TOOL="$TOOL"

mkdir -p /data/encrypted
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out /data/encrypted/backup-slhdsa-priv.pem
openssl pkey -in /data/encrypted/backup-slhdsa-priv.pem -pubout -out /data/encrypted/backup-slhdsa-pub.pem
export BACKUP_SLHDSA_PRIV_KEY_PATH=/data/encrypted/backup-slhdsa-priv.pem
export BACKUP_SLHDSA_PUB_KEY_PATH=/data/encrypted/backup-slhdsa-pub.pem

export REDIS_DATA_DIR=/var/lib/redis REDIS_DBFILENAME=gadnet.rdb REDIS_APPENDFILENAME=gadnet.aof
export REDIS_PORT=6379 REDIS_CONF=/etc/redis.conf BACKUP_STAGING_DIR=/var/tmp/gadnet-backup
mkdir -p "$REDIS_DATA_DIR"
chown redis:redis "$REDIS_DATA_DIR"
cat > "$REDIS_CONF" <<EOF
port 6379
bind 127.0.0.1
dir /var/lib/redis
dbfilename gadnet.rdb
appendonly yes
appendfilename "gadnet.aof"
appenddirname "appendonlydir"
aof-use-rdb-preamble yes
daemonize yes
pidfile /var/run/redis-e2e.pid
requirepass defaultpass
user default on >defaultpass ~* &* +@all -@dangerous
user gadnet-app on >apppass ~* &* +@all -@dangerous -@admin +info +bgsave
user e2e-admin on >adminpass ~* &* +@all
EOF
su -s /bin/sh redis -c "redis-server $REDIS_CONF" || fail "redis did not start"
sleep 1

cli_app() { REDISCLI_AUTH=apppass redis-cli --user gadnet-app "$@"; }
for i in 1 2 3 4 5; do cli_app SET "audit:e2e:$i" "event-$i" >/dev/null; done
cli_app SET "device:e2e" "registered" >/dev/null

old=$(REDISCLI_AUTH=defaultpass redis-cli BGSAVE 2>&1 || true)
case "$old" in
    *NOPERM*|*"no permissions"*) ok "default user BGSAVE denied as on a device: $old" ;;
    *) fail "expected NOPERM for default-user BGSAVE, got: $old" ;;
esac

log()  { echo "log: $*"; }
. "$WORK/scripts/lib/redis-snapshot.sh"
mkdir -p "$BACKUP_STAGING_DIR"
STAGE=$(mktemp -d "$BACKUP_STAGING_DIR/e2e.XXXXXX")
redis_snapshot_stage "$STAGE" || fail "redis_snapshot_stage"
redis_snapshot_seal "$STAGE" s3 || fail "redis_snapshot_seal"
[ "$BACKUP_SIGNED" = yes ] || fail "snapshot not signed"
[ -f "$STAGE/gadnet.rdb" ] || fail "RDB missing from snapshot"
[ -f "$STAGE/appendonlydir/gadnet.aof.manifest" ] || fail "AOF manifest missing from snapshot"
[ "$(python3 "$TOOL" get "$STAGE" rdb_fresh)" = yes ] || fail "BGSAVE did not produce a fresh RDB"
ok "snapshot staged, fresh RDB, signed"

python3 "$TOOL" verify "$STAGE" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" || fail "clean verify"

for i in 6 7 8; do cli_app SET "late:$i" x >/dev/null; done
python3 "$TOOL" verify "$STAGE" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" || fail "verify after live writes"
ok "verification independent of live Redis writes"

T=$(mktemp -d); cp -r "$STAGE/." "$T/"
printf 'x' >> "$T/gadnet.rdb"
set +e; python3 "$TOOL" verify "$T" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" 2>/dev/null; rc=$?; set -e
[ "$rc" -eq 1 ] || fail "tampered RDB: expected exit 1, got $rc"
ok "tampered RDB rejected (exit 1)"

T=$(mktemp -d); cp -r "$STAGE/." "$T/"
sed -i 's/"tier": "s3"/"tier": "s4"/' "$T/MANIFEST.json"
set +e; python3 "$TOOL" verify "$T" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" --allow-unsigned 2>/dev/null; rc=$?; set -e
[ "$rc" -eq 2 ] || fail "edited manifest: expected exit 2 even with --allow-unsigned, got $rc"
ok "edited manifest rejected (exit 2), --allow-unsigned does not waive an invalid signature"

T=$(mktemp -d); cp -r "$STAGE/." "$T/"
rm "$T/MANIFEST.json.slhdsa.sig"
set +e; python3 "$TOOL" verify "$T" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" 2>/dev/null; rc=$?; set -e
[ "$rc" -eq 2 ] || fail "stripped signature: expected exit 2, got $rc"
ok "stripped signature rejected (exit 2)"

openssl genpkey -algorithm SLH-DSA-SHA2-128s -out /tmp/other.pem
openssl pkey -in /tmp/other.pem -pubout -out /tmp/other.pub
set +e; python3 "$TOOL" verify "$STAGE" --pubkey /tmp/other.pub 2>/dev/null; rc=$?; set -e
[ "$rc" -eq 2 ] || fail "foreign key: expected exit 2, got $rc"
ok "snapshot does not verify under another device's key"

T=$(mktemp -d); cp -r "$STAGE/." "$T/"
echo evil > "$T/extra.rdb"
set +e; python3 "$TOOL" verify "$T" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" 2>/dev/null; rc=$?; set -e
[ "$rc" -eq 1 ] || fail "planted file: expected exit 1, got $rc"
ok "planted unlisted file rejected (exit 1)"

mkdir -p /usr/local/bin
cat > /usr/local/bin/rc-service <<'EOF'
#!/bin/sh
# container stand-in for OpenRC: only 'redis' exists
if [ "$1" = "--exists" ]; then [ "$2" = "redis" ]; exit $?; fi
svc="$1"; act="$2"
[ "$svc" = "redis" ] || exit 1
case "$act" in
    stop)  REDISCLI_AUTH=adminpass redis-cli --user e2e-admin SHUTDOWN NOSAVE >/dev/null 2>&1; sleep 1; exit 0 ;;
    start) su -s /bin/sh redis -c "redis-server /etc/redis.conf"; sleep 1; exit 0 ;;
esac
exit 1
EOF
chmod +x /usr/local/bin/rc-service

RESTORE="$WORK/scripts/deployment/maintenance/gadnet-backup-restore.sh"
cli_app SET "audit:e2e:1" "OVERWRITTEN-AFTER-BACKUP" >/dev/null

set +e; sh "$RESTORE" redis "$T" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" --no-commit --yes >/dev/null 2>&1; rc=$?; set -e
[ "$rc" -eq 1 ] || fail "restore of a planted snapshot: expected exit 1, got $rc"
[ "$(cli_app GET audit:e2e:1)" = "OVERWRITTEN-AFTER-BACKUP" ] || fail "rejected restore touched the data"
ok "restore refuses an unverifiable snapshot and leaves Redis alone"

sh "$RESTORE" redis "$STAGE" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" --no-commit >/dev/null 2>&1 \
    || fail "dry run"
[ "$(cli_app GET audit:e2e:1)" = "OVERWRITTEN-AFTER-BACKUP" ] || fail "dry run changed data"
ok "restore without --yes is a dry run"

sh "$RESTORE" redis "$STAGE" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" --no-commit --yes || fail "restore"
[ "$(cli_app GET audit:e2e:1)" = "event-1" ] || fail "restored value wrong: $(cli_app GET audit:e2e:1)"
[ "$(cli_app GET device:e2e)" = "registered" ] || fail "restored device key missing"
[ -z "$(cli_app GET late:6)" ] || fail "post-backup key survived the restore"
ls -d "$BACKUP_STAGING_DIR"/pre-restore-* >/dev/null || fail "previous data not kept aside"
ok "restore applied the verified snapshot (AOF-first load), previous data kept aside"

cli_app SET "audit:e2e:1" "LIVE-BEFORE-BAD-RESTORE" >/dev/null
REDISCLI_AUTH=adminpass redis-cli --user e2e-admin SAVE >/dev/null
BAD=$(mktemp -d); cp -r "$STAGE/." "$BAD/"
for f in "$BAD"/appendonlydir/*.base.rdb "$BAD/gadnet.rdb"; do
    printf 'not an rdb at all' > "$f"
done
python3 "$TOOL" build "$BAD" --tier s3 --meta redis_dbfilename=gadnet.rdb >/dev/null
python3 "$TOOL" sign "$BAD" --key "$BACKUP_SLHDSA_PRIV_KEY_PATH" >/dev/null
set +e; sh "$RESTORE" redis "$BAD" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" --no-commit --yes >/dev/null 2>&1; rc=$?; set -e
[ "$rc" -eq 4 ] || fail "unloadable snapshot: expected exit 4, got $rc"
[ "$(cli_app GET audit:e2e:1)" = "LIVE-BEFORE-BAD-RESTORE" ] \
    || fail "rollback lost the live data: $(cli_app GET audit:e2e:1)"
ok "restore of an unloadable snapshot rolls back to the live data (exit 4)"

apk add --no-cache rclone rsync openssh-client >/dev/null 2>&1 || fail "apk add rclone rsync"
mkdir -p /etc/gadnet /tmp/bucket /tmp/sshdest
printf 'e2e-rclone-key' > /etc/gadnet/rclone.conf.key
printf '[dummy]\ntype = local\n' | openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -a -salt \
    -pass pass:e2e-rclone-key -out /etc/gadnet/rclone.conf.enc
touch /etc/gadnet/backup-ssh-key /etc/gadnet/backup-known-hosts
cat > /etc/gadnet/system.conf <<EOF
export REDIS_DATA_DIR="/var/lib/redis"
export REDIS_DBFILENAME="gadnet.rdb"
export REDIS_APPENDFILENAME="gadnet.aof"
export REDIS_PORT="6379"
export BACKUP_SLHDSA_PRIV_KEY_PATH="/data/encrypted/backup-slhdsa-priv.pem"
export BACKUP_SLHDSA_PUB_KEY_PATH="/data/encrypted/backup-slhdsa-pub.pem"
export BACKUP_STAGING_DIR="/var/tmp/gadnet-backup"
export AUDIT_BACKUP_S3_REMOTE="/tmp/bucket"
export AUDIT_BACKUP_DESTINATION="/tmp/sshdest/"
export REDIS_SNAPSHOT_LIB="$WORK/scripts/lib/redis-snapshot.sh"
export BACKUP_MANIFEST_TOOL="$TOOL"
EOF
sh "$WORK/scripts/deployment/maintenance/gadnet-redis-backup-s3.sh" || fail "s3 script exit"
DAY=$(ls /tmp/bucket | head -n 1)
python3 "$TOOL" verify "/tmp/bucket/$DAY" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" || fail "S3 upload does not verify"
ok "Tier-3 script uploaded a snapshot that verifies"

sh "$WORK/scripts/deployment/maintenance/gadnet-redis-backup-remote.sh" || fail "remote script exit"
python3 "$TOOL" verify /tmp/sshdest --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" || fail "SSH-tier copy does not verify"
ok "Tier-2 script shipped a snapshot that verifies"
[ -z "$(ls /var/tmp/gadnet-backup | grep -v pre-restore | grep -v e2e)" ] || fail "staging dir not cleaned"

mkdir -p /var/lib/gadnet
sh "$WORK/scripts/deployment/maintenance/gadnet-backup-restore-smoketest.sh" || fail "smoketest exit"
grep -q '"event_type":"backup_smoketest_passed"' /var/lib/gadnet/audit-failover.jsonl \
    || fail "smoketest did not pass: $(tail -n 1 /var/lib/gadnet/audit-failover.jsonl)"
ok "weekly smoketest verifies the signature and loads the snapshot into a sandbox Redis"

mkdir -p /etc/gadnet
touch /etc/gadnet/.first-boot-completed
export GADNET_BACKUP_ROOT=/tmp/local-backup
apk add --no-cache bash >/dev/null 2>&1 || fail "apk add bash"
bash "$WORK/scripts/deployment/maintenance/gadnet-backup.sh" --db >/dev/null 2>&1 || true
[ -f "$GADNET_BACKUP_ROOT/MANIFEST.json.slhdsa.sig" ] || fail "local snapshot not signed"
python3 "$TOOL" verify "$GADNET_BACKUP_ROOT" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" || fail "local verify"
ls "$GADNET_BACKUP_ROOT"/db/redis/gadnet_*.rdb >/dev/null || fail "local tier did not copy gadnet.rdb"
ok "local snapshot copies gadnet.rdb and carries a verifying signed manifest"

cli_app SET "audit:e2e:1" "CHANGED-AFTER-LOCAL-BACKUP" >/dev/null
sh "$RESTORE" redis "$GADNET_BACKUP_ROOT" --pubkey "$BACKUP_SLHDSA_PUB_KEY_PATH" --no-commit --yes >/dev/null 2>&1 \
    || fail "restore from the local snapshot"
[ "$(cli_app GET audit:e2e:1)" = "LIVE-BEFORE-BAD-RESTORE" ] \
    || fail "local restore restored the wrong data: $(cli_app GET audit:e2e:1)"
ok "restore from the local snapshot finds its timestamped RDB/AOF via the manifest"

OVL=/media/mmcblk0p1
mkdir -p "$OVL/.lbu-backup" /tmp/ovl-good/etc/gadnet /tmp/ovl-bad/etc/gadnet
echo good > /tmp/ovl-good/etc/gadnet/marker
echo bad > /tmp/ovl-bad/etc/gadnet/marker
tar -czf "$OVL/e2e.apkovl.tar.gz" -C /tmp/ovl-bad etc
cp "$OVL/e2e.apkovl.tar.gz" "$OVL/.lbu-backup/backup.apkovl.tar.gz"
tar -czf "$OVL/.lbu-backup/backup.apkovl.tar.gz.1" -C /tmp/ovl-good etc
picked=$(
    einfo() { :; }; ewarn() { :; }; eerror() { :; }
    OVERLAY_CHECK_IO_TIMEOUT_SEC=30
    # shellcheck disable=SC1090
    . "$WORK/scripts/deployment/init.d/overlay-check" >/dev/null 2>&1
    _oc_pick_rollback_source "$OVL/e2e.apkovl.tar.gz" 2>/dev/null
)
[ "$picked" = "$OVL/.lbu-backup/backup.apkovl.tar.gz.1" ] || fail "rollback picked '$picked'"
ok "boot-loop rollback skips the copy of the live overlay and picks .1"

echo "E2E PASSED"
