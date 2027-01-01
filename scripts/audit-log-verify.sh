#!/bin/sh

set -eu

CONF=/etc/gadnet/system.conf
if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file "$CONF" || true
fi

CHAIN_HEAD_KEY="${AUDIT_CHAIN_HEAD_KEY:-audit_chain:head}"
ANCHOR_DIR="${AUDIT_CHAIN_ANCHOR_DIR:-/var/lib/gadnet/audit}"

if ! command -v redis-cli >/dev/null 2>&1; then
    echo "audit-log-verify: redis-cli missing — cannot reach Redis." >&2
    exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "audit-log-verify: python3 missing — required for canonical hashing." >&2
    exit 2
fi

GENESIS="$(printf 'gadnet-audit-genesis-v1' | python3 -c 'import sys,hashlib; print(hashlib.sha3_256(sys.stdin.buffer.read()).hexdigest())')"

redis_cmd() { redis-cli "$@"; }
if [ -n "${REDIS_PASSWORD:-}" ]; then
    export REDISCLI_AUTH="$REDIS_PASSWORD"
fi

LIVE_HEAD=$(redis_cmd GET "$CHAIN_HEAD_KEY" 2>/dev/null || true)
if [ -z "$LIVE_HEAD" ]; then
    echo "audit-log-verify: chain head missing in Redis (key=$CHAIN_HEAD_KEY)" >&2
    echo "audit-log-verify: try the most recent anchor under $ANCHOR_DIR" >&2
    exit 2
fi

INDEX_KEY="audit_index:security_event"
EVENT_KEYS=$(redis_cmd --raw ZRANGE "$INDEX_KEY" 0 -1 2>/dev/null || true)
if [ -z "$EVENT_KEYS" ]; then
    echo "audit-log-verify: chain head=$LIVE_HEAD exists but $INDEX_KEY is empty" >&2
    echo "audit-log-verify: cannot verify - index missing or wrong key" >&2
    exit 3
fi

printf '%s\n' "$EVENT_KEYS" | GENESIS="$GENESIS" LIVE_HEAD="$LIVE_HEAD" \
    ANCHOR_DIR="$ANCHOR_DIR" python3 -c '
import glob, hashlib, json, os, subprocess, sys

live_head = os.environ["LIVE_HEAD"].strip().strip("\"")
keys = sys.stdin.read().split()


def digest(row):
    text = json.dumps(row, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha3_256(text.encode()).hexdigest()


rows = []
for start in range(0, len(keys), 500):
    batch = keys[start:start + 500]
    out = subprocess.run(["redis-cli", "--raw", "MGET", *batch],
                         capture_output=True, text=True, encoding="utf-8")
    lines = out.stdout.split("\n")[:len(batch)]
    if out.returncode or len(lines) != len(batch):
        print("audit-log-verify: Redis read failed", file=sys.stderr)
        sys.exit(2)
    rows += lines

parsed = []
anomalies = 0
excluded = 0
approved = set()
for key, text in zip(keys, rows):
    try:
        row = json.loads(text) if text else None
    except ValueError:
        row = None
    if isinstance(row, dict) and row.get("chain_excluded") == "telemetry" \
            and row.get("prev_hash") is None:
        excluded += 1
        continue
    parsed.append((key, row))
    if isinstance(row, dict) and row.get("event_type") == "audit_events_archived":
        approved.add((row.get("details") or {}).get("manifest_sha3"))

archived_ids = set()
bridge = {}
for path in sorted(glob.glob(os.path.join(os.environ["ANCHOR_DIR"],
                                          "audit-archive-*.manifest"))):
    with open(path, "rb") as handle:
        data = handle.read()
    if hashlib.sha3_256(data).hexdigest() not in approved:
        print(f"audit-log-verify: {path} is not recorded in the chain, ignored")
        anomalies += 1
        continue
    for line in data.decode().splitlines():
        event_id, own, previous = line.split()
        archived_ids.add(event_id)
        bridge[previous] = own


def follow(current, wanted):
    """Walk archived rows from one hash to another."""
    for _ in range(len(bridge) + 1):
        if current == wanted:
            return True
        if current not in bridge:
            return False
        current = bridge[current]
    return False


current = os.environ["GENESIS"]
count = 0
for key, row in parsed:
    if not isinstance(row, dict):
        if key.partition(":")[2] not in archived_ids:
            print(f"audit-log-verify: {key} - row vanished (Redis TTL or tamper)")
            anomalies += 1
        continue
    count += 1
    previous = row.get("prev_hash")
    if previous and not follow(current, previous):
        print(f"audit-log-verify: {key} - prev_hash drift "
              f"(expected={current} got={previous})")
        anomalies += 1
    current = digest(row)
if not follow(current, live_head):
    print(f"audit-log-verify: chain HEAD mismatch (computed={current} live={live_head})")
    anomalies += 1
note = f", {len(archived_ids)} archived, {excluded} telemetry rows outside the chain"
if anomalies:
    print(f"audit-log-verify: {anomalies} anomaly/anomalies in {count} entries{note}")
    sys.exit(1)
print(f"audit-log-verify: chain intact, {count} entries, head={live_head}{note}")
'
