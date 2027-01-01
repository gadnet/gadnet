#!/bin/sh

set -u

TAG="gadnet-lbu-drift-check"
LBU_LIST="${LBU_DRIFT_LIST:-/etc/apk/protected_paths.d/lbu.list}"
REPORT="/var/lib/gadnet/lbu-drift-report.txt"
FAILOVER_PATH="/var/lib/gadnet/audit-failover.jsonl"
AUDIT_FAILOVER_LIB="${AUDIT_FAILOVER_LIB:-/opt/gadnet/scripts/lib/audit-failover.sh}"
# shellcheck source=scripts/lib/audit-failover.sh
[ ! -r "$AUDIT_FAILOVER_LIB" ] || . "$AUDIT_FAILOVER_LIB"
DRIFT_HEAD_LIMIT=50
STATUS_DIR="${LBU_DRIFT_STATUS_DIR:-/var/lib/gadnet-lbu-drift}"
ORIGIN=scheduled
case "${1:-}" in
    '') ;;
    --refresh-status) ORIGIN=manual ;;
    *) exit 2 ;;
esac

log()  { logger -t "$TAG" -- "$1"; }
fail() { logger -t "$TAG" -p user.err -- "$1"; }

publish_status() (
    mkdir -m 0755 -- "$STATUS_DIR" 2>/dev/null || [ -d "$STATUS_DIR" ] || return 1
    [ ! -L "$STATUS_DIR" ] || return 1
    temporary=$(mktemp "$STATUS_DIR/.status.XXXXXX") || return 1
    timestamp=$(date +%s) || { rm -f -- "$temporary"; return 1; }
    if ! printf '1 %s %s %s %s\n' "$timestamp" "$ORIGIN" "$1" "$2" > "$temporary" ||
        ! chmod 0644 "$temporary" || ! mv -fT -- "$temporary" "$STATUS_DIR/status"; then
        rm -f -- "$temporary"
        return 1
    fi
)

scan_failed() {
    fail "$1"
    publish_status unavailable 0 2>/dev/null || true
    exit 1
}

if [ ! -r "$LBU_LIST" ]; then
    scan_failed "error: LBU include list not readable"
fi

WORK=$(mktemp -d "${TMPDIR:-/run}/gadnet-lbu-drift.XXXXXX") ||
    scan_failed "error: cannot create drift scan workspace"
trap 'rm -rf "$WORK" 2>/dev/null || true' EXIT
trap 'exit 1' INT TERM HUP

CANDIDATES="${WORK}/candidates.txt"
DRIFT="${WORK}/drift.txt"
ARCHIVE_LIST="${WORK}/archive.txt"

find /etc /var/lib /var/log \
    -type f \
    -newer "$LBU_LIST" \
    -not -path '/etc/apk/cache/*' \
    -not -path '/var/lib/apk/*' \
    -not -path '/var/lib/dnsmasq/*' \
    -not -path '/var/lib/redis/*.log' \
    -not -path "$STATUS_DIR/*" \
    -not -path '/var/log/*.gz' \
    -not -name '*.swp' \
    -not -name '*.tmp' \
    -not -name '*.pid' \
    -not -name '*.lock' \
    2>/dev/null \
    > "$CANDIDATES" || scan_failed "error: cannot complete drift candidate scan"

lbu list > "$ARCHIVE_LIST" || scan_failed "error: cannot read the LBU archive file list"
awk '
    FILENAME == ARGV[1] {
        sub(/^\.\//, "")
        sub(/^\/+/, "")
        if (length($0)) covered[$0] = 1
        next
    }
    {
        candidate = $0
        sub(/^\/+/, "", candidate)
        if (length(candidate) && !(candidate in covered)) print $0
    }
' "$ARCHIVE_LIST" "$CANDIDATES" > "$DRIFT" ||
    scan_failed "error: cannot compare LBU archive candidates"
DRIFT_COUNT=$(awk 'END { print NR + 0 }' "$DRIFT") ||
    scan_failed "error: cannot count LBU drift candidates"

if [ "$ORIGIN" = manual ]; then
    publish_status completed "$DRIFT_COUNT" || exit 1
    exit 0
fi

_REPORT_DIR=$(dirname -- "$REPORT")
if [ -L "$_REPORT_DIR" ]; then
    log "error: refusing symlinked report directory $_REPORT_DIR"
else
    mkdir -p "$_REPORT_DIR" 2>/dev/null || true
    _REPORT_TMP=$(mktemp "${_REPORT_DIR}/.lbu-drift-report.XXXXXX" 2>/dev/null || true)
    if [ -n "$_REPORT_TMP" ]; then
        {
            printf '# gadnet-lbu-drift-check report\n'
            printf '# generated: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
            printf '# lbu.list mtime: %s\n' "$(stat -c '%y' "$LBU_LIST" 2>/dev/null || echo unknown)"
            printf '# drift count: %s\n' "$DRIFT_COUNT"
            printf '#\n'
            if [ "$DRIFT_COUNT" -eq 0 ]; then
                printf '# no drift detected\n'
            else
                printf '# files newer than lbu.list and absent from the current LBU archive file list:\n'
                cat "$DRIFT"
            fi
        } > "$_REPORT_TMP"
        chmod 0600 "$_REPORT_TMP" 2>/dev/null || true
        mv -fT "$_REPORT_TMP" "$REPORT" 2>/dev/null || rm -f "$_REPORT_TMP"
    fi
fi

ISO=$(date -u +%Y-%m-%dT%H:%M:%SZ)
if [ "$DRIFT_COUNT" -eq 0 ]; then
    log "ok: no LBU drift detected"
    EVENT_TYPE="backup_lbu_drift_clean"
    SEV="low"
else
    log "drift: $DRIFT_COUNT path(s) modified outside LBU include set"
    EVENT_TYPE="backup_lbu_drift_detected"
    SEV="medium"
fi

HEAD=$(head -n "$DRIFT_HEAD_LIMIT" "$DRIFT" 2>/dev/null || echo "")
JSON_PATHS="[]"
if [ -n "$HEAD" ]; then
    JSON_PATHS=$(printf '%s\n' "$HEAD" | awk '
        BEGIN { printf("[") }
        {
            # naive JSON-string escape: backslash, double-quote, newline
            line = $0
            gsub(/\\/, "\\\\", line)
            gsub(/"/, "\\\"", line)
            if (NR == 1) printf("\"%s\"", line)
            else        printf(",\"%s\"", line)
        }
        END { printf("]") }
    ')
fi

audit_failover_append "$FAILOVER_PATH" "$(printf '{"event_type":"%s","severity":"%s","timestamp":"%s","details":{"drift_count":%s,"head":%s,"head_limit":%s,"report":"%s","finding":"BACKUP-LOW-03"},"_failover_reason":"lbu_drift_check"}' \
    "$EVENT_TYPE" "$SEV" "$ISO" "$DRIFT_COUNT" "$JSON_PATHS" "$DRIFT_HEAD_LIMIT" "$REPORT")" || fail "warn: could not append event to $FAILOVER_PATH"

publish_status completed "$DRIFT_COUNT" 2>/dev/null || fail "warn: could not publish drift status"
log "drift check done: $EVENT_TYPE ($DRIFT_COUNT paths, report at $REPORT)"
exit 0
