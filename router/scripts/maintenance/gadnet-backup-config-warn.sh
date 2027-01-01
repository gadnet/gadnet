#!/bin/sh

set -u

TAG="gadnet-backup-config-warn"
FAILOVER_PATH="/var/lib/gadnet/audit-failover.jsonl"
AUDIT_FAILOVER_LIB="${AUDIT_FAILOVER_LIB:-/opt/gadnet/scripts/lib/audit-failover.sh}"
# shellcheck source=scripts/lib/audit-failover.sh
[ ! -r "$AUDIT_FAILOVER_LIB" ] || . "$AUDIT_FAILOVER_LIB"
ESCROW_FLAG="/var/lib/gadnet/escrow-completed"
STATUS_DIR="${BACKUP_WARN_STATUS_DIR:-/var/lib/gadnet-backup-warn}"
origin="scheduled"
case "$#:${1:-}" in
    0:) ;;
    1:--refresh-status) origin="manual" ;;
    *) exit 2 ;;
esac

log()  { logger -t "$TAG" -- "$1"; }
fail() { logger -t "$TAG" -p user.err -- "$1"; }

publish_status() (
    mkdir -m 0755 -- "$STATUS_DIR" 2>/dev/null || [ -d "$STATUS_DIR" ] || return 1
    [ ! -L "$STATUS_DIR" ] || return 1
    stamp=$(date +%s) || return 1
    temporary=$(mktemp "$STATUS_DIR/.status.XXXXXX") || return 1
    trap 'rm -f -- "$temporary"' EXIT
    status="status"
    [ "$origin" = scheduled ] || status="manual-status"
    printf '1 %s %s %s %s %s %s\n' "$stamp" "$origin" "$ssh_status" "$s3_status" "$escrow_status" "$audit_status" > "$temporary" &&
        chmod 0644 "$temporary" && mv -fT -- "$temporary" "$STATUS_DIR/$status"
)

resolve_destinations() (
    if [ -f /etc/gadnet/system.conf ]; then
        # shellcheck source=/dev/null
        . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" || exit 1
        load_system_conf_file /etc/gadnet/system.conf >/dev/null 2>&1 || exit 1
    fi
    ssh="unset"
    s3="unset"
    [ -z "${AUDIT_BACKUP_DESTINATION:-}" ] || ssh="set"
    [ -z "${AUDIT_BACKUP_S3_REMOTE:-}" ] || s3="set"
    printf '%s %s\n' "$ssh" "$s3"
)

emit_failover_event() {
    event_type="$1"
    severity="$2"
    finding="$3"
    iso=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    audit_failover_append "$FAILOVER_PATH" "$(printf '{"event_type":"%s","severity":"%s","timestamp":"%s","details":{"source":"cron-warn","finding":"%s"},"_failover_reason":"backup_config_warn"}' \
        "$event_type" "$severity" "$iso" "$finding")" || {
            fail "failed to write $event_type to $FAILOVER_PATH"
            return 1
        }
    log "emitted $event_type (severity=$severity, finding=$finding)"
    return 0
}

if ! destination_flags=$(resolve_destinations); then
    destination_flags="unknown unknown"
fi
case "$destination_flags" in
    'set set'|'set unset'|'unset set'|'unset unset') ;;
    *) destination_flags="unknown unknown" ;;
esac
ssh_status=${destination_flags% *}
s3_status=${destination_flags#* }
escrow_status="unconfirmed"
[ ! -f "$ESCROW_FLAG" ] || escrow_status="confirmed"
audit_status="skipped"
if [ "$origin" = scheduled ]; then
    audit_status="none"
    case "$destination_flags" in
        'unknown unknown')
            fail "backup configuration unavailable"
            ;;
        'unset unset')
            log "warn: neither an SSH nor an S3 backup destination is configured"
            audit_status="written"
            emit_failover_event "backup_offsite_not_configured" "medium" "BACKUP-LOW-01" ||
                audit_status="failed"
            ;;
        *)
            log "ok: offsite backup configured (tier2=$ssh_status, tier3=$s3_status)"
            ;;
    esac
    if [ "$escrow_status" = unconfirmed ]; then
        log "warn: recovery bundle storage has not been confirmed"
        [ "$audit_status" = failed ] || audit_status="written"
        emit_failover_event "backup_keys_not_escrowed" "high" "BACKUP-CRIT-02" ||
            audit_status="failed"
    else
        log "ok: recovery bundle storage confirmed"
    fi
fi

publish_status || { fail "could not publish backup warning status"; exit 1; }
