#!/bin/sh

[ -n "${IPTABLES_COMMON_LOADED:-}" ] && return 0
IPTABLES_COMMON_LOADED=1

is_setup_complete() {
    [ -f "${SETUP_COMPLETE_MARKER:-/etc/gadnet/.setup-complete}" ] && return 0
    command -v redis-cli >/dev/null 2>&1 || return 1

    local password="${REDISCLI_AUTH:-}" reply
    if [ -z "$password" ] && [ -f /etc/gadnet/config.env ]; then
        password=$(grep -m1 '^ZT_DB_REDIS_PASSWORD=' /etc/gadnet/config.env 2>/dev/null | cut -d= -f2-)
    fi
    reply=$(REDISCLI_AUTH="$password" timeout 1 redis-cli -e --raw \
        -h "${REDIS_HOST:-127.0.0.1}" -p "${REDIS_PORT:-6379}" \
        GET system:admin_configured 2>/dev/null) || return 1
    case "$reply" in
        ""|"(nil)"|false|0|null|'"false"'|'"0"') return 1 ;;
        *) return 0 ;;
    esac
}

FW_BACKUP_DIR="${FW_BACKUP_DIR:-/run/gadnet}"

get_uptime_seconds() {
    local _up _rest
    read -r _up _rest < /proc/uptime 2>/dev/null || { echo 0; return; }
    echo "${_up%%.*}"
}

log_timing() {
    local phase="$1"
    local message="$2"

    logger -t "${RC_SVCNAME:-iptables-common}" -p daemon.info "[TIMING][$phase] $message"

    case "$phase" in
        DEPEND) einfo "[DEPEND] $message" ;;
        START)  einfo "[START] $message" ;;
        STOP)   einfo "[STOP] $message" ;;
        *)      einfo "[TIMING] $message" ;;
    esac
}

_fw_snapshot() {
    FW_CURRENT_BACKUP_V4=""
    FW_CURRENT_BACKUP_V6=""
    return 0
}

_fw_rollback() {
    return 0
}

IPTABLES_BASE_STATE_FILE="${IPTABLES_BASE_STATE_FILE:-/run/gadnet/iptables-base.applied}"
IPTABLES_BASE_FINGERPRINT_INPUTS="${IPTABLES_BASE_FINGERPRINT_INPUTS:-/etc/init.d/iptables-base /opt/gadnet/scripts/lib/iptables-common.sh /etc/gadnet/system.conf /etc/gadnet/network-interfaces.conf /etc/conf.d/iptables-base /opt/gadnet/scripts/lib/nft-common.sh /opt/gadnet/scripts/deployment/nftables/gadnet.nft}"

iptables_base_fingerprint() {
    for _ibf_f in $IPTABLES_BASE_FINGERPRINT_INPUTS; do
        printf '%s\n' "$_ibf_f"
        [ -r "$_ibf_f" ] && cat "$_ibf_f" 2>/dev/null
    done | sha256sum 2>/dev/null | cut -d' ' -f1
    unset _ibf_f
}

iptables_base_forget_applied() {
    rm -f "$IPTABLES_BASE_STATE_FILE" 2>/dev/null || :
}

iptables_base_record_applied() {
    _ibr_dir=$(dirname "$IPTABLES_BASE_STATE_FILE")
    mkdir -p "$_ibr_dir" 2>/dev/null || { unset _ibr_dir; return 0; }
    _ibr_fp=$(iptables_base_fingerprint)
    if [ -n "$_ibr_fp" ] && {
        printf 'mode=%s\n' "$1"
        printf 'fingerprint=%s\n' "$_ibr_fp"
    } > "${IPTABLES_BASE_STATE_FILE}.tmp" 2>/dev/null; then
        mv -f "${IPTABLES_BASE_STATE_FILE}.tmp" "$IPTABLES_BASE_STATE_FILE" 2>/dev/null || :
    fi
    rm -f "${IPTABLES_BASE_STATE_FILE}.tmp" 2>/dev/null || :
    unset _ibr_dir _ibr_fp
    return 0
}

iptables_base_restart_needed() {
    if [ ! -r "$IPTABLES_BASE_STATE_FILE" ]; then
        echo "no applied-state record (first restart since boot, or the running iptables-base predates the record)"
        return 0
    fi
    _ibn_mode=$(sed -n 's/^mode=//p' "$IPTABLES_BASE_STATE_FILE" 2>/dev/null | head -n 1)
    _ibn_fp=$(sed -n 's/^fingerprint=//p' "$IPTABLES_BASE_STATE_FILE" 2>/dev/null | head -n 1)
    if [ "$_ibn_mode" != "post_admin" ]; then
        echo "running ruleset was built pre-admin (mode=${_ibn_mode:-unknown})"
        unset _ibn_mode _ibn_fp
        return 0
    fi
    if [ -z "$_ibn_fp" ] || [ "$_ibn_fp" != "$(iptables_base_fingerprint)" ]; then
        echo "iptables-base inputs changed since the running ruleset was built"
        unset _ibn_mode _ibn_fp
        return 0
    fi
    unset _ibn_mode _ibn_fp
    return 1
}
