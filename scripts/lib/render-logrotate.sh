#!/bin/sh

_rl_trusted() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    for _rl_p in "$1" "$(dirname "$1")"; do
        [ "$(stat -c %u "$_rl_p" 2>/dev/null)" = "${GADNET_LOGROTATE_OWNER_UID:-0}" ] || return 1
        [ -z "$(find "$_rl_p" -maxdepth 0 \( -perm -0002 -o -perm -0020 \) 2>/dev/null)" ] || return 1
    done
    return 0
}

render_logrotate() {
    _rl_tpl="${1:-${GADNET_HOME:-/opt/gadnet}/config/logrotate.d/gadnet}"
    _rl_dest="${2:-/etc/logrotate.d/gadnet}"
    [ -f "$_rl_tpl" ] || return 1
    if ! _rl_trusted "$_rl_tpl"; then
        echo "render_logrotate: refusing $_rl_tpl - not a root-owned, go-w regular file in a root-owned directory" >&2
        return 1
    fi
    command -v envsubst >/dev/null 2>&1 || return 1
    if { [ -z "${UNBOUND_LOG_MAX_MB:-}" ] || [ -z "${GADNET_LOG_DIR:-}" ]; } &&
        [ -r /etc/gadnet/system.conf ]; then
        # shellcheck source=/dev/null
        . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" 2>/dev/null &&
            load_system_conf_file /etc/gadnet/system.conf || true
    fi
    : "${UNBOUND_LOG_MAX_MB:=100}" "${UNBOUND_LOG_BACKUPS:=7}"
    : "${UNBOUND_RELOAD_LOG_MAX_MB:=5}" "${UNBOUND_RELOAD_LOG_BACKUPS:=3}"
    : "${AUDIT_FAILOVER_LOG_MAX_MB:=50}" "${AUDIT_FAILOVER_LOG_BACKUPS:=5}"
    : "${DNSMASQ_LOG_MAX_MB:=100}" "${DNSMASQ_LOG_BACKUPS:=7}"
    : "${SESSION_CHECKER_LOG_MAX_MB:=5}" "${SESSION_CHECKER_LOG_BACKUPS:=3}"
    : "${GADNET_LOG_DIR:=/var/log/gadnet}"
    case "$GADNET_LOG_DIR" in
        /*) ;;
        *) return 1 ;;
    esac
    case "$GADNET_LOG_DIR" in
        *[!A-Za-z0-9_./-]*) return 1 ;;
    esac
    export GADNET_LOG_DIR
    export UNBOUND_LOG_MAX_MB UNBOUND_LOG_BACKUPS UNBOUND_RELOAD_LOG_MAX_MB \
        UNBOUND_RELOAD_LOG_BACKUPS AUDIT_FAILOVER_LOG_MAX_MB AUDIT_FAILOVER_LOG_BACKUPS \
        DNSMASQ_LOG_MAX_MB DNSMASQ_LOG_BACKUPS SESSION_CHECKER_LOG_MAX_MB \
        SESSION_CHECKER_LOG_BACKUPS
    _rl_vars='${UNBOUND_LOG_MAX_MB}${UNBOUND_LOG_BACKUPS}${UNBOUND_RELOAD_LOG_MAX_MB}${UNBOUND_RELOAD_LOG_BACKUPS}${AUDIT_FAILOVER_LOG_MAX_MB}${AUDIT_FAILOVER_LOG_BACKUPS}${DNSMASQ_LOG_MAX_MB}${DNSMASQ_LOG_BACKUPS}${SESSION_CHECKER_LOG_MAX_MB}${SESSION_CHECKER_LOG_BACKUPS}${GADNET_LOG_DIR}'
    _rl_tmp="${_rl_dest}.tmp.$$"
    envsubst "$_rl_vars" < "$_rl_tpl" > "$_rl_tmp" 2>/dev/null || { rm -f "$_rl_tmp"; return 1; }
    if cmp -s "$_rl_tmp" "$_rl_dest" 2>/dev/null; then
        rm -f "$_rl_tmp"
        return 0
    fi
    chmod 0644 "$_rl_tmp" && mv -f "$_rl_tmp" "$_rl_dest"
}
