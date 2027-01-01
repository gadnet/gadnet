#!/bin/sh

probe_redis() {
    _to="${1:-2}"
    _pw="${2:-}"
    _host="${REDIS_HOST:-127.0.0.1}"
    _port="${REDIS_PORT:-6379}"
    if [ -n "$_pw" ]; then
        REDISCLI_AUTH="$_pw" timeout "$_to" redis-cli -h "$_host" -p "$_port" ping 2>/dev/null \
            | grep -q "PONG"
    else
        timeout "$_to" redis-cli -h "$_host" -p "$_port" ping 2>/dev/null \
            | grep -q "PONG"
    fi
}

load_redis_password_from_config() {
    if [ -r /etc/gadnet/config.env ]; then
        _v=$(grep -E '^(ZT_DB_REDIS_PASSWORD|REDIS_PASSWORD)=' /etc/gadnet/config.env 2>/dev/null \
            | head -n1 | cut -d= -f2-)
        if [ -n "$_v" ]; then
            printf '%s' "$_v"
            return 0
        fi
    fi
    if [ -r /etc/gadnet/.redis_password_temp ]; then
        tr -d '\r\n' < /etc/gadnet/.redis_password_temp
        return 0
    fi
    printf ''
}

probe_iface_up() {
    _iface="$1"
    [ -n "$_iface" ] || return 2
    ip link show "$_iface" >/dev/null 2>&1 || return 1
    ip link show "$_iface" 2>/dev/null | grep -q -E 'state (UP|UNKNOWN)'
}

probe_iface_exists() {
    _iface="$1"
    [ -n "$_iface" ] || return 2
    ip link show "$_iface" >/dev/null 2>&1
}

probe_service_running() {
    _svc="$1"
    [ -n "$_svc" ] || return 2
    if command -v rc-service >/dev/null 2>&1; then
        rc-service "$_svc" status >/dev/null 2>&1
        return $?
    fi
    pgrep -x "$_svc" >/dev/null 2>&1
}

probe_gadnet_api() (
    _to="${1:-5}"
    _port="${2:-${GADNET_PORT:-8443}}"
    case "$_to" in ''|*[!0-9]*) return 2 ;; esac
    [ "$_to" -gt 0 ] 2>/dev/null || return 2
    case "$_port" in ''|*[!0-9]*) return 2 ;; esac
    { [ "$_port" -ge 1 ] && [ "$_port" -le 65535 ]; } 2>/dev/null || return 2
    command -v curl >/dev/null 2>&1 || return 1
    for _scheme in https http; do
        _code=$(curl --noproxy '*' --connect-timeout "$_to" --max-time "$_to" \
            -k -s -f -o /dev/null -w '%{http_code}' \
            "$_scheme://localhost:$_port/livez" 2>/dev/null) || continue
        [ "$_code" = 200 ] && return 0
    done
    return 1
)
