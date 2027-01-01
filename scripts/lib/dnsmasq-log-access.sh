#!/bin/sh

_grant_log_group() {
    local log="$1" group="$2" owner="$3"
    local svc_user="${4:-${GADNET_USER:-gadnet}}"

    if ! getent group "${group}" >/dev/null 2>&1; then
        einfo "  ${group} group missing — creating system group"
        addgroup -S "${group}" 2>/dev/null || ewarn "  [FAIL] Could not create ${group} group"
    fi

    if getent group "${group}" >/dev/null 2>&1; then
        if ! id -nG "${svc_user}" 2>/dev/null | tr ' ' '\n' | grep -qx "${group}"; then
            einfo "  Fixing: Adding ${svc_user} user to ${group} group..."
            if addgroup "${svc_user}" "${group}" 2>/dev/null; then
                einfo "  [OK] Added ${svc_user} to ${group} group"
            else
                ewarn "  [FAIL] Failed to add ${svc_user} to ${group} group"
            fi
        fi
    else
        ewarn "  ${group} group not found — ${log} stays unreadable"
        return 1
    fi

    if [ ! -e "${log}" ]; then
        touch "${log}" 2>/dev/null || true
        if getent passwd "${owner}" >/dev/null 2>&1; then
            chown "${owner}:${group}" "${log}" 2>/dev/null || true
        fi
    fi
    chgrp "${group}" "${log}" 2>/dev/null || true
    chmod 0640 "${log}" 2>/dev/null || true
    return 0
}

fix_dnsmasq_log_access() {
    local target_user="${1:-${GADNET_USER:-gadnet}}"
    local dhcp_log="${DHCP_LOG_PATH:-/var/log/dnsmasq.log}"
    local query_log="${DNS_QUERY_LOG_PATH:-/var/log/unbound/unbound.log}"
    local rc=0

    _grant_log_group "${dhcp_log}" dnsmasq dnsmasq "${target_user}" || rc=1
    case "${query_log}" in
        /var/log/unbound/*) _grant_log_group "${query_log}" unbound unbound "${target_user}" || rc=1 ;;
        *) _grant_log_group "${query_log}" dnsmasq dnsmasq "${target_user}" || rc=1 ;;
    esac
    return "${rc}"
}
