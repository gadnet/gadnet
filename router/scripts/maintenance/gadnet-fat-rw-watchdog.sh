#!/bin/sh

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi
: "${GADNET_HOME:=/opt/gadnet}"
: "${FAT_RW_WATCHDOG_STATUS_DIR:=/run/gadnet-fat-watchdog}"

publish_watchdog_status() (
    directory="$FAT_RW_WATCHDOG_STATUS_DIR"
    mkdir -m 0755 -- "$directory" 2>/dev/null || [ -d "$directory" ] || return 1
    [ ! -L "$directory" ] || return 1
    timestamp=$(date +%s) || return 1
    case "$timestamp" in ''|*[!0-9]*) return 1 ;; esac
    temporary=$(mktemp "$directory/.status.XXXXXX") || return 1
    if ! printf '1 %s %s %s\n' "$timestamp" "$_FRW_WATCHDOG_OUTCOME" "$watchdog_degraded" > "$temporary" ||
        ! chmod 0644 "$temporary" || ! mv -fT -- "$temporary" "$directory/status"; then
        rm -f -- "$temporary"
        return 1
    fi
)

_FRW_WATCHDOG_OUTCOME=unavailable
watchdog_degraded=unknown
if [ -r "$GADNET_HOME/scripts/lib/fat-rw-window.sh" ]; then
    # shellcheck source=/dev/null
    . "$GADNET_HOME/scripts/lib/fat-rw-window.sh"
    fat_rw_force_ro_if_leaked
    watchdog_degraded=no

    if fat_rw_degraded 2>/dev/null; then
        watchdog_degraded=yes
        _wd_note="/run/gadnet/fat-rw-degraded-notified"
        _wd_now=$(cut -d' ' -f1 /proc/uptime 2>/dev/null | cut -d. -f1 || echo 0)
        _wd_last=$(cat "$_wd_note" 2>/dev/null || echo 0)
        case "$_wd_last" in ''|*[!0-9]*) _wd_last=0 ;; esac
        if [ "$((_wd_now - _wd_last))" -ge 1800 ]; then
            _wd_fc=$(cat "${GADNET_STATE_DIR:-/var/lib/gadnet}/fat-rw-failures" 2>/dev/null || echo '?')
            logger -t gadnet-fat-rw-watchdog -p daemon.err -- \
                "FAT boot media is NOT writable (lifetime rw failures=${_wd_fc}) — configuration changes will NOT persist across reboot; SD card is likely failing or write-protected. Replace the card." 2>/dev/null || true
            mkdir -p /run/gadnet 2>/dev/null || true
            echo "$_wd_now" > "$_wd_note" 2>/dev/null || true
        fi
    fi
fi
publish_watchdog_status 2>/dev/null || true
exit 0
