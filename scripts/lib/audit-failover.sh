#!/bin/sh

audit_failover_append() {
    if [ "$(id -u)" = 0 ] && id -u gadnet >/dev/null 2>&1; then
        printf '%s\n' "$2" |
            AUDIT_FAILOVER_TARGET="$1" su -s /bin/sh gadnet -c \
                'umask 007; cat >> "$AUDIT_FAILOVER_TARGET"' 2>/dev/null
    else
        ( umask 007; printf '%s\n' "$2" >> "$1" ) 2>/dev/null
    fi
}
