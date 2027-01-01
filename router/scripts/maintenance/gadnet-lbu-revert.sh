#!/bin/sh

set -eu

PROG="gadnet-lbu-revert"

_die() {
    echo "[$PROG] ERROR: $*" >&2
    logger -t "$PROG" "ERROR: $*" 2>/dev/null || true
    exit 1
}

usage() {
    cat <<EOF
GADNET LBU revert helper — recover from a bad overlay commit.

Usage:
  $PROG list             List available apkovl backups (newest first).
  $PROG revert <file>    Select <file> as the overlay for the NEXT boot.
                         Reboot afterwards for it to take effect.
  $PROG --help           Show this help.

Notes:
  - 'revert' changes only which apkovl loads next boot; the running system
    is untouched until you reboot.
  - The number of generations kept is LBU_BACKUP_LIMIT (config/system.conf).
  - For an automatic rollback after repeated failed boots, see
    init.d/overlay-check (no operator action needed).
EOF
}

[ -f /etc/lbu/lbu.conf ] || _die "/etc/lbu/lbu.conf absent — not a diskless/LBU install; nothing to revert"
command -v lbu >/dev/null 2>&1 || _die "lbu binary not found in PATH"

case "${1:-}" in
    list)
        lbu list-backup
        ;;
    revert)
        [ "$#" -eq 2 ] || _die "revert: usage: $PROG revert <backup-file>  (see '$PROG list')"
        _file="$2"
        logger -t "$PROG" "operator reverting next-boot overlay to: $_file" 2>/dev/null || true
        if lbu revert "$_file"; then
            echo "[$PROG] Next boot will use: $_file"
            echo "[$PROG] Reboot now to apply (the running system is unchanged)."
            logger -t "$PROG" "revert selected $_file for next boot" 2>/dev/null || true
        else
            _die "lbu revert '$_file' failed — run '$PROG list' to see valid names"
        fi
        ;;
    -h|--help|help|"")
        usage
        ;;
    *)
        _die "unknown subcommand: '${1:-}' (try '$PROG --help')"
        ;;
esac

exit 0
