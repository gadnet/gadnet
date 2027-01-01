#!/bin/sh

set -eu

if [ ! -f /etc/lbu/lbu.conf ]; then
    logger -t gadnet-lbu-commit "skip: /etc/lbu/lbu.conf absent (sys-mode install)"
    exit 0
fi

if ! command -v lbu >/dev/null 2>&1; then
    logger -t gadnet-lbu-commit "error: lbu binary not found in PATH"
    exit 1
fi

WRAPPER="/usr/local/sbin/lbu-commit-wrapper.sh"
if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi
_commit_timeout="${LBU_COMMIT_TIMEOUT:-300}"
rc=0
if [ -x "$WRAPPER" ]; then
    logger -t gadnet-lbu-commit "starting daily commit via $WRAPPER (timeout ${_commit_timeout}s)"
    lbu_out=$(timeout --kill-after=15 "$_commit_timeout" "$WRAPPER" commit -d 2>&1) || rc=$?
else
    logger -t gadnet-lbu-commit \
        "WARN: $WRAPPER missing - committing without backup rotation, SLH-DSA sidecar or overlay.md5 refresh"
    logger -t gadnet-lbu-commit "starting daily lbu commit -d (degraded)"
    lbu_out=$(timeout --kill-after=15 "$_commit_timeout" lbu commit -d 2>&1) || rc=$?
fi
printf '%s\n' "$lbu_out" | logger -t gadnet-lbu-commit
if [ "$rc" -eq 0 ]; then
    logger -t gadnet-lbu-commit "daily commit completed successfully"
    exit 0
elif [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    logger -t gadnet-lbu-commit "daily commit TIMED OUT after ${_commit_timeout}s - overlay may be partially written"
    exit "$rc"
else
    logger -t gadnet-lbu-commit "daily commit failed (exit $rc)"
    exit "$rc"
fi
