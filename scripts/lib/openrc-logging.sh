#!/bin/sh

log_info() {
    _tag="${RC_SVCNAME:-${0##*/}}"
    logger -t "$_tag" -p daemon.info -- "$*" 2>/dev/null || true
    einfo "$*"
}

log_warn() {
    _tag="${RC_SVCNAME:-${0##*/}}"
    logger -t "$_tag" -p daemon.warning -- "$*" 2>/dev/null || true
    ewarn "$*"
}

log_error() {
    _tag="${RC_SVCNAME:-${0##*/}}"
    logger -t "$_tag" -p daemon.err -- "$*" 2>/dev/null || true
    eerror "$*"
}

log_timing() {
    _phase="${1:-UNKNOWN}"
    shift 2>/dev/null || true
    _msg="$*"
    _tag="${RC_SVCNAME:-${0##*/}}"
    logger -t "$_tag" -p daemon.info -- "[TIMING][$_phase] $_msg" 2>/dev/null || true
    case "$_phase" in
        DEPEND)    einfo "[DEPEND] $_msg" ;;
        START_PRE) einfo "[CHECK] $_msg" ;;
        START)     einfo "[START] $_msg" ;;
        STOP)      einfo "[STOP] $_msg" ;;
        *)         einfo "[TIMING] $_msg" ;;
    esac
}
