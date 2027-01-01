#!/bin/sh

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"
PYTHON="${GADNET_HOME}/venv/bin/python3"
[ -x "$PYTHON" ] || PYTHON="/usr/bin/python3"
# shellcheck source=../lib/python-env.sh
[ -r "${GADNET_HOME}/scripts/lib/python-env.sh" ] && . "${GADNET_HOME}/scripts/lib/python-env.sh"
SCRIPT="${GADNET_HOME}/router/scripts/maintenance/runtime/check_active_sessions.py"
[ -f "$SCRIPT" ] || SCRIPT="${GADNET_HOME}/scripts/maintenance/check_active_sessions.py"
LOG_FILE="${SESSION_CHECKER_LOG_FILE:-/var/log/gadnet/session-checker.log}"
RUN_DIR="${GADNET_RUN_DIR:-/var/run/gadnet}"
LOCK_DIR="$RUN_DIR"
[ -d "$LOCK_DIR" ] && [ -w "$LOCK_DIR" ] || LOCK_DIR="/tmp"
LOCK_FILE="${LOCK_DIR}/session-checker.lock"

publish_session_check() (
    [ "$LOCK_DIR" = "$RUN_DIR" ] || return 0
    status_file="$RUN_DIR/session-checker.status"
    finished=$(date +%s) || return 1
    case "$finished" in ''|*[!0-9]*) return 1 ;; esac
    last_success=0
    if [ "$1" = completed ]; then
        last_success="$finished"
    elif [ -f "$status_file" ] && [ ! -L "$status_file" ] &&
        read -r version _ _ _ previous < "$status_file" &&
        [ "$version" = "1" ]; then
        case "$previous" in
            ''|*[!0-9]*) ;;
            *) [ "$previous" -le "$finished" ] 2>/dev/null && last_success="$previous" ;;
        esac
    fi
    temporary=$(mktemp "$RUN_DIR/.session-checker-status.XXXXXX") || return 1
    if ! printf '1 %s %s %s %s\n' "$finished" "$1" "$2" "$last_success" > "$temporary" ||
        ! mv -fT -- "$temporary" "$status_file"; then
        rm -f -- "$temporary"
        return 1
    fi
)

export HOME="${HOME:-/var/lib/gadnet}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-/var/lib/gadnet/.cache}"
mkdir -p "$XDG_CACHE_HOME" 2>/dev/null || true

mkdir -p "$(dirname "$LOG_FILE")"

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Session checker already running" >> "$LOG_FILE"
    exit 0
fi

cd "$GADNET_HOME" || exit 1

SESSION_SOCKET="$LOCK_DIR/session-checker.sock"
SESSION_RPC_TIMEOUT="${SESSION_CHECKER_RPC_TIMEOUT_SECONDS:-10}"
case "$SESSION_RPC_TIMEOUT" in ''|*[!0-9]*) SESSION_RPC_TIMEOUT=10 ;; esac
[ "$SESSION_RPC_TIMEOUT" -ge 1 ] && [ "$SESSION_RPC_TIMEOUT" -le 60 ] || SESSION_RPC_TIMEOUT=10
if [ -S "$SESSION_SOCKET" ] && command -v curl >/dev/null 2>&1; then
    if session_reply=$(curl -fsS --noproxy '*' --unix-socket "$SESSION_SOCKET" \
        --connect-timeout 1 --max-time "$SESSION_RPC_TIMEOUT" -X POST http://localhost/check 2>/dev/null) \
        && [ "$session_reply" = checked ]; then
        publish_session_check completed broker || true
        exit 0
    fi
fi
exec 8>"$LOCK_DIR/session-checker-execution.lock"
if ! flock 8; then
    publish_session_check failed cli || true
    exit 1
fi

EXIT_CODE=1
{
    if [ -f "$SCRIPT" ]; then
        "$PYTHON" "$SCRIPT" 2>&1
        EXIT_CODE=$?

        if [ $EXIT_CODE -ne 0 ]; then
            echo "=== [$(date '+%Y-%m-%d %H:%M:%S %Z')] ERROR: Session check failed with exit code $EXIT_CODE ==="
        fi
    else
        echo "=== [$(date '+%Y-%m-%d %H:%M:%S %Z')] ERROR: Session checker script not found at $SCRIPT ==="
        EXIT_CODE=1
    fi
} >> "$LOG_FILE" 2>&1

if [ "$EXIT_CODE" -eq 0 ]; then
    publish_session_check completed cli || true
else
    publish_session_check failed cli || true
fi

if [ -f "$LOG_FILE" ]; then
    LOG_SIZE=$(stat -c %s "$LOG_FILE" 2>/dev/null || echo 0)
    if [ "$LOG_SIZE" -gt 10485760 ]; then
        mv "$LOG_FILE" "${LOG_FILE}.old"
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Log rotated" > "$LOG_FILE"
    fi
fi

exit $EXIT_CODE
