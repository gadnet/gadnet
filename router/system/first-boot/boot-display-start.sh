#!/bin/sh

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"
VENV_PYTHON="${GADNET_HOME}/venv/bin/python3"
[ -x "$VENV_PYTHON" ] || VENV_PYTHON="python3"

RUN_DIR="/run/gadnet"
PID_FILE="${RUN_DIR}/boot-display.pid"

# shellcheck source=../../lib/python-env.sh
[ -r "${GADNET_HOME}/scripts/lib/python-env.sh" ] && . "${GADNET_HOME}/scripts/lib/python-env.sh"
LOG_DIR="/var/log/gadnet"
DAEMON_LOG="${LOG_DIR}/boot-display.log"

if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE" 2>/dev/null)" 2>/dev/null; then
    exit 0
fi

$VENV_PYTHON -c "import rich" 2>/dev/null || exit 0

mkdir -p "$RUN_DIR"

mkdir -p "$LOG_DIR" 2>/dev/null || true
if ! : >> "$DAEMON_LOG" 2>/dev/null; then
    DAEMON_LOG=/dev/null
fi
TERM=linux $VENV_PYTHON "${SCRIPT_DIR}/boot-display.py" >> "$DAEMON_LOG" 2>&1 &
DAEMON_PID=$!

FIFO_PATH="/run/gadnet/boot-display.fifo"
FIFO_WAIT=0
while [ ! -p "$FIFO_PATH" ] && [ "$FIFO_WAIT" -lt 20 ]; do
    sleep 0.1
    FIFO_WAIT=$((FIFO_WAIT + 1))
done

if [ ! -f "$PID_FILE" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
    echo "$DAEMON_PID" > "$PID_FILE"
fi

if [ -p "$FIFO_PATH" ]; then
    touch "${RUN_DIR}/boot-display.active"

    echo 1 > /proc/sys/kernel/printk 2>/dev/null || true

    printf '\033[?25l' > /dev/tty0 2>/dev/null || true
fi

exit 0
