#!/bin/sh

FORCE=0
for arg in "$@"; do
    case "$arg" in
        --force|-f)
            FORCE=1
            ;;
        --help|-h)
            cat <<'EOF'
Usage: boot-display-stop.sh [--force]

Stops the GADNET framebuffer boot display on /dev/tty1.

By default, refuses to stop before admin registration (to protect the first-boot
setup flow). Pass --force to override — this aborts the on-screen setup view
and is intended only for CLI recovery when the user is stuck.
EOF
            exit 0
            ;;
    esac
done

ADMIN_SENTINEL="/run/gadnet/admin-registered"
if [ ! -f "$ADMIN_SENTINEL" ] && [ "$FORCE" -ne 1 ]; then
    echo "WARNING: Cannot stop boot display - admin not yet configured" >&2
    echo "         If you are stuck and need CLI access, re-run with:" >&2
    echo "             $0 --force" >&2
    exit 1
fi

FIFO_PATH="/run/gadnet/boot-display.fifo"
PID_FILE="/run/gadnet/boot-display.pid"

if [ ! -f "$ADMIN_SENTINEL" ] && [ "$FORCE" -eq 1 ]; then
    forced_pid=""
    [ -f "$PID_FILE" ] && forced_pid=$(cat "$PID_FILE" 2>/dev/null)
    logger -t boot-display \
        "stopped with --force before admin registration (pid=${forced_pid:-unknown})" \
        2>/dev/null || true
fi

if [ -p "$FIFO_PATH" ]; then
    echo "SHUTDOWN" > "$FIFO_PATH" 2>/dev/null || true
    sleep 1
fi

if [ -f "$PID_FILE" ]; then
    pid=$(cat "$PID_FILE" 2>/dev/null)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"
fi

rm -f "$FIFO_PATH"

rm -f /run/gadnet/boot-display.active

echo 3 > /proc/sys/kernel/printk 2>/dev/null || true

printf '\033[?25h\033[2J\033[H' > /dev/tty1 2>/dev/null || true
