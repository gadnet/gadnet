#!/bin/bash
exec >>/var/log/gadnet/progress-gui.log 2>&1
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
state=/run/gadnet/progress-gui-console.json
echo $$ >/run/gadnet/progress-gui-session.pid
if /usr/bin/python3 "$SCRIPT_DIR/setup_console.py" save "/dev/tty${GADNET_CONFIG_VT}" "$state"; then
    /usr/bin/python3 "$SCRIPT_DIR/progress_gui.py" "$@"
    result=$?
else
    result=1
fi
if [ -r "$state" ]; then
    /usr/bin/python3 "$SCRIPT_DIR/setup_console.py" restore "/dev/tty${GADNET_CONFIG_VT}" "$state" \
        && rm -f "$state"
fi
chvt 1 || true
rm -f /run/gadnet/progress-gui-session.pid
echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] progress GUI result=$result"
exit 0
