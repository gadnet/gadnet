#!/bin/bash
exec >>/var/log/gadnet/config-gui.log 2>&1
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo $$ >/run/gadnet/config-gui-session.pid
if /usr/bin/python3 "$SCRIPT_DIR/setup_console.py" save "/dev/tty${GADNET_CONFIG_VT}" /run/gadnet/config-gui-console.json; then
    /usr/bin/python3 "$SCRIPT_DIR/config_gui.py" "$@"
else
    /bin/false
fi
result=$?
if [ -r /run/gadnet/config-gui-console.json ]; then
    if /usr/bin/python3 "$SCRIPT_DIR/setup_console.py" restore "/dev/tty${GADNET_CONFIG_VT}" /run/gadnet/config-gui-console.json; then
        rm -f /run/gadnet/config-gui-console.json
    else
        result=1
    fi
fi
printf '%s\n' "$result" >/run/gadnet/config-gui-result.tmp
mv /run/gadnet/config-gui-result.tmp /run/gadnet/config-gui-result
rm -f /run/gadnet/config-gui-session.pid
exit "$result"
