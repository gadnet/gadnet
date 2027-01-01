#!/bin/bash
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PRIMARY="${GADNET_HOME:-/opt/gadnet}/config/system.conf"
FALLBACK="/etc/gadnet/system.conf"
FACTORY="${PRIMARY}.factory"
mkdir -p /run/gadnet /var/log/gadnet || exit 3
exec 9>/run/gadnet/config-gui.lock
flock -n 9 || exit 3
exec >>/var/log/gadnet/config-gui.log 2>&1
echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] config-gui-start"

breadcrumb() {
    local helper="${GADNET_HOME:-/opt/gadnet}/scripts/lib/boot-breadcrumb.sh"
    [ -x "$helper" ] && "$helper" "config-gui-$1" >/dev/null 2>&1 9>&- || true
}
breadcrumb start

options="$(/usr/bin/python3 - "$SCRIPT_DIR" "$PRIMARY" "$FALLBACK" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from setup_config import ConfigStore
primary, fallback = map(Path, sys.argv[2:])
# Recover an interrupted save before selecting the interface or VT.
store = ConfigStore(primary, fallback, Path(str(primary) + '.factory'))
values = store.saved
mode = values.get('FIRST_BOOT_CONFIG_UI', 'gui')
vt = values.get('FIRST_BOOT_CONFIG_VT', '8')
if mode not in ('gui', 'console') or not vt.isdecimal() or not 2 <= int(vt) <= 12:
    mode, vt = 'console', '8'
kms_wait = values.get('FIRST_BOOT_KMS_WAIT_SEC', '15')
if not kms_wait.isdecimal() or not 1 <= int(kms_wait) <= 120:
    kms_wait = '15'
print(mode, vt, kms_wait)
PY
)" || { echo "configuration store unreadable or transaction unrecoverable"; breadcrumb result-4; exit 4; }
read -r mode vt GUI_KMS_WAIT_SEC <<< "$options"
[ "$mode" = console ] && exit 3

console_fallback() {
    echo "GUI not started: $*; falling back to the console chooser"
    breadcrumb result-3
    exit 3
}
# shellcheck source=gui-display.sh
. "$SCRIPT_DIR/gui-display.sh"
gui_wait_for_kms
breadcrumb "kms-$gui_kms_state"
case "$gui_kms_state" in
    timeout) console_fallback "vc4 load did not finish in ${GUI_KMS_WAIT_SEC}s" ;;
    skipped) console_fallback "a previous vc4 load hung or brought up no display" ;;
esac
[ -c /dev/fb0 ] || console_fallback "no framebuffer"
[ -c "/dev/tty$vt" ] || console_fallback "no /dev/tty$vt"
for command in openvt chvt fgconsole fuser; do
    command -v "$command" >/dev/null || console_fallback "missing $command"
done

gui_detect_devices || console_fallback "device detection failed"
[ "$display_kms" = 1 ] || console_fallback "no KMS display driver (vc4 not loaded)"
[ "$display_connected" = 1 ] || console_fallback "no connected display"
[ -n "$keyboards" ] || console_fallback "no keyboard"

fuser "/dev/tty$vt" >/dev/null 2>&1 && console_fallback "/dev/tty$vt in use"
original_vt="$(fgconsole)" || console_fallback "fgconsole failed"
original_printk="$(cat /proc/sys/kernel/printk)" || console_fallback "printk unreadable"
state="/run/gadnet/config-gui-console.json"
rm -f "$state"
cleanup() {
    if [ -r /run/gadnet/config-gui-session.pid ]; then
        session_pid="$(cat /run/gadnet/config-gui-session.pid)"
        if [[ "$session_pid" =~ ^[0-9]+$ ]]; then
            kill -TERM -- "-$session_pid" 2>/dev/null || true
        fi
    fi
    if [ -r "$state" ]; then
        /usr/bin/python3 "$SCRIPT_DIR/setup_console.py" restore "/dev/tty$vt" "$state" || true
    fi
    chvt "$original_vt" || true
    printf '%s\n' "$original_printk" >/proc/sys/kernel/printk || true
    rm -f /run/gadnet/config-gui.active /run/gadnet/config-chooser.active "$state" /run/gadnet/config-gui-session.pid
}
trap cleanup EXIT
trap 'exit 3' TERM INT HUP
touch /run/gadnet/config-gui.active /run/gadnet/config-chooser.active
rm -f /run/gadnet/config-gui-result
printf '1\n' >/proc/sys/kernel/printk
openvt -c "$vt" -s -w -- /usr/bin/env \
    QT_QPA_PLATFORM="linuxfb:fb=/dev/fb0:tty=/dev/tty$vt" \
    QT_QPA_ENABLE_TERMINAL_KEYBOARD=0 \
    QT_QPA_FB_NO_LIBINPUT=1 \
    QT_QPA_EVDEV_KEYBOARD_PARAMETERS="$keyboards" \
    QT_QPA_EVDEV_MOUSE_PARAMETERS="$mice" \
    QT_QPA_EVDEV_TOUCHSCREEN_PARAMETERS="$touch" \
    GADNET_CONFIG_VT="$vt" \
    /bin/bash "$SCRIPT_DIR/config-gui-session.sh" \
    --conf "$PRIMARY" --fallback-conf "$FALLBACK" --factory-conf "$FACTORY"
result="$(cat /run/gadnet/config-gui-result 2>/dev/null || echo 1)"
rm -f /run/gadnet/config-gui-result
cleanup
trap - EXIT TERM INT HUP
echo "GUI result=$result"
breadcrumb "result-$result"
case "$result" in
    0) exit 0 ;;
    10) /sbin/reboot; exit 5 ;;
    11) /sbin/poweroff; exit 5 ;;
    *) exit 3 ;;
esac
