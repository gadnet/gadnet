#!/bin/bash
set -u
stage="${1:-}"
log_file="${2:-}"
case "$stage" in 1 | 2) ;; *) exit 0 ;; esac
[ -n "$log_file" ] || exit 0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PRIMARY="${GADNET_HOME:-/opt/gadnet}/config/system.conf"
FALLBACK="/etc/gadnet/system.conf"
mkdir -p /run/gadnet /var/log/gadnet 2>/dev/null || exit 0
offset="$(stat -c %s "$log_file" 2>/dev/null || echo 0)"
exec 8>/run/gadnet/progress-gui.lock
flock -n 8 || exit 0
exec >>/var/log/gadnet/progress-gui.log 2>&1
echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] progress-gui-start stage=$stage offset=$offset"
[ -e /run/gadnet/config-gui.active ] && { echo "configuration GUI active"; exit 0; }

options="$(/usr/bin/python3 - "$SCRIPT_DIR" "$PRIMARY" "$FALLBACK" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from setup_config import ConfigStore
primary, fallback = map(Path, sys.argv[2:])
values = ConfigStore(primary, fallback, Path(str(primary) + '.factory'), read_only=True).saved
mode = values.get('FIRST_BOOT_CONFIG_UI', 'gui')
vt = values.get('FIRST_BOOT_CONFIG_VT', '8')
lang = values.get('UI_LANGUAGE', 'en')
if mode not in ('gui', 'console') or not vt.isdecimal() or not 2 <= int(vt) <= 12:
    mode, vt = 'console', '8'
kms_wait = values.get('FIRST_BOOT_KMS_WAIT_SEC', '15')
if not kms_wait.isdecimal() or not 1 <= int(kms_wait) <= 120:
    kms_wait = '15'
print(mode, vt, lang if lang in ('en', 'pl') else 'en', kms_wait)
PY
)" || { echo "configuration unreadable"; exit 0; }
read -r mode vt lang GUI_KMS_WAIT_SEC <<< "$options"
[ "$mode" = gui ] || { echo "console mode"; exit 0; }
for command in openvt chvt fuser; do
    command -v "$command" >/dev/null || { echo "missing $command"; exit 0; }
done

# shellcheck source=gui-display.sh
. "$SCRIPT_DIR/gui-display.sh"
gui_wait_for_kms
case "$gui_kms_state" in timeout | skipped) echo "no KMS ($gui_kms_state)"; exit 0 ;; esac
[ -c /dev/fb0 ] || { echo "no framebuffer"; exit 0; }
[ -c "/dev/tty$vt" ] || { echo "no /dev/tty$vt"; exit 0; }
gui_detect_devices || { echo "device detection failed"; exit 0; }
[ "$display_kms" = 1 ] && [ "$display_connected" = 1 ] || { echo "no connected display"; exit 0; }
fuser "/dev/tty$vt" >/dev/null 2>&1 && { echo "/dev/tty$vt in use"; exit 0; }

for fd_path in "/proc/$$/fd"/*; do
    fd="${fd_path##*/}"
    case "$fd" in 0 | 1 | 2 | 8) ;; *) eval "exec ${fd}>&-" 2>/dev/null ;; esac
done
openvt -c "$vt" -s -- /usr/bin/env \
    QT_QPA_PLATFORM="linuxfb:fb=/dev/fb0:tty=/dev/tty$vt" \
    QT_QPA_ENABLE_TERMINAL_KEYBOARD=0 \
    QT_QPA_FB_NO_LIBINPUT=1 \
    QT_QPA_EVDEV_KEYBOARD_PARAMETERS="$keyboards" \
    QT_QPA_EVDEV_MOUSE_PARAMETERS="$mice" \
    QT_QPA_EVDEV_TOUCHSCREEN_PARAMETERS="$touch" \
    GADNET_CONFIG_VT="$vt" \
    /bin/bash "$SCRIPT_DIR/progress-gui-session.sh" \
    --stage "$stage" --log "$log_file" --offset "$offset" --lang "$lang" \
    || echo "openvt failed"
exit 0
