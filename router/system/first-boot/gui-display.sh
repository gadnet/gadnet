# shellcheck shell=bash
: "${GUI_KMS_WAIT_SEC:=15}"
: "${GUI_CONNECTOR_SETTLE_SEC:=5}"
: "${GUI_VC4_PENDING:=/var/lib/gadnet/vc4-load-pending}"
: "${GUI_SYS_ROOT:=/sys}"
: "${GUI_DEV_ROOT:=/dev}"
: "${GUI_VC4_SUPPLIERS:=i2c_brcmstb snd_soc_hdmi_codec}"

_gui_kms_present() {
    ls "$GUI_SYS_ROOT"/class/drm/card*-*/status >/dev/null 2>&1
}

_gui_any_connected() {
    local status
    for status in "$GUI_SYS_ROOT"/class/drm/card*-*/status; do
        [ "$(cat "$status" 2>/dev/null)" = connected ] && return 0
    done
    return 1
}

_gui_settle_connectors() {
    local waited=0
    while [ "$waited" -lt "$GUI_CONNECTOR_SETTLE_SEC" ]; do
        _gui_any_connected && [ -c "$GUI_DEV_ROOT/fb0" ] && return 0
        sleep 1
        waited=$((waited + 1))
    done
    return 0
}

_gui_sync_marker() {
    if command -v timeout >/dev/null 2>&1; then
        timeout --kill-after=5 10 sync 2>/dev/null || true
    else
        sync 2>/dev/null || true
    fi
}

_gui_dump_stuck_modprobe() {
    local pid="$1"
    echo "--- modprobe vc4 pid $pid"
    sed -n 's/^State:/state:/p' "/proc/$pid/status" 2>/dev/null
    printf 'wchan: %s\n' "$(cat "/proc/$pid/wchan" 2>/dev/null)"
    echo "stack:"
    cat "/proc/$pid/stack" 2>/dev/null
    _gui_dump_display_state
}

_gui_dump_display_state() {
    local deferred="$GUI_SYS_ROOT/kernel/debug/devices_deferred"
    [ -e "$deferred" ] || mount -t debugfs debugfs "$GUI_SYS_ROOT/kernel/debug" 2>/dev/null
    echo "--- devices_deferred"
    cat "$deferred" 2>/dev/null || echo "(unreadable)"
    echo "--- vc4 components"
    dmesg 2>/dev/null | grep -E 'vc4-drm .*: bound|vc4_hdmi|vc4-hdmi-|deferred probe pending|\[drm\] Initialized vc4' | tail -n 30
    printf 'fb0: %s\n' "$([ -c "$GUI_DEV_ROOT/fb0" ] && echo present || echo absent)"
    echo "--- dmesg (tail)"
    dmesg 2>/dev/null | tail -n 60
    echo "---"
}

gui_wait_for_kms() {
    gui_kms_state=absent
    if _gui_kms_present; then
        gui_kms_state=present
        _gui_settle_connectors
        return 0
    fi
    if [ -e "$GUI_VC4_PENDING" ]; then
        gui_kms_state=skipped
        echo "kms_skipped: a previous vc4 load hung or brought up no display ($GUI_VC4_PENDING); console mode"
        return 0
    fi
    mkdir -p "$(dirname "$GUI_VC4_PENDING")" 2>/dev/null
    date '+%Y-%m-%d %H:%M:%S %Z' >"$GUI_VC4_PENDING" 2>/dev/null
    _gui_sync_marker
    (
        for supplier in $GUI_VC4_SUPPLIERS; do
            modprobe "$supplier" </dev/null >/dev/null 2>&1 ||
                echo "kms_supplier_missing: modprobe $supplier failed"
        done
        exec modprobe vc4 </dev/null >/dev/null 2>&1
    ) 8>&- 9>&- &
    local pid=$! waited=0 limit="$GUI_KMS_WAIT_SEC" rc
    while [ "$waited" -lt "$limit" ]; do
        if _gui_kms_present; then
            rm -f "$GUI_VC4_PENDING"
            gui_kms_state=ready
            echo "kms_ready after ${waited}s"
            _gui_settle_connectors
            return 0
        fi
        if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid"
            rc=$?
            pid=""
            rm -f "$GUI_VC4_PENDING"
            if [ "$rc" -ne 0 ]; then
                echo "kms_absent: modprobe vc4 exited $rc"
                return 0
            fi
            [ $((waited + GUI_CONNECTOR_SETTLE_SEC)) -lt "$limit" ] &&
                limit=$((waited + GUI_CONNECTOR_SETTLE_SEC))
        fi
        sleep 1
        waited=$((waited + 1))
    done
    if [ -n "$pid" ]; then
        gui_kms_state=timeout
        echo "kms_timeout: no KMS connector after ${limit}s, modprobe vc4 still running"
        _gui_dump_stuck_modprobe "$pid"
    else
        echo "kms_absent: vc4 loaded but exposes no connector"
        _gui_dump_display_state
    fi
    return 0
}

gui_detect_devices() {
    keyboards="" mice="" touch="" display_connected=0 display_kms=0
    local devices key value
    devices="$(/usr/bin/python3 "$SCRIPT_DIR/setup_devices.py" env)" || return 1
    while IFS='=' read -r key value; do
        case "$key" in
            KEYBOARDS) keyboards="$value" ;;
            MICE) mice="$value" ;;
            TOUCH) touch="$value" ;;
            DISPLAY_CONNECTED) display_connected="$value" ;;
            DISPLAY_KMS) display_kms="$value" ;;
        esac
    done <<< "$devices"
    echo "display_connected=$display_connected display_kms=$display_kms keyboards=$keyboards mice=$mice touch=$touch"
}
