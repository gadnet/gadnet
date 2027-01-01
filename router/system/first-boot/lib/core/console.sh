#!/bin/bash

BOOT_DISPLAY_FIFO="/run/gadnet/boot-display.fifo"

_fifo_send() {
    local fifo="$BOOT_DISPLAY_FIFO"
    [ -p "$fifo" ] || return 0
    local msg="$1"
    if command -v setsid >/dev/null 2>&1; then
        setsid sh -c "echo \"\$1\" > \"\$2\" 2>/dev/null" gadnet-fifo-writer "$msg" "$fifo" >/dev/null 2>&1 &
        local bg_pid=$!
        setsid sh -c "sleep 0.5 && kill \"\$1\" 2>/dev/null" gadnet-fifo-timer "$bg_pid" >/dev/null 2>&1 &
        local timer_pid=$!
    else
        ( exec -a gadnet-fifo-writer sh -c "echo \"\$1\" > \"\$2\" 2>/dev/null" _ "$msg" "$fifo" ) &
        local bg_pid=$!
        ( exec -a gadnet-fifo-timer sh -c "sleep 0.5 && kill \"\$1\" 2>/dev/null" _ "$bg_pid" ) &
        local timer_pid=$!
    fi
    local write_rc=0
    wait "$bg_pid" 2>/dev/null || write_rc=$?
    kill "$timer_pid" 2>/dev/null || true
    wait "$timer_pid" 2>/dev/null || true
    return "$write_rc"
}

test_console_device() {
    local device="$1"
    if [ -w "$device" ]; then
        local _ts
        printf -v _ts '%(%Y-%m-%d %H:%M:%S %Z)T' -1
        printf "[%s] Testing console device: %s\n" "$_ts" "$device" > "$device" 2>/dev/null && return 0
    fi
    return 1
}

console_msg() {
    local msg="$*"

    [[ -z "${msg//[[:space:]]/}" ]] && return 0

    if [ "${FD9_SETUP_SUCCESS:-false}" = "true" ]; then
        { echo "$msg" >&9; } 2>/dev/null || true
    fi

    _fifo_send "MSG:${msg}" || true
}

init_console_device() {
    local stage_num="${1:-1}"

    if [[ "${TERM:-dumb}" == "dumb" ]] || [[ "${TERM:-}" == "vt100" ]] || [[ -z "${LANG:-}" ]]; then
        export CONSOLE_SEPARATOR="================================================================"
        export CONSOLE_ARROW=">"
        export CONSOLE_CHECK="[OK]"
    else
        export CONSOLE_SEPARATOR="════════════════════════════════════════════════════════════"
        export CONSOLE_ARROW="▶"
        export CONSOLE_CHECK="✓"
    fi

    FD9_SETUP_SUCCESS="false"
    if [ -f "/run/gadnet/boot-display.active" ]; then
        CONSOLE_DEVICE="/dev/null"
        exec 9>/dev/null
        FD9_SETUP_SUCCESS="true"
    else
        for device in /dev/console /dev/tty0 /dev/ttyS0 /dev/ttyAMA0 /dev/tty; do
            if test_console_device "$device"; then
                CONSOLE_DEVICE="$device"
                exec 9>"$device"
                FD9_SETUP_SUCCESS="true"
                break
            fi
        done
    fi

    if [ "$FD9_SETUP_SUCCESS" = "false" ]; then
        CONSOLE_DEVICE="stderr"
        exec 9>&2
        FD9_SETUP_SUCCESS="true"
    fi

    if [ "$FD9_SETUP_SUCCESS" = "false" ]; then
        CONSOLE_DEVICE="/dev/null"
        exec 9>/dev/null 2>/dev/null || exec 9>&- 2>/dev/null || true
        FD9_SETUP_SUCCESS="true"
    fi

    export CONSOLE_DEVICE FD9_SETUP_SUCCESS

    local banner_ts
    printf -v banner_ts '%(%Y-%m-%d %H:%M:%S %Z)T' -1
    console_msg "[$banner_ts] ${CONSOLE_SEPARATOR:0:38}"
    console_msg "[$banner_ts] GADNET First-Boot STAGE ${stage_num} Starting"
    console_msg "[$banner_ts] Console: $CONSOLE_DEVICE"
    console_msg "[$banner_ts] ${CONSOLE_SEPARATOR:0:38}"
}

report_progress() {
    local phase=$1
    local description="${2:-(no description)}"
    local status="${3:-in_progress}"
    local stage="${CURRENT_STAGE:-1}"

    CURRENT_PHASE=$phase
    local total=${TOTAL_PHASES:-0}
    local percentage=0
    [ "$total" -gt 0 ] && percentage=$((phase * 100 / total))

    export STAGE_LAST_PHASE="${phase}"
    export STAGE_PHASE_DESC="${description}"
    export STAGE_PHASE_STATUS="${status}"

    if command -v log >/dev/null 2>&1; then
        log "INFO" "[STAGE ${stage}] Phase ${phase}/${TOTAL_PHASES}: ${description} - ${status}"
    fi


    if [ "$status" = "in_progress" ] || [ "$status" = "starting" ]; then
        if [ ! -f "/run/gadnet/boot-display.active" ] \
           && [ ! -f "/run/gadnet/config-chooser.active" ]; then
            echo "[PHASE ${phase}/${TOTAL_PHASES}] ${description}" > /dev/kmsg 2>/dev/null || true
        fi
    fi

    if [ -n "${VAR_LIB_DIR:-}" ]; then
        local _ts
        printf -v _ts '%(%Y-%m-%d %H:%M:%S %Z)T' -1
        echo "{\"stage\":${stage},\"phase\":${phase},\"total\":${TOTAL_PHASES},\"percentage\":${percentage},\"description\":\"${description}\",\"status\":\"${status}\",\"timestamp\":\"${_ts}\"}" > "${VAR_LIB_DIR}/stage${stage}-progress.json"
    fi

    _fifo_send "PROGRESS:${stage}:${phase}:${TOTAL_PHASES}:${status}:${description}" || true
}

console_info() {
    local msg="$*"
    local timestamp
    printf -v timestamp '%(%Y-%m-%d %H:%M:%S %Z)T' -1

    [[ -z "${msg//[[:space:]]/}" ]] && return 0

    echo "[$timestamp] [INFO] $msg" >> "$CONSOLE_LOG" 2>/dev/null || true

    if [ "${FD9_SETUP_SUCCESS}" = "true" ]; then
        { echo "[$timestamp] [INFO] $msg" >&9; } 2>/dev/null || true
    fi

    _fifo_send "MSG:[$timestamp] [INFO] $msg" || true

    if command -v log >/dev/null 2>&1; then
        log "INFO" "$msg"
    fi
}

_monotonic_seconds() {
    local _up _rest
    if read -r _up _rest < /proc/uptime 2>/dev/null; then
        echo "${_up%%.*}"
    else
        date +%s
    fi
}

phase_complete() {
    local phase="$1"
    local description="${2:-Phase $phase}"
    local stage="${CURRENT_STAGE:-1}"
    local timestamp
    printf -v timestamp '%(%Y-%m-%d %H:%M:%S %Z)T' -1

    local duration=""
    local elapsed_in_phase=0
    local elapsed_since_stage_start=0
    local end_time end_mono
    end_time=$(date +%s)
    end_mono=$(_monotonic_seconds)
    if [ -n "${PHASE_START_MONO:-}" ]; then
        elapsed_in_phase=$((end_mono - PHASE_START_MONO))
        duration=" (${elapsed_in_phase}s)"
    fi
    if [ -n "${STAGE_START_MONO:-}" ]; then
        elapsed_since_stage_start=$((end_mono - STAGE_START_MONO))
    fi

    if [ -n "${PHASE_START_TIME:-}" ] && [ -n "${PHASE_START_MONO:-}" ]; then
        local wall_elapsed clock_skew
        wall_elapsed=$((end_time - PHASE_START_TIME))
        clock_skew=$((wall_elapsed - elapsed_in_phase))
        if [ "$clock_skew" -gt 5 ] || [ "$clock_skew" -lt -5 ]; then
            log "WARN" "CLOCK_STEP phase=${phase} stage=${stage} skew=${clock_skew}s wall_elapsed=${wall_elapsed}s monotonic_elapsed=${elapsed_in_phase}s"
            log "WARN" "  The wall clock moved during this phase (no RTC on RPi5; a time source became reachable)."
            log "WARN" "  Durations above are monotonic and correct; the timestamps on earlier log lines are not."
        fi
    fi
    export PHASE_END_TIME="$end_time"
    export PHASE_END_MONO="$end_mono"

    mkdir -p /run/gadnet 2>/dev/null || true
    touch "/run/gadnet/.stage${stage}-phase-${phase}.done" 2>/dev/null || true

    if command -v log >/dev/null 2>&1; then
        log "INFO" "PHASE_TIMING phase=${phase} stage=${stage} event=complete elapsed_in_phase=${elapsed_in_phase} elapsed_since_stage_start=${elapsed_since_stage_start} end_ts=${end_time}"
    fi

    echo "p${phase}=${elapsed_in_phase}s" >> "/run/gadnet/stage${stage}-phase-timings" 2>/dev/null || true

    console_info "${CONSOLE_CHECK:-✓} Phase ${phase}/${TOTAL_PHASES} COMPLETE: ${description}${duration}"

    report_progress "$phase" "$description" "completed"

    if command -v sync_logs_immediate >/dev/null 2>&1; then
        if [ -n "${BACKGROUND_SYNC_PID:-}" ] && kill -0 "$BACKGROUND_SYNC_PID" 2>/dev/null; then
            sync_logs_immediate "phase_${phase}_complete" "fast" || true
        else
            sync_logs_immediate "phase_${phase}_complete" "full" || true
        fi
    fi
}

phase_start() {
    local phase="$1"
    local description="${2:-Phase $phase}"
    local stage="${CURRENT_STAGE:-1}"
    local timestamp
    printf -v timestamp '%(%Y-%m-%d %H:%M:%S %Z)T' -1

    export PHASE_START_TIME=$(date +%s)
    export PHASE_START_MONO=$(_monotonic_seconds)
    if [ -n "${PHASE_END_TIME:-}" ] && [ -n "${PHASE_END_MONO:-}" ]; then
        local gap_wall gap_mono gap_skew
        gap_wall=$((PHASE_START_TIME - PHASE_END_TIME))
        gap_mono=$((PHASE_START_MONO - PHASE_END_MONO))
        gap_skew=$((gap_wall - gap_mono))
        if [ "$gap_skew" -gt 5 ] || [ "$gap_skew" -lt -5 ]; then
            log "WARN" "CLOCK_STEP before_phase=${phase} stage=${stage} skew=${gap_skew}s wall_gap=${gap_wall}s monotonic_gap=${gap_mono}s"
            log "WARN" "  The wall clock moved between the previous phase and this one (chronyd step); the gap in the timestamps is not a hang."
        fi
    fi
    : "${STAGE_START_EPOCH:=$PHASE_START_TIME}"
    : "${STAGE_START_MONO:=$PHASE_START_MONO}"
    export STAGE_START_EPOCH
    export STAGE_START_MONO

    local elapsed_since_stage_start=$((PHASE_START_MONO - STAGE_START_MONO))

    if command -v log >/dev/null 2>&1; then
        log "INFO" "PHASE_TIMING phase=${phase} stage=${stage} event=start start_ts=${PHASE_START_TIME} elapsed_since_stage_start=${elapsed_since_stage_start}"
    fi

    console_msg ""
    console_msg "${CONSOLE_SEPARATOR:-════════════════════════════════════════════════════════════}"
    console_info "${CONSOLE_ARROW:-▶} PHASE ${phase}/${TOTAL_PHASES} STARTING: ${description}"
    console_msg "${CONSOLE_SEPARATOR:-════════════════════════════════════════════════════════════}"

    report_progress "$phase" "$description" "starting"
}
