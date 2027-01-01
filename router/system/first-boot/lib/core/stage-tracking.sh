#!/bin/bash

get_current_stage() {
    if [ -f "${STAGE1_IN_PROGRESS_FLAG:-/run/gadnet/.stage1-in-progress}" ]; then
        echo "1"
    elif [ -f "${STAGE2_IN_PROGRESS_FLAG:-/etc/gadnet/.stage2-in-progress}" ]; then
        echo "2"
    elif [ -f "${STAGE1_COMPLETED_FLAG:-/etc/gadnet/.stage1-completed}" ] && [ ! -f "/etc/gadnet/.first-boot-completed" ]; then
        echo "1.5"
    else
        echo "0"
    fi
}

mark_stage_completed() {
    local stage="$1"

    case "$stage" in
        1)
            touch "/var/lib/gadnet/.stage1-completed"
            rm -f "${STAGE1_IN_PROGRESS_FLAG:-/run/gadnet/.stage1-in-progress}"
            log "INFO" "Stage 1 marked as completed"
            ;;
        2)
            touch "/etc/gadnet/.first-boot-completed"
            rm -f "${STAGE2_IN_PROGRESS_FLAG:-/etc/gadnet/.stage2-in-progress}"
            rm -f "/var/lib/gadnet/.stage1-completed"
            log "INFO" "Stage 2 marked as completed (first-boot complete)"
            ;;
        *)
            log "ERROR" "Unknown stage: $stage"
            return 1
            ;;
    esac
}

create_flag_once() {
    local flag_path="$1"
    local description="${2:-Flag}"

    if [ -f "$flag_path" ]; then
        info "Flag already exists, not overwriting: $flag_path"
        return 0
    fi

    touch "$flag_path"
    chmod 600 "$flag_path"

    if id -u gadnet >/dev/null 2>&1; then
        chown gadnet:gadnet "$flag_path"
    else
        chown root:root "$flag_path"
    fi

    info "✅ Created flag: $description ($flag_path)"
    return 0
}

backup_file() {
    local file="$1"
    local backup_suffix="${2:-.bak}"

    if [ -f "$file" ]; then
        local backup_file="${file}${backup_suffix}"
        cp -p "$file" "$backup_file"
        log "INFO" "Backed up $file to $backup_file"
    fi
}

handle_error() {
    local error_msg="$1"
    local exit_code="${2:-1}"

    log "ERROR" "$error_msg"

    local stage=$(get_current_stage)
    if [ "$stage" = "1" ]; then
        rm -f "${STAGE1_IN_PROGRESS_FLAG:-/run/gadnet/.stage1-in-progress}"
    elif [ "$stage" = "2" ]; then
        rm -f "${STAGE2_IN_PROGRESS_FLAG:-/etc/gadnet/.stage2-in-progress}"
    fi

    exit "$exit_code"
}

perform_stage1_restart_with_fallbacks() {
    local restart_log="/var/log/gadnet/restart-tracking.log"
    mkdir -p "$(dirname "$restart_log")" 2>/dev/null || true

    echo "========================================" >> "$restart_log"
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] RESTART ATTEMPT STARTED" >> "$restart_log"
    echo "Stage 1 initiating system restart for Stage 2" >> "$restart_log"
    echo "========================================" >> "$restart_log"

    log "INFO" "Executing system restart..."
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] 🔄 Restarting system..."
    log "INFO" "Initiating system restart for Stage 2..."

    if pgrep -f "first-boot-stage2" > /dev/null 2>&1; then
        log "INFO" "Stage 2 processes detected - stopping before restart..."
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Stopping Stage 2 processes before restart" >> "$restart_log"
        pkill -f "first-boot-stage2" 2>/dev/null || true
        sleep 2

        if pgrep -f "first-boot-stage2" > /dev/null 2>&1; then
            log "WARN" "Stage 2 processes still running - forcing kill"
            pkill -9 -f "first-boot-stage2" 2>/dev/null || true
            sleep 1
        fi

        if ! pgrep -f "first-boot-stage2" > /dev/null 2>&1; then
            log "INFO" "Stage 2 processes stopped successfully"
        else
            log "WARN" "Stage 2 processes may still be running (proceeding anyway)"
        fi
    fi

    if [ -x /sbin/reboot ]; then
        log "INFO" "Attempting standard OpenRC reboot: /sbin/reboot (timeout: 60s)"
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] METHOD 1: Attempting /sbin/reboot with 60s timeout" >> "$restart_log"
        sync

        timeout 60 /sbin/reboot 2>/dev/null
        local reboot_exit=$?

        if [ $reboot_exit -eq 124 ]; then
            log "WARN" "OpenRC reboot timed out after 60s - forcing immediate reboot"
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] METHOD 1 TIMEOUT: OpenRC stuck, forcing reboot -f" >> "$restart_log"
            sync
            exec reboot -f
        fi

        exit 0
    fi

    if command -v reboot >/dev/null 2>&1; then
        log "WARN" "Standard reboot failed, attempting busybox reboot"
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] METHOD 2: Attempting busybox reboot (fallback)" >> "$restart_log"
        sync
        exec reboot
        log "WARN" "exec reboot returned - trying emergency method..."
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] METHOD 2 FAILED: exec reboot returned" >> "$restart_log"
    fi

    if command -v reboot >/dev/null 2>&1; then
        log "ERROR" "Standard methods failed - forcing immediate reboot"
        log "WARN" "Emergency reboot bypasses OpenRC (config already saved)"
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] METHOD 3: EMERGENCY - Attempting reboot -f (bypasses OpenRC)" >> "$restart_log"
        sync
        exec reboot -f
        log "ERROR" "Even forced reboot failed - this is highly unusual"
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] METHOD 3 FAILED: exec reboot -f returned" >> "$restart_log"
    fi

    echo "========================================" >> "$restart_log"
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] ALL RESTART METHODS FAILED" >> "$restart_log"
    echo "Manual restart required" >> "$restart_log"
    echo "========================================" >> "$restart_log"

    log "ERROR" "==============================================="
    log "ERROR" "ALL RESTART METHODS FAILED!"
    log "ERROR" "==============================================="
    log "ERROR" "Configuration has been saved to overlay."
    log "ERROR" "Please restart the system manually."
    log "ERROR" "Manual restart options:"
    log "ERROR" "  1. Press Ctrl+Alt+Del"
    log "ERROR" "  2. Power cycle the device"
    log "ERROR" "  3. Use hardware reset button"
    log "ERROR" "==============================================="
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Automatic restart failed!"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Please restart manually!"

    return 1
}
