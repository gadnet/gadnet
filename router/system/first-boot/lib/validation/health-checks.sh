#!/bin/bash

setup_health_check() {
    info "[CHECK] Setting up post-reboot health check..."

    local health_check_src="/opt/gadnet/scripts/deployment/validation/post-reboot-health-check.sh"
    local health_check_dst="/usr/local/bin/gadnet-health-check"

    if [ ! -f "$health_check_src" ]; then
        local alt_src="/media/*/scripts/deployment/validation/post-reboot-health-check.sh"
        for script in $alt_src; do
            if [ -f "$script" ]; then
                health_check_src="$script"
                break
            fi
        done
    fi

    if [ -f "$health_check_src" ]; then
        log "INFO" "Installing health check script..."
        cp "$health_check_src" "$health_check_dst"
        chmod +x "$health_check_dst"
        info "[OK] Health check script installed to $health_check_dst"

        if lbu include "$health_check_dst" 2>/dev/null; then
            info "[OK] Added gadnet-health-check to LBU overlay"
        fi
    else
        warn "Health check script not found at $health_check_src"
        warn "Post-reboot health check will not be available"
        return 0
    fi

    if [ ! -d /etc/local.d ]; then
        mkdir -p /etc/local.d
        info "Created /etc/local.d directory"
    fi

    cat > /etc/local.d/gadnet-health-check.start << 'EOF'
#!/bin/sh
# GADNET Post-Boot Health Check
# Runs after all services have started
#
# CRITICAL: Runs in BACKGROUND to NOT BLOCK boot process
# Terminal/SSH access must be available immediately, even if services aren't ready

# Ensure log directory exists
mkdir -p /var/log/gadnet 2>/dev/null

# Log file for background health check
LOG_FILE="/var/log/gadnet/health-check.log"

# ==================================================================
# RUN HEALTH CHECK IN BACKGROUND - DO NOT BLOCK BOOT!
# ==================================================================
# This entire section runs asynchronously in a background subprocess
# The main script exits immediately, allowing OpenRC to continue boot
# and start Getty/terminal access
# ==================================================================

(
    # Log start time
    echo "========================================" >> "$LOG_FILE"
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Health check started (background)" >> "$LOG_FILE"
    echo "========================================" >> "$LOG_FILE"

    # Never judge a half-built system. On a first boot `local` can start while
    # first-boot-stage2 is still running (2026-09-30: health check at Phase 11,
    # 8 errors, UNHEALTHY). Counted in sleep iterations, not wall-clock: NTP
    # steps the clock by minutes during this window on a Pi without a set RTC.
    stage2_waited=0
    while [ -f /etc/gadnet/.stage2-in-progress ] || [ -f /var/lib/gadnet/.stage2-in-progress ]; do
        if [ "$stage2_waited" -eq 0 ]; then
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Deferred until first-boot Stage 2 completes..." >> "$LOG_FILE"
        fi
        if [ "$stage2_waited" -ge 900 ]; then
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Stage 2 still in progress after 900s - checking anyway" >> "$LOG_FILE"
            break
        fi
        sleep 5
        stage2_waited=$((stage2_waited + 5))
    done
    if [ "$stage2_waited" -gt 0 ]; then
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Stage 2 wait over after ~${stage2_waited}s" >> "$LOG_FILE"
    fi

    # Wait for all services to fully initialize
    # Intelligent polling - wait up to 60s for critical services to be ready
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Waiting for GADNET services to initialize..." >> "$LOG_FILE"

    for i in $(seq 1 60); do
        # Check if gadnet service is running AND bridges have IPs
        if /sbin/rc-service gadnet status >/dev/null 2>&1 && \
           ip addr show br-lan 2>/dev/null | grep -q "inet "; then
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Services ready after ${i} seconds" >> "$LOG_FILE"
            break
        fi

        # Log progress every 10 seconds
        if [ $((i % 10)) -eq 0 ]; then
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')]   Still waiting... (${i}/60s)" >> "$LOG_FILE"
        fi

        # Timeout warning
        if [ $i -eq 60 ]; then
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Timeout waiting for services (60s)" >> "$LOG_FILE"
            gadnet_status=$(rc-service gadnet status 2>&1)
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')]   gadnet status: ${gadnet_status:-<no output>}" >> "$LOG_FILE"
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')]   br-lan IP: $(ip addr show br-lan 2>/dev/null | grep 'inet ')" >> "$LOG_FILE"
        fi

        sleep 1
    done

    # Run the health check
    # Note: Script output is captured to $LOG_FILE (health-check.log)
    if [ -x /usr/local/bin/gadnet-health-check ]; then
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Running GADNET post-boot health check..." >> "$LOG_FILE"

        # Run health check and capture exit code
        /usr/local/bin/gadnet-health-check >> "$LOG_FILE" 2>&1
        health_check_exit=$?

        # Check exit code
        if [ $health_check_exit -eq 0 ]; then
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] System health check PASSED" >> "$LOG_FILE"
            # Optional: Send success notification (e.g., via webhook or email)
        else
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN]  System health check FAILED (exit code: $health_check_exit)" >> "$LOG_FILE"
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')]     Check /var/log/gadnet/health-check.log for details" >> "$LOG_FILE"
            # Optional: Send alert notification
        fi
    else
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Health check script not found at /usr/local/bin/gadnet-health-check" >> "$LOG_FILE"
    fi

    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Health check completed" >> "$LOG_FILE"
    echo "========================================" >> "$LOG_FILE"

) &  # ← CRITICAL: Run entire block in background!

# Store background process PID for potential monitoring
echo $! > /var/run/gadnet-health-check.pid 2>/dev/null

# ==================================================================
# EXIT IMMEDIATELY - DO NOT WAIT FOR BACKGROUND PROCESS
# ==================================================================
# This allows OpenRC to continue boot sequence immediately
# Terminal/SSH access will be available right away
# Health check runs asynchronously in the background

exit 0  # Always exit success immediately - boot is not blocked!
EOF

    chmod +x /etc/local.d/gadnet-health-check.start
    info "[OK] Health check configured to run after boot via local.d"

    if ! rc-update show default 2>/dev/null | grep -q "local"; then
        log "INFO" "Enabling local service in default runlevel..."
        if rc-update add local default; then
            info "[OK] Local service enabled - will run health check after boot"
        else
            warn "Failed to enable local service - health check may not run automatically"
        fi
    else
        info "Local service already enabled"
    fi

    cat > /etc/local.d/first-boot-completed.start << 'EOF'
#!/bin/sh
# One-time notification that first-boot completed successfully

if [ -f /etc/gadnet/.first-boot-completed ]; then
    echo "=========================================="
    echo "GADNET Zero Trust Network Router"
    echo "First boot completed successfully!"
    echo "=========================================="

    # Remove this one-time script
    rm -f /etc/local.d/first-boot-completed.start
fi

exit 0
EOF

    chmod +x /etc/local.d/first-boot-completed.start
    info "[OK] First-boot completion notification configured"

    log "INFO" "[OK] Post-reboot health check setup completed"
    return 0
}

