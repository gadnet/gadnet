#!/bin/bash

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

fix_system_time() {
    log "INFO" "⏰ Fixing system time before HTTPS operations..."
    local time_fix_failed=0
    if ! fix_time_from_build_timestamp; then
        time_fix_failed=1
        warn "Could not set time from build timestamp"
        warn "If you see SSL certificate errors, the system time is likely incorrect"
    else
        mkdir -p /var/lib/misc 2>/dev/null || true
        touch /var/lib/misc/openrc-shutdowntime 2>/dev/null || true
    fi

    if [ "${FIRSTBOOT_APK_UPGRADE:-false}" != "true" ] && [ "${FIRSTBOOT_HTTPS_PROBE:-false}" != "true" ]; then
        log "INFO" "[SKIP] HTTPS connectivity probe - nothing at first boot needs it (FIRSTBOOT_APK_UPGRADE=false)"
        return 0
    fi

    if : >&9 2>/dev/null; then
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Testing HTTPS connectivity..."
    fi
    emergency_log "INFO" "fix_system_time: testing HTTPS connectivity (timeout 15s)..."
    if timeout 15 wget -q -O /dev/null --timeout=5 https://dl-cdn.alpinelinux.org/alpine/ 2>&1; then
        log "INFO" "[OK] HTTPS connectivity test successful - time is correct for SSL/TLS"
        if : >&9 2>/dev/null; then
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] HTTPS working - time is correct"
        fi
    else
        error "HTTPS connectivity test failed"
        error "Current time: $(date)"
        if : >&9 2>/dev/null; then
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] HTTPS failed - check WAN/time"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Current time: $(date)"
        fi

        warn "HTTPS test failed - retrying once in 5 seconds..."
        sleep 5
        emergency_log "INFO" "fix_system_time: HTTPS retry (timeout 20s)..."
        if timeout 20 wget -q -O /dev/null --timeout=10 https://dl-cdn.alpinelinux.org/alpine/ 2>&1; then
            log "INFO" "[OK] HTTPS retry successful - network issue resolved"
        else
            mkdir -p /run/gadnet 2>/dev/null || true
            touch /run/gadnet/.https-probe-failed 2>/dev/null || true
            if [ "$time_fix_failed" -eq 1 ]; then
                warn "HTTPS failing AND build-timestamp fix failed - clock may be wrong; continuing offline"
            else
                warn "HTTPS connectivity persistently failing - skipping online package upgrade, continuing offline"
            fi
        fi
    fi
    return 0
}

chrony_time_sources() {
    local server
    local -a servers
    if [ -n "${NTP_NTS_SERVERS:-}" ]; then
        if ! chronyd -v 2>/dev/null | grep -qw -- '+NTS'; then
            warn "NTP_NTS_SERVERS requires a Chrony build with NTS"
            return 1
        fi
        read -r -a servers <<< "$NTP_NTS_SERVERS"
        [ "${#servers[@]}" -gt 0 ] || return 1
        for server in "${servers[@]}"; do
            if [[ ! "$server" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]]; then
                warn "NTP_NTS_SERVERS must contain space-separated DNS names"
                return 1
            fi
            printf 'server %s iburst nts\n' "$server"
        done
        return 0
    fi

    printf 'pool %s iburst maxsources 4\n' "${NTP_POOL_PRIMARY:-pl.pool.ntp.org}"
    printf 'pool %s iburst maxsources 2\n' "${NTP_POOL_SECONDARY:-europe.pool.ntp.org}"
    read -r -a servers <<< "${NTP_SERVERS_FALLBACK:-time.cloudflare.com time1.google.com time2.google.com}"
    for server in "${servers[@]}"; do
        printf 'server %s iburst\n' "$server"
    done
}

configure_chrony() {
    log "🔍 Verifying Chrony installation..."
    if ! apk info -e chrony >/dev/null 2>&1; then
        warn "Chrony not found - installing now (should have been pre-installed)"
        command -v ensure_apk_index >/dev/null 2>&1 && ensure_apk_index || true
        apk add --no-cache chrony
    else
        info "[OK] Chrony already installed"
    fi

    local time_sources
    time_sources="$(chrony_time_sources)" || return 1
    cat > /etc/chrony/chrony.conf << EOF
# Time sources from system.conf
$time_sources

# CRITICAL for Raspberry Pi without RTC:
# Allow system clock to be stepped if offset is large (up to 3 times at startup)
# makestep <threshold> <limit>: step if offset > threshold seconds
makestep 1.0 3

# NOTE: rtcsync removed - Raspberry Pi 5 has NO hardware RTC
# swclock service handles software time persistence instead

# Drift file to remember clock rate across reboots
driftfile /var/lib/chrony/drift

# NOTE: initstepslew removed (boot-perf 2026-07-03): it blocks chronyd start
# for up to its whole timeout when WAN is down, while makestep 1.0 3 + iburst
# already step the clock within seconds once servers become reachable.

# Log directory
logdir /var/log/chrony
log measurements statistics tracking
EOF

    mkdir -p /var/log/chrony
    chown chrony:chrony /var/log/chrony 2>/dev/null || chown root:root /var/log/chrony
    chmod 755 /var/log/chrony
    info "Chrony log directory created: /var/log/chrony"

    local tz="${TIMEZONE:-UTC}"
    if [ -f "/usr/share/zoneinfo/${tz}" ]; then
        ln -sf "/usr/share/zoneinfo/${tz}" /etc/localtime
        echo "${tz}" > /etc/timezone
        info "Timezone set to ${tz}"
    else
        warn "Invalid timezone '${tz}', falling back to UTC"
        ln -sf /usr/share/zoneinfo/UTC /etc/localtime
        echo "UTC" > /etc/timezone
        info "Timezone set to UTC (fallback)"
    fi

    rc-update add chronyd default >/dev/null 2>&1
    info "Chronyd enabled in 'default' runlevel"

    log "INFO" "[OK] Chronyd will start automatically after system reboot"
    info "Time synchronization will be available after reboot (current time set from build timestamp)"

    info "Software clock (swclock) already enabled in boot runlevel"
    info "Time persistence configured for Raspberry Pi 5 (no hardware RTC)"
}

