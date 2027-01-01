#!/bin/bash

set -euo pipefail

check_wireless_interface() {
    if ls /sys/class/net/wl* >/dev/null 2>&1; then
        local wifi_iface=""
        local _i
        for _i in /sys/class/net/wl*; do
            [ -e "$_i" ] && wifi_iface=${_i##*/} && break
        done
        log "INFO" "  Wireless interface detected: $wifi_iface"
        return 0
    fi

    if command -v iw >/dev/null 2>&1; then
        if iw dev 2>/dev/null | grep -q "Interface"; then
            log "INFO" "  Wireless interface detected via iw"
            return 0
        fi
    fi

    log "INFO" "  No wireless interface detected (this is normal for non-WiFi systems)"
    return 1
}

start_unbound_service() {
    log_separator
    log "INFO" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "INFO" "Starting unbound (CRITICAL SERVICE - DNS resolver)"
    log "INFO" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "INFO" "  Unbound provides: DNSSEC validation, DNS-over-TLS, caching"

    if command -v setup_dns_cookies >/dev/null 2>&1; then
        setup_dns_cookies || log "WARN" "  DNS Cookies fallback provisioning failed (non-fatal)"
    elif [ ! -s /etc/unbound/cookie-secret.d/cookie-secret ]; then
        log "WARN" "  setup_dns_cookies not loaded — Unbound will start without RFC 7873 cookies"
    fi

    local unbound_started=false
    local ub_port="${UNBOUND_PORT:-5353}"

    log "INFO" "  dnsmasq forwards queries to Unbound on port ${ub_port}"

    if ss -tuln 2>/dev/null | grep -qE ":${ub_port}[^0-9]"; then
        local blocking_pid=$(ss -tulnp 2>/dev/null | grep ":${ub_port} " | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
        if [ -n "$blocking_pid" ]; then
            local blocking_name=$(ps -p "$blocking_pid" -o comm= 2>/dev/null || echo "unknown")
            if [ "$blocking_name" != "unbound" ]; then
                log "WARN" "  Port ${ub_port} occupied by ${blocking_name} (pid=${blocking_pid}) - stopping it"
                kill "$blocking_pid" 2>/dev/null || true
                sleep 1
            fi
        fi
    fi

    if ! timeout 5 rc-service bridge-interfaces status >/dev/null 2>&1; then
        if ip link show br-lan 2>/dev/null | grep -qE "<[^>]*UP[^>]*>" && \
           ip addr show br-lan 2>/dev/null | grep -q "inet "; then
            log "INFO" "  bridge-interfaces not in 'started' state - repairing for unbound dependency..."
            rc-service bridge-interfaces zap 2>/dev/null || true
            if ! timeout 30 rc-service bridge-interfaces start 2>/dev/null; then
                log "WARN" "  bridge-interfaces restart failed - will try unbound with --nodeps"
            fi
        fi
    fi

    if ! start_and_verify_service "unbound-resolver" "critical" "yes"; then
        log "WARN" "  unbound-resolver did not start cleanly - retrying with --nodeps"
        rc-service unbound-resolver zap 2>/dev/null || true
        timeout 30 rc-service --nodeps unbound-resolver start 2>/dev/null || \
            log "ERROR" "  unbound-resolver failed - clients get no answers except local names"
    fi

    if start_and_verify_service "unbound" "critical" "yes"; then
        unbound_started=true
    else
        log "WARN" "  rc-service status failed, checking if unbound is actually running..."

        local max_wait=10
        local waited=0
        log "INFO" "  Waiting for unbound to bind to port ${ub_port} (max ${max_wait}s)..."
        while [ $waited -lt $max_wait ]; do
            if ss -tuln 2>/dev/null | grep -qE ":${ub_port}[^0-9]"; then
                log "INFO" "  [OK] unbound is listening on port ${ub_port} after ${waited}s"
                break
            fi
            sleep 1
            waited=$((waited + 1))
        done

        local pidfile="/run/unbound/unbound.pid"
        if [ -f "$pidfile" ]; then
            local pid=$(cat "$pidfile" 2>/dev/null)
            if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                log "INFO" "  [OK] unbound process verified via PID file (pid=$pid)"
            fi
        fi

        if pgrep -x unbound >/dev/null 2>&1; then
            log "INFO" "  [OK] unbound process is running (pgrep check)"

            if command -v ss >/dev/null 2>&1; then
                if ss -tuln 2>/dev/null | grep -qE ":${ub_port}[^0-9]"; then
                    log "INFO" "  [OK] unbound is listening on port ${ub_port} (ss check)"
                    unbound_started=true
                fi
            elif command -v netstat >/dev/null 2>&1; then
                if netstat -tuln 2>/dev/null | grep -qE ":${ub_port}[^0-9]"; then
                    log "INFO" "  [OK] unbound is listening on port ${ub_port} (netstat check)"
                    unbound_started=true
                fi
            fi

            if [ "$unbound_started" = "false" ]; then
                if command -v dig >/dev/null 2>&1; then
                    if timeout 5 dig @127.0.0.1 -p ${ub_port} +short localhost >/dev/null 2>&1; then
                        log "INFO" "  [OK] unbound responds to DNS queries (dig check)"
                        unbound_started=true
                    fi
                fi
            fi
        fi

        if [ "$unbound_started" = "false" ]; then
            log "WARN" "  Standard start failed - attempting rc-service --nodeps unbound start..."
            rc-service unbound zap 2>/dev/null || true
            if timeout 30 rc-service --nodeps unbound start 2>/dev/null; then
                local ndwait=0
                while [ $ndwait -lt 10 ]; do
                    if ss -tuln 2>/dev/null | grep -qE ":${ub_port}[^0-9]"; then
                        log "INFO" "  [OK] unbound started with --nodeps, listening on port ${ub_port}"
                        unbound_started=true
                        break
                    fi
                    sleep 1
                    ndwait=$((ndwait + 1))
                done
            fi
        fi

        if [ "$unbound_started" = "false" ]; then
            log "ERROR" "Failed to start unbound - DNS resolution may fail"
            log "ERROR" "dnsmasq forwards to unbound, so this affects all DNS"
            return 1
        else
            log "INFO" "  [OK] unbound is running (verified via fallback checks)"
        fi
    fi

    log "INFO" "  Verifying unbound-control connectivity..."
    if timeout 5 unbound-control status >/dev/null 2>&1; then
        log "INFO" "  [OK] unbound-control responds correctly"
    else
        log "WARN" "  [WARN] unbound-control not responding (remote-control may need setup)"
        log "INFO" "  DNS resolution may still work, but health checks will show degraded"
    fi

    if rc-update add unbound default 2>&1 | grep -qiE "added|already in runlevel|exists"; then
        log "INFO" "  [OK] Unbound runlevel symlink present in default"
    else
        if [ -L /etc/runlevels/default/unbound ]; then
            log "INFO" "  [OK] Unbound runlevel symlink present in default (verified by symlink)"
        else
            log "WARN" "  [WARN] rc-update add unbound default did not produce /etc/runlevels/default/unbound"
            log "WARN" "  Image-build install_initd_service should already have placed this symlink — investigate."
        fi
    fi

    log "INFO" "  Unbound DNS resolver started successfully"
    return 0
}

_start_dnsmasq_gadnet_setup() {
    local tmpl="/opt/gadnet/scripts/deployment/first-boot/config/dnsmasq-gadnet-setup.conf.template"
    local rendered="/etc/dnsmasq-gadnet-setup.conf"
    local pidfile="/run/dnsmasq-gadnet-setup.pid"

    if [ ! -f "$tmpl" ]; then
        log "ERROR" "  Unified pre-admin dnsmasq template missing: $tmpl"
        return 1
    fi

    : "${ROUTER_IP:?ROUTER_IP not set}"
    : "${UNBOUND_HOST:?UNBOUND_HOST not set}"
    : "${UNBOUND_PORT:?UNBOUND_PORT not set}"
    local unbound_resolver_port="${UNBOUND_RESOLVER_PORT:-5354}"
    : "${GADNET_HOSTNAME:?GADNET_HOSTNAME not set}"
    : "${SETUP_LAN_DHCP_START:?SETUP_LAN_DHCP_START not set}"
    : "${SETUP_LAN_DHCP_END:?SETUP_LAN_DHCP_END not set}"

    local base_name="${GADNET_HOSTNAME%%.*}"

    local captive_api_prefix="# "
    if [ "${SETUP_DHCP_CAPTIVE_API:-false}" = "true" ] &&
        [ "${CAPTIVE_PORTAL_API_TRUSTED:-false}" = "true" ]; then
        captive_api_prefix=""
    fi

    sed \
        -e "s|\${ROUTER_IP}|${ROUTER_IP}|g" \
        -e "s|\${UNBOUND_HOST}|${UNBOUND_HOST}|g" \
        -e "s|\${UNBOUND_PORT}|${UNBOUND_PORT}|g" \
        -e "s|\${UNBOUND_RESOLVER_PORT}|${unbound_resolver_port}|g" \
        -e "s|\${GADNET_HOSTNAME}|${GADNET_HOSTNAME}|g" \
        -e "s|\${BASE_NAME}|${base_name}|g" \
        -e "s|\${SETUP_LAN_DHCP_START}|${SETUP_LAN_DHCP_START}|g" \
        -e "s|\${SETUP_LAN_DHCP_END}|${SETUP_LAN_DHCP_END}|g" \
        -e "s|\${DHCP_LEASE_TIME_PREADMIN}|${DHCP_LEASE_TIME_PREADMIN:-2m}|g" \
        -e "s|\${SETUP_DHCP_CAPTIVE_API_PREFIX}|${captive_api_prefix}|g" \
        "$tmpl" > "$rendered.raw"
    sh /opt/gadnet/scripts/security/dnsmasq-config.sh filter "$rendered.raw" > "$rendered"
    rm -f "$rendered.raw"
    chmod 644 "$rendered"

    mkdir -p /etc/dhcp/hosts 2>/dev/null || true
    chown gadnet:gadnet /etc/dhcp/hosts 2>/dev/null || true
    chmod 755 /etc/dhcp/hosts 2>/dev/null || true

    local test_output
    test_output=$(dnsmasq --test -C "$rendered" 2>&1) || true
    if ! printf '%s\n' "$test_output" | grep -q "syntax check OK"; then
        log "ERROR" "  Unified pre-admin dnsmasq config is invalid:"
        printf '%s\n' "$test_output" | while IFS= read -r _l; do
            [ -n "$_l" ] && log "ERROR" "    $_l"
        done
        return 1
    fi

    mkdir -p /var/lib/dhcp /var/run 2>/dev/null || true
    touch /var/lib/dhcp/dhcpd-gadnet-setup.leases 2>/dev/null || true
    chmod 664 /var/lib/dhcp/dhcpd-gadnet-setup.leases 2>/dev/null || true
    chown root:dnsmasq /var/lib/dhcp/dhcpd-gadnet-setup.leases 2>/dev/null || true
    if [ -f "$pidfile" ]; then
        local old_pid
        old_pid=$(<"$pidfile")
        if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
            log "INFO" "  Stale unified dnsmasq found (pid $old_pid), stopping it"
            kill "$old_pid" 2>/dev/null || true
            sleep 1
        fi
        rm -f "$pidfile"
    fi

    if ! dnsmasq -C "$rendered" --pid-file="$pidfile"; then
        log "ERROR" "  Unified pre-admin dnsmasq failed to launch"
        return 1
    fi

    local pid=""
    local attempt
    for attempt in 1 2 3 4 5; do
        sleep 1
        [ -f "$pidfile" ] && pid=$(<"$pidfile")
        [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || { pid=""; continue; }
        if command -v ss >/dev/null 2>&1; then
            if ss -lun 2>/dev/null | grep -qE "[[:space:]](${ROUTER_IP}|0\.0\.0\.0|\*|\[::\]):67[[:space:]]"; then
                break
            fi
        elif command -v netstat >/dev/null 2>&1; then
            if netstat -uln 2>/dev/null | grep -qE "[[:space:]]${ROUTER_IP}:67[[:space:]]|[[:space:]]0\.0\.0\.0:67[[:space:]]"; then
                break
            fi
        else
            break
        fi
        pid=""
    done
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
        log "ERROR" "  Unified pre-admin dnsmasq did not produce a stable, listening process"
        return 1
    fi

    FALLBACK_DNSMASQ_PID="$pid"
    FALLBACK_DNSMASQ_CONF="$rendered"
    return 0
}

_gadnet_setup_dnsmasq_running() {
    local pidfile="/run/dnsmasq-gadnet-setup.pid"
    [ -f "$pidfile" ] || return 1
    local pid
    pid=$(<"$pidfile")
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

_gadnet_setup_dnsmasq_wait_running() {
    local _deadline=$(( $(date +%s) + ${1:-3} ))
    while :; do
        _gadnet_setup_dnsmasq_running && return 0
        [ "$(date +%s)" -ge "$_deadline" ] && return 1
        sleep 0.2 2>/dev/null || sleep 1
    done
}

start_dnsmasq_service() {
    log_separator
    log "INFO" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "INFO" "Starting dnsmasq"
    log "INFO" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if [ ! -f /etc/gadnet/.setup-complete ]; then
        log "INFO" "  Pre-admin Stage 2 — main dnsmasq is intentionally deferred."
        log "INFO" "  OpenRC will start it on the next reboot after admin registration."
        log "INFO" "  Serving LAN via standalone fallback and WiFi via Setup-AP dnsmasq until then."

        if [ -e /run/openrc/started/dnsmasq ]; then
            local _dm_live=0 _dm_pf _dm_pid
            for _dm_pf in /run/dnsmasq.pid /var/run/dnsmasq/dnsmasq.pid; do
                [ -r "$_dm_pf" ] || continue
                _dm_pid=$(cat "$_dm_pf" 2>/dev/null) || _dm_pid=""
                if [ -n "$_dm_pid" ] && kill -0 "$_dm_pid" 2>/dev/null; then
                    _dm_live=1
                fi
            done
            if [ "$_dm_live" -eq 0 ]; then
                rc-service dnsmasq zap >/dev/null 2>&1 || true
                log "INFO" "  Cleared the stale 'started' state of the deferred main dnsmasq (boot attempt died before br-lan existed)"
            fi
        fi

        log "INFO" "  (informational) validating main dnsmasq config for post-admin readiness:"
        validate_service_config "dnsmasq" || true

        if _gadnet_setup_dnsmasq_running; then
            local pid
            pid=$(</run/dnsmasq-gadnet-setup.pid) || true
            log "INFO" "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            log "INFO" "  Unified pre-admin dnsmasq already running (started after Phase 10)"
            log "INFO" "  Pool ${SETUP_LAN_DHCP_START}-${SETUP_LAN_DHCP_END} on br-lan (${ROUTER_IP})"
            log "INFO" "  Setup AP mode=${SETUP_AP_MODE:-bridged} — WiFi clients share br-lan subnet"
            log "INFO" "  setup.${GADNET_HOSTNAME} → ${ROUTER_IP} (single gateway for LAN + WiFi)"
            log "INFO" "  pid=$pid  config=/etc/dnsmasq-gadnet-setup.conf  log=/var/log/dnsmasq-gadnet-setup.log"
            log "INFO" "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            return 0
        fi

        if rc-service dnsmasq-gadnet-setup start >/dev/null 2>&1 && _gadnet_setup_dnsmasq_running; then
            local pid
            pid=$(</run/dnsmasq-gadnet-setup.pid) || true
            log "INFO" "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            log "INFO" "  Unified pre-admin dnsmasq running (br-lan single subnet)"
            log "INFO" "  Pool ${SETUP_LAN_DHCP_START}-${SETUP_LAN_DHCP_END} on br-lan (${ROUTER_IP})"
            log "INFO" "  Setup AP mode=${SETUP_AP_MODE:-bridged} — WiFi clients share br-lan subnet"
            log "INFO" "  setup.${GADNET_HOSTNAME} → ${ROUTER_IP} (single gateway for LAN + WiFi)"
            log "INFO" "  pid=$pid  config=/etc/dnsmasq-gadnet-setup.conf  log=/var/log/dnsmasq-gadnet-setup.log"
            log "INFO" "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            return 0
        fi
        log "ERROR" "Unified pre-admin dnsmasq could not start — both setup paths will be unreachable"
        return 1
    fi

    if ! start_and_verify_service "dnsmasq" "critical" "yes"; then
        log "ERROR" "Main dnsmasq failed to start — attempting unified pre-admin fallback"
        if _start_dnsmasq_gadnet_setup; then
            log "WARN" "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            log "WARN" "  Main dnsmasq failed — running unified pre-admin dnsmasq"
            log "WARN" "  (DHCP+DNS limited to pre-admin pool ${SETUP_LAN_DHCP_START}-${SETUP_LAN_DHCP_END})"
            log "WARN" "  setup.${GADNET_HOSTNAME} → ${ROUTER_IP} — reachable from LAN & WiFi"
            log "WARN" "  pid=${FALLBACK_DNSMASQ_PID}  config=${FALLBACK_DNSMASQ_CONF}  log=/var/log/dnsmasq-gadnet-setup.log"
            log "WARN" "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            return 0
        fi
        log "ERROR" "Failed to start dnsmasq - DHCP/DNS will not work on zone networks"
        log "ERROR" "This is a CRITICAL failure - devices cannot connect properly"
        return 1
    fi

    log "INFO" "  Verifying dnsmasq is listening on zone bridges..."

    if pgrep -x dnsmasq >/dev/null 2>&1; then
        log "INFO" "  [OK] dnsmasq process is running"
    else
        log "WARN" "  [WARN] dnsmasq process not found in process list"
    fi

    if command -v netstat >/dev/null 2>&1; then
        if netstat -uln 2>/dev/null | grep -q ":53 "; then
            log "INFO" "  [OK] dnsmasq is listening on port 53 (DNS)"
        else
            log "WARN" "  [WARN] dnsmasq may not be listening on port 53"
        fi
        if netstat -uln 2>/dev/null | grep -q ":67 "; then
            log "INFO" "  [OK] dnsmasq is listening on port 67 (DHCP)"
        else
            log "WARN" "  [WARN] dnsmasq may not be listening on port 67"
        fi
    fi

    log "INFO" "  dnsmasq started successfully and is operational"
    return 0
}

start_chronyd_service() {
    log_separator
    log "INFO" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "INFO" "Starting chronyd (OPTIONAL SERVICE)"
    log "INFO" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "INFO" "  Note: chronyd is started in Stage 2 to avoid circular dependency"
    log "INFO" "  (Stage 1 chronyd waits for first-boot completion)"

    if ! timeout 5 rc-service hostname status >/dev/null 2>&1; then
        log "WARN" "  hostname service is not running - chronyd may fail"
        log "WARN" "  Attempting to start hostname service first..."
        timeout 30 rc-service hostname start 2>&1 | head -n 10
    fi

    if ! start_and_verify_service "chronyd" "optional" "yes"; then
        log "WARN" "Failed to start chronyd - time synchronization will not work"
        log "WARN" "This is non-critical - system will continue but timestamps may drift"
        log "INFO" "  Troubleshooting: Check network connectivity to NTP servers"
        return 1
    fi

    if command -v chronyc >/dev/null 2>&1; then
        log "INFO" "  Checking NTP server connectivity..."
        local chrony_sources=$(timeout 3 chronyc -n sources 2>/dev/null || echo "")
        if echo "$chrony_sources" | grep -q "^\^[\*\+\-\?]"; then
            log "INFO" "  [OK] chronyd can reach NTP servers"
        else
            log "WARN" "  [WARN] chronyd started but may not be able to reach NTP servers"
            log "INFO" "  This is normal if network connectivity is limited"
        fi
    fi

    return 0
}

is_unbound_running() {
    local ub_port="${UNBOUND_PORT:-5353}"

    if timeout 5 rc-service unbound status >/dev/null 2>&1; then
        return 0
    fi

    local pidfile="/run/unbound/unbound.pid"
    if [ -f "$pidfile" ]; then
        local pid=$(cat "$pidfile" 2>/dev/null)
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            if ss -tuln 2>/dev/null | grep -qE ":${ub_port}[^0-9]" || \
               netstat -tuln 2>/dev/null | grep -qE ":${ub_port}[^0-9]"; then
                return 0
            fi
        fi
    fi

    if pgrep -x unbound >/dev/null 2>&1; then
        if ss -tuln 2>/dev/null | grep -qE ":${ub_port}[^0-9]" || \
           netstat -tuln 2>/dev/null | grep -qE ":${ub_port}[^0-9]"; then
            return 0
        fi
    fi

    return 1
}

report_services_summary() {
    log_separator
    log "INFO" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "INFO" "Phase 8 Additional Services - Summary"
    log "INFO" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    log "INFO" "Service Status:"
    for service in unbound dnsmasq chronyd; do
        local is_running=false

        if [ "$service" = "unbound" ]; then
            if is_unbound_running; then
                is_running=true
            fi
        else
            if timeout 5 rc-service "$service" status >/dev/null 2>&1; then
                is_running=true
            fi
        fi

        if [ "$is_running" = "true" ]; then
            log "INFO" "  ✓ $service: RUNNING"
        else
            if [ "$service" = "dnsmasq" ] && [ ! -f /etc/gadnet/.setup-complete ] \
                && _gadnet_setup_dnsmasq_running; then
                log "INFO" "  ○ $service: deferred (pre-admin) — setup dnsmasq serving DHCP/DNS"
            elif [ "$service" = "dnsmasq" ] || [ "$service" = "unbound" ]; then
                log "ERROR" "  ✗ $service: NOT RUNNING (CRITICAL)"
            else
                log "INFO" "  - $service: not running (optional/not applicable)"
            fi
        fi
    done

    log "INFO" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log_separator
}

start_additional_services() {
    log "INFO" "Starting additional services (Phase 8)..."
    log "INFO" "Services to start: unbound (critical), dnsmasq (critical), chronyd (optional)"

    local phase_start_time=$(date +%s)
    local critical_services_ok=true

    if ! start_unbound_service; then
        critical_services_ok=false
        log "WARN" "Unbound failed - dnsmasq may still work with fallback DNS"
    fi

    if ! start_dnsmasq_service; then
        critical_services_ok=false
    fi

    start_chronyd_service || true

    local phase_end_time=$(date +%s)
    local phase_duration=$((phase_end_time - phase_start_time))

    report_services_summary

    log "INFO" "Phase 8 completed in ${phase_duration} seconds"

    if [ "$critical_services_ok" = "false" ]; then
        log "ERROR" "Phase 8 failed: Critical service (unbound or dnsmasq) did not start"
        return 1
    fi

    log "INFO" "Phase 8 completed successfully"
    return 0
}
