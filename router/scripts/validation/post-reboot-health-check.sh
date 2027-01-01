#!/bin/bash

set -u
set -o pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

ERROR_COUNT=0
WARNING_COUNT=0

_POST_REBOOT_SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
_VALIDATION_LIB_DIR="${_POST_REBOOT_SCRIPT_DIR}/../../lib"
case "${_POST_REBOOT_SCRIPT_DIR}" in
    */router/scripts/validation) _VALIDATION_LIB_DIR="${_POST_REBOOT_SCRIPT_DIR}/../../../scripts/lib" ;;
esac
if [ -f "${_VALIDATION_LIB_DIR}/common.sh" ]; then
    # shellcheck source=../../../scripts/lib/common.sh
    . "${_VALIDATION_LIB_DIR}/common.sh"
elif [ -f "/opt/gadnet/scripts/lib/common.sh" ]; then
    # shellcheck source=/dev/null
    . "/opt/gadnet/scripts/lib/common.sh"
fi
trap - EXIT

if [ -f "${_POST_REBOOT_SCRIPT_DIR}/lib/health-probes.sh" ]; then
    # shellcheck source=lib/health-probes.sh
    . "${_POST_REBOOT_SCRIPT_DIR}/lib/health-probes.sh"
elif [ -f "/opt/gadnet/scripts/deployment/validation/lib/health-probes.sh" ]; then
    # shellcheck source=/dev/null
    . "/opt/gadnet/scripts/deployment/validation/lib/health-probes.sh"
fi
unset _POST_REBOOT_SCRIPT_DIR _VALIDATION_LIB_DIR

if [ ! -t 1 ]; then
    RED=''
    YELLOW=''
    GREEN=''
    BLUE=''
    NC=''
fi

log() {
    local message="$1"
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] $message"
}

info() {
    echo -e "${BLUE}ℹ ${NC}$1"
}

success() {
    echo -e "${GREEN}✅${NC} $1"
}

warn() {
    echo -e "${YELLOW}⚠️ ${NC}$1"
    WARNING_COUNT=$((WARNING_COUNT + 1))
}

error() {
    echo -e "${RED}❌${NC} $1"
    ERROR_COUNT=$((ERROR_COUNT + 1))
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

load_conf_allowlisted() {
    local _conf_file="$1"
    local key value
    while IFS='=' read -r key value; do
        case "$key" in
            ''|\#*) continue ;;
            [A-Z_][A-Z0-9_]*) ;;
            *) continue ;;
        esac
        value="${value%$'\r'}"
        value="${value%$'\n'}"
        case "$value" in
            \'*\') value="${value#\'}"; value="${value%\'}" ;;
            \"*\") value="${value#\"}"; value="${value%\"}" ;;
        esac
        export "$key=$value"
    done < "$_conf_file"
}

detect_network_mode() {
    local mode=""
    if [ -f /run/gadnet/network_mode ]; then
        mode=$(tr -d '[:space:]' < /run/gadnet/network_mode 2>/dev/null) || mode=""
    fi
    if [ -z "$mode" ] || [ "$mode" = "auto" ]; then
        if [ "${LAN_COUNT:-}" = "0" ] || [ "${IFACE_TOPOLOGY:-}" = "wan+wifi" ]; then
            mode="flat"
        elif probe_iface_exists br-admin; then
            mode="vlan"
        else
            mode="flat"
        fi
    fi
    echo "$mode"
}

check_network_interface() {
    local iface="$1"
    local description="$2"

    if probe_iface_exists "$iface"; then
        local _wait="${HEALTH_IFACE_UP_WAIT_S:-30}"
        case "$_wait" in ''|*[!0-9]*) _wait=30 ;; esac
        while [ "$_wait" -gt 0 ] && ! probe_iface_up "$iface"; do
            sleep 1
            _wait=$((_wait - 1))
        done
        if probe_iface_up "$iface"; then
            success "$description ($iface) is UP"
            local ip_addr=$(ip -4 addr show "$iface" | grep inet | awk '{print $2}' | head -1)
            if [ -n "$ip_addr" ]; then
                info "  IP: $ip_addr"
            fi
            return 0
        else
            error "$description ($iface) exists but is DOWN"
            return 1
        fi
    else
        error "$description ($iface) does not exist"
        return 1
    fi
}

detect_stage_context() {
    if [ -f /etc/gadnet/.first-boot-completed ]; then
        echo "post-boot"
        return
    fi

    if [ ! -f /etc/gadnet/.stage1-completed ]; then
        echo "stage1"
        return
    fi

    if [ -f /tmp/.stage1-needs-restart ]; then
        echo "stage1-pending-restart"
        return
    fi

    if [ -f "${STAGE2_IN_PROGRESS_MARKER_PATH:-/etc/gadnet/.stage2-in-progress}" ] \
       || [ -f /var/lib/gadnet/.stage2-in-progress ]; then
        echo "stage2"
        return
    fi

    if [ -f /etc/gadnet/.stage1-completed ]; then
        echo "pre-stage2"
        return
    fi

    echo "unknown"
}

main() {
    log "=========================================="
    log "GADNET Post-Reboot Health Check"
    log "System: $(uname -a)"
    log "Date: $(date)"
    log "=========================================="

    STAGE_CONTEXT=$(detect_stage_context)
    info "Stage context detected: $STAGE_CONTEXT"
    info ""

    info "Checking first-boot setup completion..."

    if [ -f /etc/gadnet/.first-boot-completed ]; then
        success "First-boot setup completed flag found"
    elif [ "$STAGE_CONTEXT" = "pre-stage2" ] || [ "$STAGE_CONTEXT" = "unknown" ]; then
        warn "First-boot not yet completed (expected in stage: $STAGE_CONTEXT)"
    else
        error "First-boot setup not completed - configuration may not be loaded"
    fi

    if [ -f /etc/gadnet/network-interfaces.conf ]; then
        success "Network interface configuration loaded"
    else
        error "Network interface configuration missing"
    fi

    if [ -f /etc/gadnet/config.env ]; then
        success "Application configuration loaded"
    else
        error "Application configuration missing"
    fi

    info ""
    info "Checking SSL certificates..."

    if [ -f /etc/gadnet/certs/server.pem ] && [ -f /etc/gadnet/certs/server.key ]; then
        success "SSL certificates exist"

        if timeout 5 openssl x509 -in /etc/gadnet/certs/server.pem -noout -checkend 0 2>/dev/null; then
            success "SSL certificate is valid (not expired)"

            local sans=$(timeout 5 openssl x509 -in /etc/gadnet/certs/server.pem -noout -text 2>/dev/null | grep -A1 "Subject Alternative Name" | tail -1)
            if echo "$sans" | grep -q "admin.gadnet"; then
                info "  Certificate includes admin.gadnet SAN"
            fi
        else
            error "SSL certificate has expired or could not be validated (timeout: 5s)"
        fi
    elif [ "$STAGE_CONTEXT" = "pre-stage2" ] || [ "$STAGE_CONTEXT" = "unknown" ]; then
        warn "SSL certificates not yet generated (expected - created during Stage 2/app startup)"
    else
        error "SSL certificates missing (/etc/gadnet/certs/server.pem or server.key)"
        info "  HTTPS connections will fail without certificates"
    fi

    info ""
    info "Checking time synchronization..."

    if command -v chronyc >/dev/null 2>&1; then
        if timeout 3 chronyc -n tracking 2>/dev/null | grep -q "Leap status.*Normal"; then
            success "Time is synchronized"
            local time_source=$(timeout 3 chronyc -n tracking 2>/dev/null | grep "Reference ID" | awk '{print $4}')
            if [ -n "$time_source" ]; then
                info "  NTP source: $time_source"
            fi
        else
            warn "Time may not be synchronized yet (chrony still syncing or timeout)"
            info "  This is normal immediately after boot - will sync within minutes"
        fi
    else
        warn "chronyc not installed - cannot verify time sync"
    fi

    info ""
    info "Checking network interfaces..."

    local wan_iface="eth0"
    if [ -f /etc/gadnet/network-interfaces.conf ]; then
        load_conf_allowlisted /etc/gadnet/network-interfaces.conf
        wan_iface="${WAN_IFACE:-eth0}"
    fi
    if ! ip link show "$wan_iface" >/dev/null 2>&1; then
        if [ "$wan_iface" = "eth0" ] && ip link show "wan0" >/dev/null 2>&1; then
            info "WAN interface renamed: eth0 -> wan0 (udev rules applied)"
            wan_iface="wan0"
        elif [ "$wan_iface" = "wan0" ] && ip link show "eth0" >/dev/null 2>&1; then
            info "WAN interface still named eth0 (udev rename not yet applied)"
            wan_iface="eth0"
        fi
    fi
    if [ "$STAGE_CONTEXT" = "stage2" ] || [ "$STAGE_CONTEXT" = "post-boot" ]; then
        check_network_interface "$wan_iface" "WAN interface"
    elif ip link show "$wan_iface" >/dev/null 2>&1; then
        check_network_interface "$wan_iface" "WAN interface"
    else
        warn "WAN interface ($wan_iface) not up yet (expected in stage: $STAGE_CONTEXT)"
        info "  The WAN NIC comes up during Stage 2 networking"
    fi

    # Check bridge interfaces (conditional - only exist post-reboot)
    if [ "$STAGE_CONTEXT" = "stage2" ] || [ "$STAGE_CONTEXT" = "post-boot" ]; then
        local network_mode
        network_mode=$(detect_network_mode)
        check_network_interface "br-lan" "LAN bridge"
        if [ "$network_mode" = "vlan" ]; then
            check_network_interface "br-isolation" "Isolation bridge"
            check_network_interface "br-trusted" "Trusted bridge"
            check_network_interface "br-iot" "IoT bridge"
        else
            info "Flat mode: all zones use br-lan (no per-zone bridges expected)"
        fi
    else
        info "Skipping bridge checks (not created yet in stage: $STAGE_CONTEXT)"
        info "  Bridges will be created in Stage 2 after reboot"
    fi

    # Check WiFi interface if configured
    local wifi_iface=""
    if [ -f /etc/gadnet/wifi-control.conf ]; then
        load_conf_allowlisted /etc/gadnet/wifi-control.conf
        wifi_iface="${SETUP_AP_INTERFACE:-}"
    fi

    if [ -z "$wifi_iface" ]; then
        local _wlif
        for _wlif in /sys/class/net/wl*; do
            [ -e "$_wlif" ] || continue
            wifi_iface="${_wlif##*/}"
            break
        done
    fi

    if [ -n "$wifi_iface" ]; then
        if [ "$STAGE_CONTEXT" = "stage2" ] || [ "$STAGE_CONTEXT" = "post-boot" ]; then
            check_network_interface "$wifi_iface" "WiFi interface"
        elif probe_iface_up "$wifi_iface"; then
            check_network_interface "$wifi_iface" "WiFi interface"
        else
            warn "WiFi interface ($wifi_iface) not up yet (expected in stage: $STAGE_CONTEXT)"
            info "  The Setup AP brings wlan0 up during Stage 2"
        fi
    fi

    info ""
    info "Checking firewall configuration..."

    if command -v nft >/dev/null 2>&1 && nft list table inet gadnet >/dev/null 2>&1; then
        local nft_rules
        nft_rules=$(nft list table inet gadnet 2>/dev/null | grep -c ' counter ' || true)
        success "nftables ruleset loaded (inet gadnet, ${nft_rules:-0} counted rules)"
    elif [ "$STAGE_CONTEXT" = "stage2" ] || [ "$STAGE_CONTEXT" = "post-boot" ]; then
        warn "nftables table inet gadnet is not loaded"
        info "  System may be unprotected - check: rc-service iptables-base status"
    else
        info "  inet gadnet not loaded yet (iptables-base loads it at boot)"
    fi

    info ""
    info "Checking Redis connectivity..."

    local redis_password
    redis_password="$(load_redis_password_from_config)"

    if [ "$STAGE_CONTEXT" = "stage2" ] || [ "$STAGE_CONTEXT" = "post-boot" ]; then
        if [ -n "$redis_password" ]; then
        if probe_redis 2 "$redis_password"; then
            success "Redis is responding to PING"

            local redis_memory=$(REDISCLI_AUTH="$redis_password" redis-cli --connect-timeout 2 --command-timeout 2 INFO memory 2>/dev/null | grep "used_memory_human" | cut -d: -f2 | tr -d '\r')
            if [ -n "$redis_memory" ]; then
                info "  Redis memory usage: $redis_memory"
            fi

            info ""
            info "Checking Redis persistence configuration..."

            if [ -d /var/lib/redis ]; then
                success "Redis data directory exists: /var/lib/redis"

                if command -v findmnt >/dev/null 2>&1; then
                    local fstype
                    fstype=$(findmnt -n -o FSTYPE --target /var/lib/redis 2>/dev/null || echo "")
                    case "$fstype" in
                        tmpfs|ramfs)
                            error "CRITICAL: Redis data dir is on ${fstype} — RDB/AOF will vanish on next reboot"
                            error "  Run: findmnt --target /var/lib/redis"
                            error "  Run: df -h /var/lib/redis"
                            error "  Likely root cause: partition-expand failure on first boot"
                            ;;
                        "")
                            warn "Could not determine FS type of /var/lib/redis"
                            ;;
                        *)
                            success "Redis data dir is on persistent FS (${fstype})"
                            ;;
                    esac
                fi

                if [ -f /var/lib/redis/gadnet.rdb ]; then
                    local rdb_size; rdb_size=$(du -h /var/lib/redis/gadnet.rdb 2>/dev/null | awk '{print $1}')
                    success "Redis RDB file exists: gadnet.rdb ($rdb_size)"
                else
                    warn "Redis RDB file not found (may not exist on first boot)"
                fi

                if [ -d /var/lib/redis/appendonlydir ]; then
                    local aof_segments=$(find /var/lib/redis/appendonlydir \
                        -maxdepth 1 -type f \
                        \( -name '*.manifest' -o -name '*.base.rdb' \
                           -o -name '*.base.aof' -o -name '*.incr.aof' \) \
                        2>/dev/null | wc -l)
                    local aof_total_size=$(du -sh /var/lib/redis/appendonlydir 2>/dev/null | awk '{print $1}')
                    if [ "$aof_segments" -gt 0 ]; then
                        success "Redis AOF directory exists: appendonlydir/ ($aof_segments segments, $aof_total_size)"
                    else
                        warn "Redis AOF directory exists but has no segment files (corrupted state?)"
                    fi
                else
                    warn "Redis AOF directory not found (may not exist on first boot or RDB-only mode)"
                fi

                local apkovl_file="" _apkovl_cand _apkovl_host
                _apkovl_host="$(hostname)"
                for _apkovl_cand in /media/*/"$_apkovl_host"*.tar.gz; do
                    [ -e "$_apkovl_cand" ] || continue
                    if [ -z "$apkovl_file" ] || [ "$_apkovl_cand" -nt "$apkovl_file" ]; then
                        apkovl_file="$_apkovl_cand"
                    fi
                done
                if grep -qx '+var/lib/redis' "${LBU_LIST_FILE:-/etc/apk/protected_paths.d/lbu.list}" 2>/dev/null; then
                    success "Redis data directory is in the LBU include list"
                    if [ -n "$apkovl_file" ] && [ -f "$apkovl_file" ] \
                       && [ "$(tar -tzf "$apkovl_file" 2>/dev/null | grep -c "^var/lib/redis")" = 0 ]; then
                        warn "Redis data directory not yet in the committed overlay (next lbu commit adds it)"
                    fi
                elif [ -n "$apkovl_file" ] && [ -f "$apkovl_file" ] \
                     && [ "$(tar -tzf "$apkovl_file" 2>/dev/null | grep -c "^var/lib/redis")" != 0 ]; then
                    success "Redis data directory is in LBU overlay"
                else
                    error "CRITICAL: Redis data directory NOT in LBU overlay - data will be lost on reboot!"
                    info "  Run: lbu include /var/lib/redis && lbu commit -d"
                fi

                local persistence_info
                persistence_info=$(redis-cli --connect-timeout 2 --command-timeout 2 \
                    -a "$redis_password" --no-auth-warning \
                    INFO persistence 2>/dev/null)
                local aof_enabled_val rdb_last_save
                aof_enabled_val=$(echo "$persistence_info" | awk -F: '/^aof_enabled:/ {print $2}' | tr -d '\r' | head -n1)
                rdb_last_save=$(echo "$persistence_info" | awk -F: '/^rdb_last_save_time:/ {print $2}' | tr -d '\r' | head -n1)

                if [ "$aof_enabled_val" = "1" ]; then
                    success "Redis AOF persistence is enabled"
                elif [ -n "$rdb_last_save" ] && [ "$rdb_last_save" -gt 0 ] 2>/dev/null; then
                    success "Redis RDB persistence is enabled (last save: $rdb_last_save)"
                elif [ -f /var/lib/redis/gadnet.rdb ] || [ -d /var/lib/redis/appendonlydir ]; then
                    success "Redis persistence is enabled (filesystem evidence)"
                else
                    warn "Redis persistence may not be configured"
                fi
            else
                error "CRITICAL: Redis data directory /var/lib/redis does not exist!"
            fi
        else
            error "Redis is not responding (timeout after 2s)"
        fi
        else
            error "Redis password not found in /etc/gadnet/config.env"
        fi
    else
        info "Skipping Redis checks (service not started yet in stage: $STAGE_CONTEXT)"
        info "  Redis will be started in Stage 2 Phase 5"
    fi

    info ""
    info "Checking DHCP/DNS service..."

    if { [ "$STAGE_CONTEXT" = "stage2" ] || [ "$STAGE_CONTEXT" = "post-boot" ]; } \
       && [ ! -f /etc/gadnet/.setup-complete ]; then
        info "Pre-admin: main dnsmasq deferred until an admin exists (expected)"
        if probe_service_running dnsmasq-gadnet-setup; then
            success "dnsmasq-gadnet-setup (pre-admin DHCP/DNS) is running"
        else
            warn "dnsmasq-gadnet-setup is not running - pre-admin DHCP/DNS is down"
            info "  Check: rc-service dnsmasq-gadnet-setup status; /var/log/dnsmasq-gadnet-setup.log"
        fi
    elif [ "$STAGE_CONTEXT" = "stage2" ] || [ "$STAGE_CONTEXT" = "post-boot" ]; then
        if command -v rc-service >/dev/null 2>&1; then
            if probe_service_running dnsmasq; then
                success "dnsmasq service is running"

            if netstat -tulnp 2>/dev/null | grep -q ":53.*dnsmasq"; then
                info "  Listening on port 53 (DNS)"
            elif ss -tulnp 2>/dev/null | grep -q ":53.*dnsmasq"; then
                info "  Listening on port 53 (DNS)"
            fi

            if [ -d /etc/dnsmasq.d/dhcp-zones ]; then
                info "  DHCP zones directory exists"
            fi
            else
                warn "dnsmasq service is not running"
                info "  DHCP/DNS functionality will not work"
            fi
        else
            warn "rc-service command not available - cannot check dnsmasq"
        fi
    else
        info "Skipping dnsmasq checks (service not started yet in stage: $STAGE_CONTEXT)"
        info "  dnsmasq will be started in Stage 2 Phase 8"
    fi

    # Check Gadnet Application Service (conditional - only runs in Stage 2+)
    info ""
    info "Checking gadnet application service..."

    if [ "$STAGE_CONTEXT" = "stage2" ] || [ "$STAGE_CONTEXT" = "post-boot" ]; then
        if command -v rc-service >/dev/null 2>&1; then
            if probe_service_running gadnet; then
                success "gadnet service is running"
                if probe_gadnet_api; then
                    success "GADNET API responds on /livez"
                else
                    error "GADNET process is running but its API is not ready"
                    info "  The process status alone does not confirm successful startup"
                fi

            local app_log_dir="${GADNET_LOG_DIR:-/var/log/gadnet}"
            if [ -f "${app_log_dir}/stderr.log" ]; then
                local recent_errors; recent_errors=$(tail -20 "${app_log_dir}/stderr.log" 2>/dev/null | grep -ci "error\|critical\|fatal" || true)
                if [ "$recent_errors" -gt 0 ]; then
                    warn "Found $recent_errors error(s) in stderr.log (last 20 lines)"
                    info "  Check: tail -50 ${app_log_dir}/stderr.log"
                else
                    info "  No recent errors in stderr.log"
                fi
            fi

            if [ -f "${app_log_dir}/api.log" ]; then
                local api_errors; api_errors=$(tail -50 "${app_log_dir}/api.log" 2>/dev/null | grep -ci "ERROR\|CRITICAL" || true)
                if [ "$api_errors" -gt 0 ]; then
                    warn "Found $api_errors ERROR/CRITICAL entries in api.log (last 50 lines)"
                    info "  Check: tail -100 ${app_log_dir}/api.log | grep ERROR"
                else
                    info "  No ERROR/CRITICAL entries in api.log"
                fi
            fi
            else
                error "gadnet service is not running"
                info "  Application API will not be accessible"
            fi
        else
            warn "rc-service command not available - cannot check gadnet service"
        fi
    else
        info "Skipping GADNET app checks (service not started yet in stage: $STAGE_CONTEXT)"
        info "  GADNET will be started in Stage 2 Phase 7"
    fi

    info ""
    info "Checking service enablement in OpenRC runlevels..."

    local critical_services="redis bridge-interfaces gadnet dnsmasq chronyd"
    local missing_services=""
    local enabled_count=0

    if [ "$STAGE_CONTEXT" = "pre-stage2" ]; then
        critical_services="redis gadnet dnsmasq chronyd"
        info "  Skipping bridge-interfaces runlevel check (added in Stage 2, current stage: $STAGE_CONTEXT)"
    fi

    if [ -f /etc/hostapd/hostapd.conf ] && [ -f /etc/gadnet/.setup-complete ]; then
        critical_services="$critical_services hostapd"
    fi

    for svc in $critical_services; do
        if rc-update show default 2>/dev/null | grep -q "^[[:space:]]*${svc}[[:space:]]*|"; then
            enabled_count=$((enabled_count + 1))
            info "  ✓ $svc enabled in default runlevel"
        else
            missing_services="$missing_services $svc"
            warn "  ✗ $svc is NOT enabled in default runlevel"
        fi
    done

    if [ -z "$missing_services" ]; then
        success "All $enabled_count critical services are enabled"
    else
        warn "Some services are not enabled:$missing_services"
        info "  These services will not start automatically on boot"
    fi

    info ""
    log "=========================================="
    log "Health Check Summary"
    log "=========================================="

    if [ "$ERROR_COUNT" -eq 0 ]; then
        if [ "$WARNING_COUNT" -eq 0 ]; then
            success "All checks passed successfully!"
            log "Result: HEALTHY"
        else
            warn "System is operational with $WARNING_COUNT warning(s)"
            log "Result: OPERATIONAL WITH WARNINGS"
        fi

        if [ -f /etc/gadnet/.stage2-in-progress ] \
           || [ -f /var/lib/gadnet/.stage2-in-progress ] \
           || pgrep -f first-boot-stage2.sh >/dev/null 2>&1; then
            info "Stage 2 still in progress — skipping fallback first-boot-completed creation"
            info "  → first-boot-stage2 finalize_stage2 will create the flag when done"
        elif [ ! -f /etc/gadnet/.first-boot-completed ]; then
            log "Creating first-boot completion flag (fallback - Stage 2 did not create it)..."
            create_flag_once "/etc/gadnet/.first-boot-completed" "First-boot completion (health check fallback)"
            success "✅ First-boot completion flag created (fallback)"
            info "  → Flag: /etc/gadnet/.first-boot-completed"
            info "  → First-boot will NOT run again on subsequent reboots"
        else
            info "✅ First-boot completion flag already exists (created by Stage 2 as expected)"
        fi
    else
        local _hc_errors="$ERROR_COUNT" _hc_warnings="$WARNING_COUNT"
        error "System has $_hc_errors error(s) and $_hc_warnings warning(s)"
        log "Result: UNHEALTHY - MANUAL INTERVENTION REQUIRED"

        if [ -x /opt/gadnet/scripts/lib/boot-breadcrumb.sh ]; then
            _hc_verdict="degraded-health-check-${_hc_errors}err-${_hc_warnings}warn"
            /opt/gadnet/scripts/lib/boot-breadcrumb.sh "$_hc_verdict" 2>/dev/null || true
        fi

        if [ -f /etc/gadnet/.stage2-in-progress ] \
           || [ -f /var/lib/gadnet/.stage2-in-progress ] \
           || pgrep -f first-boot-stage2.sh >/dev/null 2>&1; then
            warn "Stage 2 still in progress — skipping fallback first-boot-completed creation"
            warn "  → If Stage 2 ultimately fails, the next boot's health check will create it"
        elif [ ! -f /etc/gadnet/.first-boot-completed ]; then
            warn "Creating first-boot completion flag despite errors (to prevent boot loop)..."
            create_flag_once "/etc/gadnet/.first-boot-completed" "First-boot completion (with errors)"
            warn "⚠️ First-boot completion flag created (with errors)"
            info "  → System needs manual intervention"
            info "  → First-boot will NOT run again to prevent boot loops"
        fi

        info ""
        info "Troubleshooting hints:"
        info "1. Check network config: cat /etc/network/interfaces"
        info "2. Check dmesg for hardware issues: dmesg | tail -50"
        info "3. View this log: cat /var/log/gadnet/health-check.log"
        info "4. Check interface status: ip addr show"
        info "5. Test Redis: redis-cli -a <password> PING"
    fi

    mkdir -p /var/lib/gadnet
    echo "ERRORS=$ERROR_COUNT" > /var/lib/gadnet/health-check-status
    echo "WARNINGS=$WARNING_COUNT" >> /var/lib/gadnet/health-check-status
    echo "TIMESTAMP=$(date +%s)" >> /var/lib/gadnet/health-check-status
    echo "STAGE_CONTEXT=$STAGE_CONTEXT" >> /var/lib/gadnet/health-check-status

    if [ ! -f /etc/gadnet/.first-boot-completed ]; then
        echo "PRELIMINARY=true" >> /var/lib/gadnet/health-check-status
        info "NOTE: Health check ran before first-boot completion - status is preliminary"
    fi

    if [ "$ERROR_COUNT" -gt 0 ]; then
        exit 1
    else
        exit 0
    fi
}

main "$@"
