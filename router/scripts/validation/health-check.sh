#!/bin/bash

set -e
set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
_VALIDATION_LIB_DIR="${SCRIPT_DIR}/../../lib"
case "${SCRIPT_DIR}" in
    */router/scripts/validation) _VALIDATION_LIB_DIR="${SCRIPT_DIR}/../../../scripts/lib" ;;
esac
if [ -f "${_VALIDATION_LIB_DIR}/load-system-conf.sh" ]; then
    . "${_VALIDATION_LIB_DIR}/load-system-conf.sh"
    load_system_conf || echo "WARNING: Failed to load system.conf - using defaults"
fi

if [ -f "${_VALIDATION_LIB_DIR}/common.sh" ]; then
    # shellcheck source=../../../scripts/lib/common.sh
    . "${_VALIDATION_LIB_DIR}/common.sh"
elif [ -f "/opt/gadnet/scripts/lib/common.sh" ]; then
    # shellcheck source=/dev/null
    . "/opt/gadnet/scripts/lib/common.sh"
fi
trap - EXIT

if [ -f "${SCRIPT_DIR}/lib/health-probes.sh" ]; then
    # shellcheck source=lib/health-probes.sh
    . "${SCRIPT_DIR}/lib/health-probes.sh"
elif [ -f "/opt/gadnet/scripts/deployment/validation/lib/health-probes.sh" ]; then
    # shellcheck source=/dev/null
    . "/opt/gadnet/scripts/deployment/validation/lib/health-probes.sh"
fi

CHECK_LEVEL="${1:-standard}"
GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"
GADNET_PORT="${GADNET_PORT:-8443}"
GADNET_HOST="${GADNET_HOST:-localhost}"
GADNET_LOG_DIR="${GADNET_LOG_DIR:-/var/log/gadnet}"
API_TIMEOUT="${API_TIMEOUT:-10}"

MODULES_DIR="${GADNET_HOME}/scripts/lib"

echo "=========================================="
echo "GADNET Health Check"
echo "Level: $CHECK_LEVEL"
echo "=========================================="

echo ""
echo "Loading validation modules..."

for module in redis-validation.sh network-validation.sh package-validation.sh security-validation.sh; do
    if [ -f "$MODULES_DIR/$module" ]; then
        . "$MODULES_DIR/$module" || {
            echo -e "${RED}ERROR: Failed to load $module${NC}"
            exit 1
        }
    else
        echo -e "${YELLOW}WARNING: Module not found: $module${NC}"
    fi
done

TOTAL_ERRORS=0
TOTAL_WARNINGS=0

echo ""
echo "Service Health Checks"
echo "────────────────────────────────────"

check_gadnet_service() {
    echo "Checking gadnet service status..."

    if rc-service gadnet status >/dev/null 2>&1; then
        log_ok "GADNET service is running (OpenRC)"
    else
        log_error "GADNET service is not running"
        return 1
    fi

    if pgrep -f "python.*api\.main" >/dev/null 2>&1; then
        log_ok "GADNET Python process is running"
    else
        log_error "GADNET Python process not found"
        return 1
    fi

    local pid_file="/var/run/gadnet/gadnet.pid"
    if [ -f "$pid_file" ]; then
        local pid; pid=$(cat "$pid_file" 2>/dev/null)
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            log_ok "PID file valid: $pid"
        else
            log_warning "PID file exists but process not running"
            return 1
        fi
    else
        log_warning "PID file not found"
    fi

    return 0
}

check_api_health() {
    echo "Checking API health endpoint..."

    local health_url_http="http://${GADNET_HOST}:${GADNET_PORT}/health"
    local health_url_https="https://${GADNET_HOST}:${GADNET_PORT}/health"

    if command -v curl >/dev/null 2>&1; then
        if timeout "$API_TIMEOUT" curl -k -sf "$health_url_https" >/dev/null 2>&1; then
            log_ok "API health endpoint responding (HTTPS)"

            local health_data; health_data=$(timeout "$API_TIMEOUT" curl -k -sf "$health_url_https" 2>/dev/null)
            if [ -n "$health_data" ]; then
                log_info "  Health data: $health_data"
            fi
            return 0
        elif timeout "$API_TIMEOUT" curl -sf "$health_url_http" >/dev/null 2>&1; then
            log_ok "API health endpoint responding (HTTP)"
            return 0
        else
            log_error "API health endpoint not responding"
            log_info "  Tried: $health_url_https"
            log_info "  Tried: $health_url_http"
            return 1
        fi
    elif command -v wget >/dev/null 2>&1; then
        if timeout "$API_TIMEOUT" wget --no-check-certificate -q -O /dev/null "$health_url_https" 2>&1; then
            log_ok "API health endpoint responding (HTTPS)"
            return 0
        elif timeout "$API_TIMEOUT" wget -q -O /dev/null "$health_url_http" 2>&1; then
            log_ok "API health endpoint responding (HTTP)"
            return 0
        else
            log_error "API health endpoint not responding"
            return 1
        fi
    else
        log_warning "No HTTP client available to test API"
        return 0
    fi
}

check_api_functionality() {
    echo "Checking API functionality..."

    local health_url="https://${GADNET_HOST}:${GADNET_PORT}/health"

    local health_data; health_data=$(timeout "$API_TIMEOUT" curl -k -sf "$health_url" 2>/dev/null)

    if [ -z "$health_data" ]; then
        health_data=$(timeout "$API_TIMEOUT" curl -sf "http://${GADNET_HOST}:${GADNET_PORT}/health" 2>/dev/null)
    fi

    if [ -n "$health_data" ]; then
        if echo "$health_data" | grep -q '"status":"healthy"'; then
            log_ok "All services healthy"
            return 0
        elif echo "$health_data" | grep -q '"status":"degraded"'; then
            log_warning "Some services degraded"
            if echo "$health_data" | grep -q '"database"'; then
                log_info "  Check service details in health response"
            fi
            return 0
        elif echo "$health_data" | grep -q '"status":"unhealthy"'; then
            log_error "Services unhealthy"
            return 1
        else
            log_ok "API responding (unknown status format)"
            return 0
        fi
    else
        log_error "Could not retrieve health data"
        return 1
    fi
}

check_logs() {
    echo "Checking log files..."

    local log_dir="$GADNET_LOG_DIR"
    local error_count=0

    if [ -d "$log_dir" ]; then
        local api_log_found=0
        local api_log
        for api_log in api.log api-worker.log api-enforcer.log; do
            [ -f "$log_dir/$api_log" ] || continue
            api_log_found=1
            local recent_errors; recent_errors=$(tail -50 "$log_dir/$api_log" 2>/dev/null | grep -ci "error\|critical\|fatal" || true)
            if [ "$recent_errors" -gt 0 ]; then
                log_warning "Found $recent_errors error(s) in recent $api_log"
                TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1))
            else
                log_ok "No recent errors in $api_log"
            fi
        done
        if [ "$api_log_found" -eq 0 ]; then
            log_info "API log not found"
        fi

        for logfile in stdout.log stderr.log; do
            if [ -f "$log_dir/$logfile" ] && [ -s "$log_dir/$logfile" ]; then
                local size; size=$(stat -c%s "$log_dir/$logfile" 2>/dev/null)
                if [ "$size" -gt 10485760 ]; then
                    log_warning "Log file large: $logfile ($(($size / 1048576))MB)"
                    TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1))
                fi
            fi
        done
    else
        log_warning "Log directory not found: $log_dir"
        TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1))
    fi

    return 0
}

check_gadnet_service || TOTAL_ERRORS=$((TOTAL_ERRORS + 1))
check_api_health || TOTAL_ERRORS=$((TOTAL_ERRORS + 1))

if [ "$CHECK_LEVEL" != "basic" ]; then
    check_api_functionality || TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1))
    check_logs || true
fi

echo ""
echo "Checking WAN interface..."
if [ -f "/etc/gadnet/network-interfaces.conf" ]; then
    command -v load_role_conf >/dev/null 2>&1 ||
        . "${_VALIDATION_LIB_DIR}/load-system-conf.sh"
    load_role_conf /etc/gadnet/network-interfaces.conf || true
fi
if [ -z "${WAN_IFACE:-}" ] && [ "${IFACE_DETECT_STATUS:-}" = "ok" ]; then
    case "${IFACE_TOPOLOGY:-}" in
        wifi-only|lan-only|none)
            echo -e "${YELLOW}[INFO]${NC} No WAN interface by design (topology: ${IFACE_TOPOLOGY})"
            echo -e "       Attach an uplink or a USB Ethernet adapter to add one"
            WAN_IFACE=""
            ;;
    esac
fi

if [ -n "${WAN_IFACE:-}" ] || [ "${IFACE_DETECT_STATUS:-}" != "ok" ]; then
    WAN_IFACE="${WAN_IFACE:-${EXPECTED_WAN_INTERFACE:-eth0}}"
fi
if [ -z "$WAN_IFACE" ]; then
    :
elif probe_iface_exists "$WAN_IFACE"; then
    echo -e "${GREEN}[OK]${NC} WAN interface $WAN_IFACE found"
else
    ALT_IFACE=""
    if [ "$WAN_IFACE" = "eth0" ]; then ALT_IFACE="end0"; fi
    if [ "$WAN_IFACE" = "end0" ]; then ALT_IFACE="eth0"; fi
    if [ -z "$ALT_IFACE" ] || ! probe_iface_exists "$ALT_IFACE"; then
        for try_iface in wan0 end0 eth0; do
            if [ "$try_iface" != "$WAN_IFACE" ] && probe_iface_exists "$try_iface"; then
                ALT_IFACE="$try_iface"
                break
            fi
        done
    fi
    if [ -n "$ALT_IFACE" ] && probe_iface_exists "$ALT_IFACE"; then
        echo -e "${YELLOW}[WARN]${NC} WAN interface $WAN_IFACE not found, but $ALT_IFACE is available"
        echo -e "       Update EXPECTED_WAN_INTERFACE in system.conf to '$ALT_IFACE'"
        TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1))
    else
        echo -e "${RED}[ERROR]${NC} No WAN interface found (tried $WAN_IFACE${ALT_IFACE:+, $ALT_IFACE})"
        TOTAL_ERRORS=$((TOTAL_ERRORS + 1))
    fi
fi

echo ""
echo "────────────────────────────────────"

if type check_redis_connectivity >/dev/null 2>&1; then
    echo "Checking Redis connectivity..."
    if check_redis_connectivity; then
        if type check_redis_operations >/dev/null 2>&1; then
            check_redis_operations || TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1))
        fi
    else
        TOTAL_ERRORS=$((TOTAL_ERRORS + 1))
    fi
fi

if type check_bridge_interfaces >/dev/null 2>&1; then
    echo ""
    echo "Checking network zones..."

    _redis_pw=$(load_redis_password_from_config)
    NETWORK_MODE=""
    if [ -n "$_redis_pw" ]; then
        NETWORK_MODE=$(REDISCLI_AUTH="$_redis_pw" redis-cli GET "gadnet:network:mode" 2>/dev/null || echo "")
    fi

    if [ "$NETWORK_MODE" = "flat" ]; then
        echo -e "${GREEN}[OK]${NC} Flat mode: all zones use br-lan (no per-zone bridges needed)"
    else
        check_bridge_interfaces || TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1))
    fi
fi

check_resource_usage() {
    echo ""
    echo "────────────────────────────────────"
    echo "Resource Usage"
    echo "────────────────────────────────────"

    if command -v free >/dev/null 2>&1; then
        local mem_used; mem_used=$(free -m | awk 'NR==2{printf "%.1f", $3/$2*100}')
        if [ "${mem_used%.*}" -gt 80 ]; then
            log_warning "High memory usage: ${mem_used}%"
            TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1))
        else
            log_ok "Memory usage: ${mem_used}%"
        fi
    fi

    if [ -f /proc/loadavg ]; then
        local load; load=$(cut -d' ' -f1 /proc/loadavg)
        local cores; cores=$(nproc 2>/dev/null || echo 1)
        log_info "Load average: $load (${cores} cores)"
    fi
}

if [ "$CHECK_LEVEL" = "comprehensive" ]; then
    check_resource_usage
fi

if [ -d /var/lib/gadnet ] || mkdir -p /var/lib/gadnet 2>/dev/null; then
    echo "ERRORS=$TOTAL_ERRORS" > /var/lib/gadnet/health-check-status
    echo "WARNINGS=$TOTAL_WARNINGS" >> /var/lib/gadnet/health-check-status
    echo "TIMESTAMP=$(date +%s)" >> /var/lib/gadnet/health-check-status
    echo "STAGE_CONTEXT=post-startup" >> /var/lib/gadnet/health-check-status
fi

echo ""
echo "=========================================="
echo "Health Check Summary"
echo "=========================================="
echo -e "Errors:   ${TOTAL_ERRORS}"
echo -e "Warnings: ${TOTAL_WARNINGS}"
echo ""

if [ $TOTAL_ERRORS -eq 0 ]; then
    if [ $TOTAL_WARNINGS -eq 0 ]; then
        echo -e "${GREEN}✓ Service is healthy!${NC}"
        echo "All health checks passed."
    else
        echo -e "${YELLOW}⚠ Service is running with warnings${NC}"
        echo "Service is operational but check warnings above."
    fi

    echo ""
    echo "Service Information:"
    echo "  API URL: https://${GADNET_HOST}:${GADNET_PORT}"
    echo "  Health: https://${GADNET_HOST}:${GADNET_PORT}/health"
    echo "  Logs:   ${GADNET_LOG_DIR}/api.log"

    exit 0
else
    echo -e "${RED}✗ Service health check failed${NC}"
    echo "Service may not be functioning correctly."
    echo ""
    echo "Troubleshooting:"
    echo "  1. Check service status: rc-service gadnet status"
    echo "  2. View logs: tail -f ${GADNET_LOG_DIR}/api.log"
    echo "  3. Restart service: rc-service gadnet restart"
    echo "  4. Run preflight check: ${GADNET_HOME}/scripts/deployment/validation/preflight-check.sh"

    exit 1
fi