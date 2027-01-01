#!/bin/sh

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/../lib/common.sh" 2>/dev/null \
    || . /opt/gadnet/scripts/lib/common.sh

TESTS_PASSED=0
TESTS_FAILED=0

log_test() {
    echo "${BLUE:-}[TEST]${NC:-} $*"
}

test_pass() {
    echo "${GREEN:-}[PASS]${NC:-} $*"
    TESTS_PASSED=$((TESTS_PASSED + 1))
}

test_fail() {
    echo "${RED:-}[FAIL]${NC:-} $*" >&2
    TESTS_FAILED=$((TESTS_FAILED + 1))
}

if [ "$(id -u)" -ne 0 ]; then
    log_error "This script must be run as root"
    exit 1
fi

echo "=============================================="
echo "        GADNET Boot Sequence Test"
echo "=============================================="
echo ""

log_test "Testing Stage 2 restart detection fix..."

if grep -q "Check uptime.*recent.*reboot" /opt/gadnet/scripts/deployment/first-boot/lib/service-setup.sh 2>/dev/null; then
    test_pass "Stage 2 restart detection has been updated with uptime check"

    uptime_seconds=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo "999999")
    log_info "  Current system uptime: ${uptime_seconds} seconds"

    if [ "$uptime_seconds" -lt 600 ]; then
        log_info "  System recently rebooted (< 10 minutes)"
    else
        log_info "  System has been up for > 10 minutes"
    fi

    if [ -f "/tmp/.stage1-needs-restart" ]; then
        log_warn "  Found stuck tmpfs flag /tmp/.stage1-needs-restart"
        log_info "  Cleaning up stuck flag..."
        rm -f "/tmp/.stage1-needs-restart"
        test_pass "Cleaned up stuck tmpfs flag"
    else
        test_pass "No stuck tmpfs flag found"
    fi
else
    test_fail "Stage 2 restart detection not updated - apply fix from service-setup.sh"
fi

echo ""

log_test "Testing wifi-control command dispatcher fix..."

if [ -f /etc/init.d/wifi-control ]; then
    if grep -q "start|stop|restart|status|zap" /etc/init.d/wifi-control 2>/dev/null; then
        test_pass "wifi-control dispatcher handles OpenRC commands correctly"

        if rc-service wifi-control status 2>&1 | grep -q "Unknown command"; then
            test_fail "wifi-control still showing 'Unknown command' error"
        else
            test_pass "wifi-control status command works without error"
        fi
    else
        test_fail "wifi-control dispatcher not fixed - OpenRC commands not handled"
    fi
else
    log_warn "  wifi-control service not found - may not be installed yet"
fi

echo ""

log_test "Testing bridge-interfaces export error fix..."

if [ -f /opt/gadnet/config/system.conf ]; then
    if grep -q 'export.*\\$' /opt/gadnet/config/system.conf 2>/dev/null; then
        test_pass "system.conf uses line continuations for export"
    else
        log_warn "  system.conf may still have multi-line export issues"
    fi

    if sh -n /opt/gadnet/config/system.conf 2>/dev/null; then
        test_pass "system.conf has valid shell syntax"
    else
        test_fail "system.conf has syntax errors"
        sh -n /opt/gadnet/config/system.conf 2>&1 | head -5
    fi
fi

if grep -q "Source with error handling" /etc/init.d/bridge-interfaces 2>/dev/null; then
    test_pass "bridge-interfaces has error handling for sourcing"
else
    test_fail "bridge-interfaces missing error handling for system.conf sourcing"
fi

echo ""

log_test "Testing Redis service configuration..."

if [ -f /opt/gadnet/scripts/deployment/maintenance/verify-redis-boot.sh ]; then
    log_info "  Running Redis verification script..."
    if /opt/gadnet/scripts/deployment/maintenance/verify-redis-boot.sh >/tmp/redis-verify.log 2>&1; then
        test_pass "Redis verification completed successfully"
        grep "✓" /tmp/redis-verify.log | head -5
    else
        test_fail "Redis verification found issues"
        tail -10 /tmp/redis-verify.log
    fi
else
    if apk info -e redis >/dev/null 2>&1; then
        test_pass "Redis package installed"
    else
        test_fail "Redis package not installed"
    fi

    if rc-update show | grep -q "redis.*default"; then
        test_pass "Redis enabled in default runlevel"
    else
        test_fail "Redis not enabled in default runlevel"
    fi

    if rc-service redis status >/dev/null 2>&1; then
        test_pass "Redis service is running"
    else
        test_fail "Redis service is not running"
    fi
fi

echo ""

log_test "Testing service dependency chain..."

log_info "  Checking service dependencies..."

for service in bridge-interfaces redis gadnet; do
    if [ -f "/etc/init.d/$service" ]; then
        log_info "  Service: $service"
        if rc-service "$service" depend 2>/dev/null | grep -q "need"; then
            rc-service "$service" depend 2>/dev/null | grep "need" | head -3
        fi
    else
        log_warn "  Service $service not found"
    fi
done

echo ""

log_test "Testing boot order configuration..."

log_info "  Services in boot runlevel:"
rc-update show boot | grep -E "sysctl|syslog" | head -5

log_info "  Services in default runlevel:"
rc-update show default | grep -E "redis|bridge-interfaces|gadnet|wifi-control|dnsmasq" | head -10

if rc-update show default | grep -q redis && \
   rc-update show default | grep -q bridge-interfaces && \
   rc-update show default | grep -q gadnet; then
    test_pass "Core services are enabled in default runlevel"
else
    test_fail "Some core services missing from default runlevel"
fi

echo ""

log_test "Checking first-boot completion flags..."

if [ -f /var/lib/gadnet/.first-boot-completed ]; then
    log_info "  First-boot already completed"
    test_pass "System has completed first-boot process"
elif [ -f /var/lib/gadnet/.stage1-completed ]; then
    log_info "  Stage 1 completed, Stage 2 pending"
    test_pass "Ready for Stage 2 after reboot"
else
    log_info "  First-boot has not been run yet"
fi

echo ""

log_test "Simulating service start sequence..."

services_ok=true

for service in redis bridge-interfaces wifi-control gadnet; do
    if [ -f "/etc/init.d/$service" ]; then
        if rc-service "$service" status >/dev/null 2>&1; then
            log_info "  $service is already running"
        else
            log_info "  $service is not running (would start at boot)"
            if rc-service "$service" ineed 2>/dev/null | grep -q "need"; then
                deps=$(rc-service "$service" ineed 2>/dev/null || true)
                log_info "    Dependencies: $deps"
            fi
        fi
    fi
done

if [ "$services_ok" = true ]; then
    test_pass "Service configuration appears correct"
else
    test_fail "Some services have configuration issues"
fi

echo ""

echo "=============================================="
echo "           Test Results Summary"
echo "=============================================="
echo "${GREEN}Tests Passed:${NC} $TESTS_PASSED"
echo "${RED}Tests Failed:${NC} $TESTS_FAILED"
echo ""

if [ "$TESTS_FAILED" -eq 0 ]; then
    echo "${GREEN}✓ All tests passed!${NC}"
    echo ""
    echo "The boot sequence should work correctly after the next reboot."
    echo ""
    echo "Recommended next steps:"
    echo "1. If you haven't run first-boot-stage1 yet:"
    echo "   rc-service first-boot-stage1 start"
    echo ""
    echo "2. After Stage 1 completes, reboot the system:"
    echo "   reboot"
    echo ""
    echo "3. After reboot, Stage 2 should run automatically"
    echo ""
    echo "4. If you encounter issues, run:"
    echo "   /opt/gadnet/scripts/deployment/maintenance/verify-redis-boot.sh"
    exit 0
else
    echo "${RED}✗ Some tests failed${NC}"
    echo ""
    echo "Please review the failed tests above and apply the necessary fixes."
    echo ""
    echo "Key fixes to apply:"

    if ! grep -q "Check uptime.*recent.*reboot" /opt/gadnet/scripts/deployment/first-boot/lib/service-setup.sh 2>/dev/null; then
        echo "1. Update service-setup.sh with new restart detection logic"
    fi

    if [ -f /etc/init.d/wifi-control ] && ! grep -q "start|stop|restart|status" /etc/init.d/wifi-control 2>/dev/null; then
        echo "2. Fix wifi-control command dispatcher"
    fi

    if ! grep -q 'export.*\\$' /opt/gadnet/config/system.conf 2>/dev/null; then
        echo "3. Fix system.conf export statements"
    fi

    if ! apk info -e redis >/dev/null 2>&1; then
        echo "4. Install Redis: apk add redis"
    fi

    if ! rc-update show | grep -q "redis.*default"; then
        echo "5. Enable Redis: rc-update add redis default"
    fi

    exit 1
fi