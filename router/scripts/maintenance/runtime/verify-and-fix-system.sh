#!/bin/bash

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

FIX_MODE=false
VERBOSE=false

CHECKS_PASSED=0
CHECKS_FAILED=0
FIXES_APPLIED=0

for arg in "$@"; do
    case $arg in
        --fix)
            FIX_MODE=true
            ;;
        --verbose)
            VERBOSE=true
            ;;
        --help)
            echo "GADNET System Verification Tool"
            echo ""
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "OPTIONS:"
            echo "  --fix      Automatically fix detected issues"
            echo "  --verbose  Show detailed output"
            echo "  --help     Show this help message"
            echo ""
            echo "Checks performed:"
            echo "  • vm.overcommit_memory setting (Redis requirement)"
            echo "  • IP forwarding enabled (routing requirement)"
            echo "  • Secrets configuration integrity"
            echo "  • Redis connection and password"
            echo "  • Service dependencies"
            exit 0
            ;;
    esac
done

log() {
    echo -e "${GREEN}[$(date '+%Y-%m-%d %H:%M:%S %Z')]${NC} $1"
}

error() {
    echo -e "${RED}[$(date '+%Y-%m-%d %H:%M:%S %Z')] ERROR:${NC} $1"
}

warn() {
    echo -e "${YELLOW}[$(date '+%Y-%m-%d %H:%M:%S %Z')] WARNING:${NC} $1"
}

info() {
    if [ "$VERBOSE" = true ]; then
        echo -e "${BLUE}[$(date '+%Y-%m-%d %H:%M:%S %Z')] INFO:${NC} $1"
    fi
}

pass() {
    echo -e "${GREEN}✓${NC} $1"
    CHECKS_PASSED=$((CHECKS_PASSED + 1))
}

fail() {
    echo -e "${RED}✗${NC} $1"
    CHECKS_FAILED=$((CHECKS_FAILED + 1))
}

if [ $EUID -ne 0 ]; then
    error "This script must be run as root"
    error "Please use: sudo $0"
    exit 1
fi

log "=========================================="
log "GADNET System Verification Tool"
log "=========================================="
if [ "$FIX_MODE" = true ]; then
    log "Mode: Check and Fix"
else
    log "Mode: Check Only (use --fix to apply repairs)"
fi
echo ""

log "🔍 Checking vm.overcommit_memory (Redis requirement)..."
current_overcommit=$(sysctl -n vm.overcommit_memory 2>/dev/null || echo "0")

if [ "$current_overcommit" = "1" ]; then
    pass "vm.overcommit_memory = 1 (correct)"
else
    fail "vm.overcommit_memory = $current_overcommit (expected: 1)"

    if [ "$FIX_MODE" = true ]; then
        warn "Applying fix: Setting vm.overcommit_memory=1"
        sysctl -w vm.overcommit_memory=1

        if ! grep -q "vm.overcommit_memory" /etc/sysctl.d/99-gadnet.conf 2>/dev/null; then
            echo "vm.overcommit_memory = 1" >> /etc/sysctl.d/99-gadnet.conf
            info "Added to /etc/sysctl.d/99-gadnet.conf for persistence"
        fi

        FIXES_APPLIED=$((FIXES_APPLIED + 1))
        pass "FIXED: vm.overcommit_memory now set to 1"
    else
        warn "  Run with --fix to apply repair"
        warn "  Manual fix: sudo sysctl -w vm.overcommit_memory=1"
    fi
fi
echo ""

log "🔍 Checking IP forwarding (routing requirement)..."
current_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo "0")

if [ "$current_forward" = "1" ]; then
    pass "net.ipv4.ip_forward = 1 (routing enabled)"
else
    fail "net.ipv4.ip_forward = $current_forward (expected: 1)"

    if [ "$FIX_MODE" = true ]; then
        warn "Applying fix: Enabling IP forwarding"
        sysctl -w net.ipv4.ip_forward=1

        if ! grep -q "net.ipv4.ip_forward" /etc/sysctl.d/99-gadnet.conf 2>/dev/null; then
            echo "net.ipv4.ip_forward = 1" >> /etc/sysctl.d/99-gadnet.conf
            info "Added to /etc/sysctl.d/99-gadnet.conf for persistence"
        fi

        FIXES_APPLIED=$((FIXES_APPLIED + 1))
        pass "FIXED: IP forwarding enabled"
    else
        warn "  Run with --fix to apply repair"
    fi
fi
echo ""

log "🔍 Checking secrets configuration..."
if [ -f /etc/gadnet/config.env ]; then
    pass "Config file exists: /etc/gadnet/config.env"

    required_vars=(
        "JWT_SECRET_KEY"
        "ENCRYPTION_KEY"
        "ZT_DB_REDIS_PASSWORD"
        "API_SECRET_KEY"
    )

    missing_vars=()
    for var in "${required_vars[@]}"; do
        if ! grep -q "^${var}=" /etc/gadnet/config.env 2>/dev/null; then
            missing_vars+=("$var")
        fi
    done

    if [ ${#missing_vars[@]} -eq 0 ]; then
        pass "All required environment variables present"
    else
        fail "Missing variables: ${missing_vars[*]}"
        warn "  Configuration may be incomplete"

        if [ "$FIX_MODE" = true ]; then
            warn "Cannot auto-fix missing secrets - manual intervention required"
            warn "  Consider re-running first-boot setup or regenerating secrets"
        fi
    fi

    if [ -f /var/lib/gadnet/.secrets-generated ]; then
        pass "Secrets flag exists (prevents regeneration)"
    else
        warn "Secrets flag missing: /var/lib/gadnet/.secrets-generated"

        if [ "$FIX_MODE" = true ]; then
            warn "Creating secrets flag to prevent future regeneration"
            mkdir -p /var/lib/gadnet 2>/dev/null || true
            if : > /var/lib/gadnet/.secrets-generated 2>/dev/null; then
                chmod 600 /var/lib/gadnet/.secrets-generated 2>/dev/null || true
                if id -u gadnet >/dev/null 2>&1; then
                    chown gadnet:gadnet /var/lib/gadnet/.secrets-generated 2>/dev/null || true
                else
                    chown root:root /var/lib/gadnet/.secrets-generated 2>/dev/null || true
                fi
                FIXES_APPLIED=$((FIXES_APPLIED + 1))
                pass "FIXED: Secrets flag created"
            else
                warn "Could not create secrets flag (permission denied?)"
            fi
        fi
    fi
else
    fail "Config file missing: /etc/gadnet/config.env"
    warn "  System may not be properly initialized"
    warn "  Run first-boot setup to generate configuration"
fi
echo ""

log "🔍 Checking Redis connection..."
if command -v redis-cli >/dev/null 2>&1; then
    if redis-cli ping >/dev/null 2>&1; then
        pass "Redis responds to ping (no auth)"
    elif [ -f /etc/gadnet/config.env ]; then
        REDIS_PASSWORD=$(grep "^ZT_DB_REDIS_PASSWORD=" /etc/gadnet/config.env 2>/dev/null | cut -d'=' -f2)

        if [ -n "$REDIS_PASSWORD" ]; then
            if REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli ping >/dev/null 2>&1; then
                pass "Redis responds to ping (with auth)"
                info "Redis password from config.env is correct"
            else
                fail "Redis password mismatch or connection failed"
                warn "  Password in config.env may not match Redis configuration"
                warn "  Check /etc/redis.conf and /etc/gadnet/config.env"
            fi
        else
            warn "Redis password not found in config.env"
        fi
    else
        fail "Redis not responding and no config available"
    fi
else
    warn "redis-cli not installed - cannot test Redis connection"
fi
echo ""

log "🔍 Checking sysctl.conf configuration..."
if [ -f /etc/sysctl.conf ]; then
    pass "sysctl.conf exists"

    if grep -q "GADNET - Security Hardening Configuration" /etc/sysctl.conf; then
        pass "GADNET hardening marker found"
    else
        warn "GADNET hardening marker not found"
        warn "  System may not be fully hardened"
    fi
else
    fail "sysctl.conf missing"

    if [ "$FIX_MODE" = true ]; then
        warn "Creating basic sysctl.conf"
        touch /etc/sysctl.conf
        chmod 644 /etc/sysctl.conf
        FIXES_APPLIED=$((FIXES_APPLIED + 1))
        pass "FIXED: Created sysctl.conf"
    fi
fi
echo ""

log "=========================================="
log "Verification Summary"
log "=========================================="
log "Checks passed:  ${GREEN}$CHECKS_PASSED${NC}"
log "Checks failed:  ${RED}$CHECKS_FAILED${NC}"

if [ "$FIX_MODE" = true ]; then
    log "Fixes applied:  ${YELLOW}$FIXES_APPLIED${NC}"
fi

echo ""

if [ $CHECKS_FAILED -eq 0 ]; then
    log "${GREEN}✅ All checks passed - system is healthy${NC}"
    exit 0
else
    if [ "$FIX_MODE" = true ]; then
        if [ $FIXES_APPLIED -gt 0 ]; then
            log "${YELLOW}⚠️  Some issues were fixed - restart services to apply changes${NC}"
            log "   Restart commands:"
            log "     sudo rc-service redis restart"
            log "     sudo rc-service gadnet restart"
        else
            log "${RED}❌ Issues detected but no fixes could be applied${NC}"
            log "   Manual intervention required"
        fi
    else
        log "${YELLOW}⚠️  Issues detected - run with --fix to attempt repairs${NC}"
    fi
    exit 1
fi
