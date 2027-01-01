#!/bin/sh

set -e

echo "=========================================="
echo "GADNET Network Auto-Start Fix Script"
echo "=========================================="
echo ""

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: This script must be run as root"
    echo "Usage: sudo $0"
    exit 1
fi

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
case "$SCRIPT_DIR" in
    */router/scripts/network) PROJECT_ROOT="${SCRIPT_DIR%/router/scripts/network}" ;;
    *) PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")" ;;
esac

echo "Project root: $PROJECT_ROOT"
echo ""

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

success() {
    printf '%b %s\n' "${GREEN}✓${NC}" "$1"
}

info() {
    printf '  %s\n' "$1"
}

warn() {
    printf '%b %s\n' "${YELLOW}⚠${NC}" "$1"
}

error() {
    printf '%b %s\n' "${RED}✗${NC}" "$1"
}

FIXED=0
SKIPPED=0
FAILED=0

install_service() {
    _svc_name="$1"
    _optional="${2:-}"
    _initd_dir="$PROJECT_ROOT/router/system/init.d"
    [ -d "$_initd_dir" ] || _initd_dir="$PROJECT_ROOT/scripts/deployment/init.d"
    _src="$_initd_dir/$_svc_name"
    _dest="/etc/init.d/$_svc_name"

    if [ ! -f "$_src" ]; then
        if [ "$_optional" = "optional" ]; then
            warn "$_svc_name service not found (OK if not deployed yet)"
            info "  Location: $_src"
        else
            error "Source file not found: $_src"
            FAILED=$((FAILED+1))
        fi
        return 0
    fi

    if [ -f "$_dest" ]; then
        info "$_svc_name already installed, checking if update needed..."
        if ! cmp -s "$_src" "$_dest"; then
            info "  Updating $_svc_name service..."
            cp "$_src" "$_dest"
            chmod +x "$_dest"
            success "Updated $_svc_name service"
            FIXED=$((FIXED+1))
        else
            info "  $_svc_name is up to date"
            SKIPPED=$((SKIPPED+1))
        fi
    else
        info "Installing $_svc_name service..."
        cp "$_src" "$_dest"
        chmod +x "$_dest"
        success "Installed $_svc_name service"
        FIXED=$((FIXED+1))
    fi
}

echo "=== STEP 1: Install Service Files ===="
echo ""

install_service wifi-control
install_service bridge-interfaces
install_service gadnet optional

echo ""
echo "=== STEP 2: Verify File Permissions ===="
echo ""

for service in wifi-control bridge-interfaces gadnet; do
    if [ -f "/etc/init.d/$service" ]; then
        if [ -x "/etc/init.d/$service" ]; then
            if rc-service "$service" describe >/dev/null 2>&1; then
                success "$service is executable and valid"
            else
                error "$service is executable but INVALID OpenRC script"
                info "  File exists but OpenRC cannot recognize it"
                info "  Check: head -1 /etc/init.d/$service (should be #!/sbin/openrc-run)"
                FAILED=$((FAILED+1))
            fi
        else
            info "Making $service executable..."
            chmod +x "/etc/init.d/$service"

            if rc-service "$service" describe >/dev/null 2>&1; then
                success "Fixed permissions for $service (validated)"
                FIXED=$((FIXED+1))
            else
                error "Made $service executable but it's INVALID OpenRC script"
                FAILED=$((FAILED+1))
            fi
        fi
    fi
done

echo ""
echo "=== STEP 3: Enable Services in Default Runlevel ===="
echo ""

if [ -f "/etc/init.d/bridge-interfaces" ]; then
    if rc-update show default 2>/dev/null | grep -q "bridge-interfaces"; then
        success "bridge-interfaces already enabled in default runlevel"
        SKIPPED=$((SKIPPED+1))
    else
        info "Enabling bridge-interfaces in default runlevel..."
        rc-update add bridge-interfaces default
        success "Enabled bridge-interfaces"
        FIXED=$((FIXED+1))
    fi
fi

if [ -f "/etc/init.d/gadnet" ]; then
    if rc-update show default 2>/dev/null | grep -q "gadnet"; then
        success "gadnet already enabled in default runlevel"
        SKIPPED=$((SKIPPED+1))
    else
        info "Enabling gadnet in default runlevel..."
        rc-update add gadnet default
        success "Enabled gadnet"
        FIXED=$((FIXED+1))
    fi
fi

echo ""
echo "=== STEP 4: Verify Service Dependencies ===="
echo ""

if [ -f "/etc/init.d/wifi-control" ]; then
    info "wifi-control dependencies:"
    rc-service wifi-control describe 2>/dev/null | grep -E "after|before|need|use|provide" | sed 's/^/  /'
fi

if [ -f "/etc/init.d/bridge-interfaces" ]; then
    info "bridge-interfaces dependencies:"
    rc-service bridge-interfaces describe 2>/dev/null | grep -E "after|before|need|use|provide" | sed 's/^/  /'
fi

echo ""
echo "=== STEP 5: Service Startup Order ===="
echo ""

info "Expected startup order:"
info "  1. modules (kernel modules)"
info "  2. networking (basic networking - eth0 WAN)"
info "  3. wifi-control (wlan0 UP)"
info "  4. bridge-interfaces (br-* bridges + eth1/eth2)"
info "  5. dnsmasq, sshd, etc."
info "  6. gadnet (main application)"

echo ""
echo "=== OPTIONAL: Start Services Now? ===="
echo ""

printf 'Start services now? (y/N) '
read -r REPLY
case "$REPLY" in
[Yy]*)
    info "Starting wifi-control..."
    if rc-service wifi-control start; then
        success "wifi-control started"
    else
        warn "wifi-control failed to start (check: rc-service wifi-control status)"
    fi

    info "Starting bridge-interfaces..."
    if rc-service bridge-interfaces start; then
        success "bridge-interfaces started"
    else
        warn "bridge-interfaces failed to start (check: rc-service bridge-interfaces status)"
    fi

    if [ -f "/etc/init.d/gadnet" ] && rc-update show default 2>/dev/null | grep -q "gadnet"; then
        info "Starting gadnet..."
        if rc-service gadnet start; then
            success "gadnet started"
        else
            warn "gadnet failed to start (check: rc-service gadnet status)"
        fi
    fi
    ;;
*)
    info "Services will start on next reboot"
    info "To start manually:"
    info "  rc-service wifi-control start"
    info "  rc-service bridge-interfaces start"
    info "  rc-service gadnet start"
    ;;
esac

echo ""
echo "=========================================="
echo "SUMMARY"
echo "=========================================="
echo ""
printf '%bFIXED:%b   %s items\n' "$GREEN" "$NC" "$FIXED"
printf '%bSKIPPED:%b %s items (already OK)\n' "$YELLOW" "$NC" "$SKIPPED"
printf '%bFAILED:%b  %s items\n' "$RED" "$NC" "$FAILED"
echo ""

if [ $FAILED -eq 0 ]; then
    success "All network services are now configured for auto-start!"
    echo ""
    echo "Next steps:"
    echo "  1. Reboot to test auto-start: sudo reboot"
    echo "  2. After reboot, verify: ./scripts/network/check-network-services.sh"
    echo "  3. Check interfaces: ip addr show"
    echo "  4. Check bridges: brctl show"
    exit 0
else
    error "Some fixes failed - please review errors above"
    echo ""
    echo "Manual fixes may be required. Check:"
    echo "  - Are service source files present?"
    echo "  - Do you have write permission to /etc/init.d/?"
    echo "  - Is OpenRC installed?"
    exit 1
fi
