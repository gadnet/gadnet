#!/bin/sh

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
case "$SCRIPT_DIR" in
    */router/scripts/maintenance) . "$SCRIPT_DIR/../../../scripts/lib/common.sh" ;;
    *)
        if [ -f "$SCRIPT_DIR/../../lib/common.sh" ]; then
            . "$SCRIPT_DIR/../../lib/common.sh"
        else
            . /opt/gadnet/scripts/lib/common.sh
        fi
        ;;
esac

if [ "$(id -u)" -ne 0 ]; then
    log_error "This script must be run as root"
    exit 1
fi

log_info "Verifying Redis boot configuration..."

log_info "Checking if Redis is installed..."
if ! apk info -e redis >/dev/null 2>&1; then
    log_error "Redis is NOT installed!"
    log_info "Installing Redis..."
    if apk add --no-cache redis; then
        log_info "Redis installed successfully"
    else
        log_error "Failed to install Redis"
        exit 1
    fi
else
    log_info "✓ Redis is installed"
fi

log_info "Checking Redis binary..."
if [ ! -x /usr/bin/redis-server ]; then
    log_error "Redis server binary not found or not executable!"
    log_error "This indicates a broken installation"
    log_info "Reinstalling Redis..."
    apk del redis 2>/dev/null || true
    apk add --no-cache redis
else
    log_info "✓ Redis binary exists and is executable"
fi

log_info "Checking Redis configuration..."
if [ ! -f /etc/redis.conf ]; then
    log_error "Redis configuration file (/etc/redis.conf) is missing!"
    log_error "Refusing to synthesize a config: a default here would be"
    log_error "unauthenticated and diverge from the canonical hardened config."
    log_error "Re-run the first-boot Redis provisioner instead:"
    log_error "  scripts/deployment/first-boot/lib/apps/redis.sh"
    exit 1
else
    log_info "✓ Redis configuration exists"
fi

log_info "Checking Redis data directory..."
if [ ! -d /var/lib/redis ]; then
    log_warn "Redis data directory missing, creating..."
    mkdir -p /var/lib/redis
    chown redis:redis /var/lib/redis
    chmod 750 /var/lib/redis
else
    log_info "✓ Redis data directory exists"
fi

if [ "$(stat -c %U:%G /var/lib/redis)" != "redis:redis" ]; then
    log_warn "Fixing Redis data directory permissions..."
    chown redis:redis /var/lib/redis
fi

log_info "Checking Redis log directory..."
if [ ! -d /var/log/redis ]; then
    log_warn "Redis log directory missing, creating..."
    mkdir -p /var/log/redis
    chown redis:redis /var/log/redis
else
    log_info "✓ Redis log directory exists"
fi

log_info "Checking Redis pid directory..."
if [ ! -d /var/run/redis ]; then
    log_warn "Redis pid directory missing, creating..."
    mkdir -p /var/run/redis
    chown redis:redis /var/run/redis
else
    log_info "✓ Redis pid directory exists"
fi

log_info "Checking Redis service script..."
if [ ! -f /etc/init.d/redis ]; then
    log_error "Redis service script missing!"
    log_error "This is unusual - the redis package should provide this"
    log_info "Attempting to reinstall Redis package..."
    apk del redis 2>/dev/null || true
    apk add --no-cache redis

    if [ ! -f /etc/init.d/redis ]; then
        log_error "Redis service script still missing after reinstall!"
        log_error "System may have a broken package database"
        exit 1
    fi
else
    log_info "✓ Redis service script exists"
fi

log_info "Checking if Redis is enabled at boot..."
if ! rc-update show | grep -q "redis.*default"; then
    log_warn "Redis is NOT enabled in default runlevel!"
    log_info "Enabling Redis in default runlevel..."

    if rc-update add redis default; then
        log_info "✓ Redis enabled in default runlevel"
    else
        log_error "Failed to enable Redis in default runlevel"
        exit 1
    fi
else
    log_info "✓ Redis is enabled in default runlevel"
fi

log_info "Checking Redis service dependencies..."
if command -v rc-service >/dev/null 2>&1; then
    deps=$(rc-service redis depend 2>/dev/null | grep "need" || true)
    if [ -n "$deps" ]; then
        log_info "Redis dependencies: $deps"
    fi
fi

log_info "Checking Redis service status..."
if rc-service redis status >/dev/null 2>&1; then
    log_info "✓ Redis service is running"
else
    log_warn "Redis service is not running"
    log_info "Attempting to start Redis..."

    if [ -f /var/run/redis/redis.pid ]; then
        pid=$(cat /var/run/redis/redis.pid 2>/dev/null || echo "")
        if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
            log_info "Removing stale pid file..."
            rm -f /var/run/redis/redis.pid
        fi
    fi

    if rc-service redis start; then
        log_info "✓ Redis started successfully"
    else
        log_error "Failed to start Redis!"
        log_error "Check /var/log/redis/redis.log for errors"

        if [ -f /var/log/redis/redis.log ]; then
            log_error "Last 10 lines of Redis log:"
            tail -10 /var/log/redis/redis.log
        fi
        exit 1
    fi
fi

log_info "Testing Redis connectivity..."
if command -v redis-cli >/dev/null 2>&1; then
    if redis-cli ping >/dev/null 2>&1; then
        log_info "✓ Redis is responding to commands"
    else
        log_error "Redis is not responding to commands!"
        log_error "Service may be misconfigured"
        exit 1
    fi
else
    log_warn "redis-cli not found, skipping connectivity test"
fi

echo ""
log_info "================================="
log_info "Redis Boot Configuration Summary"
log_info "================================="
log_info "✓ Redis package installed"
log_info "✓ Redis binary executable"
log_info "✓ Redis configuration present"
log_info "✓ Redis data directory configured"
log_info "✓ Redis enabled in default runlevel"
log_info "✓ Redis service operational"
echo ""
log_info "Redis is properly configured to start at boot!"
log_info "The 'gadnet' service should now be able to start successfully."

echo ""
log_info "Services that will start in 'default' runlevel:"
rc-update show default | grep -E "redis|gadnet|bridge-interfaces" || true

exit 0
