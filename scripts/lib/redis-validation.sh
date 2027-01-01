#!/bin/sh

case "$0" in
    *redis-validation.sh)
        echo "This script should be sourced, not executed directly"
        exit 1
        ;;
esac

if ! type log >/dev/null 2>&1; then
    if [ -n "${GADNET_HOME:-}" ] && [ -f "$GADNET_HOME/scripts/lib/common.sh" ]; then
        COMMON_LIB="$GADNET_HOME/scripts/lib/common.sh"
    elif [ -f "/opt/gadnet/scripts/lib/common.sh" ]; then
        COMMON_LIB="/opt/gadnet/scripts/lib/common.sh"
    elif [ -f "/app/alpine/scripts/lib/common.sh" ]; then
        COMMON_LIB="/app/alpine/scripts/lib/common.sh"
    else
        echo "ERROR: Cannot find common.sh library in any standard location" >&2
        return 1
    fi
    . "$COMMON_LIB"
fi

REDIS_HOST="${REDIS_HOST:-127.0.0.1}"
REDIS_PORT="${REDIS_PORT:-6379}"
REDIS_SOCKET="${REDIS_SOCKET:-/var/run/redis/redis.sock}"
REDIS_CONFIG="${REDIS_CONFIG:-/etc/redis.conf}"
REDIS_LOG="${REDIS_LOG:-/var/log/redis/redis.log}"
REDIS_DATA_DIR="${REDIS_DATA_DIR:-/var/lib/redis}"
REDIS_USER="${REDIS_USER:-redis}"

REDIS_VALIDATION_WARNINGS=0
REDIS_VALIDATION_ERRORS=0

check_redis_package() {
    local result=0

    if command -v redis-server >/dev/null 2>&1; then
        log_ok "Redis server binary found"
    else
        log_error "Redis server binary not found"
        result=1
    fi

    if command -v redis-cli >/dev/null 2>&1; then
        log_ok "Redis CLI binary found"
    else
        log_error "Redis CLI binary not found"
        result=1
    fi

    if apk info -e redis >/dev/null 2>&1; then
        local version=$(apk info redis | grep "^redis-" | head -1)
        log_ok "Redis package installed: $version"
    else
        log_error "Redis package not installed"
        log_info "  Fix: apk add redis"
        result=1
    fi

    return $result
}

check_redis_service() {
    local result=0

    if rc-update show | grep -q "redis.*default"; then
        log_ok "Redis service enabled at boot"
    else
        log_warning "Redis service not enabled at boot"
        log_info "  Fix: rc-update add redis default"
        REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
    fi

    if rc-service redis status >/dev/null 2>&1; then
        log_ok "Redis service is running"
    else
        log_error "Redis service is not running"
        log_info "  Fix: rc-service redis start"
        result=1
    fi

    return $result
}

check_redis_connectivity() {
    local timeout="${1:-5}"
    local result=0

    local redis_password=""

    if [ -f /etc/gadnet/config.env ]; then
        redis_password=$(grep "^ZT_DB_REDIS_PASSWORD=" /etc/gadnet/config.env 2>/dev/null | cut -d'=' -f2)
        if [ -z "$redis_password" ]; then
            redis_password=$(grep "^REDIS_PASSWORD=" /etc/gadnet/config.env 2>/dev/null | cut -d'=' -f2)
        fi
    elif [ -f /etc/gadnet/.redis_password_temp ]; then
        redis_password=$(cat /etc/gadnet/.redis_password_temp 2>/dev/null)
    fi

    if [ -n "$redis_password" ]; then
        if REDISCLI_AUTH="$redis_password" timeout "$timeout" redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" ping 2>/dev/null | grep -q "PONG"; then
            log_ok "Redis responding to PING on $REDIS_HOST:$REDIS_PORT (authenticated)"
            return 0
        fi
    else
        if timeout "$timeout" redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" ping 2>/dev/null | grep -q "PONG"; then
            log_ok "Redis responding to PING on $REDIS_HOST:$REDIS_PORT (no auth)"
            return 0
        fi
    fi

    if [ -S "$REDIS_SOCKET" ]; then
        if [ -n "$redis_password" ]; then
            if REDISCLI_AUTH="$redis_password" timeout "$timeout" redis-cli -s "$REDIS_SOCKET" ping 2>/dev/null | grep -q "PONG"; then
                log_ok "Redis responding to PING via socket: $REDIS_SOCKET (authenticated)"
                return 0
            fi
        else
            if timeout "$timeout" redis-cli -s "$REDIS_SOCKET" ping 2>/dev/null | grep -q "PONG"; then
                log_ok "Redis responding to PING via socket: $REDIS_SOCKET (no auth)"
                return 0
            fi
        fi
    fi

    log_error "Redis not responding (tried TCP and socket)"
    if [ -z "$redis_password" ]; then
        log_error "  No password found - Redis may require authentication"
    fi
    result=1

    return $result
}

check_redis_auth() {
    local result=0

    if [ -n "${REDIS_PASSWORD:-}" ]; then
        export REDISCLI_AUTH="$REDIS_PASSWORD"

        if redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" ping >/dev/null 2>&1; then
            log_ok "Redis authentication successful"
        else
            log_error "Redis authentication failed"
            result=1
        fi

        unset REDISCLI_AUTH
    else
        local auth_error=$(redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" ping 2>&1 | grep -i "NOAUTH\|Authentication")
        if [ -n "$auth_error" ]; then
            log_warning "Redis requires authentication but REDIS_PASSWORD not set"
            REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
        else
            log_ok "Redis accessible without authentication"
        fi
    fi

    return $result
}

check_redis_port() {
    local result=0

    if netstat -tln 2>/dev/null | grep -q ":$REDIS_PORT "; then
        log_ok "Port $REDIS_PORT is listening"

        local pid=$(netstat -tlnp 2>/dev/null | grep ":$REDIS_PORT " | awk '{print $7}' | cut -d'/' -f1)
        if [ -n "$pid" ]; then
            local process=$(ps -p "$pid" -o comm= 2>/dev/null)
            if echo "$process" | grep -q "redis"; then
                log_ok "Redis process (PID: $pid) is using port $REDIS_PORT"
            else
                log_warning "Non-Redis process using port $REDIS_PORT: $process (PID: $pid)"
                REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
            fi
        fi
    else
        log_error "Port $REDIS_PORT is not listening"
        result=1
    fi

    return $result
}

check_redis_config() {
    local result=0

    if [ -f "$REDIS_CONFIG" ]; then
        log_ok "Redis configuration file exists: $REDIS_CONFIG"

        local bind_addr=$(grep "^bind " "$REDIS_CONFIG" 2>/dev/null | head -1)
        if [ -n "$bind_addr" ]; then
            log_info "  Bind address: $bind_addr"
        fi

        local protected=$(grep "^protected-mode " "$REDIS_CONFIG" 2>/dev/null | awk '{print $2}')
        if [ "$protected" = "yes" ]; then
            log_ok "  Protected mode enabled (secure)"
        else
            log_warning "  Protected mode disabled (less secure)"
            REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
        fi

        if grep -q "^requirepass " "$REDIS_CONFIG" 2>/dev/null; then
            log_ok "  Password authentication configured"
        else
            log_warning "  No password configured"
            REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
        fi
    else
        log_error "Redis configuration file not found: $REDIS_CONFIG"
        result=1
    fi

    return $result
}

check_redis_directories() {
    local result=0

    if [ -d "$REDIS_DATA_DIR" ]; then
        log_ok "Redis data directory exists: $REDIS_DATA_DIR"

        local owner=$(stat -c "%U" "$REDIS_DATA_DIR" 2>/dev/null)
        if [ "$owner" = "$REDIS_USER" ]; then
            log_ok "  Correct ownership: $REDIS_USER"
        else
            log_error "  Incorrect ownership: $owner (should be $REDIS_USER)"
            log_info "    Fix: chown -R $REDIS_USER:$REDIS_USER $REDIS_DATA_DIR"
            result=1
        fi

        local perms=$(stat -c "%a" "$REDIS_DATA_DIR" 2>/dev/null)
        if [ "$perms" = "750" ] || [ "$perms" = "755" ]; then
            log_ok "  Correct permissions: $perms"
        else
            log_warning "  Unusual permissions: $perms (expected 750 or 755)"
            REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
        fi
    else
        log_error "Redis data directory not found: $REDIS_DATA_DIR"
        result=1
    fi

    local log_dir=$(dirname "$REDIS_LOG")
    if [ -d "$log_dir" ]; then
        log_ok "Redis log directory exists: $log_dir"
    else
        log_warning "Redis log directory not found: $log_dir"
        REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
    fi

    return $result
}

check_redis_kernel_params() {
    local result=0

    local overcommit=$(sysctl -n vm.overcommit_memory 2>/dev/null)
    if [ "$overcommit" = "1" ]; then
        log_ok "Kernel vm.overcommit_memory = 1 (recommended for Redis)"
    else
        log_warning "Kernel vm.overcommit_memory = $overcommit (Redis recommends 1)"
        log_info "  Fix: sysctl -w vm.overcommit_memory=1"
        log_info "  Permanent: echo 'vm.overcommit_memory=1' >> /etc/sysctl.conf"
        REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
    fi

    if [ -f /sys/kernel/mm/transparent_hugepage/enabled ]; then
        local thp=$(cat /sys/kernel/mm/transparent_hugepage/enabled)
        if echo "$thp" | grep -q "\[never\]"; then
            log_ok "Transparent Huge Pages disabled (recommended for Redis)"
        else
            log_warning "Transparent Huge Pages enabled (Redis recommends disabled)"
            log_info "  Fix: echo never > /sys/kernel/mm/transparent_hugepage/enabled"
            REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
        fi
    fi

    return $result
}

check_redis_operations() {
    local result=0
    local test_key="gadnet:test:$(date +%s)"
    local test_value="test_value_$$"

    local redis_password=""
    if [ -f /etc/gadnet/config.env ]; then
        redis_password=$(grep "^ZT_DB_REDIS_PASSWORD=" /etc/gadnet/config.env 2>/dev/null | cut -d'=' -f2)
        if [ -z "$redis_password" ]; then
            redis_password=$(grep "^REDIS_PASSWORD=" /etc/gadnet/config.env 2>/dev/null | cut -d'=' -f2)
        fi
    elif [ -f /etc/gadnet/.redis_password_temp ]; then
        redis_password=$(cat /etc/gadnet/.redis_password_temp 2>/dev/null)
    fi

    local redis_cmd="redis-cli -h $REDIS_HOST -p $REDIS_PORT"
    if [ -n "$redis_password" ]; then
        export REDISCLI_AUTH="$redis_password"
    fi

    if $redis_cmd SET "$test_key" "$test_value" EX 10 >/dev/null 2>&1; then
        log_ok "Redis SET operation successful"

        local retrieved=$($redis_cmd GET "$test_key" 2>/dev/null)
        if [ "$retrieved" = "$test_value" ]; then
            log_ok "Redis GET operation successful"

            if $redis_cmd DEL "$test_key" >/dev/null 2>&1; then
                log_ok "Redis DEL operation successful"
            else
                log_warning "Redis DEL operation failed"
                REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
            fi
        else
            log_error "Redis GET operation failed (value mismatch)"
            result=1
        fi
    else
        log_error "Redis SET operation failed"
        result=1
    fi

    return $result
}

check_redis_memory() {
    local result=0

    local used_memory=$(redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" INFO memory 2>/dev/null | grep "^used_memory_human:" | cut -d: -f2 | tr -d '\r')

    if [ -n "$used_memory" ]; then
        log_ok "Redis memory usage: $used_memory"

        local used_mb=$(redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" INFO memory 2>/dev/null | grep "^used_memory:" | cut -d: -f2 | tr -d '\r')
        if [ -n "$used_mb" ]; then
            used_mb=$((used_mb / 1024 / 1024))
            if [ "$used_mb" -gt 500 ]; then
                log_warning "High Redis memory usage: ${used_mb}MB"
                REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
            fi
        fi
    else
        log_warning "Cannot retrieve Redis memory information"
        REDIS_VALIDATION_WARNINGS=$((REDIS_VALIDATION_WARNINGS + 1))
    fi

    return $result
}

validate_redis() {
    local level="${1:-basic}"
    local errors=0

    echo ""
    echo "Redis Validation ($level)"
    echo "--------------------"

    if [ "$level" = "first-boot" ]; then
        log_info "First-boot validation: Static configuration checks only"

        check_redis_package || errors=$((errors + 1))

        check_redis_config || errors=$((errors + 1))

        check_redis_directories || errors=$((errors + 1))

        check_redis_kernel_params || errors=$((errors + 1))

        log_info "Skipping runtime checks (service not started during first-boot)"

        REDIS_VALIDATION_ERRORS=$errors
        return $errors
    fi

    check_redis_package || errors=$((errors + 1))
    check_redis_connectivity || errors=$((errors + 1))

    if [ "$level" = "basic" ]; then
        REDIS_VALIDATION_ERRORS=$errors
        return $errors
    fi

    check_redis_service || errors=$((errors + 1))
    check_redis_port || errors=$((errors + 1))
    check_redis_config || errors=$((errors + 1))
    check_redis_operations || errors=$((errors + 1))

    if [ "$level" = "standard" ]; then
        REDIS_VALIDATION_ERRORS=$errors
        return $errors
    fi

    check_redis_auth || errors=$((errors + 1))
    check_redis_directories || errors=$((errors + 1))
    check_redis_kernel_params || errors=$((errors + 1))
    check_redis_memory || errors=$((errors + 1))

    REDIS_VALIDATION_ERRORS=$errors
    return $errors
}

