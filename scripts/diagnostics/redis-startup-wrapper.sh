#!/bin/bash

set -euo pipefail

REDIS_PORT=6379
REDIS_HOST="127.0.0.1"
REDIS_CONFIG="/etc/redis.conf"
REDIS_PIDFILE="/run/redis/redis.pid"
LOG_FILE="/var/log/redis-startup.log"
MAX_RETRIES=3
LOCK_FILE="/var/run/redis-startup.lock"

log() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"
}

error() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] ERROR: $1" | tee -a "$LOG_FILE" >&2
}

cleanup() {
    rm -f "$LOCK_FILE"
}

trap cleanup EXIT

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    log "Another Redis startup is in progress"
    exit 0
fi
echo $$ >&9

log "Starting Redis startup wrapper..."

if pgrep redis-server >/dev/null 2>&1; then
    log "Redis is already running"

    if netstat -tuln 2>/dev/null | grep -q ":$REDIS_PORT "; then
        log "✅ Redis is already running on port $REDIS_PORT"
        exit 0
    else
        log "⚠️  WARNING: Redis is running but not on port $REDIS_PORT"
        log "    Skipping start - manual intervention may be needed"
        log "    Check with: netstat -tulpn | grep redis"
        exit 1
    fi
fi

is_port_free() {
    ! netstat -tuln 2>/dev/null | grep -q ":$1 " && \
    ! lsof -i :$1 >/dev/null 2>&1
}

attempt=1
while [ $attempt -le $MAX_RETRIES ]; do
    log "Attempt $attempt/$MAX_RETRIES to start Redis..."

    if ! is_port_free $REDIS_PORT; then
        error "Port $REDIS_PORT is in use - cannot start Redis"
        error "Manual intervention needed: check 'netstat -tulpn | grep $REDIS_PORT'"
        error "Something is blocking the Redis port - not killing processes"
        exit 1
    fi

    rm -f "$REDIS_PIDFILE" /var/run/redis/redis.pid /var/run/redis.pid 2>/dev/null || true

    mkdir -p /run/redis
    chown redis:redis /run/redis 2>/dev/null || true

    log "Starting Redis server..."
    if redis-server "$REDIS_CONFIG" --daemonize yes --pidfile "$REDIS_PIDFILE"; then
        sleep 2

        if pgrep redis-server >/dev/null 2>&1; then
            if netstat -tuln 2>/dev/null | grep -q ":$REDIS_PORT "; then
                log "✅ Redis started successfully and listening on port $REDIS_PORT"

                if command -v redis-cli >/dev/null 2>&1; then
                    REDIS_PASS=$(grep "^requirepass " "$REDIS_CONFIG" 2>/dev/null | awk '{print $2}') || REDIS_PASS=""
                    if [ -n "$REDIS_PASS" ]; then
                        if REDISCLI_AUTH="$REDIS_PASS" redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" ping >/dev/null 2>&1; then
                            log "✅ Redis connectivity test passed"
                        else
                            log "⚠️ Redis is running but connectivity test failed"
                        fi
                    else
                        if redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" ping >/dev/null 2>&1; then
                            log "✅ Redis connectivity test passed (no auth)"
                        fi
                    fi
                fi

                exit 0
            else
                error "Redis started but not listening on port $REDIS_PORT"
                error "Process exists but port not bound - configuration issue"
            fi
        else
            error "Redis failed to start (process not found)"
        fi
    else
        error "redis-server command failed"
    fi

    if [ $attempt -lt $MAX_RETRIES ]; then
        wait_time=$((2 ** $attempt))
        log "Waiting ${wait_time}s before retry..."
        sleep $wait_time
    fi

    attempt=$((attempt + 1))
done

error "Failed to start Redis after $MAX_RETRIES attempts"
exit 1