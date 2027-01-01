#!/bin/bash

REDIS_SETUP_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$REDIS_SETUP_SCRIPT_DIR/../../config.sh" ]; then
    source "$REDIS_SETUP_SCRIPT_DIR/../../config.sh"
fi

set -e

setup_redis() {
    info "[MOUNT] Configuring Redis..."

    _redis_checkpoint() {
        local ckpt="$1"
        log "INFO" "[PHASE10-CKPT] $ckpt"
        echo "gadnet-phase10: $ckpt" > /dev/kmsg 2>/dev/null || true
        sync_logs_immediate "phase10_$ckpt" 2>/dev/null || true
    }

    local REDIS_TEMP_DIR="/run/gadnet"
    local REDIS_TEMP_FILE="${REDIS_TEMP_DIR}/redis_password"
    export GADNET_REDIS_TEMP_FILE="${REDIS_TEMP_FILE}"

    if [ -f /etc/gadnet/.redis_password_temp ]; then
        warn "Found stale Redis password temp file in old location (/etc/gadnet)"
        info "  Securely deleting old temp file before creating fresh one..."
        shred -u /etc/gadnet/.redis_password_temp 2>/dev/null || rm -f /etc/gadnet/.redis_password_temp
        info "  [OK] Old temp file removed"
    fi

    if [ -f /tmp/gadnet-secrets/redis_password ]; then
        warn "Found stale Redis password in deprecated location (/tmp)"
        rm -f /tmp/gadnet-secrets/redis_password 2>/dev/null || true
        rmdir /tmp/gadnet-secrets 2>/dev/null || true
    fi

    if [ -f "${REDIS_TEMP_FILE}" ]; then
        warn "Found stale Redis password temp file from failed previous run"
        info "  Securely deleting old temp file before creating fresh one..."
        rm -f "${REDIS_TEMP_FILE}" 2>/dev/null || true
        info "  [OK] Old temp file removed - will create fresh password"
    fi

    mkdir -p "${REDIS_TEMP_DIR}"
    chmod 700 "${REDIS_TEMP_DIR}"
    chown root:root "${REDIS_TEMP_DIR}"

    if [ -f "/opt/gadnet/scripts/lib/redis-validation.sh" ]; then
        . "/opt/gadnet/scripts/lib/redis-validation.sh"
    else
        warn "Redis validation module not found - continuing without unified validation"
    fi

    _redis_checkpoint "pre_port_check"
    info "[CHECK] Checking if port 6379 is available..."

    if command -v netstat >/dev/null 2>&1; then
        if timeout 5 netstat -tuln 2>/dev/null | grep -q ":6379 "; then
            warn "[WARN]  WARNING: Port 6379 is already in use!"
            warn "    This is unexpected during first boot (fresh install)"
            warn "    Redis configuration will continue anyway"
            warn "    If Redis fails to start later, check: netstat -tulpn | grep 6379"
        else
            info "[OK] Port 6379 is available"
        fi
    fi

    info "[CONFIG] Cleaning up stale Redis PID files..."
    if ! rm -f /var/run/redis.pid 2>&1; then
        warn "Could not remove /var/run/redis.pid (may not exist or permission issue)"
    fi
    if ! rm -f /var/run/redis/redis.pid 2>&1; then
        warn "Could not remove /var/run/redis/redis.pid (may not exist or permission issue)"
    fi
    if ! rm -f /run/redis.pid 2>&1; then
        warn "Could not remove /run/redis.pid (may not exist or permission issue)"
    fi
    info "[OK] Redis PID cleanup completed"

    info "[CONFIG] Disabling system Redis services to prevent conflicts..."

    if timeout 5 rc-update show 2>/dev/null | grep -q "redis "; then
        log "INFO" "Found Redis in runlevels - removing to prevent auto-start..."
        if ! rc-update del redis boot 2>&1; then
            debug "Redis not in boot runlevel or already removed"
        fi
        if ! rc-update del redis default 2>&1; then
            debug "Redis not in default runlevel or already removed"
        fi
        if ! rc-update del redis sysinit 2>&1; then
            debug "Redis not in sysinit runlevel or already removed"
        fi
        info "System Redis service removed from all runlevels"
    fi

    if timeout 5 rc-update show 2>/dev/null | grep -q "redis-server "; then
        log "INFO" "Found redis-server in runlevels - removing..."
        if ! rc-update del redis-server boot 2>&1; then
            debug "redis-server not in boot runlevel or already removed"
        fi
        if ! rc-update del redis-server default 2>&1; then
            debug "redis-server not in default runlevel or already removed"
        fi
        if ! rc-update del redis-server sysinit 2>&1; then
            debug "redis-server not in sysinit runlevel or already removed"
        fi
        info "redis-server service removed from all runlevels"
    fi

    touch /etc/gadnet/.redis-managed-by-gadnet
    chmod 644 /etc/gadnet/.redis-managed-by-gadnet
    echo "GADNET manages its own Redis instance - system Redis disabled" > /etc/gadnet/.redis-managed-by-gadnet

    mkdir -p /run/redis
    chown redis:redis /run/redis
    chmod 755 /run/redis
    info "Redis runtime directory created: /run/redis"

    mkdir -p "${REDIS_DATA_DIR}"
    chown "${REDIS_USER}:${REDIS_GROUP}" "${REDIS_DATA_DIR}"
    chmod 750 "${REDIS_DATA_DIR}"
    info "Redis data directory created: ${REDIS_DATA_DIR}"

    _redis_checkpoint "pre_lbu_include"
    if [ -f /etc/lbu/lbu.conf ]; then
        if timeout 30 lbu include "${REDIS_DATA_DIR}" 2>&1; then
            info "[OK] Added ${REDIS_DATA_DIR} to LBU overlay (REDIS-BACKUP-01)"
            info "  [INFO] lbu commit deferred to Stage 1 finalization to prevent SD I/O bottleneck"
        else
            warn "lbu include ${REDIS_DATA_DIR} failed or timed out — Redis data may not survive reboot"
        fi
    else
        info "  LBU not configured (non-diskless install) — skipping data dir include"
    fi

    REDIS_LOG_DIR="$(dirname "${REDIS_LOG_FILE}")"
    mkdir -p "${REDIS_LOG_DIR}"
    chown "${REDIS_USER}:${REDIS_GROUP}" "${REDIS_LOG_DIR}"
    chmod 750 "${REDIS_LOG_DIR}"

    touch "${REDIS_LOG_FILE}"
    touch "${REDIS_LOG_DIR}/redis-error.log"
    chown "${REDIS_USER}:${REDIS_GROUP}" "${REDIS_LOG_FILE}" "${REDIS_LOG_DIR}/redis-error.log"
    chmod 644 "${REDIS_LOG_FILE}" "${REDIS_LOG_DIR}/redis-error.log"
    info "Redis log directory created: ${REDIS_LOG_DIR}/"
    info "  -> redis.log and redis-error.log initialized"

    local mem_kb mem_mb maxmem_sku
    mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo "")
    if [ -n "$mem_kb" ] && [ "$mem_kb" -gt 0 ] 2>/dev/null; then
        mem_mb=$(( mem_kb / 1024 ))
        if [ "$mem_mb" -ge 7000 ]; then
            maxmem_sku="768mb"
        elif [ "$mem_mb" -ge 3500 ]; then
            maxmem_sku="256mb"
        else
            maxmem_sku="128mb"
        fi
        info "Redis maxmemory: ${maxmem_sku} (detected MemTotal=${mem_mb} MiB, SKU-aware)"
    else
        maxmem_sku="${REDIS_MAXMEMORY:-256mb}"
        warn "Could not read MemTotal — Redis maxmemory falls back to ${maxmem_sku}"
    fi

    local _redis_disk_free_mb
    _redis_disk_free_mb=$(df -m "${REDIS_DATA_DIR}" 2>/dev/null | awk 'NR==2{print $4}') || true
    if [ -z "$_redis_disk_free_mb" ] || ! [ "$_redis_disk_free_mb" -gt 0 ] 2>/dev/null; then
        warn "Could not determine disk free for ${REDIS_DATA_DIR} - using static AOF settings"
        _redis_disk_free_mb=0
    fi
    local _aof_floor_mb="${REDIS_AOF_REWRITE_MIN_MB:-64}"
    local _aof_min_free_mb="${REDIS_AOF_MIN_FREE_MB:-512}"
    local _aof_rewrite_pct="${REDIS_AOF_REWRITE_PCT:-${REDIS_AUTO_AOF_REWRITE_PERCENTAGE:-100}}"
    local _aof_rewrite_min_mb="$_aof_floor_mb"
    if [ "$_redis_disk_free_mb" -gt 0 ]; then
        local _disk_cap_mb=$(( _redis_disk_free_mb / 20 ))
        if [ "$_disk_cap_mb" -gt 0 ] && [ "$_aof_floor_mb" -gt "$_disk_cap_mb" ]; then
            _aof_rewrite_min_mb="$_disk_cap_mb"
            info "AOF rewrite floor capped to ${_aof_rewrite_min_mb}mb (disk free / 20 = ${_disk_cap_mb}mb)"
        fi
    fi
    local _aof_enabled="${REDIS_APPENDONLY:-yes}"
    if [ "$_redis_disk_free_mb" -gt 0 ] && [ "$_redis_disk_free_mb" -lt "$_aof_min_free_mb" ]; then
        warn "Disk free ${_redis_disk_free_mb}mb < REDIS_AOF_MIN_FREE_MB=${_aof_min_free_mb}mb"
        warn "Disabling AOF (RDB-only fallback) to prevent ENOSPC at runtime"
        _aof_enabled="no"
    fi
    info "Redis persistence: appendonly=${_aof_enabled} rewrite-min=${_aof_rewrite_min_mb}mb rewrite-pct=${_aof_rewrite_pct}"

    cat > /etc/redis.conf << EOF
# Redis configuration for GADNET Zero Trust Router
# Version: Redis 8.x | Hardware: Raspberry Pi 5 (4 cores, 4-8GB RAM)
# Optimized for: Security, Performance, Durability, Monitoring

# Network Configuration
# REDIS-CONFIG-04: bind on both IPv4 and IPv6 loopback. Pre-fix the
# 'bind 127.0.0.1' line refused IPv6 loopback; any future tooling that
# resolves "localhost" to ::1 first (Python getaddrinfo with IPv6 up,
# Node.js, etc.) silently lost connectivity.
bind ${REDIS_BIND_ADDRESSES:-${REDIS_HOST}}
port ${REDIS_PORT}
timeout ${REDIS_TIMEOUT}

# Connection handling
tcp-keepalive ${REDIS_TCP_KEEPALIVE}
tcp-backlog ${REDIS_TCP_BACKLOG}

# ═══════════════════════════════════════════════════════════════════════════
# Process Management - OpenRC supervision (foreground mode, no pidfile conflict)
# daemonize no: OpenRC backgrounds process | supervised auto: auto-detect init system
# No pidfile directive: OpenRC manages /run/redis/redis.pid (Alpine issues #9113, #9146)
daemonize ${REDIS_DAEMONIZE}
supervised ${REDIS_SUPERVISED}

# maxclients limit: Alpine ulimit 4096 - 32 (Redis overhead) = 4064
maxclients ${REDIS_MAXCLIENTS}

# Security Configuration
requirepass REDIS_PASSWORD_PLACEHOLDER
protected-mode ${REDIS_PROTECTED_MODE}

# REDIS-CONFIG-01: ACL deny-list per Redis 8 Security docs.
# rename-command is deprecated and may be removed in a future Redis
# release; the ACL deny-list (-@dangerous) is the long-term shield.
# +@all grants every other category; -@dangerous denies FLUSHALL,
# FLUSHDB, KEYS, DEBUG, MIGRATE, SAVE, BGSAVE, BGREWRITEAOF,
# RESTORE, SHUTDOWN, REPLICAOF, MONITOR, ACL (RESET), CLIENT KILL,
# CLUSTER, MODULE, CONFIG, SCRIPT (FLUSH/KILL).
# https://redis.io/docs/latest/operate/oss_and_stack/management/security/
user default on >REDIS_PASSWORD_PLACEHOLDER ~* &* +@all -@dangerous

# REDIS-CONFIG-02 (2026-05-23, updated 2026-05-24): least-privilege
# user for the FastAPI pool. 'default' stays on for 'redis-cli'
# break-glass from the redis system account; 'gadnet-app' is what the
# app process binds with. Drops @admin (ACL/CLIENT KILL/CONFIG) on top
# of the @dangerous deny-list. @scripting (EVAL/EVALSHA/SCRIPT LOAD)
# stays GRANTED via +@all because api/core/database.py:execute_lua is
# used by api/certificates/network/ip_binding.py:1416 for atomic
# admin static-IP reservation (and other pipeline call-sites).
# Pre-fix the user carried '-@scripting' based on a comment claim that
# EVAL was unused — incident 2026-05-24 15:27:53 proved that wrong
# when the certificate-setup flow hit 'User gadnet-app has no
# permissions to run the eval command'. @dangerous still blocks the
# destructive subset of @scripting (SCRIPT FLUSH/KILL).
# Threat model: an attacker who reads /etc/redis.conf or exfiltrates
# config.env gets the app credential — they must NOT be able to
# rewrite the ACL (-@admin) or run destructive commands (-@dangerous
# blocks FLUSHALL/FLUSHDB/KEYS/CONFIG/SHUTDOWN/MONITOR/DEBUG/RESTORE/
# MIGRATE/REPLICAOF/MODULE/CLUSTER plus SCRIPT FLUSH/KILL). The
# break-glass admin credential lives only in /etc/redis.conf
# (mode 0640 root:gadnet), never in config.env.
# Trailing '+info' re-grants the read-only INFO command (Redis tags it
# @dangerous, so -@dangerous strips it). Required by
# api/core/database.py server-version detection + _verify_persistence
# (INFO persistence). Same left-to-right re-grant pattern as the EVAL
# walk-back above; INFO exposes server stats only, no data access.
# Trailing '+bgsave' (2026-09-18, D17-02 in
# audit-reports/device-forensics-2026-09-17-shutdown.md): the pre-power
# state flush (api/admin/routes/system_control.py) asks for a consistent
# dump.rdb via DatabaseManager.snapshot_to_disk() before the lbu commit.
# BGSAVE sits in @dangerous, so from 2026-07-02 (when the snapshot step
# was added) to this fix the step failed on every UI shutdown/reboot and
# raised a HIGH 'power_flush_degraded' alert that blamed the SD card. A
# background save reads the keyspace it already serves and writes only
# the RDB the server owns - no data exposure, nothing destructive.
# LASTSAVE (@admin) stays denied; the snapshot polls INFO persistence
# (rdb_last_save_time) instead.
user gadnet-app on >REDIS_APP_PASSWORD_PLACEHOLDER ~* &* +@all -@dangerous -@admin +info +bgsave

# SECURITY: Rename dangerous commands as defense-in-depth alongside the
# ACL above. REDIS-CONFIG-02: per-device random suffixes generated at
# first-boot — pre-fix the suffixes were static across every shipped
# image, so a single reverse-engineered router exposed the rename for
# all of them. CONFIG_RENAME_SUFFIX and SHUTDOWN_RENAME_SUFFIX are
# replaced via sed below.
rename-command FLUSHDB ""
rename-command FLUSHALL ""
rename-command KEYS ""
rename-command CONFIG "CONFIG_CONFIG_RENAME_SUFFIX"
rename-command SHUTDOWN "SHUTDOWN_SHUTDOWN_RENAME_SUFFIX"
rename-command DEBUG ""
# REDIS-CONFIG-03 (2026-07-24): hard-disable RESTORE + RESTORE-ASKING as
# defense-in-depth on top of the -@dangerous ACL (RESTORE is already in
# @dangerous). The Redis emergency updates of 2026-07-23 fixed two RCE paths
# — the Streams shared-NACK use-after-free and the RedisBloom TDigest RDB
# out-of-bounds write — and BOTH require an authenticated RESTORE of a crafted
# serialized object as the entry point. The vendor advisory: 'Restricting
# RESTORE cuts off both disclosed paths'. GADNET never issues RESTORE/DUMP
# (grep of api/ + scripts/ on 2026-07-24 found zero call-sites; the only
# .restore() hits are canvas ctx.restore() in JS and cert/ML backup helpers),
# so disabling it costs nothing. RESTORE-ASKING is the cluster-mode sibling,
# disabled for parity even though cluster-enabled is off.
rename-command RESTORE ""
rename-command RESTORE-ASKING ""

# Client output buffer limits (prevents OOM attacks)
client-output-buffer-limit normal 0 0 0
client-output-buffer-limit replica 256mb 64mb 60
client-output-buffer-limit pubsub 32mb 8mb 60

# ═══════════════════════════════════════════════════════════════════════════
# PERSISTENCE CONFIGURATION - RDB Snapshots
# ═══════════════════════════════════════════════════════════════════════════
# Parse REDIS_SAVE_POLICY from system.conf and generate save directives
# Format: "900 1 300 10 60 10000" -> save 900 1, save 300 10, save 60 10000
$(set -- ${REDIS_SAVE_POLICY}; while [ $# -ge 2 ]; do echo "save $1 $2"; shift 2; done)
rdbcompression yes
rdbchecksum yes
dbfilename ${REDIS_DBFILENAME}
dir ${REDIS_DATA_DIR}

# PERFORMANCE: Reduce I/O spikes during RDB saves
# Incrementally sync RDB file to disk instead of all at once
rdb-save-incremental-fsync yes

# ═══════════════════════════════════════════════════════════════════════════
# PERSISTENCE CONFIGURATION - AOF (Append-Only File)
# ═══════════════════════════════════════════════════════════════════════════
# CRITICAL: Prevents data loss on crashes (max 1 second of data loss).
# AOF mode and rewrite floor are computed from disk free space at first
# boot (see _aof_enabled / _aof_rewrite_min_mb above) so the AOF cannot
# eat the partition on a constrained card.
appendonly ${_aof_enabled}
appendfilename "${REDIS_APPENDFILENAME}"
# REDIS-PERSIST-01: Redis 7.0+ multi-part AOF stores files inside this
# directory instead of a single flat file. Make the directory name
# explicit so backup tooling, the init.d persistence-files-found check,
# and any future Redis change in the default cannot drift apart.
appenddirname "appendonlydir"
appendfsync ${REDIS_APPENDFSYNC}
auto-aof-rewrite-percentage ${_aof_rewrite_pct}
auto-aof-rewrite-min-size ${_aof_rewrite_min_mb}mb

# PERFORMANCE: Incremental fsync during AOF rewrite
# Reduces I/O spikes and improves responsiveness
aof-rewrite-incremental-fsync yes

# HYBRID PERSISTENCE: Use RDB format for AOF rewrite preamble
# Faster loading times and smaller AOF files (Redis 4.0+)
aof-use-rdb-preamble yes

# ═══════════════════════════════════════════════════════════════════════════
# MEMORY MANAGEMENT
# ═══════════════════════════════════════════════════════════════════════════
maxmemory REDIS_MAXMEMORY_PLACEHOLDER
maxmemory-policy ${REDIS_MAXMEMORY_POLICY}

# PERFORMANCE: Improved LRU algorithm precision
# Higher values = more accurate LRU, but slightly slower eviction
# Default is 5, we use 10 for better accuracy on RPi 5
maxmemory-samples ${REDIS_MAXMEMORY_SAMPLES}

# PERFORMANCE: Active memory defragmentation (Redis 4.0+)
# Reduces memory fragmentation over time
# DISABLED: Requires Redis compiled with jemalloc (not available in this build)
activedefrag no
active-defrag-ignore-bytes 100mb
active-defrag-threshold-lower 10
active-defrag-threshold-upper 100
active-defrag-cycle-min 5
active-defrag-cycle-max 75

# ═══════════════════════════════════════════════════════════════════════════
# PERFORMANCE OPTIMIZATIONS - THREADING (Redis 6.0+)
# ═══════════════════════════════════════════════════════════════════════════
# CRITICAL: io-threads provides up to 112% throughput increase on Redis 8.0
# Raspberry Pi 5 has 4 cores - use 3 threads (leave 1 core for main thread)
# Rule of thumb: Use (CPU cores - 1) for io-threads, max 4 recommended
io-threads ${REDIS_IO_THREADS}
io-threads-do-reads ${REDIS_IO_THREADS_DO_READS}

# Thread affinity (Redis 7.0+) - bind threads to specific CPU cores
# This is optional and may not work on all systems
# server_cpulist 0-3
# bio_cpulist 0-1
# aof_rewrite_cpulist 2-3
# bgsave_cpulist 2-3

# ═══════════════════════════════════════════════════════════════════════════
# PERFORMANCE OPTIMIZATIONS - LAZY FREEING (Redis 4.0+)
# ═══════════════════════════════════════════════════════════════════════════
# CRITICAL: Prevents blocking on large key deletions
# Performs expensive operations (DEL, FLUSH) in background threads
lazyfree-lazy-eviction ${REDIS_LAZYFREE_LAZY_EVICTION}
lazyfree-lazy-expire ${REDIS_LAZYFREE_LAZY_EXPIRE}
lazyfree-lazy-server-del yes
replica-lazy-flush yes

# PERFORMANCE: Active rehashing of main hash table
# Helps maintain good hash table performance
activerehashing yes

# ═══════════════════════════════════════════════════════════════════════════
# MONITORING AND DIAGNOSTICS
# ═══════════════════════════════════════════════════════════════════════════
# Logging configuration
# NOTE: Log directory /var/log/redis/ is created by first-boot setup
# OpenRC init script redirects stdout/stderr to redis.log and redis-error.log
logfile ${REDIS_LOG_FILE}
loglevel ${REDIS_LOGLEVEL}
# No syslog copy: logfile above already keeps every line, and the duplicate
# (a background-save pair every 5 minutes) was 590 lines a night in
# /var/log/messages, pushing boot evidence out of its rotation.
syslog-enabled no
syslog-ident redis

# SLOWLOG: Track slow queries (> 10ms)
# Helps identify performance bottlenecks
slowlog-log-slower-than ${REDIS_SLOWLOG_LOG_SLOWER_THAN}
slowlog-max-len ${REDIS_SLOWLOG_MAX_LEN}

# LATENCY MONITOR: Track latency spikes (> 100ms)
# Essential for diagnosing performance issues
latency-monitor-threshold ${REDIS_LATENCY_MONITOR_THRESHOLD}

# Stats refresh interval
hz 10

# ═══════════════════════════════════════════════════════════════════════════
# ADVANCED CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════
# Database count (default 16, we use 1 to reduce memory overhead)
databases ${REDIS_DATABASES}

# Stop writes if bgsave/bgrewriteaof fails (safety)
stop-writes-on-bgsave-error yes

# Hash table optimization (reduces memory fragmentation)
# BACKWARD COMPATIBILITY: Using ziplist parameters for Redis 6.x, 7.x, 8.x
# Note: Redis 7.0+ renamed ziplist to listpack, but ziplist params still work as aliases

# Hash data structure optimization
hash-max-ziplist-entries 512
hash-max-ziplist-value 64

# List data structure optimization
list-max-ziplist-size -2

# Set data structure optimization (unchanged - uses intset in all versions)
set-max-intset-entries 512

# Sorted Set data structure optimization
zset-max-ziplist-entries 128
zset-max-ziplist-value 64

# HyperLogLog sparse representation limits
hll-sparse-max-bytes 3000

# Stream data structure optimization
stream-node-max-bytes 4096
stream-node-max-entries 100

# LFU (Least Frequently Used) decay time (for maxmemory-policy *lfu)
# Not used with allkeys-lru, but configured for future flexibility
lfu-log-factor 10
lfu-decay-time 1

# ═══════════════════════════════════════════════════════════════════════════
# REPLICATION (for future use with Redis Sentinel/Cluster)
# ═══════════════════════════════════════════════════════════════════════════
# Currently disabled for standalone deployment
# Uncomment if setting up replication:
# replicaof <masterip> <masterport>
# masterauth <master-password>

# Replica serves read-only queries during sync
replica-serve-stale-data yes
replica-read-only yes

# Replication timeout
repl-timeout 60

# Disable TCP_NODELAY for replication to save bandwidth
repl-disable-tcp-nodelay no

# Replication backlog size (for partial resynchronization)
repl-backlog-size 64mb
repl-backlog-ttl 3600

# ═══════════════════════════════════════════════════════════════════════════
# LUA SCRIPTING LIMITS
# ═══════════════════════════════════════════════════════════════════════════
# Maximum execution time for Lua scripts (milliseconds)
# 0 = unlimited, 5000 = 5 seconds (recommended for safety)
lua-time-limit 5000

# ═══════════════════════════════════════════════════════════════════════════
# CLUSTER MODE (disabled for standalone deployment)
# ═══════════════════════════════════════════════════════════════════════════
# cluster-enabled no

# ═══════════════════════════════════════════════════════════════════════════
# MODULES (Redis 8.0+ Query Engine)
# ═══════════════════════════════════════════════════════════════════════════
# Redis 8.0 includes built-in modules: Search, JSON, Time Series, etc.
# These are automatically available if Redis 8.0+ is installed
# No additional configuration needed - modules are loaded on demand

# Example usage (if Redis 8.0+ with modules):
# FT.CREATE myindex ... (Full-text search)
# JSON.SET mykey ... (JSON operations)
# TS.CREATE myts ... (Time series)

# ═══════════════════════════════════════════════════════════════════════════
# END OF CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════
EOF

    if [ ! -e /dev/hwrng ]; then
        warn "[PHASE10] /dev/hwrng absent — HWRNG may not be loaded"
    fi
    if [ -r /sys/class/misc/hw_random/rng_current ]; then
        local _rng_current
        _rng_current=$(cat /sys/class/misc/hw_random/rng_current 2>/dev/null || echo "unknown")
        log "INFO" "[PHASE10] HWRNG current: ${_rng_current}"
    fi
    if [ -r /proc/sys/kernel/random/entropy_avail ]; then
        local _entropy
        _entropy=$(cat /proc/sys/kernel/random/entropy_avail 2>/dev/null || echo "0")
        log "INFO" "[PHASE10] Kernel entropy_avail: ${_entropy}"
    fi
    local _dmesg_out
    _dmesg_out=$(dmesg 2>/dev/null || true)
    if case "$_dmesg_out" in *"crng init done"*) true ;; *) false ;; esac; then
        log "INFO" "[PHASE10] CRNG init done (per dmesg)"
    else
        warn "[PHASE10] CRNG init NOT confirmed in dmesg — openssl rand may block"
    fi

    _redis_checkpoint "pre_openssl_rand"

    local rand_tmp
    rand_tmp=$(mktemp /run/gadnet/.rand.XXXXXX 2>/dev/null) || rand_tmp="/run/gadnet/.rand.fallback"
    trap 'rm -f "$rand_tmp"' RETURN

    info "Generating secure Redis password (URL-safe, 40 chars)..."
    if ! head -c 32 /dev/urandom | base64 > "$rand_tmp" 2>/dev/null; then
        emergency_log "ERROR" "Phase 10: urandom read failed"
        sync_logs_immediate "phase10_urandom_fail" "full" || true
        rm -f "$rand_tmp"
        return 1
    fi
    local redis_password
    redis_password=$(tr -d '/+=\n' < "$rand_tmp" | head -c 40) || true
    rm -f "$rand_tmp"

    info "Generating secure Redis app password (URL-safe, 40 chars)..."
    if ! head -c 32 /dev/urandom | base64 > "$rand_tmp" 2>/dev/null; then
        emergency_log "ERROR" "Phase 10: urandom read failed"
        sync_logs_immediate "phase10_urandom_fail" "full" || true
        rm -f "$rand_tmp"
        return 1
    fi
    local redis_app_password
    redis_app_password=$(tr -d '/+=\n' < "$rand_tmp" | head -c 40) || true
    rm -f "$rand_tmp"

    _redis_checkpoint "pre_sed_replace"
    sed -i "s|REDIS_PASSWORD_PLACEHOLDER|$redis_password|g" "${REDIS_CONF}"
    sed -i "s|REDIS_APP_PASSWORD_PLACEHOLDER|$redis_app_password|g" "${REDIS_CONF}"

    sed -i "s|REDIS_MAXMEMORY_PLACEHOLDER|${maxmem_sku}|g" "${REDIS_CONF}"

    if ! head -c 16 /dev/urandom | base64 > "$rand_tmp" 2>/dev/null; then
        emergency_log "ERROR" "Phase 10: urandom read (CONFIG suffix) failed"
        sync_logs_immediate "phase10_urandom_fail" "full" || true
        rm -f "$rand_tmp"
        return 1
    fi
    local config_rename_suffix
    config_rename_suffix=$(tr -dc 'a-zA-Z0-9' < "$rand_tmp" | head -c 12) || true
    rm -f "$rand_tmp"

    if ! head -c 16 /dev/urandom | base64 > "$rand_tmp" 2>/dev/null; then
        emergency_log "ERROR" "Phase 10: urandom read (SHUTDOWN suffix) failed"
        sync_logs_immediate "phase10_urandom_fail" "full" || true
        rm -f "$rand_tmp"
        return 1
    fi
    local shutdown_rename_suffix
    shutdown_rename_suffix=$(tr -dc 'a-zA-Z0-9' < "$rand_tmp" | head -c 12) || true
    rm -f "$rand_tmp"

    sed -i "s|CONFIG_RENAME_SUFFIX|$config_rename_suffix|" "${REDIS_CONF}"
    sed -i "s|SHUTDOWN_RENAME_SUFFIX|$shutdown_rename_suffix|" "${REDIS_CONF}"

    if grep -qE "REDIS_PASSWORD_PLACEHOLDER|REDIS_APP_PASSWORD_PLACEHOLDER|REDIS_MAXMEMORY_PLACEHOLDER" "${REDIS_CONF}" 2>/dev/null; then
        error "[ERROR] CRITICAL: Placeholder replacement FAILED!"
        error "  sed command did not replace one or more placeholders in ${REDIS_CONF}"
        error "  This will prevent Redis from starting after reboot"
        error "  Redis init script start_pre() will block startup if placeholder exists"
        log_separator
        error "  Manual fix required:"
        error "    1. Generate password: openssl rand -base64 32"
        error "    2. Edit config: vi ${REDIS_CONF}"
        error "    3. Replace remaining REDIS_*_PLACEHOLDER tokens"
        error "    4. Test: grep PLACEHOLDER ${REDIS_CONF} (should print nothing)"
        return 1
    fi

    info "  [OK] Redis password placeholder successfully replaced"
    info "  [OK] Redis app password placeholder successfully replaced (REDIS-CONFIG-02)"
    info "  [OK] Redis maxmemory placeholder successfully replaced (REDIS-MEM-01)"
    info "  [OK] Verified: ${REDIS_CONF} has actual values (no placeholders)"

    chmod 640 "${REDIS_CONF}"
    chown "${REDIS_USER}:gadnet" "${REDIS_CONF}"

    _redis_checkpoint "pre_redis_key_encrypt"
    if ! head -c 48 /dev/urandom | base64 > "$rand_tmp" 2>/dev/null; then
        emergency_log "ERROR" "Phase 10: urandom read (redis_key) failed"
        sync_logs_immediate "phase10_urandom_fail" "full" || true
        rm -f "$rand_tmp"
        return 1
    fi
    local redis_key
    redis_key=$(tr -dc 'a-zA-Z0-9' < "$rand_tmp" | head -c 32) || true
    rm -f "$rand_tmp"
    if ! echo "$redis_password" | REDIS_ENC_KEY="$redis_key" timeout 30 openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -a -salt -pass env:REDIS_ENC_KEY > /etc/gadnet/redis.enc 2>&1; then
        warn "Failed to create Redis password encryption backup (non-critical or timed out)"
        warn "OpenSSL encryption failed - backup will not be available"
    else
        info "[OK] Redis password encrypted for backup storage"
    fi
    echo "$redis_key" > /etc/gadnet/redis.key
    chmod 400 /etc/gadnet/redis.enc /etc/gadnet/redis.key
    chown root:root /etc/gadnet/redis.enc /etc/gadnet/redis.key

    chattr +i /etc/gadnet/redis.key 2>/dev/null || warn "Could not set immutable flag (chattr +i) on redis.key"
    info "Redis encryption key secured with immutable flag"

    echo "$redis_password" > "${REDIS_TEMP_FILE}"
    chmod 600 "${REDIS_TEMP_FILE}"
    chown root:root "${REDIS_TEMP_FILE}"
    info "  [OK] Redis password saved to secure temp location (${REDIS_TEMP_FILE})"

    local REDIS_APP_TEMP_FILE="${REDIS_TEMP_DIR}/redis_app_password"
    export GADNET_REDIS_APP_TEMP_FILE="${REDIS_APP_TEMP_FILE}"
    echo "$redis_app_password" > "${REDIS_APP_TEMP_FILE}"
    chmod 600 "${REDIS_APP_TEMP_FILE}"
    chown root:root "${REDIS_APP_TEMP_FILE}"
    info "  [OK] Redis app password saved to secure temp location (${REDIS_APP_TEMP_FILE})"

    unset redis_password redis_app_password redis_key

    info "[CONFIG] Installing custom OpenRC init script for Redis..."
    local redis_init_source="/opt/gadnet/scripts/deployment/init.d/redis"
    if [ -f "$redis_init_source" ]; then
        cp "$redis_init_source" /etc/init.d/redis
    else
        error "Redis init script source not found: $redis_init_source"
        return 1
    fi

    chmod +x /etc/init.d/redis
    chown root:root /etc/init.d/redis
    info "[OK] Custom Redis OpenRC init script created"

    log "INFO" "Validating redis init script syntax..."

    if grep -q "$(printf '\r')" /etc/init.d/redis 2>/dev/null; then
        log "WARN" "  Redis init script has CRLF - removing..."
        if tr -d '\r' < /etc/init.d/redis > /etc/init.d/redis.tmp 2>/dev/null; then
            mv /etc/init.d/redis.tmp /etc/init.d/redis
            chmod +x /etc/init.d/redis
            chown root:root /etc/init.d/redis
            log "INFO" "  [OK] CRLF removed from redis init script"
        else
            log "ERROR" "  [FAIL] Could not remove CRLF from redis init script"
            rm -f /etc/init.d/redis.tmp 2>/dev/null
        fi
    fi

    _redis_checkpoint "pre_sh_syntax_check"
    if ! timeout 10 sh -n /etc/init.d/redis 2>/dev/null; then
        log "ERROR" "  Redis init script has syntax errors!"
        log "ERROR" "  Attempting to show error details:"
        timeout 10 sh -n /etc/init.d/redis 2>&1 | head -5 | while read -r line; do
            log "ERROR" "    $line"
        done
        log "ERROR" "  This will cause 'Service gadnet needs non existent service redis' in Stage 2"
        return 1
    fi
    log "INFO" "  [OK] Redis init script syntax valid"

    if ! head -1 /etc/init.d/redis | grep -qE '^#!/s?bin/(openrc-run|sh)'; then
        log "ERROR" "  Redis init script has invalid shebang!"
        log "ERROR" "  Expected: #!/sbin/openrc-run"
        log "ERROR" "  Got: $(head -1 /etc/init.d/redis)"
        return 1
    fi
    log "INFO" "  [OK] Redis init script shebang valid"

    if [ -f /opt/gadnet/scripts/diagnostics/redis-startup-wrapper.sh ]; then
        log "INFO" "Installing Redis startup wrapper for conflict resolution..."
        ln -sf /opt/gadnet/scripts/diagnostics/redis-startup-wrapper.sh /usr/local/bin/redis-startup-wrapper
        chmod +x /usr/local/bin/redis-startup-wrapper
        info "[OK] Redis startup wrapper installed"

        if timeout 30 lbu include /usr/local/bin/redis-startup-wrapper 2>/dev/null; then
            info "[OK] Added redis-startup-wrapper to LBU overlay"
        fi
    fi

    info "[CHECK] Validating Redis configuration..."

    log "INFO" "  Checking daemonize configuration (OpenRC requirement)..."
    if grep -q "^daemonize ${REDIS_DAEMONIZE}" "${REDIS_CONF}" 2>/dev/null; then
        info "  [OK] Redis daemonize is '${REDIS_DAEMONIZE}' (correct for OpenRC supervision)"
    else
        error "CRITICAL: Redis daemonize is not set to '${REDIS_DAEMONIZE}'"
        error "OpenRC requires 'daemonize ${REDIS_DAEMONIZE}' with command_background=yes"
        return 1
    fi

    log "INFO" "  Checking vm.overcommit_memory kernel parameter..."
    local current_overcommit=$(sysctl -n vm.overcommit_memory 2>/dev/null || echo "0")
    if [ "$current_overcommit" != "1" ]; then
        warn "  vm.overcommit_memory=$current_overcommit (expected 1) — applying runtime fix"
        if ! sysctl -w vm.overcommit_memory=1 >/dev/null 2>&1 \
            && ! echo 1 > /proc/sys/vm/overcommit_memory 2>/dev/null; then
            error "CRITICAL: Could not set vm.overcommit_memory=1 at runtime"
            error "  Redis BGSAVE / AOF rewrite will fail under memory pressure"
            error "  Manual fix: sysctl -w vm.overcommit_memory=1"
            return 1
        fi
        current_overcommit=$(sysctl -n vm.overcommit_memory 2>/dev/null || echo "0")
    fi
    if [ ! -f /etc/sysctl.d/99-redis.conf ] \
        || ! grep -q '^vm\.overcommit_memory[[:space:]]*=[[:space:]]*1' /etc/sysctl.d/99-redis.conf 2>/dev/null; then
        echo '# REDIS-PERSIST-02: required for Redis BGSAVE / AOF rewrite' \
            > /etc/sysctl.d/99-redis.conf
        echo 'vm.overcommit_memory = 1' >> /etc/sysctl.d/99-redis.conf
        info "  [OK] Persisted vm.overcommit_memory=1 to /etc/sysctl.d/99-redis.conf"
    fi
    if [ "$current_overcommit" = "1" ]; then
        info "  [OK] vm.overcommit_memory=1 (Redis requirement satisfied)"
    else
        error "CRITICAL: vm.overcommit_memory=$current_overcommit after fix attempt"
        return 1
    fi

    if type validate_redis >/dev/null 2>&1; then
        info "  Running unified Redis validation (first-boot mode - static checks only)..."
        validate_redis "first-boot" 2>&1 | while read line; do
            if [ -n "$line" ] && [ -n "$(echo "$line" | tr -d '[:space:]')" ]; then
                info "    $line"
            fi
        done || warn "Some Redis validation checks reported issues (non-critical for first-boot)"
    else
        warn "Unified Redis validation not available - skipping extended checks"
    fi

    log "INFO" "[OK] Redis configuration validation completed"

    _redis_checkpoint "pre_rc_update"
    if timeout 15 rc-update add redis default; then
        info "[OK] Redis enabled in 'default' runlevel"
        info "  -> Will start AFTER sysctl applies vm.overcommit_memory=1"
        info "  -> Will start AFTER loopback (127.0.0.1) is available"
        info "  -> Protected by startup wrapper for conflict resolution"
    else
        error "CRITICAL: Failed to add Redis to default runlevel"
        error "Redis will not start automatically on boot"
        return 1
    fi

    if ! rc-update show default 2>/dev/null | grep -q "redis"; then
        error "CRITICAL: Redis not found in default runlevel after rc-update add"
        error "OpenRC may have failed silently"
        return 1
    fi
    info "  [OK] Verified: Redis is in default runlevel"

    if [ ! -f /etc/init.d/redis ]; then
        error "CRITICAL: Redis init script not found at /etc/init.d/redis"
        error "Custom init script creation may have failed"
        return 1
    fi

    if [ ! -x /etc/init.d/redis ]; then
        warn "Redis init script is not executable - fixing..."
        chmod +x /etc/init.d/redis
    fi
    info "  [OK] Verified: Custom Redis init script is executable"

    log "INFO" "[OK] Redis will start automatically after system reboot"
    info "  -> Redis is enabled in default runlevel"
    info "  -> OpenRC will start Redis during boot sequence"
    info "  -> Post-reboot health check will validate Redis connectivity"
    info "  -> Validation moved to post-reboot to prevent dependency chain issues"

    log "INFO" "[OK] Redis configured with Alpine Linux / OpenRC best practices"
    info "  -> daemonize no (OpenRC handles backgrounding)"
    info "  -> supervised auto (auto-detect supervision)"
    info "  -> No pidfile in redis.conf (OpenRC manages PID at /run/redis/redis.pid)"
    info "  -> Custom init script with command_background=yes"
    info "  -> Runtime directory /run/redis created"
    info "  -> Will start automatically after system reboot"
    info "Redis fixes applied per Alpine issues #9113, #9146"

    _redis_checkpoint "complete"
    unset -f _redis_checkpoint
}
