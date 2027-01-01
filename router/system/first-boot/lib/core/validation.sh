#!/bin/bash

check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        log "ERROR" "This script must be run as root"
        return 1
    fi
    return 0
}

check_alpine() {
    if [ ! -f /etc/alpine-release ]; then
        log "ERROR" "This script is designed for Alpine Linux"
        return 1
    fi
    return 0
}

check_gadnet_installation() {
    if [ ! -d "/opt/gadnet" ]; then
        log "ERROR" "GADNET not found in /opt/gadnet"
        return 1
    fi

    if [ ! -f "/opt/gadnet/api/main.py" ]; then
        log "ERROR" "GADNET api/main.py not found"
        return 1
    fi

    return 0
}

check_requirements() {
    log "INFO" "Checking system requirements..."

    if ! check_root; then
        return 1
    fi

    if ! check_alpine; then
        return 1
    fi

    if ! check_gadnet_installation; then
        return 1
    fi

    if ! command -v python3 >/dev/null 2>&1; then
        log "ERROR" "Python 3 is not installed"
        return 1
    fi

    local python_version=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
    log "INFO" "Python version: $python_version"

    local py_major="${python_version%%.*}"
    local py_minor="${python_version#*.}"
    if [ "$py_major" -lt 3 ] || { [ "$py_major" -eq 3 ] && [ "$py_minor" -lt 10 ]; }; then
        log "WARN" "Python version $python_version is older than recommended 3.10+"
    fi

    log "INFO" "All requirements met"
    return 0
}

wait_for_internet() {
    local max_attempts="${1:-30}"
    local test_host="${2:-${CONNECTIVITY_CHECK_HOST:-8.8.8.8}}"

    log "INFO" "Waiting for internet connectivity..."

    local attempt=0
    while [ $attempt -lt $max_attempts ]; do
        if ping -c 1 -W 2 "$test_host" >/dev/null 2>&1; then
            log "INFO" "Internet connectivity established"
            return 0
        fi
        attempt=$((attempt + 1))
        if [ $((attempt % 10)) -eq 0 ] && [ $attempt -gt 0 ]; then
            log "INFO" "Waiting for internet... ($attempt/$max_attempts)"
            emergency_log "INFO" "wait_for_internet: attempt $attempt/$max_attempts, host=$test_host"
        fi
        sleep 1
    done

    log "ERROR" "No internet connectivity after $max_attempts attempts"
    log "ERROR" "Diagnostics:"
    log "ERROR" "  Default route: $(ip route show default 2>/dev/null || echo 'none')"
    log "ERROR" "  DNS servers: $(grep nameserver /etc/resolv.conf 2>/dev/null || echo 'none')"
    log "ERROR" "  Interface status: $(ip -brief addr 2>/dev/null || ifconfig 2>/dev/null || echo 'unknown')"
    emergency_log "ERROR" "wait_for_internet: FAILED after $max_attempts attempts"
    return 1
}

validate_port() {
    local port="$1"

    if echo "$port" | grep -qE '^[0-9]+$' && [ "$port" -ge 1 ] && [ "$port" -le 65535 ]; then
        return 0
    else
        return 1
    fi
}

validate_domain() {
    local domain="$1"

    if echo "$domain" | grep -qE '^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$'; then
        return 0
    else
        return 1
    fi
}
