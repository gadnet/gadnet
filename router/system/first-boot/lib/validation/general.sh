#!/bin/bash

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

if [ -f "/opt/gadnet/scripts/lib/network-functions.sh" ]; then
    . "/opt/gadnet/scripts/lib/network-functions.sh"
elif [ -f "$(dirname "$0")/../../lib/network-functions.sh" ]; then
    . "$(dirname "$0")/../../lib/network-functions.sh"
else
    echo "ERROR: Cannot find network-functions.sh library" >&2
    echo "Required for: get_interface_ip, interface_has_ip, get_default_gateway" >&2
    return 1
fi

validate_network() {
    local interface="$1"
    local max_retries=3
    local retry_count=0

    log "[CHECK] Validating network connectivity on $interface..."
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [CHECK] Starting network validation (5 checks, up to 3 retries)..."

    while [ $retry_count -lt $max_retries ]; do
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [CHECK 1/5] Verifying IP address on $interface..."
        if ! interface_has_ip "$interface"; then
            warn "Attempt $((retry_count + 1))/$max_retries: No IP address on $interface"
            retry_count=$((retry_count + 1))
            sleep $((retry_count * 2))
            continue
        fi

        local ip_addr=$(get_interface_ip "$interface")
        info "$interface has IP: ${ip_addr:-<none>}"

        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [CHECK 2/5] Verifying default gateway..."
        local gateway=$(get_default_gateway)
        if [ -z "$gateway" ]; then
            warn "Attempt $((retry_count + 1))/$max_retries: No default gateway"
            retry_count=$((retry_count + 1))
            sleep $((retry_count * 2))
            continue
        fi

        info "Default gateway: ${gateway:-<none>}"

        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [CHECK 3/5] Testing gateway reachability..."
        if ! ping -c 2 -W 3 "$gateway" >/dev/null 2>&1; then
            warn "Attempt $((retry_count + 1))/$max_retries: Gateway $gateway unreachable"
            retry_count=$((retry_count + 1))
            sleep $((retry_count * 2))
            continue
        fi

        info "Gateway $gateway is reachable"

        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [CHECK 4/5] Testing internet connectivity..."
        local internet_ok=false
        for dns_server in ${CONNECTIVITY_CHECK_IPS:-1.1.1.1 8.8.8.8 9.9.9.9}; do
            if ping -c 2 -W 3 "$dns_server" >/dev/null 2>&1; then
                info "Internet connectivity confirmed via $dns_server"
                internet_ok=true
                break
            fi
        done

        if [ "$internet_ok" = false ]; then
            warn "Attempt $((retry_count + 1))/$max_retries: No internet connectivity"
            retry_count=$((retry_count + 1))
            sleep $((retry_count * 2))
            continue
        fi

        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [CHECK 5/5] Testing DNS resolution..."
        local dns_ok=false
        for test_domain in google.com cloudflare.com alpine.org; do

            if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ] || [ "${DEBUG:-0}" = "1" ]; then
                if timeout 5 nslookup "$test_domain" 2>&1; then
                    info "DNS resolution working for $test_domain (nslookup)"
                    dns_ok=true
                    break
                elif timeout 5 host "$test_domain" 2>&1; then
                    info "DNS resolution working for $test_domain (host)"
                    dns_ok=true
                    break
                fi
            else
                if timeout 5 nslookup "$test_domain" >/dev/null 2>&1; then
                    info "DNS resolution working for $test_domain (nslookup)"
                    dns_ok=true
                    break
                elif timeout 5 host "$test_domain" >/dev/null 2>&1; then
                    info "DNS resolution working for $test_domain (host)"
                    dns_ok=true
                    break
                fi
            fi
        done

        if [ "$dns_ok" = false ]; then
            warn "Attempt $((retry_count + 1))/$max_retries: DNS resolution failed for all test domains"
            warn "This may be a temporary network issue or DNS server problem"
            retry_count=$((retry_count + 1))
            sleep $((retry_count * 2))
            continue
        fi

        log "INFO" "[OK] Network validation passed on $interface"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] All 5 network checks passed!"
        return 0
    done

    error "Network validation FAILED on $interface after $max_retries attempts"
    error "Cannot proceed without working network connection"
    return 1
}

validate_packages() {
    local package_type="$1"
    shift
    local packages=("$@")

    log "[CHECK] Validating $package_type packages installation..."

    local failed_packages=()

    if [ "$package_type" = "apk" ]; then
        for pkg in "${packages[@]}"; do
            local pkg_name="${pkg%%@*}"
            if ! apk info -e "$pkg_name" >/dev/null 2>&1; then
                failed_packages+=("$pkg")
            fi
        done
    elif [ "$package_type" = "pip" ]; then
        local python_cmd="python3"
        if [ -f "$GADNET_HOME/venv/bin/python3" ]; then
            python_cmd="$GADNET_HOME/venv/bin/python3"
        fi

        for pkg in "${packages[@]}"; do
            local pkg_name="${pkg%%[>=<[]*}"
            if ! $python_cmd -c "import importlib.util; exit(0 if importlib.util.find_spec('${pkg_name}') else 1)" 2>/dev/null; then
                if ! $python_cmd -m pip show "$pkg_name" >/dev/null 2>&1; then
                    failed_packages+=("$pkg_name")
                fi
            fi
        done
    fi

    if [ ${#failed_packages[@]} -gt 0 ]; then
        error "Package validation FAILED for $package_type packages:"
        for pkg in "${failed_packages[@]}"; do
            error "  - $pkg"
        done
        return 1
    fi

    log "INFO" "[OK] All $package_type packages validated successfully"
    return 0
}

_load_build_timestamp() {
    BUILD_DATE=$(sed -n 's/^BUILD_DATE="\([0-9: -]*\)".*/\1/p' "$1" | head -n 1)
    BUILD_YEAR=$(sed -n 's/^BUILD_YEAR="\([0-9]*\)".*/\1/p' "$1" | head -n 1)
    BUILD_UNIX=$(sed -n 's/^BUILD_UNIX="\([0-9]*\)".*/\1/p' "$1" | head -n 1)
}

fix_time_from_build_timestamp() {
    log "[CHECK] Checking system time before network operations..."

    if { >&9; } 2>/dev/null; then
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Checking system time..."
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Current time: $(date)"
    fi

    local current_year=$(date +%Y)
    local current_unix=$(date +%s)
    local build_timestamp_file="/etc/gadnet/build-timestamp"

    if [ ! -f "$build_timestamp_file" ]; then
        error "CRITICAL: Build timestamp file missing at $build_timestamp_file"
        if { >&9; } 2>/dev/null; then
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Cannot fix time - no build timestamp!"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] HTTPS/SSL operations may fail!"
        fi
        warn "Time synchronization cannot be performed without build timestamp"
        return 1
    fi

    local min_year=2024
    local max_year=2030
    local build_unix=0

    if [ -f "$build_timestamp_file" ]; then
        _load_build_timestamp "$build_timestamp_file"
        if [ -n "$BUILD_YEAR" ]; then
            min_year=$((BUILD_YEAR - 2))
            max_year=$((BUILD_YEAR + 3))
        fi
        if [ -n "$BUILD_UNIX" ]; then
            build_unix=$BUILD_UNIX
        fi
    fi

    if [ "$build_unix" -gt 0 ] && [ "$current_unix" -lt "$build_unix" ]; then
        warn "Current time ($current_unix) is older than build timestamp ($build_unix)"
        warn "Current: $(date) | Build: $(date -D "%s" -d "$build_unix" 2>/dev/null || echo "Unix: $build_unix")"
        warn "This would cause SSL certificate validation errors (cert not yet valid)"

        local age=$((build_unix - current_unix))
        if [ "$age" -gt 7776000 ]; then
            warn "Build timestamp is $((age / 86400)) days in the future - time sync needed"
        fi

        log "INFO" "Setting time to build timestamp to fix SSL certificate validation..."
        if [ -f "$build_timestamp_file" ]; then
            _load_build_timestamp "$build_timestamp_file"

            if [ -n "$BUILD_DATE" ]; then
                log "INFO" "Attempting to set time from image build timestamp: $BUILD_DATE UTC"
                if { >&9; } 2>/dev/null; then
                    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Time incorrect - fixing to build timestamp"
                    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Setting time to: $BUILD_DATE"
                fi
                if date -s "$BUILD_DATE" 2>/dev/null; then
                    log "INFO" "[OK] Time set from build timestamp: $(date)"
                    info "This provides reasonable time for HTTPS/SSL operations"
                    info "NTP sync will correct to exact current time later"
                    if { >&9; } 2>/dev/null; then
                        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Time corrected to: $(date)"
                    fi
                    return 0
                fi
            fi

            if [ -n "$BUILD_UNIX" ]; then
                log "INFO" "Trying Unix timestamp: $BUILD_UNIX"
                if date -s "@$BUILD_UNIX" 2>/dev/null; then
                    log "INFO" "[OK] Time set from Unix timestamp: $(date)"
                    info "NTP sync will correct to exact current time later"
                    return 0
                elif date -D "%s" -d "$BUILD_UNIX" 2>/dev/null && date -s "$(date -D "%s" -d "$BUILD_UNIX")" 2>/dev/null; then
                    log "INFO" "[OK] Time set from Unix timestamp (Busybox format): $(date)"
                    info "NTP sync will correct to exact current time later"
                    return 0
                fi
            fi
        fi

        error "Failed to update time from build timestamp"
        return 1
    fi

    if [ "$current_year" -ge "$min_year" ] && [ "$current_year" -le "$max_year" ]; then
        info "System time is reasonable: $(date)"
        info "Time is newer than or equal to build timestamp - SSL certificates will be valid"
        if { >&9; } 2>/dev/null; then
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Time is reasonable: $(date)"
        fi
        return 0
    fi

    warn "System time is unreasonable: $(date) (year $current_year, expected $min_year-$max_year)"
    warn "This would cause SSL certificate validation errors for HTTPS"

    if [ -f "$build_timestamp_file" ]; then
        log "INFO" "Found build timestamp file, loading..."

        _load_build_timestamp "$build_timestamp_file"

        if [ -n "$BUILD_DATE" ]; then
            log "INFO" "Attempting to set time from image build timestamp: $BUILD_DATE UTC"

            if date -s "$BUILD_DATE" 2>/dev/null; then
                log "INFO" "[OK] Time set from build timestamp: $(date)"
                info "This provides reasonable time for HTTPS/SSL operations"
                info "NTP sync will correct to exact current time later"
                return 0
            else
                warn "Failed to set time from BUILD_DATE string"
            fi
        fi

        if [ -n "$BUILD_UNIX" ]; then
            log "INFO" "Trying Unix timestamp: $BUILD_UNIX"
            if date -s "@$BUILD_UNIX" 2>/dev/null; then
                log "INFO" "[OK] Time set from Unix timestamp: $(date)"
                info "NTP sync will correct to exact current time later"
                return 0
            else
                warn "Failed to set time from BUILD_UNIX"
            fi
        fi

        warn "Build timestamp file exists but could not set time"
    else
        warn "Build timestamp file not found: $build_timestamp_file"
        warn "Image may have been built without timestamp support"
    fi

    error "Could not set reasonable time from build timestamp"
    error "HTTPS operations (apk, wget) may fail due to SSL certificate errors"
    return 1
}

check_media_space() {
    local media="$1"
    local min_space_kb=102400

    if [ ! -d "$media" ]; then
        return 1
    fi

    local media_dev root_dev
    media_dev=$(df -P "$media" 2>/dev/null | awk 'NR==2 {print $1}')
    root_dev=$(df -P / 2>/dev/null | awk 'NR==2 {print $1}')
    if [ -z "$media_dev" ] || [ "$media_dev" = "$root_dev" ]; then
        log "WARN" "$media is not a mounted boot medium (device: ${media_dev:-unknown}, rootfs: ${root_dev:-unknown})"
        return 1
    fi

    local fs_info=$(df -T "$media" 2>/dev/null | tail -1)
    if [ -z "$fs_info" ]; then
        log "WARN" "Cannot get filesystem info for $media"
        return 1
    fi

    local fs_type=$(echo "$fs_info" | awk '{print $2}')
    local available_kb=$(echo "$fs_info" | awk '{print $5}')

    log "INFO" "Media: $media | Filesystem: $fs_type | Available: ${available_kb}KB"

    if [ "$available_kb" -lt "$min_space_kb" ]; then
        log "ERROR" "Insufficient space on $media: ${available_kb}KB available, ${min_space_kb}KB required"
        return 1
    fi

    local test_file="${media}/.write-test-$$"
    if ! touch "$test_file" 2>/dev/null; then
        log "WARN" "Cannot write to $media - attempting remount as read-write..."
        if mount -o remount,rw,noatime "$media" 2>/dev/null && touch "$test_file" 2>/dev/null; then
            log "INFO" "Remounted $media read-write for validation"
        else
            log "ERROR" "Cannot write to $media (permission denied or read-only)"
            return 1
        fi
    fi
    rm -f "$test_file" 2>/dev/null

    log "INFO" "Media $media validated: ${available_kb}KB available, writable"
    return 0
}

validate_file_exists() {
    local file="$1"
    local description="${2:-file}"

    if [ ! -e "$file" ]; then
        log "ERROR" "Missing $description: $file"
        return 1
    fi

    if [ ! -r "$file" ]; then
        log "ERROR" "Cannot read $description: $file (permission denied)"
        return 1
    fi

    return 0
}

validate_file_executable() {
    local file="$1"
    local description="${2:-file}"

    if [ ! -f "$file" ]; then
        log "ERROR" "Missing $description: $file"
        return 1
    fi

    if [ ! -x "$file" ]; then
        local perms=$(stat -c %a "$file" 2>/dev/null || echo "unknown")
        log "ERROR" "$description not executable: $file (permissions: $perms)"
        log "ERROR" "  Expected: +x flag set (755 or 750)"
        log "ERROR" "  To fix: chmod +x $file"
        return 1
    fi

    return 0
}

validate_file_permissions() {
    local file="$1"
    local expected_perms="$2"
    local description="${3:-file}"

    if [ ! -e "$file" ]; then
        log "ERROR" "Missing $description: $file"
        return 1
    fi

    local actual_perms=$(stat -c %a "$file" 2>/dev/null || echo "000")
    if [ "$actual_perms" != "$expected_perms" ]; then
        log "WARN" "$description has wrong permissions: $file"
        log "WARN" "  Expected: $expected_perms, Got: $actual_perms"
        log "WARN" "  To fix: chmod $expected_perms $file"
        return 1
    fi

    return 0
}

validate_service_registered() {
    local service="$1"
    local runlevel="${2:-default}"

    if [ ! -f "/etc/init.d/$service" ]; then
        log "ERROR" "Service init script missing: /etc/init.d/$service"
        return 1
    fi

    if ! validate_file_executable "/etc/init.d/$service" "Service init script"; then
        return 1
    fi

    if ! rc-update show "$runlevel" 2>/dev/null | grep -q "^[[:space:]]*${service}[[:space:]]*|"; then
        log "ERROR" "Service not registered in $runlevel runlevel: $service"
        log "ERROR" "  To fix: rc-update add $service $runlevel"
        return 1
    fi

    log "INFO" "  [OK] Service $service registered in $runlevel runlevel"
    return 0
}
