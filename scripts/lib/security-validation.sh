#!/bin/sh

case "$0" in
    *security-validation.sh)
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

GADGET_USER="${GADGET_USER:-gadnet}"
GADGET_GROUP="${GADGET_GROUP:-gadnet}"
GADGET_DIRS="/var/log/gadnet /var/run/gadnet /var/lib/gadnet /etc/gadnet"
SENSITIVE_FILES="/etc/gadnet/admin.key /etc/gadnet/tls.key"
DOAS_CONF="/etc/doas.conf"

SECURITY_VALIDATION_ERRORS=0
SECURITY_VALIDATION_WARNINGS=0

check_gadnet_user() {
    local result=0

    echo "Checking gadnet user configuration..."

    if id "$GADGET_USER" >/dev/null 2>&1; then
        log_ok "User '$GADGET_USER' exists"

        local user_info=$(id "$GADGET_USER")
        log_info "  $user_info"

        if id -nG "$GADGET_USER" | grep -q "$GADGET_GROUP"; then
            log_ok "User is in group '$GADGET_GROUP'"
        else
            log_warning "User is not in group '$GADGET_GROUP'"
            SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
        fi

        local user_shell=$(getent passwd "$GADGET_USER" | cut -d: -f7)
        if [ "$user_shell" = "/bin/sh" ] || [ "$user_shell" = "/bin/false" ] || [ "$user_shell" = "/sbin/nologin" ]; then
            log_ok "User shell is secure: $user_shell"
        else
            log_warning "User shell may be insecure: $user_shell"
            SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
        fi
    else
        log_error "User '$GADGET_USER' does not exist"
        log_info "  Fix: adduser -S -D -H -h ${GADNET_HOME:-/opt/gadnet} -s /bin/sh -G $GADGET_GROUP $GADGET_USER"
        result=1
        SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
    fi

    if getent group "$GADGET_GROUP" >/dev/null 2>&1; then
        log_ok "Group '$GADGET_GROUP' exists"
    else
        log_error "Group '$GADGET_GROUP' does not exist"
        log_info "  Fix: addgroup -S $GADGET_GROUP"
        result=1
        SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
    fi

    return $result
}

check_directory_permissions() {
    local result=0

    echo "Checking directory permissions..."

    for dir in $GADGET_DIRS; do
        if [ -d "$dir" ]; then
            log_ok "Directory exists: $dir"

            local owner=$(stat -c "%U:%G" "$dir" 2>/dev/null)
            if [ "$owner" = "$GADGET_USER:$GADGET_GROUP" ]; then
                log_ok "  Correct ownership: $owner"
            else
                log_error "  Incorrect ownership: $owner (should be $GADGET_USER:$GADGET_GROUP)"
                log_info "    Fix: chown -R $GADGET_USER:$GADGET_GROUP $dir"
                result=1
                SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
            fi

            local perms=$(stat -c "%a" "$dir" 2>/dev/null)
            case "$dir" in
                */log/*)
                    if [ "$perms" = "750" ] || [ "$perms" = "755" ]; then
                        log_ok "  Correct permissions: $perms"
                    else
                        log_warning "  Unusual permissions: $perms (expected 750 or 755)"
                        SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
                    fi
                    ;;
                */etc/gadnet)
                    if [ "$perms" = "750" ] || [ "$perms" = "700" ]; then
                        log_ok "  Secure permissions: $perms"
                    else
                        log_error "  Insecure permissions: $perms (should be 750 or 700)"
                        log_info "    Fix: chmod 750 $dir"
                        result=1
                        SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
                    fi
                    ;;
                *)
                    if [ "$perms" = "755" ] || [ "$perms" = "750" ]; then
                        log_ok "  Correct permissions: $perms"
                    else
                        log_info "  Permissions: $perms"
                    fi
                    ;;
            esac
        else
            log_warning "Directory missing: $dir"
            log_info "  Fix: mkdir -p $dir && chown $GADGET_USER:$GADGET_GROUP $dir"
            SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
        fi
    done

    return $result
}

check_sensitive_files() {
    local result=0

    echo "Checking sensitive file permissions..."

    for file in $SENSITIVE_FILES; do
        if [ -f "$file" ]; then
            log_info "Found sensitive file: $file"

            local owner=$(stat -c "%U:%G" "$file" 2>/dev/null)
            if [ "$owner" = "$GADGET_USER:$GADGET_GROUP" ] || [ "$owner" = "root:root" ]; then
                log_ok "  Correct ownership: $owner"
            else
                log_error "  Incorrect ownership: $owner"
                result=1
                SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
            fi

            local perms=$(stat -c "%a" "$file" 2>/dev/null)
            if [ "$perms" = "600" ] || [ "$perms" = "640" ] || [ "$perms" = "400" ]; then
                log_ok "  Secure permissions: $perms"
            else
                log_error "  Insecure permissions: $perms (should be 600 or 640)"
                log_info "    Fix: chmod 600 $file"
                result=1
                SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
            fi
        fi
    done

    return $result
}

_sv_fw_backend() {
    echo nftables
}

check_doas_configuration() {
    local result=0

    echo "Checking doas configuration..."

    if [ -f "$DOAS_CONF" ]; then
        log_ok "doas.conf exists"

        local perms=$(stat -c "%a" "$DOAS_CONF" 2>/dev/null)
        if [ "$perms" = "600" ] || [ "$perms" = "640" ] || [ "$perms" = "400" ]; then
            log_ok "doas.conf has secure permissions: $perms"
        else
            log_error "doas.conf has insecure permissions: $perms (must be 600)"
            log_info "  Fix: chmod 600 $DOAS_CONF"
            result=1
            SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
        fi

        local owner=$(stat -c "%U:%G" "$DOAS_CONF" 2>/dev/null)
        if [ "$owner" = "root:root" ]; then
            log_ok "doas.conf has correct ownership: root:root"
        else
            log_error "doas.conf has incorrect ownership: $owner (must be root:root)"
            log_info "  Fix: chown root:root $DOAS_CONF"
            result=1
            SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
        fi

        if grep -q "permit.*$GADGET_USER" "$DOAS_CONF" 2>/dev/null; then
            log_ok "doas configured for $GADGET_USER user"

            if grep -q "permit.*$GADGET_USER.*ip" "$DOAS_CONF" 2>/dev/null; then
                log_ok "  Can run ip commands"
            else
                log_warning "  Missing ip command permissions"
                SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
            fi

            if grep -q "permit.*$GADGET_USER.*gadnet-priv" "$DOAS_CONF" 2>/dev/null; then
                log_ok "  Can run the privileged wrapper (nft_apply / nft_list)"
            else
                log_warning "  Missing gadnet-priv.sh permit (nftables rules cannot be applied)"
                SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
            fi

            if grep -q "permit.*$GADGET_USER.*hostapd" "$DOAS_CONF" 2>/dev/null; then
                log_ok "  Can run hostapd"
            else
                log_info "  No hostapd permissions (OK if not using AP mode)"
            fi
        else
            log_error "doas not configured for $GADGET_USER user"
            log_info "  Add gadnet permissions to $DOAS_CONF"
            result=1
            SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
        fi
    else
        log_error "doas.conf not found"
        log_info "  Fix: Create /etc/doas.conf with proper permissions for gadnet user"
        result=1
        SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
    fi

    return $result
}

check_password_security() {
    local result=0

    echo "Checking password security..."

    if [ -f "/etc/redis.conf" ]; then
        if grep -q "^requirepass " "/etc/redis.conf" 2>/dev/null; then
            log_ok "Redis password is configured"

            local perms=$(stat -c "%a" "/etc/redis.conf" 2>/dev/null)
            if [ "$perms" = "640" ] || [ "$perms" = "600" ]; then
                log_ok "  Redis config has secure permissions: $perms"
            else
                log_warning "  Redis config permissions could be more secure: $perms"
                log_info "    Recommended: chmod 640 /etc/redis.conf"
                SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
            fi
        else
            log_warning "Redis password not configured"
            log_info "  Recommended for production environments"
            SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
        fi
    fi

    local gadnet_home="${GADNET_HOME:-/opt/gadnet}"
    for env_file in "$gadnet_home/.env" "$gadnet_home/api/.env" /etc/gadnet/.env; do
        if [ -f "$env_file" ]; then
            log_warning "Found .env file: $env_file"

            local perms=$(stat -c "%a" "$env_file" 2>/dev/null)
            if [ "$perms" = "600" ] || [ "$perms" = "400" ]; then
                log_ok "  Secure permissions: $perms"
            else
                log_error "  Insecure permissions: $perms (should be 600)"
                log_info "    Fix: chmod 600 $env_file"
                result=1
                SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
            fi

        fi
    done

    log_info "Scanning for potential hardcoded passwords..."
    local found_issues=0

    local gadnet_home="${GADNET_HOME:-/opt/gadnet}"
    for script_dir in "$gadnet_home/scripts" /etc/init.d; do
        if [ -d "$script_dir" ]; then
            if grep -r "password\s*=" "$script_dir" 2>/dev/null | grep -v "^#" | grep -qi "password"; then
                log_warning "  Potential passwords found in $script_dir scripts"
                log_info "    Review scripts and use environment variables instead"
                found_issues=1
                SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
            fi
        fi
    done

    if [ $found_issues -eq 0 ]; then
        log_ok "No obvious hardcoded passwords found"
    fi

    return $result
}

check_system_security() {
    local result=0

    echo "Checking system security settings..."

    if [ -f "/etc/ssh/sshd_config" ]; then
        log_info "SSH is installed, checking configuration..."

        if grep -q "^PermitRootLogin\s*no" "/etc/ssh/sshd_config" 2>/dev/null; then
            log_ok "  Root SSH login is disabled"
        else
            log_warning "  Root SSH login may be enabled"
            log_info "    Recommended: PermitRootLogin no"
            SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
        fi

        if grep -q "^PasswordAuthentication\s*no" "/etc/ssh/sshd_config" 2>/dev/null; then
            log_ok "  SSH password authentication disabled (key-only)"
        else
            log_info "  SSH password authentication enabled"
        fi
    else
        log_info "SSH not installed (OK for appliance mode)"
    fi

    local current_umask=$(umask)
    if [ "$current_umask" = "0022" ] || [ "$current_umask" = "0027" ]; then
        log_ok "Secure umask: $current_umask"
    else
        log_warning "Umask may be too permissive: $current_umask"
        log_info "  Recommended: 0022 or 0027"
        SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
    fi

    log_info "Checking for SUID/SGID files..."
    local gadnet_home="${GADNET_HOME:-/opt/gadnet}"
    local suid_count=$(find "$gadnet_home" -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | wc -l)
    if [ "$suid_count" -eq 0 ]; then
        log_ok "No SUID/SGID files in application directory"
    else
        log_warning "Found $suid_count SUID/SGID files in $gadnet_home"
        log_info "  Review these files for security"
        SECURITY_VALIDATION_WARNINGS=$((SECURITY_VALIDATION_WARNINGS + 1))
    fi

    return $result
}

check_tls_certificates() {
    local result=0

    echo "Checking TLS/SSL certificates..."

    local cert_dir="/etc/gadnet/certs"
    if [ -d "$cert_dir" ]; then
        log_ok "Certificate directory exists: $cert_dir"

        local cert_count=$(find "$cert_dir" -name "*.crt" -o -name "*.pem" 2>/dev/null | wc -l)
        local key_count=$(find "$cert_dir" -name "*.key" 2>/dev/null | wc -l)

        if [ "$cert_count" -gt 0 ]; then
            log_ok "Found $cert_count certificate file(s)"
        else
            log_info "No certificates found (will be generated on first run)"
        fi

        if [ "$key_count" -gt 0 ]; then
            log_ok "Found $key_count key file(s)"

            for keyfile in "$cert_dir"/*.key; do
                [ -e "$keyfile" ] || continue
                local perms=$(stat -c "%a" "$keyfile" 2>/dev/null)
                if [ "$perms" = "600" ] || [ "$perms" = "400" ]; then
                    log_ok "  Key file has secure permissions: $(basename "$keyfile") ($perms)"
                else
                    log_error "  Key file has insecure permissions: $(basename "$keyfile") ($perms)"
                    log_info "    Fix: chmod 600 $keyfile"
                    SECURITY_VALIDATION_ERRORS=$((SECURITY_VALIDATION_ERRORS + 1))
                fi
            done
        fi
    else
        log_info "Certificate directory not found (will be created)"
    fi

    return $result
}

validate_security() {
    local level="${1:-basic}"
    local errors=0

    echo ""
    echo "Security Validation ($level)"
    echo "--------------------"

    check_gadnet_user || errors=$((errors + 1))
    check_directory_permissions || errors=$((errors + 1))

    if [ "$level" = "basic" ]; then
        SECURITY_VALIDATION_ERRORS=$errors
        return $errors
    fi

    check_doas_configuration || errors=$((errors + 1))
    check_password_security || errors=$((errors + 1))

    if [ "$level" = "standard" ]; then
        SECURITY_VALIDATION_ERRORS=$errors
        return $errors
    fi

    check_sensitive_files || errors=$((errors + 1))
    check_system_security || errors=$((errors + 1))
    check_tls_certificates || errors=$((errors + 1))

    SECURITY_VALIDATION_ERRORS=$errors
    return $errors
}

