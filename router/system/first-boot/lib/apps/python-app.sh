#!/bin/bash

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

setup_python_application() {
    # shellcheck source=../../../../lib/python-env.sh
    [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/python-env.sh" ] && \
        . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/python-env.sh"
    info "[CONFIG] Setting up Python application..."

    local secrets_flag="${SECRETS_GENERATED_FLAG:-/etc/gadnet/.secrets-generated}"
    if [ -f /etc/gadnet/config.env ] && [ -f "$secrets_flag" ]; then
        log "INFO" "[OK] Secrets already generated - reusing existing configuration"
        info "  Skipping regeneration to preserve Redis connection"
        return 0
    fi

    cd "$GADNET_HOME" || { error "Cannot cd to $GADNET_HOME"; return 1; }

    info "[CHECK] Verifying Python virtual environment..."
    if [ ! -d "venv" ]; then
        error "Virtual environment not found - should have been pre-created during image build"
        error "Creating new venv as fallback..."
        python3 -m venv --system-site-packages --without-pip venv
    else
        info "[OK] Virtual environment already exists (pre-created during image build)"
    fi

    find venv -not -user gadnet -exec chown gadnet:gadnet {} + 2>/dev/null || true
    log "INFO" "[OK] Virtual environment ownership verified"

    if [ ! -f "requirements.txt" ]; then
        error "requirements.txt not found in $GADNET_HOME"
        exit 1
    fi

    info "[CHECK] Validating Python packages installation..."
    CRITICAL_PIP_PACKAGES=(
        "fastapi" "uvicorn" "pydantic" "redis" "PyJWT"
        "cryptography" "aiofiles" "psutil" "qrcode" "scikit-learn" "numpy"
    )

    if ! validate_packages "pip" "${CRITICAL_PIP_PACKAGES[@]}"; then
        error "CRITICAL: Essential Python packages validation failed"
        error "Some packages are missing - reinstalling from requirements.txt..."

        local _wheelhouse="${GADNET_HOME}/wheels"
        local _lockfile="${GADNET_HOME}/requirements.lock"
        if [ -d "$_wheelhouse" ] && [ -f "$_lockfile" ]; then
            info "[PACKAGE] Repairing venv from the on-image wheelhouse (offline)..."
            if ! venv/bin/python3 -m pip install \
                    --no-index --find-links "$_wheelhouse" \
                    --require-hashes --no-deps -r "$_lockfile"; then
                error "Offline repair from $_wheelhouse failed"
                error "The shipped virtual environment is incomplete - reflash the image."
                exit 1
            fi
        else
            error "CRITICAL: pre-installed Python packages are missing or broken."
            error "  The venv is built into the image; a gap here means the image"
            error "  itself is bad. GADNET will NOT fetch packages from the"
            error "  internet during first boot."
            error "  Reflash the image, or rebuild it with: sh scripts/lock_regen.sh"
            error "  && bash scripts/deployment/build-alpine-image.sh"
            exit 1
        fi

        if ! validate_packages "pip" "${CRITICAL_PIP_PACKAGES[@]}"; then
            error "Python package installation still failing after retry"
            exit 1
        fi

        log "INFO" "[OK] Python packages successfully reinstalled"
    else
        log "INFO" "[OK] All Python packages verified - already installed during image build"
    fi

    if ! /usr/local/bin/llama-server --version >/dev/null 2>&1; then
        error "Native voice runtime is unavailable - reflash the image."
        return 1
    fi
    info "[CHECK] Verifying critical Python imports..."
    venv/bin/python3 << 'PYEOF'
import sys
try:
    import fastapi
    import uvicorn
    import redis
    import cryptography
    import pydantic

    # CRITICAL: Verify netifaces (native Alpine package for aarch64/RPi5)
    import netifaces
    print("[OK] netifaces imported successfully (native Alpine package)")

    print("[OK] All critical Python imports successful")
except ImportError as e:
    print(f"[ERROR] Import failed: {e}", file=sys.stderr)
    sys.exit(1)
PYEOF

    if [ $? -ne 0 ]; then
        error "CRITICAL: Python imports validation failed"
        exit 1
    fi

    log "INFO" "[OK] Python dependencies validated"

    info "[WIFI] Setting up Setup AP scripts..."
    mkdir -p "$GADNET_HOME/scripts/network"
    chmod 755 "$GADNET_HOME/scripts/network"

    local setup_ap_script="$GADNET_HOME/scripts/network/setup-ap-control.sh"
    local source_script="/media/*/router/scripts/network/setup-ap-control.sh"
    local legacy_source_script="/media/*/scripts/network/setup-ap-control.sh"

    local found_script=""
    for script in $source_script $legacy_source_script \
        /root/router/scripts/network/setup-ap-control.sh /root/scripts/network/setup-ap-control.sh; do
        if [ -f "$script" ]; then
            found_script="$script"
            break
        fi
    done

    if [ -n "$found_script" ]; then
        log "INFO" "Copying Setup AP control script from $found_script..."
        cp "$found_script" "$setup_ap_script"
        chmod +x "$setup_ap_script"
        chown gadnet:gadnet "$setup_ap_script"
        log "INFO" "[OK] Setup AP control script installed and ready"
    elif [ -f "$setup_ap_script" ]; then
        chmod +x "$setup_ap_script"
        chown gadnet:gadnet "$setup_ap_script"
        log "INFO" "[OK] Setup AP control script already present"
    else
        error "CRITICAL: Setup AP control script not found!"
        error "Setup AP functionality will not work"
        error "Expected locations: $source_script or $legacy_source_script"
    fi

    mkdir -p "$GADNET_HOME/config"
    chmod 755 "$GADNET_HOME/config"

    info "[SECURITY] Generating cryptographic secrets (OWASP 2024 compliant)..."

    generate_validated_key() {
        local bytes="${1:-64}"
        local min_length="${2:-32}"
        local max_attempts=5
        local attempt=0

        while [ $attempt -lt $max_attempts ]; do
            attempt=$((attempt + 1))

            local key
            key=$(python3 -c "import secrets; print(secrets.token_urlsafe($bytes))" 2>/dev/null)
            local py_exit=$?

            if [ $py_exit -ne 0 ] || [ -z "$key" ]; then
                log "DEBUG" "Key generation attempt $attempt: Python failed (exit=$py_exit)"
                continue
            fi

            if ! echo "$key" | grep -qE '^[A-Za-z0-9_-]+$'; then
                log "DEBUG" "Key generation attempt $attempt: invalid characters in output"
                continue
            fi

            local validation_result
            validation_result=$(python3 << PYEOF 2>/dev/null
import sys

key = """$key"""
min_length = $min_length

# Check 1: URL-safe base64 format
if not all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_' for c in key):
    print('invalid_chars')
    sys.exit(0)

# Check 2: Minimum length
if len(key) < min_length:
    print('too_short')
    sys.exit(0)

# Check 3: Dangerous characters (already excluded by URL-safe, but explicit check)
if '|' in key or '&' in key or '\n' in key:
    print('dangerous_chars')
    sys.exit(0)

print('valid')
PYEOF
) || true

            if [ "$validation_result" = "valid" ]; then
                echo "$key"
                return 0
            fi

            log "DEBUG" "Key generation attempt $attempt: failed validation ($validation_result)"
        done

        error "CRITICAL: Failed to generate valid key after all attempts"
        return 1
    }

    local redis_password=""
    local REDIS_TEMP_FILE="${GADNET_REDIS_TEMP_FILE:-/run/gadnet/redis_password}"
    local REDIS_TEMP_FILE_DEPRECATED="/tmp/gadnet-secrets/redis_password"
    local REDIS_TEMP_FILE_OLD="/etc/gadnet/.redis_password_temp"

    if [ -f "${REDIS_TEMP_FILE}" ]; then
        redis_password=$(cat "${REDIS_TEMP_FILE}")
        rm -f "${REDIS_TEMP_FILE}" 2>/dev/null || true
        rmdir /run/gadnet 2>/dev/null || true
        info "[OK] Redis password loaded from /run/gadnet (secure location)"
    elif [ -f "${REDIS_TEMP_FILE_DEPRECATED}" ]; then
        redis_password=$(cat "${REDIS_TEMP_FILE_DEPRECATED}")
        rm -f "${REDIS_TEMP_FILE_DEPRECATED}" 2>/dev/null || true
        rmdir /tmp/gadnet-secrets 2>/dev/null || true
        info "[OK] Redis password loaded from /tmp (deprecated location)"
    elif [ -f "${REDIS_TEMP_FILE_OLD}" ]; then
        redis_password=$(cat "${REDIS_TEMP_FILE_OLD}")
        shred -u "${REDIS_TEMP_FILE_OLD}" 2>/dev/null || rm -f "${REDIS_TEMP_FILE_OLD}"
        info "[OK] Redis password loaded from /etc/gadnet (legacy location)"
    else
        error "CRITICAL: Redis password temporary file not found!"
        error "Checked locations:"
        error "  - ${REDIS_TEMP_FILE} (current - /run/gadnet)"
        error "  - ${REDIS_TEMP_FILE_DEPRECATED} (deprecated - /tmp)"
        error "  - ${REDIS_TEMP_FILE_OLD} (legacy - /etc/gadnet)"
        error "Redis was not configured properly - application will fail to start"
        exit 1
    fi

    local redis_app_password=""
    local REDIS_APP_TEMP_FILE="${GADNET_REDIS_APP_TEMP_FILE:-/run/gadnet/redis_app_password}"
    if [ -f "${REDIS_APP_TEMP_FILE}" ]; then
        redis_app_password=$(cat "${REDIS_APP_TEMP_FILE}")
        rm -f "${REDIS_APP_TEMP_FILE}" 2>/dev/null || true
        rmdir /run/gadnet 2>/dev/null || true
        info "[OK] Redis app password loaded (REDIS-CONFIG-02)"
    else
        warn "Redis app password temp file not found — falling back to default user credential"
        warn "  (will self-heal on next first-boot once REDIS-CONFIG-02 migration completes)"
        redis_app_password="$redis_password"
    fi

    local jwt_secret encryption_key file_encryption_key file_storage_salt
    local backup_encryption_key api_secret_key pin_pepper pin_hmac_secret
    jwt_secret=$(generate_validated_key 64)
    encryption_key=$(generate_validated_key 64)
    file_encryption_key=$(generate_validated_key 64)
    file_storage_salt=$(python3 -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(64)).decode())")
    backup_encryption_key=$(generate_validated_key 64)
    api_secret_key=$(generate_validated_key 80)
    pin_pepper=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
    pin_hmac_secret=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")

    local _secret_name _secret_val
    for _secret_name in jwt_secret encryption_key file_encryption_key \
                        file_storage_salt backup_encryption_key api_secret_key \
                        pin_pepper pin_hmac_secret; do
        eval "_secret_val=\${$_secret_name}"
        if [ -z "$_secret_val" ]; then
            error "CRITICAL: secret '$_secret_name' generated empty - aborting first-boot"
            exit 1
        fi
    done

    log "INFO" "[OK] All secrets generated successfully"

    validate_secret_for_sed() {
        local name="$1"
        local value="$2"
        if [[ "$value" == *"|"* ]] || [[ "$value" == *"&"* ]] || [[ "$value" == *$'\n'* ]]; then
            log "WARN" "Secret $name contains invalid characters (|, &, or newline)"
            log "WARN" "This may cause issues with sed substitution"
            return 1
        fi
        return 0
    }

    regenerate_secret_if_invalid() {
        local name="$1"
        local current_value="$2"
        local bytes="${3:-64}"
        local max_retries=3

        if validate_secret_for_sed "$name" "$current_value"; then
            echo "$current_value"
            return 0
        fi

        log "WARN" "Secret $name invalid for sed, regenerating..."

        for i in $(seq 1 $max_retries); do
            local new_value
            new_value=$(generate_validated_key "$bytes")

            if [ $? -ne 0 ] || [ -z "$new_value" ]; then
                log "WARN" "Regeneration attempt $i/$max_retries failed: generate_validated_key error"
                continue
            fi

            if validate_secret_for_sed "$name" "$new_value"; then
                log "INFO" "[OK] Regenerated valid $name (attempt $i/$max_retries)"
                echo "$new_value"
                return 0
            fi

            log "WARN" "Regenerated $name still invalid (attempt $i/$max_retries)"
        done

        error "CRITICAL: Failed to generate valid $name after $max_retries attempts"
        return 1
    }

    safe_sed_replace() {
        local file="$1"
        local placeholder="$2"
        local value="$3"

        python3 << PYEOF
import sys
file_path = "$file"
placeholder = "$placeholder"
value = '''$value'''

with open(file_path, 'r') as f:
    content = f.read()

if placeholder not in content:
    print(f"WARNING: {placeholder} not found in {file_path}", file=sys.stderr)
    sys.exit(0)

content = content.replace(placeholder, value)

with open(file_path, 'w') as f:
    f.write(content)

print(f"OK: Replaced {placeholder}", file=sys.stderr)
PYEOF
        return $?
    }

    log "INFO" "Validating secrets for sed substitution..."
    local validation_failed=0

    jwt_secret=$(regenerate_secret_if_invalid "jwt_secret" "$jwt_secret" 64) || validation_failed=1
    encryption_key=$(regenerate_secret_if_invalid "encryption_key" "$encryption_key" 64) || validation_failed=1
    file_encryption_key=$(regenerate_secret_if_invalid "file_encryption_key" "$file_encryption_key" 64) || validation_failed=1
    backup_encryption_key=$(regenerate_secret_if_invalid "backup_encryption_key" "$backup_encryption_key" 64) || validation_failed=1
    api_secret_key=$(regenerate_secret_if_invalid "api_secret_key" "$api_secret_key" 80) || validation_failed=1
    pin_hmac_secret=$(regenerate_secret_if_invalid "pin_hmac_secret" "$pin_hmac_secret" 32) || validation_failed=1

    if ! validate_secret_for_sed "redis_password" "$redis_password"; then
        error "CRITICAL: Redis password contains invalid characters"
        error "Redis password was set in redis-setup.sh - cannot regenerate here"
        validation_failed=1
    fi

    if ! validate_secret_for_sed "redis_app_password" "$redis_app_password"; then
        error "CRITICAL: Redis app password contains invalid characters"
        error "Redis app password was set in redis-setup.sh - cannot regenerate here"
        validation_failed=1
    fi

    if ! validate_secret_for_sed "file_storage_salt" "$file_storage_salt"; then
        log "WARN" "Regenerating file_storage_salt..."
        file_storage_salt=$(python3 -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(64)).decode())")
        if ! validate_secret_for_sed "file_storage_salt" "$file_storage_salt"; then
            error "CRITICAL: Cannot generate valid file_storage_salt"
            validation_failed=1
        fi
    fi

    if ! validate_secret_for_sed "pin_pepper" "$pin_pepper"; then
        log "WARN" "Regenerating pin_pepper..."
        pin_pepper=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
        if ! validate_secret_for_sed "pin_pepper" "$pin_pepper"; then
            error "CRITICAL: Cannot generate valid pin_pepper"
            validation_failed=1
        fi
    fi

    if [ $validation_failed -ne 0 ]; then
        error "CRITICAL: Secret validation failed - cannot proceed"
        exit 1
    fi

    log "INFO" "[OK] All secrets validated for sed substitution"

    cat > /etc/gadnet/config.env << 'EOF'
# GADNET Zero Trust Network Router Configuration - Auto-generated during first boot
# WARNING: This file contains sensitive cryptographic material
# Do NOT share or commit this file to version control

# ===== Application Server Configuration =====
GADNET_HOST=0.0.0.0
GADNET_PORT=8443
GADNET_SSL_CERT=/etc/gadnet/certs/server.pem
GADNET_SSL_KEY=/etc/gadnet/certs/server.key
GADNET_LOG_LEVEL=INFO

# ===== Redis Database Configuration =====
# IMPORTANT: Use 127.0.0.1 instead of localhost to match Redis bind address
# Redis server binds to 127.0.0.1 (configured in /etc/redis.conf)
#
# CRITICAL: Redis configuration variables from system.conf
# Python and shell scripts now use standard Redis variable names (no prefix)
# Values are inherited from system.conf environment variables
REDIS_HOST=${REDIS_HOST}
REDIS_PORT=${REDIS_PORT}
REDIS_DATABASE=${REDIS_DATABASE}

# WARNING: Redis password is set ONCE during first-boot and stored in /etc/redis.conf
# DO NOT regenerate this password - it would break Redis connection
# Changing this requires updating /etc/redis.conf and restarting Redis server
ZT_DB_REDIS_PASSWORD=REDIS_PASSWORD_PLACEHOLDER
REDIS_PASSWORD=REDIS_PASSWORD_PLACEHOLDER
# REDIS-CONFIG-02 (2026-05-23): least-privilege ACL user used by the
# FastAPI pool. Separate from REDIS_PASSWORD (the `default` user) so an
# exfil of one credential does not compromise the other. The Python
# pool wires this in api/core/database.py:_get_connection_pool_config.
REDIS_APP_PASSWORD=REDIS_APP_PASSWORD_PLACEHOLDER

# ===== Cryptographic Secrets (OWASP 2024 Compliant) =====
# Generated: GENERATION_TIMESTAMP_PLACEHOLDER
JWT_SECRET_KEY=JWT_SECRET_PLACEHOLDER
ENCRYPTION_KEY=ENCRYPTION_KEY_PLACEHOLDER
ZT_FILE_ENCRYPTION_KEY=FILE_ENCRYPTION_KEY_PLACEHOLDER
ZT_FILE_STORAGE_SALT=FILE_STORAGE_SALT_PLACEHOLDER
ZT_BACKUP_ENCRYPTION_KEY=BACKUP_ENCRYPTION_KEY_PLACEHOLDER
API_SECRET_KEY=API_SECRET_KEY_PLACEHOLDER
ZT_PIN_PEPPER=PIN_PEPPER_PLACEHOLDER
ZT_PIN_HMAC_SECRET=PIN_HMAC_SECRET_PLACEHOLDER

# ===== Setup AP Configuration =====
SETUP_AP_INTERFACE=wlan0
SETUP_AP_TIMEOUT=30

# ===== Logging and Rotation Configuration =====
# Log rotation settings (used by Python RotatingFileHandler)
# These can be adjusted for production vs development environments
ZT_LOG_MAX_SIZE=10MB              # Maximum log file size before rotation (10MB, 50MB, 1GB, etc.)
ZT_LOG_BACKUP_COUNT=5             # Number of rotated backup files to keep
ZT_LOG_ROTATION_WHEN=midnight     # When to rotate (time-based, future feature): midnight, H, D, W0-W6
ZT_LOG_ROTATION_INTERVAL=1        # Rotation interval (future feature): 1=daily if WHEN=midnight

# Production recommendations:
#   ZT_LOG_MAX_SIZE=50MB
#   ZT_LOG_BACKUP_COUNT=14
# Development recommendations:
#   ZT_LOG_MAX_SIZE=10MB
#   ZT_LOG_BACKUP_COUNT=3

# ===== Application Environment =====
ZT_ENVIRONMENT=production

# ===== Security Feature Flags =====
ZT_ENHANCED_WEBAUTHN=true
ZT_STRICT_VALIDATION=true
ZT_CRYPTO_VERIFICATION=true
ZT_ANTI_REPLAY=true
ZT_CSRF_PROTECTION=true
ZT_CSRF_TIMEOUT=3600

# ===== Database Configuration =====
DATABASE_BACKEND=file
BACKUP_ENABLED=true
BACKUP_INTERVAL=3600

# ===== Logging =====
LOG_LEVEL=${DEBUG_LOG_LEVEL}
API_LOG_LEVEL=${DEBUG_LOG_LEVEL}
SECURITY_LOG_LEVEL=WARNING

# ===== Network Configuration (from system.conf) =====
ZT_NET_ROUTER_IP=${ROUTER_IP}
ZT_NET_ROUTER_INTERFACE=${BRIDGE_LAN}

# ===== PWA Configuration =====
ZT_PWA_APP_NAME="gadnet.pl Zero Trust Network Administration"
# ZT_PWA_APP_VERSION intentionally omitted: the frontend/PWA version is read at
# runtime from GADNET_FRONTEND_VERSION in system.conf (single source of truth);
# writing it here would override that.

# ===== Certificate Paths (from system.conf) =====
CA_CERT_PATH=${CA_CERT_PATH}
CA_KEY_PATH=${CA_KEY_PATH}
SERVER_CERT_PATH=${SERVER_CERT_PATH}
SERVER_KEY_PATH=${SERVER_KEY_PATH}

# ===== Debug Settings (from system.conf) =====
ZT_DEBUG=${DEBUG_MODE}
DEBUG_MODE=${DEBUG_MODE}
EOF

    local timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    safe_sed_replace /etc/gadnet/config.env "REDIS_APP_PASSWORD_PLACEHOLDER" "$redis_app_password"
    safe_sed_replace /etc/gadnet/config.env "REDIS_PASSWORD_PLACEHOLDER" "$redis_password"
    safe_sed_replace /etc/gadnet/config.env "GENERATION_TIMESTAMP_PLACEHOLDER" "$timestamp"
    safe_sed_replace /etc/gadnet/config.env "JWT_SECRET_PLACEHOLDER" "$jwt_secret"
    safe_sed_replace /etc/gadnet/config.env "FILE_ENCRYPTION_KEY_PLACEHOLDER" "$file_encryption_key"
    safe_sed_replace /etc/gadnet/config.env "BACKUP_ENCRYPTION_KEY_PLACEHOLDER" "$backup_encryption_key"
    safe_sed_replace /etc/gadnet/config.env "ENCRYPTION_KEY_PLACEHOLDER" "$encryption_key"
    safe_sed_replace /etc/gadnet/config.env "FILE_STORAGE_SALT_PLACEHOLDER" "$file_storage_salt"
    safe_sed_replace /etc/gadnet/config.env "API_SECRET_KEY_PLACEHOLDER" "$api_secret_key"
    safe_sed_replace /etc/gadnet/config.env "PIN_PEPPER_PLACEHOLDER" "$pin_pepper"
    safe_sed_replace /etc/gadnet/config.env "PIN_HMAC_SECRET_PLACEHOLDER" "$pin_hmac_secret"

    local _missing_conf_var=0
    local _req
    for _req in REDIS_HOST REDIS_PORT REDIS_DATABASE ROUTER_IP BRIDGE_LAN \
                CA_CERT_PATH CA_KEY_PATH SERVER_CERT_PATH SERVER_KEY_PATH; do
        eval "_val=\${$_req:-}"
        if [ -z "$_val" ]; then
            error "CRITICAL: required system.conf value '$_req' is unset"
            _missing_conf_var=1
        fi
    done
    if [ $_missing_conf_var -ne 0 ]; then
        error "Fix: Ensure system.conf is sourced before calling setup_python_application()"
        exit 1
    fi

    sed -i "s|\${REDIS_HOST}|${REDIS_HOST}|g" /etc/gadnet/config.env
    sed -i "s|\${REDIS_PORT}|${REDIS_PORT}|g" /etc/gadnet/config.env
    sed -i "s|\${REDIS_DATABASE}|${REDIS_DATABASE}|g" /etc/gadnet/config.env

    sed -i "s|\${ROUTER_IP}|${ROUTER_IP}|g" /etc/gadnet/config.env
    sed -i "s|\${BRIDGE_LAN}|${BRIDGE_LAN}|g" /etc/gadnet/config.env
    sed -i "s|\${DEBUG_LOG_LEVEL}|${DEBUG_LOG_LEVEL:-INFO}|g" /etc/gadnet/config.env
    sed -i "s|\${DEBUG_MODE}|${DEBUG_MODE:-false}|g" /etc/gadnet/config.env
    sed -i "s|\${CA_CERT_PATH}|${CA_CERT_PATH}|g" /etc/gadnet/config.env
    sed -i "s|\${CA_KEY_PATH}|${CA_KEY_PATH}|g" /etc/gadnet/config.env
    sed -i "s|\${SERVER_CERT_PATH}|${SERVER_CERT_PATH}|g" /etc/gadnet/config.env
    sed -i "s|\${SERVER_KEY_PATH}|${SERVER_KEY_PATH}|g" /etc/gadnet/config.env

    if grep -q "_PLACEHOLDER" /etc/gadnet/config.env; then
        error "CRITICAL: Some placeholders were not replaced in config.env"
        error "This indicates a secret generation or substitution failure"
        error "Remaining placeholders:"
        grep "_PLACEHOLDER" /etc/gadnet/config.env
        error "Application will NOT start correctly with missing secrets"
        exit 1
    fi

    if grep -q '\${' /etc/gadnet/config.env; then
        error "CRITICAL: Some variables were not expanded in config.env"
        error "This indicates system.conf was not sourced before running this script"
        error "Unexpanded variables:"
        grep '\${' /etc/gadnet/config.env
        error "Fix: Ensure system.conf is sourced before calling setup_python_application()"
        exit 1
    fi

    local config_password=$(grep "^ZT_DB_REDIS_PASSWORD=" /etc/gadnet/config.env | cut -d'=' -f2)
    local redis_conf_password=$(grep "^requirepass" /etc/redis.conf | awk '{print $2}')

    if [ -z "$config_password" ] || [ -z "$redis_conf_password" ]; then
        error "CRITICAL: Redis password missing in one or both config files"
        error "  config.env password length: ${#config_password}"
        error "  redis.conf password length: ${#redis_conf_password}"
        exit 1
    fi

    if [ "$config_password" != "$redis_conf_password" ]; then
        error "CRITICAL: Redis password mismatch between config files"
        error "  config.env: ${config_password:0:10}...${config_password: -10}"
        error "  redis.conf: ${redis_conf_password:0:10}...${redis_conf_password: -10}"
        error "This will prevent application from connecting to Redis after reboot"
        exit 1
    fi

    log "INFO" "[OK] Application configuration created with all secrets"
    info "  9 keys generated (OWASP 2024 + Redis auth), safely substituted via sed"
    info "  All placeholders and variables verified expanded"
    info "  Redis password consistency verified between config.env and redis.conf"

    chown root:gadnet /etc/gadnet/config.env
    chmod 640 /etc/gadnet/config.env

    info "[INFO] Creating secrets generation marker..."
    local secrets_flag="${SECRETS_GENERATED_FLAG:-/etc/gadnet/.secrets-generated}"
    create_flag_once "$secrets_flag" "Secrets generation marker"
    info "[OK] Secrets generation marker created - future runs will skip regeneration"

    info "[SECURITY] Creating secure symlink for Python application..."

    if [ -L /opt/gadnet/.env ]; then
        log "INFO" "  Removing existing symlink..."
        rm /opt/gadnet/.env
    elif [ -f /opt/gadnet/.env ]; then
        log "INFO" "  Backing up existing .env file..."
        mv /opt/gadnet/.env /opt/gadnet/.env.backup-$(date +%s)
    fi

    ln -sf /etc/gadnet/config.env /opt/gadnet/.env || {
        error "Failed to create symlink!"
        return 1
    }

    chown -h gadnet:gadnet /opt/gadnet/.env || {
        error "Failed to set symlink ownership!"
        return 1
    }

    if [ -L /opt/gadnet/.env ] && [ -f /etc/gadnet/config.env ]; then
        info "[OK] Secure symlink created: /opt/gadnet/.env -> /etc/gadnet/config.env"
        info "  Source file: /etc/gadnet/config.env (640 root:gadnet)"
        info "  Symlink: /opt/gadnet/.env (gadnet:gadnet)"
        info "  Python pydantic-settings will load secrets automatically"
        info "  Secrets remain secure - not exported to process environment"
    else
        error "Symlink creation verification failed!"
        ls -la /opt/gadnet/.env 2>&1
        ls -la /etc/gadnet/config.env 2>&1
        return 1
    fi

    log "INFO" "[OK] Secure secret loading configured"

    log "INFO" "[OK] Python application setup completed"
}

create_openrc_service() {
    log "INFO" "[CONFIG] Creating gadnet OpenRC service..."

    local service_source="$GADNET_HOME/scripts/deployment/init.d/gadnet"
    local service_dest="/etc/init.d/gadnet"

    if [ ! -f "$service_source" ]; then
        error "CRITICAL: gadnet service source file not found at $service_source"
        error "Cannot install OpenRC service without source file"
        return 1
    fi

    if [ ! -f "$service_dest" ]; then
        log "INFO" "Installing gadnet OpenRC service from $service_source..."
        cp "$service_source" "$service_dest" || {
            error "CRITICAL: Failed to copy gadnet service file"
            error "Source: $service_source"
            error "Destination: $service_dest"
            return 1
        }

        chmod +x "$service_dest"

        if [ ! -f "$service_dest" ]; then
            error "CRITICAL: gadnet service file was not created"
            return 1
        fi

        if [ ! -x "$service_dest" ]; then
            error "CRITICAL: gadnet service file is not executable"
            return 1
        fi

        log "INFO" "[OK] gadnet service file installed successfully"
        info "  Source: $service_source"
        info "  Destination: $service_dest"
    else
        log "INFO" "gadnet service already installed (by install_service_files())"
        if [ ! -x "$service_dest" ]; then
            warn "gadnet service exists but is not executable, fixing..."
            chmod +x "$service_dest"
        fi
    fi

    if rc-update add gadnet default >/dev/null 2>&1; then
        log "INFO" "[OK] gadnet service enabled in default runlevel"
    else
        error "CRITICAL: Failed to add gadnet to default runlevel"
        error "Service will not start automatically on boot"
        return 1
    fi

    if rc-update show default 2>/dev/null | grep -q "gadnet"; then
        info "  [OK] Verified: gadnet is in default runlevel"
    else
        error "CRITICAL: gadnet not found in default runlevel after rc-update add"
        error "OpenRC may have failed silently"
        return 1
    fi

    local worker_src="$GADNET_HOME/scripts/deployment/init.d/gadnet-worker"
    local worker_dest="/etc/init.d/gadnet-worker"
    if [ -f "$worker_src" ]; then
        if cp "$worker_src" "$worker_dest" && chmod +x "$worker_dest" &&
            rc-update add gadnet-worker default >/dev/null 2>&1; then
            info "  [OK] gadnet-worker enabled in default runlevel (dormant unless GADNET_WORKER_MODE=separate_process)"
        else
            warn "gadnet-worker could not be enabled — worker split unavailable until fixed (web keeps the scheduler)"
        fi
    else
        warn "gadnet-worker init.d not found at $worker_src — skipping worker enable"
    fi

    local enforcer_src="$GADNET_HOME/scripts/deployment/init.d/gadnet-enforcer"
    local enforcer_dest="/etc/init.d/gadnet-enforcer"
    if [ -f "$enforcer_src" ]; then
        if cp "$enforcer_src" "$enforcer_dest" && chmod +x "$enforcer_dest" &&
            rc-update add gadnet-enforcer default >/dev/null 2>&1; then
            info "  [OK] gadnet-enforcer enabled in default runlevel (dormant unless GADNET_ENFORCER_MODE=separate_process)"
        else
            warn "gadnet-enforcer could not be enabled — enforcement stays in the web process"
        fi
    else
        warn "gadnet-enforcer init.d not found at $enforcer_src — skipping enforcer enable"
    fi

    local gateway_src="$GADNET_HOME/scripts/deployment/init.d/gadnet-browser-gateway"
    local gateway_dest="/etc/init.d/gadnet-browser-gateway"
    if [ -f "$gateway_src" ]; then
        if cp "$gateway_src" "$gateway_dest" && chmod +x "$gateway_dest" &&
            rc-update add gadnet-browser-gateway default >/dev/null 2>&1; then
            info "  [OK] gadnet-browser-gateway enabled in default runlevel (dormant until Stage 2)"
        else
            warn "gadnet-browser-gateway could not be enabled - browser-only devices will have no web until fixed"
        fi
    else
        warn "gadnet-browser-gateway init.d not found at $gateway_src - skipping gateway enable"
    fi

    info "  [OK] Service dependencies configured (from init.d/gadnet):"
    info "  Hard dependencies (need): redis, net, bridge-interfaces"
    info "  Soft dependencies (use): logger"
    info "  Ordering (after): firewall, networking"
    info "  Reference: https://docs.alpinelinux.org/user-handbook/0.1a/Working/openrc.html"
}
