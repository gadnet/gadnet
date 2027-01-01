#!/bin/bash

set -euo pipefail

SCRIPT_DIR="$(dirname "$0")"
LOG_FILE="$(mktemp -t zt-install.XXXXXX)"
readonly LOG_FILE

readonly GADNET_TARGET="/opt/gadnet"
readonly GADNET_TARGET_SCRIPTS="${GADNET_TARGET}/scripts"
readonly GADNET_TARGET_LIB="${GADNET_TARGET_SCRIPTS}/lib"
readonly GADNET_TARGET_DEPLOYMENT="${GADNET_TARGET_SCRIPTS}/deployment"
readonly GADNET_TARGET_CONFIG="${GADNET_TARGET}/config"

LIB_DIR="$(cd "$SCRIPT_DIR/../lib" && pwd)"

if [ ! -f "$LIB_DIR/common.sh" ]; then
    echo "FATAL ERROR: Cannot find common.sh library at $LIB_DIR/common.sh" >&2
    echo "Please ensure the complete project structure is in place:" >&2
    echo "  scripts/lib/common.sh - Required library file" >&2
    echo "" >&2
    echo "Installation cannot proceed without common library." >&2
    exit 1
fi

. "$LIB_DIR/common.sh"

if ! command -v log >/dev/null 2>&1; then
    echo "FATAL ERROR: common.sh loaded but log() function not available" >&2
    echo "The common library may be corrupted or incomplete" >&2
    exit 1
fi

if [ -f "$LIB_DIR/load-system-conf.sh" ]; then
    # shellcheck source=../lib/load-system-conf.sh
    . "$LIB_DIR/load-system-conf.sh"
    load_system_conf 2>/dev/null || :
fi

log "✅ Common library loaded successfully from $LIB_DIR/common.sh"

export GADNET_HOME="${GADNET_HOME:-$GADNET_TARGET}"
export GADNET_DEPLOYMENT_DIR="${GADNET_DEPLOYMENT_DIR:-$GADNET_TARGET_DEPLOYMENT}"

if [ -z "${GADNET_HOME:-}" ]; then
    echo "FATAL ERROR: GADNET_HOME is not set after loading common.sh" >&2
    echo "This will cause first-boot scripts to fail" >&2
    exit 1
fi

log "✅ GADNET_HOME environment configured: $GADNET_HOME"
log "✅ GADNET_DEPLOYMENT_DIR configured: $GADNET_DEPLOYMENT_DIR"

backup_config() {
    local ts
    ts="$(date +%Y%m%d-%H%M%S)"
    log "Creating configuration backup (timestamp: $ts)..."
    mkdir -p /etc/zt-backup

    [ -f /etc/network/interfaces ] && cp /etc/network/interfaces "/etc/zt-backup/interfaces.backup.$ts"
    [ -f /etc/dnsmasq.conf ] && cp /etc/dnsmasq.conf "/etc/zt-backup/dnsmasq.conf.backup.$ts"
}

copy_deployment_files() {
    local source="$1" destination="$2"
    shift 2
    find "$source" -maxdepth 1 "$@" -exec sh -c '
        destination=$1
        shift
        exec cp -v -- "$@" "$destination/"
    ' sh "$destination" {} +
}

main() {
    log "=== Alpine Linux Zero Trust Router Installation ==="
    log "Starting installation process..."

    check_root
    backup_config

    log "Installing bash (required by some setup scripts)..."
    if ! command -v bash >/dev/null 2>&1; then
        apk add --no-cache bash || warn "Failed to install bash, some scripts may not work"
    else
        log "bash already installed"
    fi

    log "Installing doas (privilege escalation for network operations)..."
    if ! command -v doas >/dev/null 2>&1; then
        apk add --no-cache doas || warn "Failed to install doas, network operations may fail"
    else
        log "doas already installed"
    fi

    log "Deploying shared libraries to ${GADNET_TARGET_LIB}..."

    mkdir -p "$GADNET_TARGET_LIB" || {
        error "Failed to create $GADNET_TARGET_LIB directory"
        exit 1
    }

    if ! cp -v "$LIB_DIR"/*.sh "$GADNET_TARGET_LIB/"; then
        error "Failed to copy shared libraries from $LIB_DIR to $GADNET_TARGET_LIB/"
        exit 1
    fi

    for lib_file in common.sh network-functions.sh rpi5-hat-validation.sh; do
        if [ ! -f "$GADNET_TARGET_LIB/$lib_file" ]; then
            error "Critical library file missing: $GADNET_TARGET_LIB/$lib_file"
            error "Deployment incomplete - cannot proceed with first-boot"
            exit 1
        fi
    done

    log "✅ Shared libraries deployed successfully:"
    log "   • common.sh (core functions, logging, error handling)"
    log "   • network-functions.sh (network configuration utilities)"
    log "   • rpi5-hat-validation.sh (hardware validation)"
    log "   • All validation modules (security, redis, package, network)"

    log "Deploying template configuration files to ${GADNET_TARGET_DEPLOYMENT}/..."

    mkdir -p "${GADNET_TARGET_DEPLOYMENT}/modules-load.d" || {
        error "Failed to create ${GADNET_TARGET_DEPLOYMENT}/modules-load.d directory"
        exit 1
    }
    mkdir -p "${GADNET_TARGET_DEPLOYMENT}/init.d" || {
        error "Failed to create ${GADNET_TARGET_DEPLOYMENT}/init.d directory"
        exit 1
    }
    mkdir -p "${GADNET_TARGET_DEPLOYMENT}/sysctl.d" || {
        error "Failed to create ${GADNET_TARGET_DEPLOYMENT}/sysctl.d directory"
        exit 1
    }

    if [[ -d "$SYSTEM_SOURCE" ]]; then
        cp -R "$SYSTEM_SOURCE/config-templates" "$SYSTEM_SOURCE/udev" \
            "$SYSTEM_SOURCE/first-boot" "$SYSTEM_SOURCE/conf.d" \
            "$SYSTEM_SOURCE/lbu-hooks" "$SYSTEM_SOURCE/nftables" \
            "$GADNET_TARGET_DEPLOYMENT/" || return 1
        cp -R "$SCRIPT_DIR/../../router/scripts/validation" "$GADNET_TARGET_DEPLOYMENT/" || return 1
        cp "$SCRIPT_DIR/../../image/tools/validate-line-endings.sh" "$GADNET_TARGET_DEPLOYMENT/validation/" || return 1
        mkdir -p "$GADNET_TARGET_SCRIPTS/network" || return 1
        copy_deployment_files "$SCRIPT_DIR/../../router/scripts/network" "$GADNET_TARGET_SCRIPTS/network" \
            -type f \( -name '*.sh' -o -name '*.py' -o -name 'README.md' \) || return 1
        sed -i 's/\r$//' "$GADNET_TARGET_SCRIPTS/network"/*.sh || return 1
        chmod 0755 "$GADNET_TARGET_SCRIPTS/network"/*.sh || return 1
    fi

    local kernel_source="$SCRIPT_DIR"
    if [[ -d "$SYSTEM_SOURCE" ]]; then
        kernel_source="$SYSTEM_SOURCE"
    fi

    if [ -d "$kernel_source/modules-load.d" ]; then
        if cp -v "$kernel_source/modules-load.d"/*.conf "${GADNET_TARGET_DEPLOYMENT}/modules-load.d/" 2>&1 | tee -a "$LOG_FILE"; then
            log "✓ modules-load.d templates deployed (br_netfilter, bridge modules)"
        else
            error "Failed to deploy modules-load.d templates"
            exit 1
        fi
    else
        error "modules-load.d directory not found at $kernel_source/modules-load.d/"
        error "Cannot proceed - kernel module templates are required"
        exit 1
    fi

    if [ -d "$kernel_source/init.d" ]; then
        log "Deploying OpenRC service files from $kernel_source/init.d/ ..."

        local init_d_count
        init_d_count=$(find "$kernel_source/init.d" -maxdepth 1 -type f ! -name '*.bak' ! -name '*.old' ! -name '*~' ! -name 'README*' | wc -l)
        log "  Found $init_d_count service file(s) to deploy"

        if ! copy_deployment_files "$kernel_source/init.d" "${GADNET_TARGET_DEPLOYMENT}/init.d" \
            -type f ! -name '*.bak' ! -name '*.old' ! -name '*~' ! -name 'README*' 2>&1 | tee -a "$LOG_FILE"; then
            error "Failed to deploy init.d templates"
            exit 1
        fi

        log "  Normalizing line endings (CRLF → LF)..."
        while IFS= read -r -d '' _init_file; do
            _init_tmp="${_init_file}.crlf.tmp"
            if sed 's/\r$//' "$_init_file" > "$_init_tmp" 2>/dev/null; then
                mv -f "$_init_tmp" "$_init_file"
            else
                rm -f "$_init_tmp"
            fi
        done < <(find "${GADNET_TARGET_DEPLOYMENT}/init.d" -type f -print0)
        unset _init_file _init_tmp

        if ! chmod +x "${GADNET_TARGET_DEPLOYMENT}/init.d"/* 2>&1 | tee -a "$LOG_FILE"; then
            error "Failed to set executable permissions on init.d templates"
            ls -la "${GADNET_TARGET_DEPLOYMENT}/init.d/" 2>&1 | tee -a "$LOG_FILE"
            exit 1
        fi

        local deployed_count
        deployed_count=$(find "${GADNET_TARGET_DEPLOYMENT}/init.d/" -maxdepth 1 -type f | wc -l)
        if [ "$deployed_count" -ne "$init_d_count" ]; then
            error "Service file count mismatch!"
            error "  Source: $init_d_count files in $kernel_source/init.d/"
            error "  Deployed: $deployed_count files in ${GADNET_TARGET_DEPLOYMENT}/init.d/"
            exit 1
        fi

        log "✓ init.d templates deployed successfully:"
        log "  • $deployed_count service file(s) copied"
        log "  • All files made executable"
        ls -1 "${GADNET_TARGET_DEPLOYMENT}/init.d/" | sed 's/^/    - /' | tee -a "$LOG_FILE"
    else
        error "init.d directory not found at $kernel_source/init.d/"
        error "Cannot proceed - OpenRC service templates are required"
        exit 1
    fi

    if [ -d "$kernel_source/sysctl.d" ]; then
        if cp -v "$kernel_source/sysctl.d"/*.conf "${GADNET_TARGET_DEPLOYMENT}/sysctl.d/" 2>&1 | tee -a "$LOG_FILE"; then
            log "✓ sysctl.d templates deployed (bridge netfilter settings)"
        else
            error "Failed to deploy sysctl.d templates"
            exit 1
        fi
    else
        error "sysctl.d directory not found at $kernel_source/sysctl.d/"
        error "Cannot proceed - sysctl templates are required"
        exit 1
    fi

    log "Verifying critical template files..."
    local critical_templates=(
        "${GADNET_TARGET_DEPLOYMENT}/modules-load.d/bridge-netfilter.conf"
        "${GADNET_TARGET_DEPLOYMENT}/init.d/load-bridge-modules"
        "${GADNET_TARGET_DEPLOYMENT}/init.d/gadnet"
        "${GADNET_TARGET_DEPLOYMENT}/init.d/bridge-interfaces"
        "${GADNET_TARGET_DEPLOYMENT}/init.d/iptables-base"
        "${GADNET_TARGET_DEPLOYMENT}/init.d/iptables-zones"
        "${GADNET_TARGET_DEPLOYMENT}/sysctl.d/05-bridge-netfilter.conf"
    )

    local validation_failed=0
    for template_file in "${critical_templates[@]}"; do
        if [ ! -f "$template_file" ]; then
            error "Critical template file missing: $template_file"
            validation_failed=1
        fi
    done

    if [ $validation_failed -eq 1 ]; then
        error "Template deployment incomplete - cannot proceed with first-boot"
        error "Deployed files:"
        ls -la "${GADNET_TARGET_DEPLOYMENT}/init.d/" 2>&1 | tee -a "$LOG_FILE"
        exit 1
    fi

    log "✅ Template configuration files deployed successfully:"
    log "   • modules-load.d/bridge-netfilter.conf (br_netfilter, bridge modules)"
    log "   • sysctl.d/05-bridge-netfilter.conf (bridge netfilter kernel parameters)"
    log "   • init.d service files:"
    log "     - load-bridge-modules (kernel module loading)"
    log "     - gadnet (main GADNET application)"
    log "     - bridge-interfaces (network bridge setup)"
    log "     - iptables-base (base firewall rules)"
    log "     - iptables-zones (zone-specific firewall)"

    log "Deploying maintenance scripts to ${GADNET_TARGET_SCRIPTS}/maintenance/..."

    mkdir -p "${GADNET_TARGET_SCRIPTS}/maintenance" || {
        error "Failed to create ${GADNET_TARGET_SCRIPTS}/maintenance directory"
        exit 1
    }

    local deployment_maintenance="$SCRIPT_DIR/maintenance"
    local router_maintenance="$SCRIPT_DIR/../../router/scripts/maintenance"
    if [ -d "$router_maintenance" ]; then
        mkdir -p "$GADNET_TARGET_DEPLOYMENT/maintenance" || return 1
        copy_deployment_files "$router_maintenance" "$GADNET_TARGET_DEPLOYMENT/maintenance" \
            -type f -name '*.sh' || return 1
        sed -i 's/\r$//' "$GADNET_TARGET_DEPLOYMENT/maintenance"/*.sh || return 1
        chmod 0755 "$GADNET_TARGET_DEPLOYMENT/maintenance"/*.sh || return 1
        deployment_maintenance="$router_maintenance"
    fi
    if [ -d "$deployment_maintenance" ]; then
        if cp -v "$deployment_maintenance"/*.sh "${GADNET_TARGET_SCRIPTS}/maintenance/" 2>&1 | tee -a "$LOG_FILE"; then
            log "✓ deployment maintenance scripts deployed"
        else
            error "Failed to deploy deployment maintenance scripts"
            exit 1
        fi
    else
        error "maintenance directory not found at $deployment_maintenance/"
        exit 1
    fi

    local RUNTIME_MAINTENANCE_DIR="$SCRIPT_DIR/../maintenance"
    if [ -d "$router_maintenance/runtime" ]; then
        RUNTIME_MAINTENANCE_DIR="$router_maintenance/runtime"
    fi
    if [ -d "$RUNTIME_MAINTENANCE_DIR" ]; then
        if [[ ! "$RUNTIME_MAINTENANCE_DIR" -ef "${GADNET_TARGET_SCRIPTS}/maintenance" ]]; then
            copy_deployment_files "$RUNTIME_MAINTENANCE_DIR" "${GADNET_TARGET_SCRIPTS}/maintenance" \
                -type f \( -name '*.sh' -o -name '*.py' \) 2>&1 | tee -a "$LOG_FILE" || return 1
        fi
        log "✓ runtime maintenance scripts deployed"
    else
        warn "Runtime maintenance directory not found at $RUNTIME_MAINTENANCE_DIR - skipping"
    fi

    chmod +x "${GADNET_TARGET_SCRIPTS}/maintenance"/*.sh 2>/dev/null || true
    find "${GADNET_TARGET_SCRIPTS}/maintenance" -type f -name "*.sh" -print0 \
        | xargs -0 -r sed -i 's/\r$//'

    for script in gadnet-backup.sh show-wifi-credentials.sh check-active-sessions.sh; do
        if [ ! -f "${GADNET_TARGET_SCRIPTS}/maintenance/$script" ]; then
            error "Critical maintenance script missing: $script"
            exit 1
        fi
    done

    log "✅ Maintenance scripts deployed successfully:"
    log "   • gadnet-backup.sh (backup utility)"
    log "   • show-wifi-credentials.sh (WiFi credentials display)"
    log "   • check-active-sessions.sh (session monitoring)"

    log "Performing post-deployment validation..."

    local service_files=(
        "load-bridge-modules"
        "gadnet"
        "bridge-interfaces"
        "iptables-base"
        "iptables-zones"
    )

    local validation_errors=0

    for service_name in "${service_files[@]}"; do
        local service_path="${GADNET_TARGET_DEPLOYMENT}/init.d/$service_name"

        if [ ! -f "$service_path" ]; then
            error "  ✗ Service file missing: $service_name"
            error "     Expected: $service_path"
            validation_errors=$((validation_errors + 1))
            continue
        fi

        if [ ! -x "$service_path" ]; then
            error "  ✗ Service not executable: $service_name"
            error "     Permissions: $(stat -c '%A' "$service_path" 2>/dev/null)"
            validation_errors=$((validation_errors + 1))
            continue
        fi

        if ! grep -q "^depend()" "$service_path" 2>/dev/null; then
            error "  ✗ Service missing OpenRC depend() function: $service_name"
            error "     This service may not work correctly with OpenRC"
            validation_errors=$((validation_errors + 1))
            continue
        fi

        log "  ✓ $service_name is valid and executable"
    done

    if [ $validation_errors -gt 0 ]; then
        error "Post-deployment validation failed with $validation_errors error(s)"
        error "Service files in deployment directory:"
        ls -la "${GADNET_TARGET_DEPLOYMENT}/init.d/" 2>&1 | tee -a "$LOG_FILE"
        exit 1
    fi

    log "  ✅ All ${#service_files[@]} service files validated successfully"

    if [ -f "${GADNET_TARGET_DEPLOYMENT}/modules-load.d/bridge-netfilter.conf" ]; then
        if grep -q "br_netfilter" "${GADNET_TARGET_DEPLOYMENT}/modules-load.d/bridge-netfilter.conf" 2>/dev/null; then
            log "  ✓ bridge-netfilter.conf contains br_netfilter module"
        else
            error "  ✗ bridge-netfilter.conf is missing br_netfilter module entry"
            error "     This will cause module loading to fail!"
            exit 1
        fi
    else
        error "  ✗ bridge-netfilter.conf missing after deployment!"
        exit 1
    fi

    log "✅ All post-deployment validations passed - templates are ready for first-boot"

    log "Deploying system.conf to ${GADNET_TARGET_CONFIG}/..."

    mkdir -p "$GADNET_TARGET_CONFIG" || {
        error "Failed to create $GADNET_TARGET_CONFIG directory"
        exit 1
    }

    CONFIG_SOURCE="$SCRIPT_DIR/../config/system.conf"

    if [ ! -f "$CONFIG_SOURCE" ]; then
        error "Cannot find system.conf at: $CONFIG_SOURCE"
        error "system.conf is REQUIRED for installation - cannot proceed"
        exit 1
    fi

    if ! cp -v "$CONFIG_SOURCE" "${GADNET_TARGET_CONFIG}/system.conf"; then
        error "Failed to copy system.conf from $CONFIG_SOURCE to ${GADNET_TARGET_CONFIG}/"
        exit 1
    fi

    if [ ! -f "${GADNET_TARGET_CONFIG}/system.conf" ]; then
        error "system.conf missing after copy operation!"
        exit 1
    fi

    if [ ! -r "${GADNET_TARGET_CONFIG}/system.conf" ]; then
        error "system.conf exists but is not readable!"
        error "Permissions: $(stat -c '%A' "${GADNET_TARGET_CONFIG}/system.conf" 2>/dev/null)"
        exit 1
    fi

    log "Validating system.conf contents..."
    if ! grep -q "^export REDIS_HOST=" "${GADNET_TARGET_CONFIG}/system.conf" 2>/dev/null; then
        error "system.conf is missing REDIS_HOST variable definition!"
        error "This file may be corrupted or incomplete"
        exit 1
    fi

    log "✅ system.conf deployed successfully:"
    log "   • Source: $CONFIG_SOURCE"
    log "   • Destination: ${GADNET_TARGET_CONFIG}/system.conf"
    log "   • Status: Readable and contains required variables"
    log "   • This file will be available to Stage 1 after reboot"

    log "Performing final GADNET environment validation..."

    if [ -z "${GADNET_HOME:-}" ]; then
        error "CRITICAL: GADNET_HOME is not set in environment!"
        error "This will cause first-boot-stage1.sh to fail"
        exit 1
    fi

    if [ "$GADNET_HOME" != "$GADNET_TARGET" ]; then
        warn "GADNET_HOME ($GADNET_HOME) differs from GADNET_TARGET ($GADNET_TARGET)"
        warn "This may indicate a configuration issue"
    fi

    if [ -z "${GADNET_DEPLOYMENT_DIR:-}" ]; then
        error "CRITICAL: GADNET_DEPLOYMENT_DIR is not set in environment!"
        error "This will cause first-boot scripts to fail"
        exit 1
    fi

    if [ ! -d "$GADNET_DEPLOYMENT_DIR" ]; then
        error "CRITICAL: GADNET_DEPLOYMENT_DIR does not exist: $GADNET_DEPLOYMENT_DIR"
        error "Deployment may be incomplete"
        exit 1
    fi

    local critical_dirs=(
        "$GADNET_HOME"
        "$GADNET_TARGET_LIB"
        "$GADNET_TARGET_DEPLOYMENT"
        "$GADNET_TARGET_CONFIG"
    )

    local dir_check_failed=0
    for dir in "${critical_dirs[@]}"; do
        if [ ! -d "$dir" ]; then
            error "Critical directory missing: $dir"
            dir_check_failed=1
        fi
    done

    if [ $dir_check_failed -eq 1 ]; then
        error "GADNET directory structure is incomplete!"
        error "Cannot proceed with first-boot"
        exit 1
    fi

    log "✅ GADNET environment validated successfully:"
    log "   • GADNET_HOME = $GADNET_HOME (exported: ✓, exists: ✓)"
    log "   • GADNET_DEPLOYMENT_DIR = $GADNET_DEPLOYMENT_DIR (exported: ✓, exists: ✓)"
    log "   • All critical directories exist and are accessible"
    log "   • first-boot-stage1.sh will have access to all required paths"

    log "=== Starting GADNET First Boot Setup (Two-Stage System) ==="
    log "  → Stage 1 will run now (pre-restart operations)"
    log "  → System will restart after Stage 1"
    log "  → Stage 2 will run automatically after restart"

    if ! bash "$FIRST_BOOT_ENTRY"; then
        error "=========================================="
        error "FIRST BOOT SETUP FAILED"
        error "=========================================="
        error "The first boot setup process encountered errors and did not complete successfully."
        error ""
        error "System will NOT reboot to prevent leaving the system in a broken state."
        error ""
        error "Troubleshooting steps:"
        error "  1. Check the Stage 1 log for errors:"
        error "     tail -100 /var/log/gadnet/fbs1.log"
        error ""
        error "  2. Review the error messages above"
        error ""
        error "  3. Fix any issues and re-run first-boot-stage1.sh:"
        error "     ${GADNET_TARGET_DEPLOYMENT}/first-boot/first-boot-stage1.sh"
        error ""
        error "  4. If first-boot cannot be fixed, you may need to:"
        error "     - Restore from backup"
        error "     - Re-flash the image"
        error "     - Manually fix the configuration"
        error ""
        error "DO NOT manually reboot until first-boot completes successfully!"
        error "=========================================="
        exit 1
    fi

    log "=== STAGE 1 COMPLETED SUCCESSFULLY ==="
    log "✅ First boot Stage 1 setup completed without errors"
    log ""
    log "IMPORTANT: System will now restart to complete first-boot setup"
    log ""
    log "What happens next:"
    log "  1. System restarts automatically"
    log "  2. Stage 2 runs after restart (bridges, services, validation)"
    log "  3. System will be fully operational after Stage 2 completes"
    log ""
    local _router_ip="${ROUTER_IP:-192.168.1.1}"
    log "After Stage 2 completes, you can access:"
    log "  Router IP: ${_router_ip}"
    log "  API URL: https://${_router_ip}:8443"
    log "  SSH: ssh admin@${_router_ip}"
    log "  Web UI: https://${_router_ip}:8443/docs"
    log ""
    log "Logs:"
    log "  Stage 1: /var/log/gadnet/fbs1.log"
    log "  Stage 2: /var/log/gadnet/fbs2.log (after restart)"
    log "  Installation: $LOG_FILE"
    log ""
    log "Stage 1 script will handle the restart automatically."
    log "No manual intervention needed."
}

SYSTEM_SOURCE="$SCRIPT_DIR/../../router/system"
FIRST_BOOT_SOURCE="$SCRIPT_DIR/first-boot/first-boot-stage1.sh"
FIRST_BOOT_ENTRY="$FIRST_BOOT_SOURCE"
if [[ -d "$SYSTEM_SOURCE" ]]; then
    FIRST_BOOT_SOURCE="$SYSTEM_SOURCE/first-boot/first-boot-stage1.sh"
    FIRST_BOOT_ENTRY="$GADNET_TARGET_DEPLOYMENT/first-boot/first-boot-stage1.sh"
fi
if [ ! -f "$FIRST_BOOT_SOURCE" ]; then
    error "First boot Stage 1 script not found at $FIRST_BOOT_SOURCE"
    error "Please ensure you have the complete project structure."
    exit 1
fi

main "$@"
