#!/bin/sh

case "$0" in
    *package-validation.sh)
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

CRITICAL_PACKAGES="python3 redis nftables iproute2"
_PV_NFT_BIN="nft"
NETWORK_PACKAGES="hostapd dnsmasq-dnssec-nftset iw wireless-tools bridge-utils qrencode"
OPTIONAL_PACKAGES="tcpdump netstat-nat iftop htop curl wget"
PYTHON_REQUIREMENTS="${GADNET_HOME:-/opt/gadnet}/api/requirements.txt"

PACKAGE_VALIDATION_ERRORS=0
PACKAGE_VALIDATION_WARNINGS=0

is_package_installed() {
    local package="$1"
    apk info -e "$package" >/dev/null 2>&1
}

get_package_version() {
    local package="$1"
    apk info "$package" 2>/dev/null | grep "^$package-" | head -1 | sed "s/^$package-//"
}

check_critical_packages() {
    local result=0

    echo "Checking critical packages..."

    for pkg in $CRITICAL_PACKAGES; do
        if is_package_installed "$pkg"; then
            local version=$(get_package_version "$pkg")
            log_ok "Package $pkg is installed${version:+ (v$version)}"
        else
            log_error "Package $pkg is not installed (CRITICAL)"
            log_info "  Fix: apk add $pkg"
            result=1
            PACKAGE_VALIDATION_ERRORS=$((PACKAGE_VALIDATION_ERRORS + 1))
        fi
    done

    return $result
}

check_network_packages() {
    local result=0

    echo "Checking network packages..."

    for pkg in $NETWORK_PACKAGES; do
        if is_package_installed "$pkg"; then
            local version=$(get_package_version "$pkg")
            log_ok "Package $pkg is installed${version:+ (v$version)}"
        else
            case "$pkg" in
                hostapd|dnsmasq-dnssec-nftset|iw)
                    log_warning "Package $pkg is not installed (needed for AP mode)"
                    log_info "  Fix: apk add $pkg"
                    PACKAGE_VALIDATION_WARNINGS=$((PACKAGE_VALIDATION_WARNINGS + 1))
                    ;;
                *)
                    log_info "Package $pkg is not installed (optional)"
                    ;;
            esac
        fi
    done

    return $result
}

check_optional_packages() {
    local result=0

    echo "Checking optional packages..."

    for pkg in $OPTIONAL_PACKAGES; do
        if is_package_installed "$pkg"; then
            log_ok "Package $pkg is installed"
        else
            log_info "Package $pkg is not installed (optional)"
        fi
    done

    return $result
}

check_python_installation() {
    local result=0

    echo "Checking Python installation..."

    if command -v python3 >/dev/null 2>&1; then
        local py_version=$(python3 --version 2>&1 | awk '{print $2}')
        log_ok "Python3 installed: $py_version"

        local major=$(echo "$py_version" | cut -d. -f1)
        local minor=$(echo "$py_version" | cut -d. -f2)

        if [ "$major" -eq 3 ] && [ "$minor" -ge 8 ]; then
            log_ok "Python version is adequate (3.8+)"
        else
            log_warning "Python version may be too old (recommended: 3.8+)"
            PACKAGE_VALIDATION_WARNINGS=$((PACKAGE_VALIDATION_WARNINGS + 1))
        fi
    else
        log_error "Python3 is not installed"
        log_info "  Fix: apk add python3"
        result=1
        PACKAGE_VALIDATION_ERRORS=$((PACKAGE_VALIDATION_ERRORS + 1))
    fi

    if command -v pip3 >/dev/null 2>&1; then
        log_ok "pip3 is installed"
    elif python3 -m pip --version >/dev/null 2>&1; then
        log_ok "pip module is available"
    else
        log_warning "pip3 is not installed"
        log_info "  Fix: apk add py3-pip"
        PACKAGE_VALIDATION_WARNINGS=$((PACKAGE_VALIDATION_WARNINGS + 1))
    fi

    return $result
}

_pv_python() {
    local venv="${PYTHON_VENV_PATH:-${GADNET_HOME:-/opt/gadnet}/venv}"
    if [ -x "$venv/bin/python3" ]; then
        echo "$venv/bin/python3"
    else
        echo "python3"
    fi
}

check_python_modules() {
    local result=0
    local py
    py="$(_pv_python)"

    echo "Checking Python modules (interpreter: $py)..."

    local core_modules="fastapi redis pydantic uvicorn asyncio"

    for module in $core_modules; do
        if "$py" -c "import $module" 2>/dev/null; then
            log_ok "Python module '$module' is available"
        else
            log_error "Python module '$module' is not installed"
            result=1
            PACKAGE_VALIDATION_ERRORS=$((PACKAGE_VALIDATION_ERRORS + 1))
        fi
    done

    if "$py" -c "import qrcode" 2>/dev/null; then
        if "$py" -c "import PIL" 2>/dev/null; then
            log_ok "Python QR code libraries are available (qrcode + PIL)"
        else
            log_warning "Python 'qrcode' found but 'PIL' (Pillow) missing"
            log_info "  QR code PNG generation will not work"
            log_info "  Fix: $py -m pip install -r $PYTHON_REQUIREMENTS"
            PACKAGE_VALIDATION_WARNINGS=$((PACKAGE_VALIDATION_WARNINGS + 1))
        fi
    else
        log_warning "Python 'qrcode' module not found"
        log_info "  Setup AP QR codes will not be generated"
        log_info "  Fix: pip3 install qrcode[pil]"
        PACKAGE_VALIDATION_WARNINGS=$((PACKAGE_VALIDATION_WARNINGS + 1))
    fi

    if [ -f "$PYTHON_REQUIREMENTS" ]; then
        log_ok "Requirements file found: $PYTHON_REQUIREMENTS"

        local req_count=$(grep -cvE '^#|^$' "$PYTHON_REQUIREMENTS")
        log_info "  Contains $req_count requirements"

        local missing_count=0
        while IFS= read -r requirement; do
            case "$requirement" in
                "#"*|"") continue ;;
            esac

            local pkg_name=$(echo "$requirement" | sed 's/[<>=!].*//' | tr '_' '-' | tr '[:upper:]' '[:lower:]')

            local import_name=$(echo "$pkg_name" | tr '-' '_')

            if ! python3 -c "import $import_name" 2>/dev/null; then
                case "$pkg_name" in
                    python-multipart) pkg_name="multipart" ;;
                    python-jose) pkg_name="jose" ;;
                    python-dotenv) pkg_name="dotenv" ;;
                    passlib) pkg_name="passlib" ;;
                esac

                import_name=$(echo "$pkg_name" | tr '-' '_')
                if ! python3 -c "import $import_name" 2>/dev/null; then
                    missing_count=$((missing_count + 1))
                fi
            fi
        done < "$PYTHON_REQUIREMENTS"

        if [ $missing_count -gt 0 ]; then
            log_warning "Some Python packages may be missing ($missing_count potential issues)"
            log_info "  Fix: pip3 install -r $PYTHON_REQUIREMENTS"
            PACKAGE_VALIDATION_WARNINGS=$((PACKAGE_VALIDATION_WARNINGS + 1))
        else
            log_ok "All Python requirements appear to be installed"
        fi
    else
        log_warning "Requirements file not found: $PYTHON_REQUIREMENTS"
        PACKAGE_VALIDATION_WARNINGS=$((PACKAGE_VALIDATION_WARNINGS + 1))
    fi

    return $result
}

check_gadnet_modules() {
    local result=0
    local api_path="${GADNET_HOME:-/opt/gadnet}/api"

    echo "Checking GADNET application modules..."

    export PYTHONPATH="$api_path:$PYTHONPATH"

    if python3 -c "
import sys
sys.path.insert(0, '$api_path')
try:
    from api.core.database import db
    from api.core.config import config
    from api.network.zones import ZoneManager
    print('Core modules OK')
    exit(0)
except ImportError as e:
    print(f'Import error: {e}')
    exit(1)
" >/dev/null 2>&1; then
        log_ok "GADNET core modules are importable"
    else
        log_error "GADNET core modules cannot be imported"
        log_info "  Check Python path and module structure"
        result=1
        PACKAGE_VALIDATION_ERRORS=$((PACKAGE_VALIDATION_ERRORS + 1))
    fi

    if python3 -c "
import sys
sys.path.insert(0, '$api_path')
try:
    from api.main import app
    print('FastAPI app OK')
    exit(0)
except Exception as e:
    print(f'Error: {e}')
    exit(1)
" >/dev/null 2>&1; then
        log_ok "FastAPI application is loadable"
    else
        log_warning "FastAPI application cannot be loaded"
        log_info "  This may be due to missing dependencies or configuration"
        PACKAGE_VALIDATION_WARNINGS=$((PACKAGE_VALIDATION_WARNINGS + 1))
    fi

    return $result
}

check_system_binaries() {
    local result=0

    echo "Checking system binaries..."

    local required_binaries="ip nft modprobe sysctl brctl"
    local optional_binaries="tc rfkill iw hostapd dnsmasq qrencode"

    for binary in $required_binaries; do
        if command -v "$binary" >/dev/null 2>&1; then
            log_ok "Binary '$binary' is available"
        else
            log_error "Binary '$binary' is not found (REQUIRED)"
            result=1
            PACKAGE_VALIDATION_ERRORS=$((PACKAGE_VALIDATION_ERRORS + 1))
        fi
    done

    for binary in $optional_binaries; do
        if command -v "$binary" >/dev/null 2>&1; then
            log_ok "Binary '$binary' is available"
        else
            log_info "Binary '$binary' is not found (optional)"
        fi
    done

    return $result
}

check_version_compatibility() {
    local result=0

    echo "Checking version compatibility..."

    if command -v redis-server >/dev/null 2>&1; then
        local redis_version=$(redis-server --version 2>/dev/null | sed -n 's/.*v=\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' || echo "0.0")
        local redis_major=$(echo "$redis_version" | cut -d. -f1)

        if [ "$redis_major" -ge 5 ]; then
            log_ok "Redis version $redis_version is compatible"
        else
            log_warning "Redis version $redis_version may be too old (need 5.0+)"
            PACKAGE_VALIDATION_WARNINGS=$((PACKAGE_VALIDATION_WARNINGS + 1))
        fi
    fi

    if command -v python3 >/dev/null 2>&1; then
        local py_version=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>/dev/null)
        local py_minor=$(echo "$py_version" | cut -d. -f2)

        if [ "$py_minor" -ge 8 ]; then
            log_ok "Python version $py_version is compatible"
        else
            log_warning "Python version $py_version may be too old (need 3.8+)"
            PACKAGE_VALIDATION_WARNINGS=$((PACKAGE_VALIDATION_WARNINGS + 1))
        fi
    fi

    return $result
}

validate_packages() {
    local level="${1:-basic}"
    local errors=0

    echo ""
    echo "Package Validation ($level)"
    echo "--------------------"

    check_critical_packages || errors=$((errors + 1))
    check_python_installation || errors=$((errors + 1))

    if [ "$level" = "basic" ]; then
        PACKAGE_VALIDATION_ERRORS=$errors
        return $errors
    fi

    check_network_packages || errors=$((errors + 1))
    check_python_modules || errors=$((errors + 1))
    check_system_binaries || errors=$((errors + 1))

    if [ "$level" = "standard" ]; then
        PACKAGE_VALIDATION_ERRORS=$errors
        return $errors
    fi

    check_optional_packages || errors=$((errors + 1))
    check_gadnet_modules || errors=$((errors + 1))
    check_version_compatibility || errors=$((errors + 1))

    PACKAGE_VALIDATION_ERRORS=$errors
    return $errors
}

