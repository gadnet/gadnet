#!/bin/bash

set -e

_SYSTEM_CONF_SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
_VALIDATION_LIB_DIR="${_SYSTEM_CONF_SCRIPT_DIR}/../../lib"
case "${_SYSTEM_CONF_SCRIPT_DIR}" in
    */router/scripts/validation) _VALIDATION_LIB_DIR="${_SYSTEM_CONF_SCRIPT_DIR}/../../../scripts/lib" ;;
esac
if [ -f "${_VALIDATION_LIB_DIR}/common.sh" ]; then
    # shellcheck source=../../../scripts/lib/common.sh
    . "${_VALIDATION_LIB_DIR}/common.sh"
elif [ -f "/opt/gadnet/scripts/lib/common.sh" ]; then
    # shellcheck source=/dev/null
    . "/opt/gadnet/scripts/lib/common.sh"
fi
unset _SYSTEM_CONF_SCRIPT_DIR _VALIDATION_LIB_DIR

ERRORS=0
WARNINGS=0
INFO_COUNT=0

log_error() {
    echo -e "${RED}[ERROR]${NC} $*" >&2
    ERRORS=$((ERRORS + 1))
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $*" >&2
    WARNINGS=$((WARNINGS + 1))
}

log_info() {
    echo -e "${BLUE}[INFO]${NC} $*"
    INFO_COUNT=$((INFO_COUNT + 1))
}

log_success() {
    echo -e "${GREEN}[OK]${NC} $*"
}

get_conf() {
    grep -E "^(export[[:space:]]+)?$1=" "$CONF_FILE" 2>/dev/null \
        | head -n1 | cut -d'=' -f2- | tr -d "\"'" \
        | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

CONF_FILE=""
if [ -n "$1" ]; then
    CONF_FILE="$1"
elif [ -f "/etc/gadnet/system.conf" ]; then
    CONF_FILE="/etc/gadnet/system.conf"
elif [ -f "./config/system.conf" ]; then
    CONF_FILE="./config/system.conf"
elif [ -f "/opt/gadnet/config/system.conf" ]; then
    CONF_FILE="/opt/gadnet/config/system.conf"
else
    log_error "system.conf not found in any standard location"
    log_error "Provide path as argument: $0 /path/to/system.conf"
    exit 1
fi

echo "=============================================="
echo "GADNET system.conf Validation Tool"
echo "=============================================="
echo "Validating: $CONF_FILE"
echo ""

if [ ! -f "$CONF_FILE" ]; then
    log_error "File not found: $CONF_FILE"
    exit 1
fi

if [ ! -r "$CONF_FILE" ]; then
    log_error "File not readable: $CONF_FILE"
    exit 1
fi

log_success "File exists and is readable"

FILE_SIZE=$(wc -c < "$CONF_FILE")
if [ "$FILE_SIZE" -lt 100 ]; then
    log_error "File is suspiciously small (${FILE_SIZE} bytes) - may be truncated"
elif [ "$FILE_SIZE" -gt 50000 ]; then
    log_warn "File is large (${FILE_SIZE} bytes) - may contain unexpected content"
else
    log_success "File size is reasonable (${FILE_SIZE} bytes)"
fi

if grep -q $'\r' "$CONF_FILE"; then
    log_warn "File contains CRLF line endings (Windows format)"
    log_warn "  This may cause parsing issues on Linux"
    log_warn "  Run: dos2unix $CONF_FILE"
fi

echo ""
log_info "Checking shell syntax..."
_SYNTAX_CHECK=$(bash -n "$CONF_FILE" 2>&1)
if echo "$_SYNTAX_CHECK" | grep -q "syntax error"; then
    log_error "Syntax errors detected:"
    echo "$_SYNTAX_CHECK" | while read -r line; do
        log_error "  $line"
    done
else
    log_success "No shell syntax errors found"
fi

echo ""
log_info "Loading configuration..."
TEMP_LOAD_ERRORS=$(mktemp)
trap 'rm -f "$TEMP_LOAD_ERRORS"' EXIT INT TERM
if ! bash -c "source '$CONF_FILE'" 2>"$TEMP_LOAD_ERRORS"; then
    log_error "Failed to source configuration file"
    if [ -s "$TEMP_LOAD_ERRORS" ]; then
        while read -r line; do
            log_error "  $line"
        done < "$TEMP_LOAD_ERRORS"
    fi
else
    log_success "Configuration file sources successfully"
fi

echo ""
log_info "Validating required variables..."

REQUIRED_REDIS=(
    "REDIS_HOST"
    "REDIS_PORT"
    "REDIS_DATABASE"
    "REDIS_CONF"
    "REDIS_DATA_DIR"
    "REDIS_MAXMEMORY"
    "REDIS_MAXMEMORY_POLICY"
)

REQUIRED_NETWORK=(
    "ROUTER_IP"
    "ROUTER_SUBNET"
    "BRIDGE_LAN"
    "ISOLATION_SUBNET"
    "ISOLATION_GATEWAY"
    "TRUSTED_SUBNET"
    "TRUSTED_GATEWAY"
    "IOT_SUBNET"
    "IOT_GATEWAY"
)

REQUIRED_PATHS=(
    "GADNET_HOME"
    "GADNET_ETC_DIR"
    "GADNET_LOG_DIR"
    "GADNET_LIB_DIR"
)

REQUIRED_BUILD=(
    "ALPINE_VERSION"
    "PYTHON_VERSION"
)

REQUIRED_TIME=(
    "TIMEZONE"
    "NTP_SERVERS"
)

check_variables() {
    local category="$1"
    shift
    local vars=("$@")
    local missing=()

    for var in "${vars[@]}"; do
        if ! grep -qE "^(export[[:space:]]+)?${var}=" "$CONF_FILE"; then
            missing+=("$var")
        fi
    done

    if [ ${#missing[@]} -eq 0 ]; then
        log_success "All $category variables present (${#vars[@]}/${#vars[@]})"
    else
        log_error "$category: Missing ${#missing[@]} variable(s):"
        for var in "${missing[@]}"; do
            log_error "  - $var"
        done
    fi
}

check_variables "Redis" "${REQUIRED_REDIS[@]}"
check_variables "Network" "${REQUIRED_NETWORK[@]}"
check_variables "Paths" "${REQUIRED_PATHS[@]}"
check_variables "Build" "${REQUIRED_BUILD[@]}"
check_variables "Time" "${REQUIRED_TIME[@]}"

echo ""
log_info "Validating configuration values..."

REDIS_PORT=$(get_conf REDIS_PORT)
REDIS_HOST=$(get_conf REDIS_HOST)
ROUTER_IP=$(get_conf ROUTER_IP)
ALPINE_VERSION=$(get_conf ALPINE_VERSION)
PYTHON_VERSION=$(get_conf PYTHON_VERSION)
GADNET_PORT=$(get_conf GADNET_PORT)

if [ -n "$REDIS_PORT" ]; then
    if [[ "$REDIS_PORT" =~ ^[0-9]+$ ]] && [ "$REDIS_PORT" -ge 1 ] && [ "$REDIS_PORT" -le 65535 ]; then
        log_success "REDIS_PORT is valid: $REDIS_PORT"
    else
        log_error "REDIS_PORT is invalid: $REDIS_PORT (must be 1-65535)"
    fi
fi

if [ -n "$REDIS_HOST" ]; then
    if [[ "$REDIS_HOST" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || [ "$REDIS_HOST" = "localhost" ]; then
        log_success "REDIS_HOST is valid: $REDIS_HOST"
    else
        log_warn "REDIS_HOST may be invalid: $REDIS_HOST"
    fi
fi

if [ -n "$ROUTER_IP" ]; then
    if [[ "$ROUTER_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        log_success "ROUTER_IP is valid: $ROUTER_IP"
    else
        log_error "ROUTER_IP is invalid: $ROUTER_IP"
    fi
fi

if [ -n "$ALPINE_VERSION" ]; then
    if [[ "$ALPINE_VERSION" =~ ^[0-9]+\.[0-9]+$ ]]; then
        log_success "ALPINE_VERSION is valid: $ALPINE_VERSION"
    else
        log_warn "ALPINE_VERSION format unusual: $ALPINE_VERSION (expected X.Y)"
    fi
fi

if [ -n "$PYTHON_VERSION" ]; then
    if [[ "$PYTHON_VERSION" =~ ^[0-9]+\.[0-9]+$ ]]; then
        log_success "PYTHON_VERSION is valid: $PYTHON_VERSION"
    else
        log_warn "PYTHON_VERSION format unusual: $PYTHON_VERSION (expected X.Y)"
    fi
fi

if [ -n "$GADNET_PORT" ]; then
    if [[ "$GADNET_PORT" =~ ^[0-9]+$ ]] && [ "$GADNET_PORT" -ge 1 ] && [ "$GADNET_PORT" -le 65535 ]; then
        log_success "GADNET_PORT is valid: $GADNET_PORT"
    else
        log_error "GADNET_PORT is invalid: $GADNET_PORT (must be 1-65535)"
    fi
fi

echo ""
log_info "Checking export statements..."
EXPORT_COUNT=$(grep -c "^export " "$CONF_FILE" || true)
if [ "$EXPORT_COUNT" -eq 0 ]; then
    log_warn "No export statements found - variables may not be available to child processes"
else
    log_success "Found $EXPORT_COUNT export statement(s)"
fi

echo ""
log_info "Checking for duplicate variable definitions..."
DUPLICATES=$(grep -E '^(export[[:space:]]+)?[A-Z_]+=' "$CONF_FILE" | sed -E 's/^(export[[:space:]]+)?([A-Z_]+)=.*/\2/' | sort | uniq -d)
if [ -z "$DUPLICATES" ]; then
    log_success "No duplicate variable definitions found"
else
    log_warn "Duplicate variable definitions detected:"
    echo "$DUPLICATES" | while read -r var; do
        log_warn "  - $var (defined $(grep -cE "^(export[[:space:]]+)?${var}=" "$CONF_FILE") times)"
    done
fi

echo ""
log_info "Checking for undefined variable references..."
_DEFINED_VARS=$(awk -F= '/^(export[[:space:]]+)?[A-Z_]+=/ {
    name = $1; sub(/^export[[:space:]]+/, "", name); print name
}' "$CONF_FILE" | sort -u)
UNDEFINED_REFS=$(grep -E '=.*\$\{[A-Z_]+\}' "$CONF_FILE" | while read -r line; do
    var_refs=$(echo "$line" | grep -oE '\$\{[A-Z_]+' | sed 's/\${//')
    for ref in $var_refs; do
        if ! printf '%s\n' "$_DEFINED_VARS" | grep -qxF "$ref"; then
            echo "$ref (referenced in: $(echo "$line" | cut -d'=' -f1))"
        fi
    done
done | sort -u)

if [ -z "$UNDEFINED_REFS" ]; then
    log_success "All variable references appear to be defined"
else
    log_warn "Some variables are referenced before definition:"
    echo "$UNDEFINED_REFS" | while read -r var; do
        log_warn "  - $var"
    done
fi

echo ""
echo "=============================================="
echo "Validation Summary"
echo "=============================================="
echo "File: $CONF_FILE"
echo "Size: $FILE_SIZE bytes"
echo "Lines: $(wc -l < "$CONF_FILE")"
echo ""
echo "Results:"
echo -e "  ${GREEN}✓ Info messages: $INFO_COUNT${NC}"
if [ "$WARNINGS" -eq 0 ]; then
    echo -e "  ${GREEN}✓ Warnings: $WARNINGS${NC}"
else
    echo -e "  ${YELLOW}⚠ Warnings: $WARNINGS${NC}"
fi
if [ "$ERRORS" -eq 0 ]; then
    echo -e "  ${GREEN}✓ Errors: $ERRORS${NC}"
else
    echo -e "  ${RED}✗ Errors: $ERRORS${NC}"
fi
echo "=============================================="

if [ "$ERRORS" -gt 0 ]; then
    echo ""
    log_error "Validation FAILED with $ERRORS error(s)"
    exit 1
else
    echo ""
    log_success "Validation PASSED"
    if [ "$WARNINGS" -gt 0 ]; then
        log_warn "However, there are $WARNINGS warning(s) to review"
        exit 0
    fi
    exit 0
fi
