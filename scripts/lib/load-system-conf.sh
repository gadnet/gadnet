#!/bin/sh

if [ -t 1 ]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[0;34m'
    NC='\033[0m'
else
    RED=''
    GREEN=''
    YELLOW=''
    BLUE=''
    NC=''
fi

if ! command -v log_info >/dev/null 2>&1; then
    log_info() {
        echo "${BLUE}[INFO]${NC} $*" >&2
    }
fi

if ! command -v log_warn >/dev/null 2>&1; then
    log_warn() {
        echo "${YELLOW}[WARN]${NC} $*" >&2
    }
fi

if ! command -v log_error >/dev/null 2>&1; then
    log_error() {
        echo "${RED}[ERROR]${NC} $*" >&2
    }
fi

if ! command -v log_success >/dev/null 2>&1; then
    log_success() {
        echo "${GREEN}[OK]${NC} $*" >&2
    }
fi

SYSTEM_CONF_SEARCH_PATHS="/etc/gadnet/system.conf /opt/gadnet/config/system.conf ./config/system.conf"

SYSTEM_CONF_LOADED_FROM=""

_conf_refused() {
    _CONF_WHY="reserved variable name"
    case "$1" in
        PATH|IFS|ENV|BASH_ENV|SHELLOPTS|BASHOPTS|PS4|CDPATH|HOME|TMPDIR|LD_*|PYTHON[!_]*) return 0 ;;
    esac
    _CONF_WHY="shell syntax in the value"
    case "$2" in
        *\`*|*'$('*|*'${'*) return 0 ;;
    esac
    _CONF_WHY="value other than the shipped one"
    case "$1=$2" in
        GADNET_HOME=/opt/gadnet|\
        GADNET_DEPLOYMENT_DIR=/opt/gadnet/scripts/deployment|\
        PYTHON_VENV_PATH=/opt/gadnet/venv|\
        PYTHON_PYCACHE_PREFIX=/var/cache/gadnet/pycache|\
        CONNTRACK_BIN=/usr/sbin/conntrack|\
        VOICE_ASSISTANT_RUNTIME_PATH=/usr/local/bin/llama-server|\
        VOICE_STT_RUNTIME_PATH=/usr/local/bin/gadnet-whisper-worker|\
        UPDATE_PUBKEY_PATH=/etc/gadnet-release-keys/release-public-key-slhdsa.pem|\
        UPDATE_KEYSET_DIR=/etc/gadnet-release-keys/keys|\
        UPDATE_ROOT_STAGING_DIR=/var/lib/gadnet-update|\
        LBU_APKOVL_PUBKEY_BOOT_PATH=/media/mmcblk0p1/gadnet/apkovl-pubkey.slhdsa.pem|\
        RSYNC_VFAT_FLAGS="-rt --size-only --no-perms --no-owner --no-group --no-links --omit-dir-times"|\
        REDIS_USER=redis|REDIS_GROUP=redis|\
        REDIS_CONF=/etc/redis.conf|\
        HOSTAPD_CONFIG=/etc/hostapd/hostapd.conf|\
        HOSTAPD_SETUP_CONFIG=/etc/hostapd/hostapd-setup.conf|\
        HOSTAPD_CONFD=/etc/conf.d/hostapd|\
        DNSMASQ_CONFIG=/etc/dnsmasq.conf|\
        INTERNET_ACCESS_DNSMASQ_CONF=/etc/dnsmasq.d/ipset-internet-access.conf) return 1 ;;
        GADNET_HOME=*|GADNET_DEPLOYMENT_DIR=*|PYTHON_VENV_PATH=*|PYTHON_PYCACHE_PREFIX=*|\
        *_BIN=*|*_RUNTIME_PATH=*|UPDATE_PUBKEY_PATH=*|UPDATE_KEYSET_DIR=*|\
        UPDATE_ROOT_STAGING_DIR=*|LBU_APKOVL_PUBKEY_BOOT_PATH=*|RSYNC_VFAT_FLAGS=*|\
        REDIS_USER=*|REDIS_GROUP=*) return 0 ;;
    esac
    _CONF_WHY="system path"
    case "$2" in
        /*..*) return 0 ;;
        /etc/gadnet|/etc/gadnet/*|/etc/unbound/*) return 1 ;;
        /|/etc|/etc/*|/usr|/usr/*|/opt|/opt/*|/bin|/bin/*|/sbin|/sbin/*|/lib|/lib/*|\
        /root|/root/*|/boot|/boot/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|\
        /var/spool|/var/spool/*) return 0 ;;
    esac
    return 1
}

load_role_conf() {
    local line key value cr
    ROLE_CONF_REFUSED=""
    [ -r "$1" ] || return 1
    cr=$(printf '\r')
    while IFS= read -r line || [ -n "$line" ]; do
        key="${line%%=*}"
        value="${line#*=}"
        case "$key" in
            IFACE_SCHEMA|IFACE_DETECT_STATUS|IFACE_DETECT_SOURCE|IFACE_DETECT_TS|IFACE_TOPOLOGY|\
            WAN_IFACE|WAN_MAC|WAN_STATE|WAN_L3_IFACE|STANDBY_WAN_IFACE|STANDBY_WAN_L3_IFACE|\
            LAN_INTERFACES|LAN_COUNT|WIRED_INTERFACES|WIRELESS_INTERFACES|SETUP_AP_INTERFACE|\
            ALL_INTERFACES|PENDING_INTERFACES|DISABLED_INTERFACES|TRUNK_INTERFACE|ZONE_INTERFACES) ;;
            *) continue ;;
        esac
        value="${value%"$cr"}"
        case "$value" in
            \'*\'|\"*\") value="${value#?}"; value="${value%?}" ;;
        esac
        case "$value" in
            *[!A-Za-z0-9._:@+\ -]*)
                log_warn "$1: refused value of $key"
                ROLE_CONF_REFUSED="${ROLE_CONF_REFUSED:+$ROLE_CONF_REFUSED }$key"
                continue ;;
        esac
        export "$key=$value"
    done < "$1"
    return 0
}

load_system_conf_file() {
    local conf_file="$1"
    local line_num=0
    local errors=0
    local line key value parsed keys_file
    local boot_log="${GADNET_CONF_LOAD_LOG:-/var/log/gadnet/boot-sequence.log}"
    local trace="${GADNET_CONF_LOAD_TRACE:-0}"

    if [ ! -f "$conf_file" ]; then
        return 1
    fi

    if [ ! -r "$conf_file" ]; then
        log_error "Cannot read $conf_file (permission denied)"
        _conf_boot_log "$boot_log" "ERROR: Cannot read $conf_file (permission denied) (caller: ${0##*/}, PID $$)"
        return 1
    fi

    if [ "$trace" = "1" ]; then
        log_info "Loading configuration from: $conf_file"
        _conf_boot_log "$boot_log" "Loading system.conf from: $conf_file"
        _conf_boot_log "$boot_log" "Called by: ${0##*/} (PID: $$, PPID: $PPID)"
    fi

    keys_file="${GADNET_CONF_KEYS_FILE:-${GADNET_HOME:-/opt/gadnet}/scripts/lib/system-conf-keys.list}"
    [ -r "$keys_file" ] || keys_file=""
    if ! parsed=$(sed -e 's/^[[:space:]]*//;s/[[:space:]]*$//' \
             -e '/^#/!s/[[:space:]]*#[^"'\'']*$//' \
             -e 's/[[:space:]]*$//' \
             -e '/^#/d;/^$/d' -e '=' \
             "$conf_file" | tr -d '\r' | awk -v keys="$keys_file" '
        BEGIN {
            while (keys != "" && (getline k < keys) > 0) { sub(/\r$/, "", k); known[k] = 1 }
        }
        NR % 2 { n = $0; next }
        {
            k = $0; sub(/^export[ \t]+/, "", k)
            if (keys != "" && k ~ /^[A-Z][A-Z0-9_]*[ \t]*=/) {
                sub(/[ \t]*=.*/, "", k)
                if (!(k in known)) next
            }
            print n; print $0
        }'); then
        log_error "Failed to preprocess $conf_file"
        _conf_boot_log "$boot_log" "ERROR: Failed to preprocess $conf_file (caller: ${0##*/}, PID $$)"
        return 1
    fi

    while IFS= read -r line_num && { IFS= read -r line || [ -n "$line" ]; }; do

        case "$line" in
            ''|'#'*) continue ;;
        esac

        case "$line" in
            *=*) ;;
            *)
                log_warn "Line $line_num: Skipping invalid line (no '=' found): $line"
                continue
                ;;
        esac

        key="${line%%=*}"
        value="${line#*=}"

        case "$key" in
            'export '*|'export	'*) key="${key#export}" ;;
        esac
        while :; do
            case "$key" in
                ' '*) key="${key# }" ;;
                '	'*) key="${key#	}" ;;
                *' ') key="${key% }" ;;
                *'	') key="${key%	}" ;;
                *) break ;;
            esac
        done

        while :; do
            case "$value" in
                ' '*) value="${value# }" ;;
                '	'*) value="${value#	}" ;;
                *' ') value="${value% }" ;;
                *'	') value="${value%	}" ;;
                *) break ;;
            esac
        done

        case "$value" in
            \"?*\"|\"?*\'|\'?*\"|\'?*\')
                value="${value#?}"
                value="${value%?}"
                ;;
            \"\"|\'\'|\"\'|\'\")
                value=""
                ;;
        esac

        # Validate key name (must be a valid UPPER_CASE shell variable name)
        case "$key" in
            [A-Z]*)
                case "$key" in
                    *[!A-Z0-9_]*)
                        log_warn "Line $line_num: Invalid variable name: $key"
                        errors=$((errors + 1))
                        continue
                        ;;
                esac
                ;;
            *)
                log_warn "Line $line_num: Invalid variable name: $key"
                errors=$((errors + 1))
                continue
                ;;
        esac

        # An unset default the shell used to expand.
        [ "$value" = "\${$key:-}" ] && continue

        if _conf_refused "$key" "$value"; then
            log_warn "Line $line_num: Refused $_CONF_WHY: $key"
            errors=$((errors + 1))
            continue
        fi

        # Export the variable
        export "$key=$value"

    done <<EOF
$parsed
EOF

    SYSTEM_CONF_LOADED_FROM="$conf_file"

    if [ "$errors" -gt 0 ]; then
        log_warn "Loaded $conf_file with $errors warnings"
        _conf_boot_log "$boot_log" "WARNING: Loaded $conf_file with $errors warnings (caller: ${0##*/}, PID $$)"
    elif [ "$trace" = "1" ]; then
        log_success "Successfully loaded configuration from $conf_file"
        _conf_boot_log "$boot_log" "SUCCESS: Loaded configuration from $conf_file"
    fi

    return 0
}

# _conf_boot_log LOG MESSAGE - one timestamped line; never fails the load.
_conf_boot_log() {
    mkdir -p "$(dirname "$1")" 2>/dev/null || true
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] $2" >> "$1" 2>/dev/null || true
}

#
# load_system_conf()
# Main function to load system.conf from standardized search paths
#
# Arguments:
#   $1 - Optional: "strict" mode (fails if config not found)
#
# Returns:
#   0 - Success
#   1 - Config not found (only in strict mode)
#
load_system_conf() {
    # Guard: OpenRC's gendepends.sh sources EVERY init script to collect
    # depend() blocks; init scripts with a top-level load_system_conf would
    # make every `rc-update -u` parse the full config per script (observed
    # 2026-07-03: a single load took 8m49s under boot I/O contention and
    # stalled Stage 2 for ~9 minutes before Phase 1). depend() blocks MUST
    # stay static and never read system.conf variables, so skipping the
    # parse here is safe (verified for iptables-base / iptables-zones).
    #
    # SYSTEM_CONF_DEPSCAN=1 tells the caller nothing was loaded on purpose, so
    # it must not judge the (empty) configuration: the service scripts' "Missing
    case "${0##*/}" in
        gendepends.sh)
            SYSTEM_CONF_DEPSCAN=1
            return 0
            ;;
    esac

    if [ -r "/proc/$PPID/cmdline" ]; then
        case "$(tr '\0' ' ' < "/proc/$PPID/cmdline" 2>/dev/null)" in
            *gendepends*)
                SYSTEM_CONF_DEPSCAN=1
                return 0
                ;;
        esac
    fi

    if [ -n "${SYSTEM_CONF_LOADED_FROM:-}" ]; then
        log_info "Configuration already loaded from: $SYSTEM_CONF_LOADED_FROM (skipping duplicate load)"
        return 0
    fi

    local strict_mode=""
    local found=0

    if [ "${1:-}" = "strict" ]; then
        strict_mode="yes"
    fi

    for conf_path in $SYSTEM_CONF_SEARCH_PATHS; do
        if load_system_conf_file "$conf_path"; then
            found=1
            break
        fi
    done

    if [ "$found" -eq 0 ]; then
        if [ -n "$strict_mode" ]; then
            log_error "system.conf not found in any search path:"
            for path in $SYSTEM_CONF_SEARCH_PATHS; do
                log_error "  - $path"
            done
            return 1
        else
            log_warn "system.conf not found, using default values"
            log_info "Searched paths: $SYSTEM_CONF_SEARCH_PATHS"
            return 0
        fi
    fi

    return 0
}

validate_required_vars() {
    local missing_vars=""
    local var_value=""

    for var in "$@"; do
        case "$var" in
            [a-zA-Z_][a-zA-Z0-9_]*) ;;
            *) missing_vars="$missing_vars $var"; continue ;;
        esac
        eval "var_value=\${$var:-}"

        if [ -z "$var_value" ]; then
            missing_vars="$missing_vars $var"
        fi
    done

    if [ -n "$missing_vars" ]; then
        log_error "Required configuration variables are not set:"
        for var in $missing_vars; do
            log_error "  - $var"
        done
        log_error "Configuration file: ${SYSTEM_CONF_LOADED_FROM:-not loaded}"
        return 1
    fi

    log_success "All required variables validated"
    return 0
}

validate_ip_address() {
    local ip="$1"

    if echo "$ip" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
        local IFS='.'
        for octet in $ip; do
            if [ "$octet" -gt 255 ]; then
                return 1
            fi
        done
        return 0
    fi

    return 1
}

get_config_value() {
    local var_name="$1"
    local default_value="${2:-}"
    local var_value=""

    case "$var_name" in
        [a-zA-Z_][a-zA-Z0-9_]*) ;;
        *) echo "$default_value"; return 0 ;;
    esac
    eval "var_value=\${$var_name:-}"

    if [ -z "$var_value" ]; then
        echo "$default_value"
    else
        echo "$var_value"
    fi
}

