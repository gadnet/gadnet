#!/bin/sh

if [ -z "${GADNET_HOME:-}" ]; then
    echo "ERROR: common.sh must be sourced before network-functions.sh" >&2
    echo "Please source common.sh first" >&2
    return 1 2>/dev/null || exit 1
fi

for _nf_ir in "${GADNET_HOME}/scripts/lib/interface-roles.sh" \
              "/opt/gadnet/scripts/lib/interface-roles.sh" \
              "./scripts/lib/interface-roles.sh"; do
    if [ -r "$_nf_ir" ]; then
        # shellcheck disable=SC1090
        . "$_nf_ir"
        break
    fi
done
unset _nf_ir
for _nf_ws in "${GADNET_HOME}/scripts/lib/wan-stanza.sh"               "/opt/gadnet/scripts/lib/wan-stanza.sh"               "./scripts/lib/wan-stanza.sh"; do
    if [ -r "$_nf_ws" ]; then
        # shellcheck disable=SC1090
        . "$_nf_ws"
        break
    fi
done
unset _nf_ws
if ! command -v gadnet_wan_stanza >/dev/null 2>&1; then
    echo "ERROR: wan-stanza.sh not found - cannot render the WAN stanza" >&2
    return 1 2>/dev/null || exit 1
fi
if ! command -v gadnet_iface_resolve_roles >/dev/null 2>&1; then
    echo "ERROR: interface-roles.sh not found - cannot resolve interface roles" >&2
    return 1 2>/dev/null || exit 1
fi

is_physical_interface() {
    local iface="$1"
    [ -d "/sys/class/net/$iface" ] && \
    [ -e "/sys/class/net/$iface/device" ] && \
    [ "$(cat /sys/class/net/$iface/type 2>/dev/null)" = "1" ]
}

get_mac_address() {
    local iface="$1"
    cat "/sys/class/net/$iface/address" 2>/dev/null || echo ""
}

is_valid_mac() {
    local mac="$1"
    echo "$mac" | grep -qE '^[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}$' && \
    [ "$mac" != "00:00:00:00:00:00" ]
}

detect_physical_interfaces() {
    local interfaces=""

    info "Scanning for physical network interfaces..." >&2

    interfaces=$(
        {
            gadnet_iface_enumerate_wired
            gadnet_iface_enumerate_wireless
        } | tr '
' ' '
    )
    interfaces=$(echo "$interfaces" | sed 's/^ *//;s/ *$//')

    debug "Physical interfaces: ${interfaces:-none}" >&2

    echo "$interfaces"
}

separate_wired_wireless() {
    local all_interfaces="$1"

    WIRED_IFACES=""
    WIRELESS_IFACES=""

    info "Separating wired from wireless interfaces..." >&2

    if [ -z "$all_interfaces" ]; then
        warn "separate_wired_wireless called with empty interface list" >&2
        warn "This will result in no wired or wireless interfaces" >&2
        export WIRED_IFACES WIRELESS_IFACES
        return 0
    fi

    for iface in $all_interfaces; do
        case "$iface" in
            wlan*|wlp*)
                WIRELESS_IFACES="$WIRELESS_IFACES $iface"
                info "  $iface: WIRELESS (will be added to LAN)" >&2
                ;;
            *)
                WIRED_IFACES="$WIRED_IFACES $iface"
                info "  $iface: WIRED" >&2
                ;;
        esac
    done

    WIRED_IFACES=$(echo "$WIRED_IFACES" | sed 's/^ *//' | sed 's/ *$//')
    WIRELESS_IFACES=$(echo "$WIRELESS_IFACES" | sed 's/^ *//' | sed 's/ *$//')

    info "Wired interfaces: ${WIRED_IFACES:-none}" >&2
    info "Wireless interfaces: ${WIRELESS_IFACES:-none}" >&2

    if [ -z "$WIRED_IFACES" ] && [ -n "$WIRELESS_IFACES" ]; then
        warn "⚠️ DIAGNOSTIC: Found ONLY wireless interfaces: $WIRELESS_IFACES" >&2
        warn "⚠️ A wired interface is REQUIRED for WAN (internet connection)" >&2
        warn "⚠️ Wireless interfaces cannot be used as WAN in this router configuration" >&2
        warn "⚠️ Validation will fail in validate_wired_requirement() - this is EXPECTED" >&2
    fi

    export WIRED_IFACES WIRELESS_IFACES
    return 0
}

is_wired_interface() {
    local iface="$1"
    if [ -d "${GADNET_SYSFS_ROOT:-/sys}/class/net/$iface" ]; then
        gadnet_iface_is_wireless "$iface" && return 1
        return 0
    fi
    case "$iface" in
        wlan*|wlp*) return 1 ;;
    esac
    return 0
}

validate_wired_requirement() {
    if [ -n "$WIRED_IFACES" ]; then
        info "[OK] Wired interface(s) present: $WIRED_IFACES" >&2
        return 0
    fi

    if [ -n "${FORCE_WAN_IFACE:-}" ]; then
        if is_wired_interface "$FORCE_WAN_IFACE"; then
            WIRED_IFACES="$FORCE_WAN_IFACE"
            export WIRED_IFACES
            info "[OK] Using FORCE_WAN_IFACE=$FORCE_WAN_IFACE" >&2
            return 0
        fi
        warn "FORCE_WAN_IFACE=$FORCE_WAN_IFACE is a wireless interface - ignoring" >&2
        warn "A radio cannot route WAN traffic; it serves the Setup AP instead" >&2
    fi

    if command_exists modprobe; then
        info "No wired interface yet - loading USB Ethernet drivers" >&2
        for _vwr_mod in ${USB_ETHERNET_MODULES:-mii usbnet cdc_ether r8152}; do
            modprobe "$_vwr_mod" 2>/dev/null || true
        done
        sleep 2
        WIRED_IFACES=$(gadnet_iface_enumerate_wired | tr '
' ' ')
        WIRED_IFACES="${WIRED_IFACES% }"
        export WIRED_IFACES
        if [ -n "$WIRED_IFACES" ]; then
            info "[OK] Wired interface(s) appeared after driver load: $WIRED_IFACES" >&2
            return 0
        fi
    fi

    warn "No wired Ethernet interface present" >&2
    warn "  Wireless interfaces: ${WIRELESS_IFACES:-none}" >&2
    if [ -n "${WIRELESS_IFACES:-}" ]; then
        warn "  Continuing in AP-only mode - the Setup AP is the client path" >&2
        warn "  Attach a USB Ethernet adapter to add an uplink or a LAN port" >&2
    else
        warn "  No usable network interface at all - check drivers (lsmod, lsusb)" >&2
    fi
    return 0
}

assign_wan_lan() {
    gadnet_iface_resolve_roles "${ASSIGN_WAN_LAN_MODE:---no-probe}"

    WIRED_IFACES="$WIRED_INTERFACES"
    WIRELESS_IFACES="$WIRELESS_INTERFACES"
    export WAN_IFACE LAN_INTERFACES WIRED_IFACES WIRELESS_IFACES
    export ALL_INTERFACES SETUP_AP_INTERFACE
    gadnet_iface_report_topology
    return 0
}

detect_interfaces() {
    log "=== NETWORK INTERFACE DETECTION ===" >&2

    ASSIGN_WAN_LAN_MODE="${DETECT_INTERFACES_MODE:---no-probe}" assign_wan_lan

    ALL_INTERFACES="${ALL_INTERFACES:-}"
    WIRED_IFACES="${WIRED_INTERFACES:-}"
    WIRELESS_IFACES="${WIRELESS_INTERFACES:-}"

    if [ -z "$ALL_INTERFACES" ]; then
        warn "No physical network interface detected" >&2
        warn "  Check drivers (lsmod), USB enumeration (lsusb) and dmesg" >&2
        warn "  Continuing - the device still boots so it can be diagnosed" >&2
    fi

    local total_interfaces lan_count wired_count wireless_count
    total_interfaces=$(echo "$ALL_INTERFACES" | wc -w)
    lan_count=$(echo "$LAN_INTERFACES" | wc -w)
    wired_count=$(echo "$WIRED_IFACES" | wc -w)
    wireless_count=$(echo "$WIRELESS_IFACES" | wc -w)

    log "=== INTERFACE ASSIGNMENT COMPLETED ===" >&2
    log "Topology: ${IFACE_TOPOLOGY:-unknown} (detection ${IFACE_DETECT_STATUS:-unknown})" >&2
    log "WAN Interface: ${WAN_IFACE:-none (${WAN_STATE:-none})}" >&2
    log "LAN Interfaces: ${LAN_INTERFACES:-none}" >&2
    log "Total interfaces: $total_interfaces ($lan_count LAN)" >&2
    log "" >&2

    log "=== DETAILED INTERFACE INVENTORY ===" >&2
    info "Wired interfaces ($wired_count):" >&2
    for iface in $WIRED_IFACES; do
        if [ "$iface" = "$WAN_IFACE" ]; then
            info "  [OK] $iface (WAN - external connection)" >&2
        elif _ir_word_in_list "$iface" "$LAN_INTERFACES"; then
            info "  [OK] $iface (LAN - will be bridged to br-lan)" >&2
        else
            info "  [--] $iface (unassigned - held in reserve for an uplink)" >&2
        fi
    done
    log "" >&2

    info "Wireless interfaces ($wireless_count):" >&2
    if [ -n "$WIRELESS_IFACES" ]; then
        for wiface in $WIRELESS_IFACES; do
            if [ "$wiface" = "${SETUP_AP_INTERFACE:-}" ]; then
                info "  [OK] $wiface (RESERVED for Setup AP - hostapd bridges it)" >&2
            elif _ir_word_in_list "$wiface" "$LAN_INTERFACES"; then
                info "  [OK] $wiface (LAN - will be bridged to br-lan)" >&2
            else
                info "  [--] $wiface (detected but not assigned)" >&2
            fi
        done
    else
        info "  (none detected - WiFi may be disabled or no adapter)" >&2
    fi
    log "" >&2

    case "${IFACE_TOPOLOGY:-}" in
        wan+lan)   info "[OK] Router with a dedicated uplink and $lan_count LAN port(s)" >&2 ;;
        wan+wifi)  info "[OK] Uplink on $WAN_IFACE, clients served by the Setup AP" >&2 ;;
        wifi-only) info "[OK] AP-only mode - clients served by the Setup AP, no uplink yet" >&2 ;;
        lan-only)  info "[OK] LAN-only mode - no uplink; the wired port serves clients" >&2 ;;
        wan-only)  info "[OK] Uplink only - no LAN port and no radio" >&2 ;;
        none)      warn "No usable interface - the device boots but cannot serve clients" >&2 ;;
    esac

    save_network_config "$WAN_IFACE" "$LAN_INTERFACES" "$ALL_INTERFACES"

    export WAN_IFACE LAN_INTERFACES ALL_INTERFACES WIRED_IFACES WIRELESS_IFACES
    return 0
}

NETWORK_INTERFACES_FILE="${NETWORK_INTERFACES_FILE:-/etc/network/interfaces}"

_nf_wan_section() {
    awk '/^iface lo inet loopback/ { on = 1; next }
         on && /^# =====/ { exit }
         on && NF { print }'
}

_nf_auto_ifaces() {
    [ -r "$1" ] || return 0
    awk '$1 == "auto" { for (i = 2; i <= NF; i++) if ($i != "lo") print $i }' "$1"
}

_nf_bounded() {
    _nfb_t="$1"
    shift
    case "$(command -v "$1" 2>/dev/null)" in
        /*)
            if command -v timeout >/dev/null 2>&1; then
                timeout "$_nfb_t" "$@"
                return $?
            fi
            ;;
    esac
    "$@"
}

_nf_wan_down() {
    _nfwd_list=""
    for _nfwd_if in $(_nf_auto_ifaces "$1"); do
        _nfwd_list="$_nfwd_if${_nfwd_list:+ $_nfwd_list}"
    done
    for _nfwd_if in $_nfwd_list; do
        info "  Taking down $_nfwd_if (WAN stanza changed)"
        _nf_bounded 20 ifdown "$_nfwd_if" >/dev/null 2>&1 || true
        pkill -f "udhcpc .*-i $_nfwd_if( |\$)" 2>/dev/null || true
    done
    _NF_OLD_AUTO="$_nfwd_list"
}

_nf_wan_up() {
    _nfwu_new=$(_nf_auto_ifaces "$1" | tr '\n' ' ')
    for _nfwu_if in ${_NF_OLD_AUTO:-}; do
        _ir_word_in_list "$_nfwu_if" "$_nfwu_new" && continue
        [ -d "${GADNET_SYSFS_ROOT:-/sys}/class/net/$_nfwu_if" ] || continue
        ip addr flush dev "$_nfwu_if" 2>/dev/null || true
    done
    for _nfwu_if in $_nfwu_new; do
        if [ -e "${GADNET_SYSFS_ROOT:-/sys}/class/net/$_nfwu_if/master" ]; then
            ip link set dev "$_nfwu_if" nomaster 2>/dev/null || true
        fi
        info "  Bringing up $_nfwu_if"
        _nf_bounded 20 ifup "$_nfwu_if" >/dev/null 2>&1 ||
            warn "  ifup $_nfwu_if did not complete (yet)"
    done
}

_nf_render_network_interfaces() {
    _nfr_wan=""
    if [ -z "$WAN_IFACE" ]; then
        _nfr_wan="# No WAN interface resolved at generation time.
# Topology: ${IFACE_TOPOLOGY:-unknown}. Clients are served over br-lan (the
# Setup AP bridges into it). Attach an uplink and restart bridge-interfaces,
# or pin one with WAN_INTERFACE in system.conf."
    elif [ "${WAN_MODE:-dhcp}" != "dhcp" ] || [ -n "${WAN_VLAN_ID:-}" ] ||
         [ -n "${WAN_MAC_CLONE:-}" ] || [ -n "${STANDBY_WAN_IFACE:-}" ] ||
         [ -n "${WAN_PRIMARY_MAC:-}" ]; then
        _nfr_wan=$(gadnet_wan_stanza "$WAN_IFACE" \
            "$(gadnet_wan_profile_of "$(gadnet_iface_mac "$WAN_IFACE")")" active) || return 1
        if [ -n "${STANDBY_WAN_IFACE:-}" ]; then
            _nfr_sb=$(gadnet_wan_stanza "$STANDBY_WAN_IFACE" \
                "$(gadnet_wan_profile_of "$(gadnet_iface_mac "$STANDBY_WAN_IFACE")")" standby) || return 1
            _nfr_wan="${_nfr_wan}

${_nfr_sb}"
        fi
    elif [ "${WAN_STATE:-}" = "nocarrier" ]; then
        _nfr_wan="# WAN Interface - present but no carrier at generation time.
# Declared manual on purpose: an 'auto' port with no cable stalls the boot
# runlevel on udhcpc. bridge-interfaces brings it up once a link appears.
iface $WAN_IFACE inet manual"
    else
        _nfr_dns1="${DEFAULT_DNS_PRIMARY:-1.1.1.1}"
        _nfr_dns2="${DEFAULT_DNS_SECONDARY:-8.8.8.8}"
        _gws_is_ip4 "$_nfr_dns1" || _nfr_dns1=1.1.1.1
        _gws_is_ip4 "$_nfr_dns2" || _nfr_dns2=8.8.8.8
        _nfr_wan="# WAN Interface - External connection to internet
auto $WAN_IFACE
iface $WAN_IFACE inet dhcp
    hostname $(gadnet_wan_hostname)
    # Secure DNS servers (from system.conf)
    dns-nameservers ${_nfr_dns1} ${_nfr_dns2}
    # Prevent DNS leaks
    dns-search \"\""
    fi

    cat << EOF
# GADNET Zero Trust Network Router Configuration
# Generated automatically on $(date)
# Topology: ${IFACE_TOPOLOGY:-unknown}

# IMPORTANT: Loopback MUST be first (Alpine Linux requirement)
auto lo
iface lo inet loopback

${_nfr_wan}

# ============================================================================
# BRIDGE INTERFACES - Managed by bridge-interfaces OpenRC Service
# ============================================================================
# CRITICAL: All bridge interfaces use 'manual' mode instead of 'auto'
#
# WHY: To prevent boot runlevel conflicts
#   - Alpine's 'networking' service runs in BOOT runlevel
#   - Our 'bridge-interfaces' service runs in DEFAULT runlevel
#   - If bridges are 'auto', networking tries to bring them up in boot runlevel
#   - This fails because physical interfaces may not be UP yet
#   - Result: "ifup ignore unknown interfaces br-lan" errors
#
# SOLUTION: Use 'manual' mode for all bridges
#   - The 'networking' service (boot runlevel) ignores manual interfaces
#   - The 'bridge-interfaces' service (default runlevel) explicitly manages them
#   - bridge-interfaces service ensures physical interfaces are UP first
#   - Clean separation: networking handles loopback, bridge-interfaces handles bridges
#
# The WAN stanza above is regenerated by bridge-interfaces on every boot from
# the resolved roles: ports are pinned by MAC, the stanza names the port.
# ============================================================================

# Management LAN Bridge - ALL LAN ports (wired + wireless)
# This includes: remaining wired ports + WiFi AP
# NOTE: Manual mode - managed exclusively by bridge-interfaces service (default runlevel)
# CRITICAL: Must be 'manual' not 'static' to prevent automatic creation by networking service
iface br-lan inet manual
    # IP address assigned by bridge-interfaces service at runtime
    # Static config preserved here for reference: 192.168.1.1/24

# Isolation Zone Bridge - Default for new devices (NO INTERNET)
# CRITICAL: Must be 'manual' not 'static' to prevent automatic creation by networking service
iface br-isolation inet manual
    # IP address assigned by bridge-interfaces service at runtime
    # Static config preserved here for reference: 192.168.10.1/24

# Trusted Zone Bridge - Authorized devices (WITH INTERNET)
# CRITICAL: Must be 'manual' not 'static' to prevent automatic creation by networking service
iface br-trusted inet manual
    # IP address assigned by bridge-interfaces service at runtime
    # Static config preserved here for reference: 192.168.20.1/24

# IoT Zone Bridge - Smart devices (NO INTERNET, local only)
# CRITICAL: Must be 'manual' not 'static' to prevent automatic creation by networking service
iface br-iot inet manual
    # IP address assigned by bridge-interfaces service at runtime
    # Static config preserved here for reference: 192.168.30.1/24

# Setup AP Interface - wlan0 (reserved for Python application)
# Manual mode - wlan0 is managed by bridge-interfaces service (NOT networking service)
# This prevents conflicts - bridge-interfaces brings up wlan0 with WiFi auto-fix + retry logic
# The networking service does NOT manage wlan0 (no 'auto wlan0' directive)
iface wlan0 inet manual
EOF
}

configure_network_interfaces() {
    log "=== NETWORK INTERFACE CONFIGURATION ==="

    if [ -z "$WAN_IFACE" ] && [ "${NETIF_ROLES_RESOLVED:-0}" != "1" ]; then
        warn "WAN_IFACE not set, running detect_interfaces()..."
        detect_interfaces || {
            error "Interface detection failed during configuration"
            warn "Leaving WAN unset - the generator emits no WAN stanza rather"
            warn "than naming a port that may not exist on this board"
            WAN_IFACE=""
        }
    else
        info "Using resolved roles: WAN=${WAN_IFACE:-none} L3=${WAN_L3_IFACE:-${WAN_IFACE:-none}}"
        if [ -n "$LAN_INTERFACES" ]; then
            info "  LAN interfaces: $LAN_INTERFACES"
        else
            info "  LAN interfaces: (empty - will be detected after reboot)"
        fi
    fi

    _nf_file="$NETWORK_INTERFACES_FILE"
    _nf_tmp="${_nf_file}.tmp.$$"
    GADNET_NETIF_CHANGED=0
    GADNET_WAN_STANZA_CHANGED=0
    export GADNET_NETIF_CHANGED GADNET_WAN_STANZA_CHANGED

    mkdir -p "${_nf_file%/*}" 2>/dev/null || true
    if ! _nf_render_network_interfaces > "$_nf_tmp" 2>/dev/null; then
        rm -f "$_nf_tmp" 2>/dev/null || true
        error "Could not stage $_nf_file"
        return 1
    fi

    if [ -f "$_nf_file" ] &&
       [ "$(grep -v '^# Generated automatically on' "$_nf_file")" = \
         "$(grep -v '^# Generated automatically on' "$_nf_tmp")" ]; then
        rm -f "$_nf_tmp" 2>/dev/null || true
        info "Network interfaces file already matches the resolved roles"
    else
        GADNET_NETIF_CHANGED=1
        if [ ! -f "$_nf_file" ] ||
           [ "$(_nf_wan_section < "$_nf_file")" != "$(_nf_wan_section < "$_nf_tmp")" ]; then
            GADNET_WAN_STANZA_CHANGED=1
        fi
        _NF_OLD_AUTO=""
        if [ "$GADNET_WAN_STANZA_CHANGED" = "1" ] && [ "${NETIF_WAN_RESTART:-0}" = "1" ] &&
           [ -f "$_nf_file" ]; then
            _nf_wan_down "$_nf_file"
        fi
        if [ -f "$_nf_file" ]; then
            cp "$_nf_file" "${_nf_file}.backup" 2>/dev/null || true
            info "Backed up existing configuration"
        fi
        if ! mv -f "$_nf_tmp" "$_nf_file"; then
            rm -f "$_nf_tmp" 2>/dev/null || true
            error "Could not install $_nf_file"
            return 1
        fi
        chmod 644 "$_nf_file" 2>/dev/null || true
        info "Network interface configuration written (WAN stanza changed: $GADNET_WAN_STANZA_CHANGED)"
        if [ "$GADNET_WAN_STANZA_CHANGED" = "1" ] && [ "${NETIF_WAN_RESTART:-0}" = "1" ]; then
            _nf_wan_up "$_nf_file"
        fi

        if [ "$_nf_file" = "/etc/network/interfaces" ]; then
            mkdir -p /etc/gadnet
            cp "$_nf_file" /etc/gadnet/interfaces.backup 2>/dev/null &&
                chmod 644 /etc/gadnet/interfaces.backup 2>/dev/null
            info "Backup saved to: /etc/gadnet/interfaces.backup"
        fi
    fi

    info "WAN: ${WAN_IFACE:-none}"
    if [ -n "$LAN_INTERFACES" ]; then
        info "LAN bridge (br-lan) includes: $LAN_INTERFACES"
    else
        info "LAN bridge (br-lan): (empty - will be configured in Stage 2 after restart)"
    fi

    if [ ! -f "${GADNET_IFACE_CONF:-/etc/gadnet/network-interfaces.conf}" ]; then
        warn "Role file missing - writing it from the resolved roles"
        IFACE_DETECT_STATUS="${IFACE_DETECT_STATUS:-partial}"
        IFACE_TOPOLOGY="${IFACE_TOPOLOGY:-unknown}"
        gadnet_iface_write_conf || warn "Could not write the role file"
    fi

    log "Network interface configuration completed"
    return 0
}

_apply_sysctl_settings() {
    log "Applying kernel parameters from /etc/sysctl.conf..."

    local applied=0
    local skipped=0
    local critical_failed=0

    local critical_params="net.ipv4.ip_forward net.ipv6.conf.all.forwarding vm.overcommit_memory"

    while IFS='=' read -r key value || [ -n "$key" ]; do
        case "$key" in
            \#*|'') continue ;;
        esac

        key=$(echo "$key" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        value=$(echo "$value" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/\r$//')

        local sysctl_path="/proc/sys/$(echo "$key" | tr '.' '/')"

        if [ -f "$sysctl_path" ]; then
            if sysctl -w "$key=$value" >/dev/null 2>&1; then
                debug "  ✓ $key = $value"
                applied=$((applied + 1))
            else
                error "Failed to set $key=$value (file exists but write failed)"

                if echo "$critical_params" | grep -qw "$key"; then
                    critical_failed=$((critical_failed + 1))
                fi
            fi
        else
            if echo "$critical_params" | grep -qw "$key"; then
                error "CRITICAL: $key not available in this kernel"
                critical_failed=$((critical_failed + 1))
            else
                debug "  ⊘ Skipped $key (not available in this kernel)"
                skipped=$((skipped + 1))
            fi
        fi
    done < /etc/sysctl.conf

    log "Kernel parameter application completed:"
    info "  Applied: $applied settings"
    if [ $skipped -gt 0 ]; then
        info "  Skipped: $skipped settings (not available in this kernel)"
    fi

    if [ $critical_failed -gt 0 ]; then
        error "CRITICAL: Failed to configure $critical_failed critical parameter(s)"
        error "Router will not function correctly without these settings"
        return 1
    fi

    local ip_forward vm_overcommit
    ip_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo "0")
    vm_overcommit=$(sysctl -n vm.overcommit_memory 2>/dev/null || echo "0")

    if [ "$ip_forward" != "1" ]; then
        error "CRITICAL: IPv4 forwarding is not enabled (value=$ip_forward, expected=1)"
        error "Router cannot function without IP forwarding"
        return 1
    fi

    if [ "$vm_overcommit" != "1" ]; then
        error "CRITICAL: vm.overcommit_memory is not enabled (value=$vm_overcommit, expected=1)"
        error "Redis requires vm.overcommit_memory=1 for background saves"
        return 1
    fi

    info "✓ IP forwarding enabled and security hardening applied"
    info "✓ Redis memory overcommit enabled"
    info "✓ Router is ready for packet forwarding"
    return 0
}

_kernel_param_exists() {
    local param=$1
    local sysctl_path="/proc/sys/$(echo "$param" | tr '.' '/')"
    [ -f "$sysctl_path" ]
}

_detect_security_features() {
    log "🔍 Detecting available kernel security features..."

    local available=0
    local unavailable=0

    while IFS= read -r param_desc || [ -n "$param_desc" ]; do
        [ -z "$param_desc" ] && continue

        local param="${param_desc%%:*}"
        local desc="${param_desc#*:}"

        if _kernel_param_exists "$param"; then
            debug "  ✓ $desc ($param) - AVAILABLE"
            available=$((available + 1))
        else
            debug "  ⊘ $desc ($param) - NOT AVAILABLE"
            unavailable=$((unavailable + 1))
        fi
    done << 'OPTIONAL_PARAMS_EOF'
kernel.yama.ptrace_scope:YAMA LSM ptrace restrictions
kernel.kexec_load_disabled:kexec loading protection
kernel.unprivileged_bpf_disabled:Unprivileged eBPF restrictions
net.core.bpf_jit_harden:eBPF JIT hardening
OPTIONAL_PARAMS_EOF

    info "Kernel security features: $available available, $unavailable not compiled in"

    if [ $unavailable -gt 0 ]; then
        info "Missing features are optional and will be safely skipped"
    fi
}

configure_ip_forwarding() {
    log "=== IP FORWARDING CONFIGURATION ==="

    _detect_security_features

    if grep -q "GADNET - Security Hardening Configuration" /etc/sysctl.conf 2>/dev/null; then
        info "Configuration marker found in sysctl.conf - verifying active state..."

        local vm_overcommit ip_forward ipv6_forward
        vm_overcommit=$(sysctl -n vm.overcommit_memory 2>/dev/null || echo "0")
        ip_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo "0")
        ipv6_forward=$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || echo "0")

        debug "Current kernel values: vm.overcommit_memory=$vm_overcommit, ip_forward=$ip_forward, ipv6_forward=$ipv6_forward"

        if [ "$vm_overcommit" = "1" ] && [ "$ip_forward" = "1" ] && [ "$ipv6_forward" = "1" ]; then
            info "✅ All critical kernel parameters verified and active"
            info "   vm.overcommit_memory = 1 (Redis requirement satisfied)"
            info "   net.ipv4.ip_forward = 1 (routing enabled)"
            info "   net.ipv6.conf.all.forwarding = 1 (IPv6 routing enabled)"
            return 0
        else
            warn "⚠️  Configuration marker exists but settings not fully applied!"
            warn "   Current: vm.overcommit_memory=$vm_overcommit (expected: 1)"
            warn "   Current: net.ipv4.ip_forward=$ip_forward (expected: 1)"
            warn "   Current: net.ipv6.conf.all.forwarding=$ipv6_forward (expected: 1)"
            warn "   Re-applying all settings from sysctl.conf..."

            log "Re-applying kernel parameters from /etc/sysctl.conf..."
            _apply_sysctl_settings
            return $?
        fi
    fi

    cat >> /etc/sysctl.conf << 'EOF'

# ============================================================================
# GADNET - Security Hardening Configuration
# Based on Alpine Linux official documentation (2024-2025)
# Reference: https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux
# ============================================================================

# IP Forwarding (required for router functionality)
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1

# ============================================================================
# Network Security Hardening
# ============================================================================

# Prevent IP spoofing and routing attacks
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0

# Enable reverse path filtering (prevents IP spoofing)
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Log suspicious packets (Martian packets)
# DISABLED: Prevents console spam with "martian source" messages
# Enable only for debugging: set to 1 if you need to troubleshoot routing issues
net.ipv4.conf.all.log_martians = 0
net.ipv4.conf.default.log_martians = 0

# Protection against SYN flood attacks
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_syn_retries = 7
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_max_syn_backlog = 4096

# Ignore ICMP broadcast requests (smurf attack protection)
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# IPv6 Security Hardening
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# ============================================================================
# Kernel Security Hardening
# Reference: Alpine Linux Security Hardening Guide
# ============================================================================

# Restrict access to kernel logs (prevent information disclosure)
kernel.dmesg_restrict = 1

# Hide kernel pointers in /proc (prevents exploitation)
kernel.kptr_restrict = 2

# Restrict performance event monitoring (prevents side-channel attacks)
kernel.perf_event_paranoid = 2

# Disable magic SysRq key (prevents console-based attacks)
kernel.sysrq = 0

# ============================================================================
# OPTIONAL SECURITY FEATURES (may not be available on all kernels)
# ============================================================================
# NOTE: These parameters are commented out because they require specific
# kernel features that may not be compiled into Alpine Linux on Raspberry Pi.
# The _apply_sysctl_settings() function will gracefully skip missing parameters,
# but keeping them commented prevents errors from 'sysctl -p' command.
#
# If you want to check which features are available on your system, run:
#   ls /proc/sys/kernel/ | grep -E "yama|kexec|bpf"
# ============================================================================

# OPTIONAL: Restrict ptrace to prevent process inspection/debugging by non-root
# Requires: YAMA LSM (Linux Security Module) compiled into kernel
# Uncomment if: [ -f /proc/sys/kernel/yama/ptrace_scope ]
# 1 = restricted, 2 = admin-only, 0 = unrestricted
# kernel.yama.ptrace_scope = 2

# OPTIONAL: Disable kexec (prevents loading unsigned kernels)
# Requires: kexec support compiled into kernel
# Uncomment if: [ -f /proc/sys/kernel/kexec_load_disabled ]
# kernel.kexec_load_disabled = 1

# OPTIONAL: Disable unprivileged eBPF (prevents eBPF-based exploits)
# Requires: eBPF support compiled into kernel
# Uncomment if: [ -f /proc/sys/kernel/unprivileged_bpf_disabled ]
# kernel.unprivileged_bpf_disabled = 1

# OPTIONAL: Harden eBPF JIT compiler against side-channel attacks
# Requires: eBPF JIT support compiled into kernel
# Uncomment if: [ -f /proc/sys/net/core/bpf_jit_harden ]
# net.core.bpf_jit_harden = 2

# NOTE: Kernel module loading restriction is commented - may interfere with driver loading
# kernel.modules_disabled = 1

# ============================================================================
# File System Security
# ============================================================================

# Protect hardlinks and symlinks from exploitation
fs.protected_hardlinks = 1
fs.protected_symlinks = 1

# Restrict FIFO and regular file access in world-writable dirs
fs.protected_fifos = 2
fs.protected_regular = 2

# ============================================================================
# Memory Protection
# ============================================================================

# Address Space Layout Randomization (ASLR)
kernel.randomize_va_space = 2

# Disable core dumps completely (Alpine best practice)
# Prevents sensitive data leakage through core dumps
kernel.core_pattern = |/bin/false

# Redis - Memory Overcommit (required for background saves)
vm.overcommit_memory = 1

# TCP connection reuse for busy servers (Alpine recommendation)
# Improves performance by reusing TIME_WAIT sockets
net.ipv4.tcp_tw_reuse = 1

# ============================================================================
# Additional Security Settings
# ============================================================================

# Core dump restrictions (prevent sensitive data leakage)
fs.suid_dumpable = 0

# Increase inotify limits for better file monitoring
fs.inotify.max_user_watches = 524288
fs.inotify.max_user_instances = 512

EOF

    log "🔐 Checking for optional security features..."

    local enabled_optional=0

    if _kernel_param_exists "kernel.yama.ptrace_scope"; then
        echo "kernel.yama.ptrace_scope = 2" >> /etc/sysctl.conf
        info "  ✓ Enabled YAMA LSM ptrace restrictions"
        enabled_optional=$((enabled_optional + 1))
    else
        debug "  ⊘ YAMA LSM not available (ptrace_scope)"
    fi

    if _kernel_param_exists "kernel.kexec_load_disabled"; then
        echo "kernel.kexec_load_disabled = 1" >> /etc/sysctl.conf
        info "  ✓ Enabled kexec load protection"
        enabled_optional=$((enabled_optional + 1))
    else
        debug "  ⊘ kexec support not available"
    fi

    if _kernel_param_exists "kernel.unprivileged_bpf_disabled"; then
        echo "kernel.unprivileged_bpf_disabled = 1" >> /etc/sysctl.conf
        info "  ✓ Enabled unprivileged eBPF restrictions"
        enabled_optional=$((enabled_optional + 1))
    else
        debug "  ⊘ eBPF unprivileged restrictions not available"
    fi

    if _kernel_param_exists "net.core.bpf_jit_harden"; then
        echo "net.core.bpf_jit_harden = 2" >> /etc/sysctl.conf
        info "  ✓ Enabled eBPF JIT hardening"
        enabled_optional=$((enabled_optional + 1))
    else
        debug "  ⊘ eBPF JIT hardening not available"
    fi

    if [ $enabled_optional -gt 0 ]; then
        log "✅ Enabled $enabled_optional optional security feature(s)"
    else
        info "No optional security features available in this kernel (this is normal for Raspberry Pi)"
        info "All critical security features are still enabled"
    fi

    _apply_sysctl_settings
    local apply_result=$?

    if [ $apply_result -eq 0 ]; then
        local final_overcommit
        final_overcommit=$(sysctl -n vm.overcommit_memory 2>/dev/null || echo "0")
        if [ "$final_overcommit" != "1" ]; then
            error "CRITICAL: vm.overcommit_memory still not set after sysctl apply!"
            error "Current value: $final_overcommit (expected: 1)"
            error "This will cause Redis warnings. Forcing manual set..."
            if sysctl -w vm.overcommit_memory=1 >/dev/null 2>&1; then
                warn "Successfully forced vm.overcommit_memory=1 as fallback"
            else
                error "FAILED to force set vm.overcommit_memory - Redis will show warnings"
                return 1
            fi
        else
            debug "Final verification passed: vm.overcommit_memory=$final_overcommit"
        fi
    fi

    return $apply_result
}

get_interface_ip() {
    local iface="$1"
    local ip_addr=""

    if command -v ip >/dev/null 2>&1; then
        ip_addr=$(ip addr show "$iface" 2>/dev/null | grep "inet " | head -1 | awk '{print $2}')
        if [ -n "$ip_addr" ]; then
            echo "$ip_addr"
            return 0
        fi
    fi

    if command -v ifconfig >/dev/null 2>&1; then
        ip_addr=$(ifconfig "$iface" 2>/dev/null | grep "inet addr:" | awk '{print $2}' | cut -d: -f2)
        [ -z "$ip_addr" ] && ip_addr=$(ifconfig "$iface" 2>/dev/null | grep "inet " | head -1 | awk '{print $2}')
        if [ -n "$ip_addr" ] && ! echo "$ip_addr" | grep -q "/"; then
            ip_addr="${ip_addr}/24"
        fi
        echo "$ip_addr"
        return 0
    fi

    return 1
}

interface_has_ip() {
    local iface="$1"

    if command -v ip >/dev/null 2>&1 && ip addr show "$iface" 2>/dev/null | grep -q "inet "; then
        return 0
    fi

    if command -v ifconfig >/dev/null 2>&1 && ifconfig "$iface" 2>/dev/null | grep -qE "inet (addr:)?[0-9]"; then
        return 0
    fi

    return 1
}

get_default_gateway() {
    local gateway=""

    if command -v ip >/dev/null 2>&1; then
        gateway=$(ip route 2>/dev/null | grep "^default" | head -1 | awk '{print $3}')
        if [ -n "$gateway" ]; then
            echo "$gateway"
            return 0
        fi
    fi

    if command -v route >/dev/null 2>&1; then
        gateway=$(route -n 2>/dev/null | grep "^0.0.0.0" | head -1 | awk '{print $2}')
        if [ -n "$gateway" ]; then
            echo "$gateway"
            return 0
        fi
    fi

    if command -v netstat >/dev/null 2>&1; then
        gateway=$(netstat -rn 2>/dev/null | grep "^0.0.0.0" | head -1 | awk '{print $2}')
        if [ -n "$gateway" ]; then
            echo "$gateway"
            return 0
        fi
    fi

    return 1
}

debug "network-functions.sh library loaded (refactored version with helper utilities)"
