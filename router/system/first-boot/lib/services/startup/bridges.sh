#!/bin/bash

set -euo pipefail

_ensure_bridge_in_runlevel() {
    if rc-update show default 2>/dev/null | grep -q "bridge-interfaces"; then
        log "INFO" "  [OK] bridge-interfaces already in default runlevel"
        return 0
    fi
    if rc-update add bridge-interfaces default 2>/dev/null; then
        log "INFO" "  [OK] bridge-interfaces added to default runlevel"
    else
        log "WARN" "  [WARN] rc-update add bridge-interfaces failed"
    fi
    rc-update -u 2>/dev/null || true
}

create_network_bridges() {
    log "INFO" "Creating network bridges..."

    cat > /etc/sysctl.d/30-bridges.conf << 'EOF'
# Bridge netfilter settings
net.bridge.bridge-nf-call-arptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.bridge.bridge-nf-call-iptables = 1
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
    sysctl -p /etc/sysctl.d/30-bridges.conf >/dev/null 2>&1 || true

    if ip link show br-lan 2>/dev/null | grep -qE "<[^>]*UP[^>]*>" && \
       ip addr show br-lan 2>/dev/null | grep -q "inet "; then
        local existing_ip=$(ip -4 addr show br-lan 2>/dev/null | awk '/inet / {print $2}' | head -1)
        log "INFO" "==========================================================="
        log "INFO" "BRIDGE ALREADY RUNNING - SKIPPING RESTART"
        log "INFO" "==========================================================="
        log "INFO" "  br-lan exists, is UP, and has IP: $existing_ip"
        log "INFO" "  Skipping bridge-interfaces service restart to prevent disruption"

        mkdir -p /run/openrc/started 2>/dev/null || true
        touch /run/openrc/started/bridge-interfaces 2>/dev/null || true
        log "INFO" "  [OK] OpenRC marker ensured: /run/openrc/started/bridge-interfaces"

        _ensure_bridge_in_runlevel

        log "INFO" "==========================================================="
        log "INFO" ">>> BRIDGE-INTERFACES: ALREADY RUNNING - SKIPPED RESTART <<<"
        log "INFO" "==========================================================="
        return 0
    fi

    local init_script_src="${GADNET_HOME:-/opt/gadnet}/scripts/deployment/init.d/bridge-interfaces"
    if [ -f "$init_script_src" ] && [ ! -f "/etc/init.d/bridge-interfaces" ]; then
        log "INFO" "Installing bridge-interfaces service..."
        cp "$init_script_src" /etc/init.d/bridge-interfaces
        sed -i 's/\r$//' /etc/init.d/bridge-interfaces
        chmod 755 /etc/init.d/bridge-interfaces
        chown root:root /etc/init.d/bridge-interfaces
        log "INFO" "  [OK] bridge-interfaces service installed"

        _ensure_bridge_in_runlevel

        if [ -f "/etc/init.d/bridge-interfaces" ]; then
            log "INFO" "  [OK] bridge-interfaces service registered with OpenRC"
        else
            log "ERROR" "  [FAIL] bridge-interfaces registration failed!"
            return 1
        fi
    elif [ ! -f "$init_script_src" ]; then
        log "ERROR" "bridge-interfaces source not found: $init_script_src"
        return 1
    fi

    if [ -f "/etc/init.d/bridge-interfaces" ]; then
        local max_retries=3
        local retry=0
        local bridges_created=false

        while [ $retry -lt $max_retries ]; do
            if [ $retry -gt 0 ]; then
                log "INFO" "Retry attempt $retry of $max_retries..."
                sleep 5
            fi

            log "INFO" "Starting bridge-interfaces service..."

            rm -f /run/openrc/exclusive/bridge-interfaces.* 2>/dev/null || true
            rm -f /run/openrc/failed/bridge-interfaces 2>/dev/null || true
            log "INFO" "  Cleared OpenRC crashed/failed markers (no zap)"

            touch /run/stage2-starting-bridges
            start_service_with_logging "bridge-interfaces" 120

            local _bi_wait=0
            while [ "$_bi_wait" -lt 10 ] && ! ip link show br-lan >/dev/null 2>&1; do
                sleep 0.2
                _bi_wait=$((_bi_wait + 1))
            done

            local phase8_mode="flat"
            if [ -f /etc/gadnet/system.conf ]; then
                # shellcheck source=/dev/null
                . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" &&
                    load_system_conf_file /etc/gadnet/system.conf || true
                if [ "${NETWORK_MODE:-}" = "vlan" ]; then
                    phase8_mode="vlan"
                fi
            fi

            if [ "$phase8_mode" = "vlan" ]; then
                for zbridge in br-admin br-trusted br-iot br-guest br-isolation; do
                    if ! ip link show "$zbridge" >/dev/null 2>&1; then
                        if ip link add name "$zbridge" type bridge 2>/dev/null; then
                            log "INFO" "  [OK] Pre-created VLAN zone bridge: $zbridge"
                        else
                            log "WARN" "  [WARN] ip link add $zbridge failed (will retry via GADNET)"
                        fi
                    fi
                    ip link set "$zbridge" up 2>/dev/null || true
                done
            fi

            local all_bridges_ok=true
            local expected_bridges="br-lan"
            if [ "$phase8_mode" = "vlan" ]; then
                expected_bridges="br-lan br-admin br-trusted br-iot br-guest br-isolation"
            fi

            for bridge in $expected_bridges; do
                if ip link show "$bridge" >/dev/null 2>&1; then
                    log "INFO" "  [OK] $bridge bridge created"

                    if [ "$bridge" = "br-lan" ]; then
                        if ip addr show "$bridge" 2>/dev/null | grep -q "inet "; then
                            local br_ip=$(ip addr show "$bridge" 2>/dev/null | awk '/inet / {print $2}' | cut -d'/' -f1 | head -1)
                            log "INFO" "  [OK] $bridge has IP address: $br_ip"
                        else
                            log "WARN" "  [WARN] $bridge created but no IP address assigned yet"
                        fi
                    fi
                else
                    log "WARN" "  [FAIL] $bridge bridge not created"
                    all_bridges_ok=false
                fi
            done

            if [ "$all_bridges_ok" = "true" ]; then
                bridges_created=true
                break
            fi

            retry=$((retry + 1))
        done

        if [ "$bridges_created" = "false" ]; then
            log "ERROR" "Failed to create all network bridges after $max_retries attempts"
            return 1
        fi
    else
        log "ERROR" "bridge-interfaces service not found"
        return 1
    fi

    log "INFO" "==========================================================="
    log "INFO" "BRIDGE-INTERFACES FINAL VERIFICATION"
    log "INFO" "==========================================================="

    local verification_passed=true

    if ip link show br-lan >/dev/null 2>&1; then
        log "INFO" "  [CHECK 1/4] br-lan interface EXISTS"
    else
        log "ERROR" "  [CHECK 1/4] br-lan interface MISSING"
        verification_passed=false
    fi

    local br_flags=$(ip link show br-lan 2>/dev/null | head -1)
    if echo "$br_flags" | grep -qE "<[^>]*UP[^>]*>"; then
        if echo "$br_flags" | grep -q "NO-CARRIER"; then
            log "WARN" "  [CHECK 2/4] br-lan is UP but NO-CARRIER (no cables connected - OK)"
            log "INFO" "             Bridge will become fully operational when cables are plugged in"
        elif ip link show br-lan 2>/dev/null | grep -q "state UP"; then
            log "INFO" "  [CHECK 2/4] br-lan state is UP (fully operational)"
        else
            log "INFO" "  [CHECK 2/4] br-lan is administratively UP"
        fi
    else
        local br_state=$(ip link show br-lan 2>/dev/null | grep -o "state [A-Z]*" || echo "state UNKNOWN")
        log "ERROR" "  [CHECK 2/4] br-lan is NOT administratively UP ($br_state)"
        log "ERROR" "             Bridge failed to configure - this is a real error"
        verification_passed=false
    fi

    local br_lan_ip=$(ip -4 addr show br-lan 2>/dev/null | awk '/inet / {print $2}' | head -1)
    if [ -n "$br_lan_ip" ]; then
        log "INFO" "  [CHECK 3/4] br-lan has IP: $br_lan_ip"
    else
        log "ERROR" "  [CHECK 3/4] br-lan has NO IP address"
        verification_passed=false
    fi

    local svc_status=$(rc-service bridge-interfaces status 2>&1 || echo "unknown")
    if echo "$svc_status" | grep -q "started"; then
        log "INFO" "  [CHECK 4/4] OpenRC status: started"
    else
        log "WARN" "  [CHECK 4/4] OpenRC status: $svc_status (OK if bridge works)"
    fi

    log "INFO" "==========================================================="
    if [ "$verification_passed" = "true" ]; then
        log "INFO" ">>> BRIDGE-INTERFACES: VERIFIED OK <<<"
        log "INFO" ">>> br-lan is UP with IP $br_lan_ip <<<"
        log "INFO" ">>> Safe to proceed to next phase <<<"
    else
        log "ERROR" ">>> BRIDGE-INTERFACES: VERIFICATION FAILED <<<"
        log "ERROR" ">>> Check errors above - DO NOT PROCEED <<<"
        log "INFO" "==========================================================="
        return 1
    fi
    log "INFO" "==========================================================="

    if [ -e /run/openrc/started/bridge-interfaces ] && \
       [ ! -e /run/openrc/failed/bridge-interfaces ] && \
       ! ls /run/openrc/exclusive/bridge-interfaces.* >/dev/null 2>&1; then
        log "INFO" "OpenRC already tracks bridge-interfaces as started - no dependency reset needed"
    elif ip link show br-lan 2>/dev/null | grep -qE "<[^>]*UP[^>]*>"; then
        if ip addr show br-lan 2>/dev/null | grep -q "inet "; then
            log "INFO" "br-lan is UP with IP but OpenRC state is stale - forcing dependency state reset..."
            log "INFO" "=========================================="
            log "INFO" "BRIDGE-INTERFACES: OpenRC DEPENDENCY FIX"
            log "INFO" "=========================================="
            log "INFO" "  Bridge verified working - resetting OpenRC state"
            log "INFO" "  (unconditional: clears any 'crashed during start' marker a timeout-killed rc-service could have left)"
            log "INFO" "=========================================="

            log "INFO" "  Step 1: Resetting service state with zap..."
            rc-service bridge-interfaces zap 2>/dev/null || true

            log "INFO" "  Step 2: Quick restart to fix dependency tracker..."
            if timeout 30 rc-service bridge-interfaces start 2>/dev/null; then
                log "INFO" "  [OK] Service restarted successfully"
            else
                log "WARN" "  Quick restart returned non-zero, creating manual markers..."
                mkdir -p /run/openrc/started 2>/dev/null || true
                touch /run/openrc/started/bridge-interfaces 2>/dev/null || true
                rm -f /run/openrc/failed/bridge-interfaces 2>/dev/null || true
                rm -f /run/openrc/exclusive/bridge-interfaces.* 2>/dev/null || true
            fi

            local new_status
            new_status=$(rc-service bridge-interfaces status 2>&1 || echo "unknown")
            log "INFO" "  OpenRC status after fix: $new_status"
            log "INFO" "=========================================="
        fi
    fi

    rm -f /run/stage2-starting-bridges

    return 0
}
