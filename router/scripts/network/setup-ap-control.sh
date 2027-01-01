#!/bin/sh

set -eu

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

LOG_FILE="/var/log/gadnet/setup-ap.log"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] $1" | tee -a "$LOG_FILE"
}

warn() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] WARNING: $1" | tee -a "$LOG_FILE"
}

error() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] ERROR: $1" | tee -a "$LOG_FILE" >&2
}

if [ "${1:-}" = probe ]; then
    INTERFACE=""
elif [ -z "${SETUP_AP_INTERFACE:-}" ]; then
    for _path in /sys/class/net/*; do
        [ -e "$_path" ] || continue
        iface=${_path##*/}
        if [ -d "/sys/class/net/$iface/wireless" ] || [ -d "/sys/class/net/$iface/phy80211" ]; then
            INTERFACE="$iface"
            log "Auto-detected wireless interface: $INTERFACE"
            break
        fi
    done

    if [ -z "${INTERFACE:-}" ]; then
        for iface in wlan0 wlp0s20f3 wlp1s0 wlp2s0 wlp3s0 wlp4s0; do
            if [ -d "/sys/class/net/$iface" ]; then
                INTERFACE="$iface"
                log "Using wireless interface: $INTERFACE"
                break
            fi
        done
    fi

    if [ -z "${INTERFACE:-}" ]; then
        INTERFACE="wlan0"
        log "WARNING: No wireless interface detected, defaulting to: $INTERFACE"
    fi
else
    INTERFACE="${SETUP_AP_INTERFACE}"
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
_network_lib_dir="${SCRIPT_DIR}/../lib"
case "${SCRIPT_DIR}" in
    */router/scripts/network) _network_lib_dir="${SCRIPT_DIR%/router/scripts/network}/scripts/lib" ;;
esac
if [ -f "$_network_lib_dir/load-system-conf.sh" ]; then
    . "$_network_lib_dir/load-system-conf.sh"
    load_system_conf 2>/dev/null || true
fi

SETUP_AP_MODE="${SETUP_AP_MODE:-bridged}"

BRIDGE_LAN="${BRIDGE_LAN:-br-lan}"
ROUTER_IP="${ROUTER_IP:-192.168.1.1}"
WIFI_COUNTRY="${WIFI_COUNTRY:-PL}"
GADNET_PORT="${GADNET_PORT:-8443}"

if [ "$SETUP_AP_MODE" = "bridged" ]; then
    SETUP_IP="$ROUTER_IP"
    SETUP_NETWORK="${ROUTER_SUBNET:-192.168.1.0/24}"
else
    SETUP_IP="${SETUP_AP_IP:-192.168.100.1}"
    SETUP_NETWORK="${SETUP_AP_SUBNET:-192.168.100.0/24}"
fi
SETUP_NETMASK="255.255.255.0"

HOSTAPD_CONFIG="${HOSTAPD_SETUP_CONFIG:-/etc/hostapd/hostapd-setup.conf}"
HOSTAPD_PID="${HOSTAPD_SETUP_PID:-/var/run/hostapd-setup.pid}"
DNSMASQ_PID="${DNSMASQ_SETUP_PID:-/var/run/dnsmasq-setup.pid}"

interface_down() {
    local iface="$1"
    if command -v ip >/dev/null 2>&1 && ip link set "$iface" down 2>/dev/null; then
        return 0
    elif command -v ifconfig >/dev/null 2>&1 && ifconfig "$iface" down 2>/dev/null; then
        return 0
    fi
    return 1
}

interface_up() {
    local iface="$1"
    if command -v ip >/dev/null 2>&1 && ip link set "$iface" up 2>/dev/null; then
        return 0
    elif command -v ifconfig >/dev/null 2>&1 && ifconfig "$iface" up 2>/dev/null; then
        return 0
    fi
    return 1
}

interface_flush() {
    local iface="$1"
    if command -v ip >/dev/null 2>&1 && ip addr flush dev "$iface" 2>/dev/null; then
        return 0
    elif command -v ifconfig >/dev/null 2>&1 && ifconfig "$iface" 0.0.0.0 2>/dev/null; then
        return 0
    fi
    return 1
}

interface_add_ip() {
    local iface="$1"
    local ip_addr="$2"
    local netmask="${3:-255.255.255.0}"

    if command -v ip >/dev/null 2>&1; then
        if ip addr add "${ip_addr}/${netmask}" dev "$iface" 2>/dev/null; then
            return 0
        elif ip addr add "${ip_addr}/24" dev "$iface" 2>/dev/null; then
            return 0
        fi
    fi

    if command -v ifconfig >/dev/null 2>&1; then
        if ifconfig "$iface" "$ip_addr" netmask "$netmask" 2>/dev/null; then
            return 0
        fi
    fi

    return 1
}

interface_get_ip() {
    local iface="$1"
    local ip_output=""

    if command -v ip >/dev/null 2>&1; then
        ip_output=$(ip addr show "$iface" 2>/dev/null | grep 'inet ' | head -1 | awk '{print $2}')
        if [ -n "$ip_output" ]; then
            echo "$ip_output"
            return 0
        fi
    fi

    if command -v ifconfig >/dev/null 2>&1; then
        ip_output=$(ifconfig "$iface" 2>/dev/null | grep "inet addr:" | awk '{print $2}' | cut -d: -f2)
        if [ -z "$ip_output" ]; then
            ip_output=$(ifconfig "$iface" 2>/dev/null | grep "inet " | head -1 | awk '{print $2}')
        fi
        if [ -n "$ip_output" ]; then
            echo "$ip_output"
            return 0
        fi
    fi

    return 1
}

check_privileges() {
    if ! ip link show >/dev/null 2>&1; then
        error "Insufficient privileges to manage network interfaces"
        error ""
        error "This script must be run with elevated privileges:"
        error "  From gadnet user: doas $0 $*"
        error "  From root: $0 $*"
        error ""
        error "Verify doas configuration in /etc/doas.conf"
        return 1
    fi

    if ! nft list tables >/dev/null 2>&1; then
        error "Cannot access nftables (firewall rules)"
        error "Required for Setup AP network isolation"
        error "Run with: doas $0 $*"
        return 1
    fi

    return 0
}

check_interface() {
    if [ ! -d "/sys/class/net/$INTERFACE" ]; then
        error "Interface $INTERFACE does not exist"
        return 1
    fi

    if [ ! -d "/sys/class/net/$INTERFACE/wireless" ] && [ ! -d "/sys/class/net/$INTERFACE/phy80211" ]; then
        error "Interface $INTERFACE is not a wireless interface"
        return 1
    fi

    return 0
}

check_all_dependencies() {
    local missing=""
    local optional_missing=""

    if ! command -v hostapd >/dev/null 2>&1; then
        missing="$missing hostapd"
    fi
    if ! command -v dnsmasq >/dev/null 2>&1; then
        missing="$missing dnsmasq"
    fi
    if ! command -v nft >/dev/null 2>&1; then
        missing="$missing nftables"
    fi

    if ! command -v iw >/dev/null 2>&1; then
        optional_missing="$optional_missing iw"
    fi
    if ! command -v rfkill >/dev/null 2>&1; then
        optional_missing="$optional_missing util-linux-misc"
    fi

    if [ -n "$missing" ]; then
        error "Missing required packages:$missing"
        error "Install with: apk add$missing"
        return 1
    fi

    if [ -n "$optional_missing" ]; then
        log "WARNING: Missing optional packages:$optional_missing"
        log "Install with: apk add$optional_missing"
        log "Setup AP will work but some diagnostics may be limited"
    fi

    return 0
}

is_ap_running() {
    local pids
    pids=$(_setup_daemon_pids hostapd "$HOSTAPD_CONFIG") || return 2
    [ -n "$pids" ]
}

probe_ap() {
    if is_ap_running; then
        printf '%s\n' running
    else
        case "$?" in
            1) printf '%s\n' stopped ;;
            *) return 1 ;;
        esac
    fi
}

diagnose_wifi() {
    log "=========================================="
    log "WiFi Diagnostics for $INTERFACE"
    log "=========================================="

    if [ -d "/sys/class/net/$INTERFACE" ]; then
        log "✓ Interface $INTERFACE exists"
    else
        error "✗ Interface $INTERFACE NOT FOUND"
        log "  Available interfaces:"
        ls -1 /sys/class/net/ 2>/dev/null | while read -r iface; do
            log "    - $iface"
        done
        return 1
    fi

    if [ -d "/sys/class/net/$INTERFACE/wireless" ] || [ -d "/sys/class/net/$INTERFACE/phy80211" ]; then
        log "✓ Interface $INTERFACE is a wireless interface"
    else
        error "✗ Interface $INTERFACE is NOT a wireless interface"
        return 1
    fi

    if command -v rfkill >/dev/null 2>&1; then
        log "rfkill status:"
        rfkill list wifi 2>/dev/null | while read -r line; do
            log "  $line"
        done

        if rfkill list wifi 2>/dev/null | grep -q "Soft blocked: yes"; then
            warn "  ⚠️  WiFi is SOFT BLOCKED - needs 'rfkill unblock wifi'"
        fi
        if rfkill list wifi 2>/dev/null | grep -q "Hard blocked: yes"; then
            error "  ✗ WiFi is HARD BLOCKED - check hardware switch/BIOS"
        fi
    else
        warn "rfkill command not available"
    fi

    if command -v ip >/dev/null 2>&1; then
        log "Interface status (ip link):"
        ip link show "$INTERFACE" 2>/dev/null | while read -r line; do
            log "  $line"
        done
    fi

    if command -v iw >/dev/null 2>&1; then
        log "Wireless info (iw dev):"
        iw dev "$INTERFACE" info 2>/dev/null | while read -r line; do
            log "  $line"
        done
    else
        warn "iw command not available (install: apk add iw)"
    fi

    log "Processes using $INTERFACE:"
    if pgrep -f "wpa_supplicant.*$INTERFACE" >/dev/null 2>&1; then
        warn "  ⚠️  wpa_supplicant is running on $INTERFACE (may conflict)"
        log "    PIDs: $(pgrep -f "wpa_supplicant.*$INTERFACE" | tr '\n' ' ')"
    else
        log "  ✓ No wpa_supplicant on $INTERFACE"
    fi

    if pgrep -f "hostapd.*$INTERFACE" >/dev/null 2>&1; then
        log "  hostapd is running on $INTERFACE"
        log "    PIDs: $(pgrep -f "hostapd.*$INTERFACE" | tr '\n' ' ')"
    else
        log "  No hostapd on $INTERFACE"
    fi

    log "Wireless kernel modules:"
    lsmod 2>/dev/null | grep -E "cfg80211|mac80211|brcmfmac|brcmutil" | while read -r line; do
        log "  $line"
    done

    log "dmesg: brcmfmac (last 20 lines):"
    dmesg 2>/dev/null | grep -i "brcmfmac" | tail -20 | while read -r line; do
        log "  $line"
    done

    log "dmesg: SDIO (last 10 lines):"
    dmesg 2>/dev/null | grep -i "sdio\|mmc1" | tail -10 | while read -r line; do
        log "  $line"
    done

    log "dmesg: RP1 (last 10 lines):"
    dmesg 2>/dev/null | grep -i "rp1" | tail -10 | while read -r line; do
        log "  $line"
    done

    log "WiFi firmware files:"
    ls -la /lib/firmware/brcm/brcmfmac43455* 2>/dev/null | while read -r line; do
        log "  $line"
    done
    if [ -z "$(ls /lib/firmware/brcm/brcmfmac43455* 2>/dev/null)" ]; then
        log "  WARNING: No brcmfmac43455 firmware files found!"
    fi

    log "=========================================="
}

configure_interface() {
    log "Configuring interface $INTERFACE..."

    log "Unblocking WiFi interface..."
    if command -v rfkill >/dev/null 2>&1; then
        rfkill unblock wifi 2>/dev/null || {
            warn "Could not unblock WiFi (may already be unblocked)"
        }

        log "Current rfkill status:"
        rfkill list wifi 2>/dev/null | while read -r line; do
            log "  $line"
        done
    else
        warn "rfkill command not found - cannot verify WiFi block status"
        warn "  Install with: apk add util-linux"
    fi

    if ! interface_down "$INTERFACE"; then
        error "Failed to bring down interface $INTERFACE"
        return 1
    fi

    local wpa_pids
    wpa_pids=$(pgrep -f "wpa_supplicant.*-i[[:space:]]*${INTERFACE}[[:space:]]" 2>/dev/null || true)
    if [ -n "$wpa_pids" ]; then
        log "Stopping wpa_supplicant for interface $INTERFACE (PIDs: $wpa_pids)"
        echo "$wpa_pids" | xargs -r kill 2>/dev/null || true
    fi
    sleep 1

    interface_flush "$INTERFACE" || true

    if [ "$SETUP_AP_MODE" = "bridged" ]; then
        log "Leaving $INTERFACE DOWN for hostapd; hostapd will attach it to $BRIDGE_LAN via bridge= directive"
        log "WiFi Setup AP clients will DHCP from br-lan pool and use $SETUP_IP as gateway"
    else
        if ! interface_add_ip "$INTERFACE" "$SETUP_IP" "$SETUP_NETMASK"; then
            error "Failed to configure IP address on $INTERFACE"
            return 1
        fi
        if ! interface_up "$INTERFACE"; then
            error "Failed to bring up interface $INTERFACE"
            return 1
        fi
        log "Interface $INTERFACE configured with IP $SETUP_IP (isolated mode)"
    fi

    if [ "$SETUP_AP_MODE" != "bridged" ]; then
        configure_lan_for_setup
    fi
}

configure_lan_for_setup() {
    local lan_iface=""
    for iface in eth0 end0; do
        [ -e "/sys/class/net/$iface" ] || continue
        carrier=$(cat "/sys/class/net/$iface/carrier" 2>/dev/null)
        [ "$carrier" = "1" ] || continue
        if ip -4 addr show "$iface" 2>/dev/null | grep -q "inet "; then
            log "LAN interface $iface has existing IP - keeping as WAN"
            return
        fi
        lan_iface="$iface"
        break
    done

    [ -n "$lan_iface" ] || return
    log "Configuring LAN interface $lan_iface for setup access"
    ip addr add "${SETUP_IP}/24" dev "$lan_iface" 2>/dev/null || true
    ip link set "$lan_iface" up
    mkdir -p "$(dirname "$LAN_IFACE_FILE")" 2>/dev/null || true
    echo "$lan_iface" > "$LAN_IFACE_FILE"
}

cleanup_interface() {
    log "Cleaning up interface $INTERFACE..."

    if [ -f "$LAN_IFACE_FILE" ]; then
        LAN_IFACE=$(cat "$LAN_IFACE_FILE")
        log "Cleaning up LAN setup interface $LAN_IFACE"
        ip addr del "${SETUP_IP}/24" dev "$LAN_IFACE" 2>/dev/null || true
        rm -f "$LAN_IFACE_FILE"
    fi

    ip link set "$INTERFACE" nomaster 2>/dev/null || true

    interface_flush "$INTERFACE" || true

    interface_down "$INTERFACE" || true

    log "Interface $INTERFACE cleaned up"
}

SAVED_FORWARD_POLICY=""
POLICY_FILE="/var/run/gadnet/saved-forward-policy"
LAN_IFACE_FILE="/var/run/gadnet/setup-ap-lan-iface"

setup_firewall() {
    log "Setting up firewall rules for Setup AP..."

    if [ "$SETUP_AP_MODE" = "bridged" ]; then
        log "Bridged mode — skipping wlan0-specific FORWARD rules (not applicable to bridge port)"
        return 0
    fi

    log "nftables: FORWARD policy is drop by the boot skeleton; routed Setup AP permits are setup_ap.py's GADNET_SETUP_AP_FORWARD - nothing to add here"
    return 0
}

cleanup_firewall() {
    log "Removing firewall rules for Setup AP..."

    if [ "$SETUP_AP_MODE" = "bridged" ]; then
        log "Bridged mode — no Setup AP FORWARD rules to remove"
        return 0
    fi

    log "nftables: no Setup AP FORWARD rules or policy were set by this script"
    rm -f "$POLICY_FILE" 2>/dev/null || true
    return 0
}

start_ap() {
    local ssid="${1:-GadNet-Setup}" running_rc=0
    local password="${SETUP_AP_PASSWORD:-}"

    if [ -z "$password" ]; then
        error "SECURITY: Password must be provided via SETUP_AP_PASSWORD environment variable"
        error "  Usage: SETUP_AP_PASSWORD='yourpassword' $0 start <SSID>"
        exit 1
    fi

    log "=========================================="
    log "Starting Setup Access Point"
    log "=========================================="

    check_privileges || exit 1
    check_all_dependencies || exit 1
    check_interface || {
        error "Interface check failed - running diagnostics..."
        diagnose_wifi
        exit 1
    }

    is_ap_running || running_rc=$?
    case "$running_rc" in
        0) error "Setup AP already running"; return 1 ;;
        1) : ;;
        *) error "Cannot identify Setup AP hostapd state"; return 1 ;;
    esac

    if [ ! -f "$HOSTAPD_CONFIG" ]; then
        error "hostapd config not found: $HOSTAPD_CONFIG"
        error "Config should be created by Setup AP Manager"
        exit 1
    fi

    log "Stopping system hostapd service..."
    rc-service hostapd stop 2>/dev/null || true
    pkill -9 hostapd 2>/dev/null || true
    sleep 1

    _ap_setup_done=0
    trap '[ "$_ap_setup_done" = 1 ] || { cleanup_interface; cleanup_firewall; }' INT TERM EXIT

    configure_interface || {
        error "Failed to configure interface"
        exit 1
    }

    setup_firewall

    if [ -f "$DNSMASQ_PID" ]; then
        local old_pid; old_pid=$(cat "$DNSMASQ_PID" 2>/dev/null)
        if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
            log "Stopping legacy Setup-AP dnsmasq (PID: $old_pid)..."
            kill "$old_pid" 2>/dev/null || true
            sleep 1
            kill -9 "$old_pid" 2>/dev/null || true
        fi
        rm -f "$DNSMASQ_PID"
    fi

    if [ "$SETUP_AP_MODE" = "bridged" ]; then
        log "Verifying bridge $BRIDGE_LAN for hostapd..."
        if ! ip link show "$BRIDGE_LAN" >/dev/null 2>&1; then
            error "Bridge $BRIDGE_LAN does not exist - hostapd will fail"
            log "Attempting emergency bridge-interfaces start..."
            rc-service bridge-interfaces start 2>/dev/null || true
            sleep 2
        fi
        
        if ! ip addr show "$BRIDGE_LAN" 2>/dev/null | grep -q "inet "; then
            warn "Bridge $BRIDGE_LAN has no IP address - clients will not have a gateway"
        fi
    fi

    if command -v iw >/dev/null 2>&1; then
        log "Setting regulatory domain to ${WIFI_COUNTRY}..."
        iw reg set "$WIFI_COUNTRY" 2>/dev/null || warn "Could not set regulatory domain"
        sleep 1
    fi

    log "Starting hostapd..."
    hostapd -B -P "$HOSTAPD_PID" "$HOSTAPD_CONFIG" || {
        error "Failed to start hostapd"
        error "Running WiFi diagnostics..."
        diagnose_wifi
        cleanup_interface
        cleanup_firewall
        exit 1
    }

    log "Waiting for hostapd to enable AP mode..."
    local ap_ready=0
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if command -v iw >/dev/null 2>&1; then
            if iw dev "$INTERFACE" info 2>/dev/null | grep -q "type AP"; then
                log "  ✅ AP mode enabled after ${i}s"
                ap_ready=1
                break
            fi
        else
            if is_ap_running; then
                log "  ✅ hostapd running (cannot verify AP mode without iw)"
                ap_ready=1
                break
            fi
        fi
        sleep 1
    done

    if [ "$ap_ready" -eq 0 ]; then
        warn "  ⚠️ AP mode not confirmed after 10s, continuing anyway..."
    fi

    if ! is_ap_running; then
        error "hostapd failed to start properly"
        error "Running WiFi diagnostics..."
        diagnose_wifi
        cleanup_interface
        cleanup_firewall
        exit 1
    fi

    log "=========================================="
    log "Setup Access Point STARTED"
    log "=========================================="
    log "SSID:     $ssid"
    log "IP:       $SETUP_IP"
    log "Network:  $SETUP_NETWORK"
    log "URL:      https://${SETUP_IP}:${GADNET_PORT}/captive-portal/portal"
    log "Wired:    http://${ROUTER_IP}/captive-portal/portal"
    log "=========================================="
    log "Connect your mobile device to configure admin"
    log "=========================================="

    _ap_setup_done=1
    trap - INT TERM EXIT
    return 0
}

_setup_daemon_args_match() {
    local daemon="$1" target="$2" arg previous=""
    if [ "$daemon" = hostapd ]; then
        grep -F -x -- "$target" >/dev/null
        return $?
    fi
    while IFS= read -r arg; do
        [ "$arg" = "--pid-file=$target" ] && return 0
        [ "$arg" = "-x$target" ] && return 0
        case "$previous" in
            -x|--pid-file) [ "$arg" = "$target" ] && return 0 ;;
        esac
        previous="$arg"
    done
    return 1
}

_setup_daemon_pids() {
    local daemon="$1" target="$2" pids="" rc=0 pid comm args
    pids=$(pgrep -x "$daemon" 2>/dev/null) || rc=$?
    [ "$rc" -eq 1 ] && return 0
    [ "$rc" -eq 0 ] || return 2
    for pid in $pids; do
        case "$pid" in ''|*[!0-9]*) return 2 ;; esac
        [ "$pid" -gt 1 ] 2>/dev/null || return 2
        if ! comm=$(cat "/proc/$pid/comm" 2>/dev/null); then
            [ ! -d "/proc/$pid" ] && continue
            return 2
        fi
        [ "$comm" = "$daemon" ] || continue
        if ! args=$(tr '\000' '\n' < "/proc/$pid/cmdline" 2>/dev/null); then
            [ ! -d "/proc/$pid" ] && continue
            return 2
        fi
        [ -n "$args" ] || return 2
        rc=0
        printf '%s\n' "$args" | _setup_daemon_args_match "$daemon" "$target" || rc=$?
        case "$rc" in
            0) printf '%s\n' "$pid" ;;
            1) : ;;
            *) return 2 ;;
        esac
    done
    return 0
}

_stop_setup_daemon() {
    local daemon="$1" target="$2" pidfile="$3" pids pid tracked="" owned=0 comm
    if ! pids=$(_setup_daemon_pids "$daemon" "$target"); then
        error "Cannot identify Setup AP $daemon processes"
        return 1
    fi
    if [ -f "$pidfile" ]; then
        tracked=$(cat "$pidfile" 2>/dev/null) || return 1
        case "$tracked" in
            ''|*[!0-9]*) : ;;
            *)
                for pid in $pids; do
                    [ "$pid" != "$tracked" ] || owned=1
                done
                if [ "$owned" -eq 0 ] && [ -d "/proc/$tracked" ]; then
                    comm=$(cat "/proc/$tracked/comm" 2>/dev/null) || return 1
                    if [ "$comm" = "$daemon" ]; then
                        error "Setup AP $daemon pidfile refers to an unconfirmed instance"
                        return 1
                    fi
                fi
                ;;
        esac
    fi
    for pid in $pids; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    [ -z "$pids" ] || sleep 1
    if ! pids=$(_setup_daemon_pids "$daemon" "$target"); then
        error "Cannot verify Setup AP $daemon termination"
        return 1
    fi
    for pid in $pids; do
        kill -KILL "$pid" 2>/dev/null || true
    done
    [ -z "$pids" ] || sleep 1
    if ! pids=$(_setup_daemon_pids "$daemon" "$target"); then
        error "Cannot verify Setup AP $daemon termination"
        return 1
    fi
    if [ -n "$pids" ]; then
        error "Setup AP $daemon still running after stop"
        return 1
    fi
    rm -f "$pidfile"
}

stop_ap() {
    log "=========================================="
    log "Stopping Setup Access Point"
    log "=========================================="

    _stop_setup_daemon hostapd "$HOSTAPD_CONFIG" "$HOSTAPD_PID" || return 1

    _stop_setup_daemon dnsmasq "$DNSMASQ_PID" "$DNSMASQ_PID" || return 1

    cleanup_interface

    cleanup_firewall

    log "Restarting system dnsmasq service..."
    rc-service dnsmasq restart 2>/dev/null || rc-service dnsmasq start 2>/dev/null || true

    local hostname="${GADNET_HOSTNAME:-gadnet.lan}"
    local admin_domain="admin.${hostname}"

    local dns_ready=0
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if pgrep -x dnsmasq >/dev/null 2>&1; then
            log "System dnsmasq running (attempt $i) - checking DNS..."
            if nslookup "$admin_domain" 127.0.0.1 >/dev/null 2>&1 || \
               host "$admin_domain" 127.0.0.1 >/dev/null 2>&1; then
                log "DNS verified: $admin_domain -> ${ROUTER_IP:-192.168.1.1}"
                dns_ready=1
                break
            else
                log "WARNING: dnsmasq running but $admin_domain not resolving yet, waiting..."
            fi
        else
            log "dnsmasq not yet running, restarting... ($i/10)"
            rc-service dnsmasq restart 2>/dev/null || rc-service dnsmasq start 2>/dev/null || true
        fi
        sleep 1
    done
    
    if [ "$dns_ready" -eq 0 ]; then
        error "System dnsmasq failed to resolve $admin_domain after 10 attempts"
        return 1
    fi

    log "=========================================="
    log "Setup Access Point STOPPED"
    log "=========================================="

    return 0
}

status_ap() {
    log "=========================================="
    log "Setup Access Point Status"
    log "=========================================="

    if is_ap_running; then
        log "Status: RUNNING"
        log "hostapd PID: $(cat $HOSTAPD_PID 2>/dev/null || echo 'unknown')"
        log "dnsmasq: unified pre-admin instance (PID $(cat /var/run/dnsmasq-gadnet-setup.pid 2>/dev/null || echo 'not running'))"

        if [ -d "/sys/class/net/$INTERFACE" ]; then
            local ip; ip=$(interface_get_ip "$INTERFACE" 2>/dev/null || echo "not configured")
            log "Interface: $INTERFACE"
            log "IP: $ip"
        fi
    else
        log "Status: STOPPED"
    fi

    log "=========================================="
}

main() {
    local action="${1:-}"

    if [ "$action" = probe ]; then
        probe_ap
        return
    fi

    mkdir -p "$(dirname "$LOG_FILE")"

    case "$action" in
        start)
            local ssid="${2:-}"
            if [ -z "$ssid" ]; then
                error "Usage: SETUP_AP_PASSWORD='password' $0 start <SSID>"
                exit 1
            fi
            if [ -z "${SETUP_AP_PASSWORD:-}" ]; then
                error "SECURITY: SETUP_AP_PASSWORD environment variable is required"
                exit 1
            fi
            start_ap "$ssid"
            ;;
        stop)
            stop_ap
            ;;
        status)
            status_ap
            ;;
        restart)
            if [ -z "${SETUP_AP_PASSWORD:-}" ]; then
                error "SECURITY: SETUP_AP_PASSWORD environment variable is required for restart"
                exit 1
            fi
            stop_ap
            sleep 2
            start_ap "${2:-GadNet-Setup}"
            ;;
        *)
            echo "Usage: SETUP_AP_PASSWORD='password' $0 {start|stop|status|probe|restart} [SSID]"
            echo ""
            echo "Commands:"
            echo "  start <SSID>   - Start Setup AP (requires SETUP_AP_PASSWORD env)"
            echo "  stop           - Stop Setup AP"
            echo "  status         - Show Setup AP status"
            echo "  probe          - Report matching hostapd process state"
            echo "  restart <SSID> - Restart Setup AP (requires SETUP_AP_PASSWORD env)"
            echo ""
            echo "SECURITY: Password must be provided via SETUP_AP_PASSWORD environment"
            echo "          variable to prevent exposure in process listings."
            echo ""
            echo "Example:"
            echo "  SETUP_AP_PASSWORD='SecurePass2024' $0 start GadNet-Setup-ABC123"
            exit 1
            ;;
    esac
}

main "$@"
