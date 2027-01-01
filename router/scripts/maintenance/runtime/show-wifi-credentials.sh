#!/bin/bash

set -euo pipefail

DEFAULT_TIMEOUT=300
CREDENTIALS_FILE_PERMANENT="/etc/gadnet/wifi-credentials.txt"
CREDENTIALS_FILE_SETUP="/etc/gadnet/setup-ap-credentials.txt"
CREDENTIALS_FILE=""
LOG_FILE="/var/log/gadnet/wifi-access.log"

IS_SETUP_AP=false
SETUP_URL=""
SETUP_FALLBACK_URL=""

RED=''
GREEN=''
YELLOW=''
BLUE=''
CYAN=''
NC=''

show_help() {
    cat << EOF
${GREEN}GADNET WiFi Credentials Display${NC}

Usage:
  sudo gadnet-wifi              Display credentials with 5-minute timeout
  sudo gadnet-wifi <seconds>    Display with custom timeout
  sudo gadnet-wifi --status     Show WiFi AP status only (no credentials)
  sudo gadnet-wifi --force      Suppress the "boot display still active" warning
  sudo gadnet-wifi 0            Display without timeout (press Ctrl+C to exit)
  sudo gadnet-wifi --help       Show this help message

Examples:
  sudo gadnet-wifi              # Display for 5 minutes
  sudo gadnet-wifi 60           # Display for 1 minute
  sudo gadnet-wifi 600          # Display for 10 minutes
  sudo gadnet-wifi --status     # Check WiFi AP status

${CYAN}For best QR code display:${NC}
  sudo -E gadnet-wifi           # Preserves terminal environment (TERM, LANG)
                                # Recommended for optimal QR code rendering

${YELLOW}Security:${NC}
  - Root privileges required
  - Screen auto-clears after timeout
  - Access is logged to: $LOG_FILE

${BLUE}Quick Aliases:${NC}
  show-wifi, wifi-password, gadnet-password

${YELLOW}Troubleshooting QR codes:${NC}
  If QR codes don't display:
  • Use: sudo -E gadnet-wifi (preserves environment)
  • Check: echo \$TERM (should be xterm-256color or similar)
  • View PNG images: ls /etc/gadnet/*.png (Setup AP only)

${YELLOW}Troubleshooting WiFi visibility:${NC}
  If phones can't see the network:
  • Check status: sudo gadnet-wifi --status
  • Restart AP: rc-service gadnet restart
  • Check logs: tail -f /var/log/gadnet/setup-ap.log
EOF
    exit 0
}

check_root() {
    if [ $EUID -ne 0 ]; then
        echo -e "${RED}ERROR: This command requires root privileges${NC}" >&2
        echo -e "${YELLOW}Usage: sudo gadnet-wifi${NC}" >&2
        exit 1
    fi
}

check_credentials_file() {
    if [ -f "$CREDENTIALS_FILE_SETUP" ]; then
        CREDENTIALS_FILE="$CREDENTIALS_FILE_SETUP"
        IS_SETUP_AP=true
        return 0
    fi

    if [ -f "$CREDENTIALS_FILE_PERMANENT" ]; then
        CREDENTIALS_FILE="$CREDENTIALS_FILE_PERMANENT"
        IS_SETUP_AP=false
        return 0
    fi

    echo "" >&2
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
    echo -e "${RED}⚠️  WiFi credentials file not found${NC}" >&2
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
    echo "" >&2
    echo "This means Setup WiFi Access Point has not started yet." >&2
    echo "" >&2
    echo -e "${YELLOW}📋 NEXT STEPS:${NC}" >&2
    echo "  1. Wait 60 seconds for services to fully initialize" >&2
    echo "  2. Run this command again: ${GREEN}sudo gadnet-wifi${NC}" >&2
    echo "" >&2
    echo -e "${YELLOW}🔍 If problem persists after 2 minutes:${NC}" >&2
    echo "  • Check service: ${GREEN}rc-service gadnet status${NC}" >&2
    echo "  • Check logs: ${GREEN}tail -f /var/log/gadnet/api.log${NC}" >&2
    echo "  • Restart: ${GREEN}rc-service gadnet restart${NC}" >&2
    echo "" >&2
    echo -e "${YELLOW}📁 Expected file locations:${NC}" >&2
    echo "  • Setup AP: $CREDENTIALS_FILE_SETUP" >&2
    echo "  • Permanent AP: $CREDENTIALS_FILE_PERMANENT" >&2
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
    exit 1
}

log_access() {
    local user="${SUDO_USER:-root}"
    local timestamp; timestamp=$(date '+%Y-%m-%d %H:%M:%S %Z')

    mkdir -p "$(dirname "$LOG_FILE")"

    echo "[$timestamp] WiFi credentials displayed by: $user" >> "$LOG_FILE"
}

_find_system_conf() {
    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    local candidate
    for candidate in \
        "/etc/gadnet/system.conf" \
        "/opt/gadnet/config/system.conf" \
        "${script_dir}/../../../../config/system.conf"
    do
        if [ -f "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

_read_system_conf_key() {
    local key="$1"
    local conf_file="$2"
    local raw
    raw=$(grep -E "^(export[[:space:]]+)?${key}=" "$conf_file" 2>/dev/null | head -1 || true)
    if [ -z "$raw" ]; then
        return 0
    fi
    local val="${raw#*=}"
    val="${val#"${val%%[![:space:]]*}"}"
    if [[ "$val" == \"* ]]; then
        val="${val#\"}"
        val="${val%%\"*}"
    elif [[ "$val" == \'* ]]; then
        val="${val#\'}"
        val="${val%%\'*}"
    else
        val="${val%% #*}"
        val="${val%"${val##*[![:space:]]}"}"
    fi
    printf '%s\n' "$val"
}

load_setup_urls() {
    local hostname="" http_port="" setup_ap_mode="" router_ip="" setup_ap_ip=""
    local conf_file=""
    if conf_file=$(_find_system_conf); then
        hostname=$(_read_system_conf_key "GADNET_HOSTNAME" "$conf_file")
        http_port=$(_read_system_conf_key "CAPTIVE_PORTAL_HTTP_PORT" "$conf_file")
        setup_ap_mode=$(_read_system_conf_key "SETUP_AP_MODE" "$conf_file")
        router_ip=$(_read_system_conf_key "ROUTER_IP" "$conf_file")
        setup_ap_ip=$(_read_system_conf_key "SETUP_AP_IP" "$conf_file")
    fi

    hostname="${hostname:-gadnet.lan}"
    http_port="${http_port:-80}"
    setup_ap_mode="${setup_ap_mode:-bridged}"
    setup_ap_mode="${setup_ap_mode,,}"
    router_ip="${router_ip:-192.168.1.1}"
    setup_ap_ip="${setup_ap_ip:-192.168.100.1}"

    local port_suffix=""
    if [[ "$http_port" =~ ^[0-9]+$ ]] && [ "$http_port" -ge 1 ] && [ "$http_port" -le 65535 ] && [ "$http_port" -ne 80 ]; then
        port_suffix=":${http_port}"
    fi

    local portal_ip="$router_ip"
    if [ "$setup_ap_mode" = "isolated" ]; then
        portal_ip="$setup_ap_ip"
    fi

    SETUP_URL="http://setup.${hostname}${port_suffix}"
    if [ -n "$portal_ip" ]; then
        SETUP_FALLBACK_URL="http://${portal_ip}${port_suffix}"
    else
        SETUP_FALLBACK_URL=""
    fi
}

parse_credentials() {
    SSID=$(grep "^WiFi SSID:" "$CREDENTIALS_FILE" | cut -d' ' -f3- | tr -d '\r\n')

    PASSWORD=$(grep "^WiFi Password:" "$CREDENTIALS_FILE" | cut -d' ' -f3- | tr -d '\r\n')

    if [ -z "$SSID" ] || [ -z "$PASSWORD" ]; then
        echo -e "${RED}ERROR: Could not parse credentials from file${NC}" >&2
        echo -e "${YELLOW}File format may be corrupted${NC}" >&2
        exit 1
    fi
}

display_header() {
    clear
    echo -e "${CYAN}╔════════════════════════════════════════════════════════════╗${NC}"

    if [ "$IS_SETUP_AP" = "true" ]; then
        echo -e "${CYAN}║${NC}     ${YELLOW}GADNET Setup AP Credentials (TEMPORARY)${NC}         ${CYAN}║${NC}"
    else
        echo -e "${CYAN}║${NC}     ${GREEN}GADNET WiFi Access Point Credentials${NC}              ${CYAN}║${NC}"
    fi

    echo -e "${CYAN}╚════════════════════════════════════════════════════════════╝${NC}"
    echo ""

    if [ "$IS_SETUP_AP" = "true" ]; then
        echo -e "  ${YELLOW}⚠️  TEMPORARY SETUP AP - For initial admin pairing only${NC}"
        echo -e "  ${YELLOW}⚠️  This AP will auto-shutdown after configuration${NC}"
        echo ""
    fi
}

display_credentials() {
    echo -e "  ${BLUE}SSID:${NC}     ${GREEN}$SSID${NC}"
    echo -e "  ${BLUE}Password:${NC} ${YELLOW}$PASSWORD${NC}"
    if [ "$IS_SETUP_AP" = "true" ] && [ -n "$SETUP_URL" ]; then
        echo -e "  ${BLUE}URL:${NC}      ${CYAN}$SETUP_URL${NC}"
        if [ -n "$SETUP_FALLBACK_URL" ]; then
            echo -e "            ${CYAN}$SETUP_FALLBACK_URL${NC}"
        fi
    fi
    echo ""
}

display_qr_code() {
    if command -v qrencode >/dev/null 2>&1; then
        echo -e "  ${CYAN}📱 Scan QR Code to Connect:${NC}"
        echo ""

        local wifi_qr_string="WIFI:T:WPA;S:$SSID;P:$PASSWORD;;"

        local term_warning=""
        if [ -z "$TERM" ] || [ "$TERM" = "dumb" ]; then
            term_warning="${YELLOW}⚠️  TERM not set or basic - QR may not display properly${NC}"
        fi

        if printf '%s' "$wifi_qr_string" | qrencode -t ANSIUTF8 2>/dev/null; then
            [ -n "$term_warning" ] && echo -e "  $term_warning"
        elif printf '%s' "$wifi_qr_string" | qrencode -t ANSI256 2>/dev/null; then
            echo -e "  ${YELLOW}ℹ️  Using ANSI256 format (UTF-8 not available)${NC}"
        elif printf '%s' "$wifi_qr_string" | qrencode -t ANSI 2>/dev/null; then
            echo -e "  ${YELLOW}ℹ️  Using basic ANSI format${NC}"
        else
            echo -e "  ${RED}❌ QR code generation failed${NC}"
            echo ""
            echo -e "  ${YELLOW}Troubleshooting:${NC}"
            echo -e "  • Run with: ${CYAN}sudo -E gadnet-wifi${NC} (preserves environment)"
            echo -e "  • Check terminal: ${CYAN}echo \$TERM${NC}"
            echo -e "  • Check encoding: ${CYAN}locale | grep UTF-8${NC}"

            if [ "$IS_SETUP_AP" = "true" ]; then
                echo -e "  • View QR images: ${CYAN}ls /etc/gadnet/setup-*qr.png${NC}"
            fi

            local error_output; error_output=$(printf '%s' "$wifi_qr_string" | qrencode -t ANSIUTF8 2>&1 >/dev/null)
            if [ -n "$error_output" ]; then
                echo -e "  ${RED}Error: $error_output${NC}"
            fi
        fi
        echo ""
    else
        echo -e "  ${YELLOW}💡 Install qrencode for QR code: apk add qrencode${NC}"
        echo ""
    fi
}

display_diagnostics() {
    echo ""
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}  📡 WiFi Access Point Status${NC}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""

    local issues_found=0

    local hostapd_pid; hostapd_pid=$(pgrep -f "hostapd.*gadnet" 2>/dev/null || pgrep hostapd 2>/dev/null || echo "")
    if [ -n "$hostapd_pid" ]; then
        echo -e "  ${GREEN}✓${NC} hostapd running (PID: $hostapd_pid)"
    else
        echo -e "  ${RED}✗${NC} hostapd NOT running"
        issues_found=1
    fi

    local iface="wlan0"
    if [ -d "/sys/class/net/$iface" ]; then
        local state; state=$(cat /sys/class/net/$iface/operstate 2>/dev/null || echo "unknown")
        local ip; ip=$(ip addr show "$iface" 2>/dev/null | grep 'inet ' | awk '{print $2}' | head -1)

        if [ "$state" = "up" ]; then
            echo -e "  ${GREEN}✓${NC} Interface $iface is UP"
        else
            echo -e "  ${RED}✗${NC} Interface $iface is $state"
            issues_found=1
        fi

        if [ -n "$ip" ]; then
            echo -e "  ${GREEN}✓${NC} IP address: $ip"
        else
            echo -e "  ${RED}✗${NC} No IP address configured"
            issues_found=1
        fi
    else
        echo -e "  ${RED}✗${NC} Interface $iface not found"
        issues_found=1
    fi

    if command -v rfkill >/dev/null 2>&1; then
        local blocked
        blocked=$(rfkill list wifi 2>/dev/null | grep -c "Soft blocked: yes") || blocked=0
        if [ "$blocked" -gt 0 ]; then
            echo -e "  ${RED}✗${NC} WiFi is SOFT BLOCKED (run: rfkill unblock wifi)"
            issues_found=1
        else
            echo -e "  ${GREEN}✓${NC} WiFi not blocked"
        fi
    fi

    local dnsmasq_pid; dnsmasq_pid=$(pgrep -f "dnsmasq.*gadnet" 2>/dev/null || pgrep -f "dnsmasq.*setup" 2>/dev/null || echo "")
    if [ -n "$dnsmasq_pid" ]; then
        echo -e "  ${GREEN}✓${NC} DHCP server running (PID: $dnsmasq_pid)"
    else
        echo -e "  ${YELLOW}⚠${NC} DHCP server not detected"
    fi

    if command -v iw >/dev/null 2>&1; then
        local channel; channel=$(iw dev "$iface" info 2>/dev/null | grep channel | awk '{print $2}')
        if [ -n "$channel" ]; then
            echo -e "  ${GREEN}✓${NC} Broadcasting on channel: $channel"
        fi

        local ssid_broadcast; ssid_broadcast=$(iw dev "$iface" info 2>/dev/null | grep ssid | awk '{print $2}')
        if [ -n "$ssid_broadcast" ]; then
            echo -e "  ${GREEN}✓${NC} SSID: $ssid_broadcast"
        fi
    fi

    if command -v hostapd_cli >/dev/null 2>&1; then
        local clients; clients=$(hostapd_cli all_sta 2>/dev/null | grep -c "^[0-9a-f]")
        echo -e "  ${BLUE}ℹ${NC} Connected clients: $clients"
    fi

    echo ""
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

    if [ "$issues_found" -eq 1 ]; then
        echo ""
        echo -e "  ${YELLOW}🔧 Troubleshooting:${NC}"
        echo -e "  • Restart AP:   ${CYAN}rc-service gadnet restart${NC}"
        echo -e "  • Check logs:   ${CYAN}tail -f /var/log/gadnet/setup-ap.log${NC}"
        echo -e "  • WiFi diag:    ${CYAN}iw dev wlan0 info${NC}"
        echo -e "  • Unblock WiFi: ${CYAN}rfkill unblock wifi${NC}"
        echo ""
    fi
}

PIN_COUNTDOWN_PID=""

display_pin() {
    local PIN_FILE="/etc/gadnet/setup-pin.txt"

    if [ "$IS_SETUP_AP" = "true" ] && [ -f "$PIN_FILE" ]; then
        echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo ""
        echo -e "  ${YELLOW}⚠️  PIN changes every 90 seconds${NC}"
        echo -e "  ${YELLOW}⚠️  Enter the PIN on the setup page to pair your phone${NC}"
        echo ""

        (
            while [ -f "$PIN_FILE" ]; do
                pin=$(head -1 "$PIN_FILE" 2>/dev/null | tr -d ' ')
                expires_at=$(sed -n '4p' "$PIN_FILE" 2>/dev/null)

                if [ -n "$pin" ] && [ -n "$expires_at" ]; then
                    now=$(date +%s)
                    expires=$(date -d "$expires_at" +%s 2>/dev/null || \
                              date -D "%Y-%m-%dT%H:%M:%S" -d "${expires_at%%.*}" +%s 2>/dev/null || \
                              echo $((now + 90)))
                    remaining=$((expires - now))
                    [ $remaining -lt 0 ] && remaining=0

                    formatted_pin="${pin:0:3} ${pin:3:3}"
                    printf "\r  ${YELLOW}🔑 SETUP PIN:${NC}  ${GREEN}%s${NC}  |  ${CYAN}Time remaining: %02ds${NC}  " "$formatted_pin" "$remaining"
                elif [ -n "$pin" ]; then
                    formatted_pin="${pin:0:3} ${pin:3:3}"
                    printf "\r  ${YELLOW}🔑 SETUP PIN:${NC}  ${GREEN}%s${NC}                           " "$formatted_pin"
                fi
                sleep 1
            done
        ) &
        PIN_COUNTDOWN_PID=$!
        echo ""
        echo ""
    fi
}

display_footer() {
    local timeout=$1

    echo -e "${CYAN}════════════════════════════════════════════════════════════${NC}"
    echo ""

    if [ "$timeout" -gt 0 ]; then
        echo -e "  ${YELLOW}⏱️  This screen will auto-clear in $((timeout / 60)) minutes for security${NC}"
        echo -e "  ${RED}⚠️  Press Ctrl+C to close immediately${NC}"
    else
        echo -e "  ${YELLOW}⏱️  No timeout - screen will stay visible${NC}"
        echo -e "  ${RED}⚠️  Press Ctrl+C to close${NC}"
    fi

    echo -e "  ${BLUE}💡 Run 'sudo gadnet-wifi' anytime to display again${NC}"
    echo ""
}

setup_ap_wait() {
    local timeout=$1

    if [ "$timeout" -eq 0 ]; then
        while true; do
            sleep 1
        done
        return
    fi

    local remaining=$timeout
    while [ $remaining -gt 0 ]; do
        sleep 1
        remaining=$((remaining - 1))
    done
}

countdown_timer() {
    local timeout=$1

    if [ "$timeout" -eq 0 ]; then
        echo -e "  ${GREEN}Displaying credentials (no timeout)...${NC}"
        while true; do
            sleep 1
        done
        return
    fi

    for i in $(seq $timeout -1 1); do
        local minutes; minutes=$((i / 60))
        local seconds; seconds=$((i % 60))
        printf "\r  ${CYAN}Time remaining: %02d:%02d${NC}   " $minutes $seconds
        sleep 1
    done

    echo ""
}

cleanup_screen() {
    if [ -n "$PIN_COUNTDOWN_PID" ]; then
        kill "$PIN_COUNTDOWN_PID" 2>/dev/null
    fi
    clear
    echo -e "${GREEN}✓ WiFi credentials display timeout - screen cleared for security${NC}"
    echo ""
    echo -e "${BLUE}💡 Run 'sudo gadnet-wifi' to display credentials again${NC}"
    echo ""
}

handle_interrupt() {
    if [ -n "$PIN_COUNTDOWN_PID" ]; then
        kill "$PIN_COUNTDOWN_PID" 2>/dev/null
    fi
    echo ""
    echo ""
    echo -e "${YELLOW}⚠️  Display interrupted by user${NC}"
    cleanup_screen
    exit 0
}

main() {
    local force=0
    local filtered_args=()
    for arg in "$@"; do
        case "$arg" in
            --force|-f)
                force=1
                ;;
            *)
                filtered_args+=("$arg")
                ;;
        esac
    done
    if [ "${#filtered_args[@]}" -gt 0 ]; then
        set -- "${filtered_args[@]}"
    else
        set --
    fi

    if [ $# -gt 0 ]; then
        case "${1:-}" in
            --help|-h|help)
                show_help
                ;;
            --status|-s|status)
                check_root
                display_diagnostics
                exit 0
                ;;
        esac
    fi

    local boot_pid_file="/run/gadnet/boot-display.pid"
    if [ -f "$boot_pid_file" ]; then
        local boot_pid
        boot_pid=$(cat "$boot_pid_file" 2>/dev/null)
        if [ -n "$boot_pid" ] && kill -0 "$boot_pid" 2>/dev/null; then
            local current_tty
            current_tty=$(tty 2>/dev/null || echo "unknown")
            if [ "$current_tty" = "/dev/tty1" ] && [ "$force" -ne 1 ]; then
                echo ""
                echo "Boot display is rendering on /dev/tty1 (this terminal)."
                echo "Showing credentials here would corrupt the QR panel."
                echo ""
                echo "Options:"
                echo "  - Switch to another VT (Alt+F2) or SSH/serial and re-run: sudo gadnet-wifi"
                echo "  - Stop the boot display (aborts HDMI setup view):"
                echo "      /opt/gadnet/scripts/deployment/first-boot/boot-display-stop.sh --force"
                echo "  - Override anyway on /dev/tty1 (not recommended):"
                echo "      sudo gadnet-wifi --force"
                echo ""
                exit 1
            fi
            if [ "$force" -ne 1 ]; then
                echo ""
                echo "NOTE: Boot display is still active on HDMI (/dev/tty1)."
                echo "      The credentials shown below are the same as on the monitor."
                echo ""
            fi
        fi
    fi

    local timeout=$DEFAULT_TIMEOUT

    if [ $# -gt 0 ] && [ -n "${1:-}" ]; then
        if ! [[ "$1" =~ ^[0-9]+$ ]]; then
            echo -e "${RED}ERROR: Timeout must be a number (seconds)${NC}" >&2
            echo -e "${YELLOW}Usage: sudo gadnet-wifi [seconds] [--force]${NC}" >&2
            exit 1
        fi
        timeout=$1
    fi

    check_root
    check_credentials_file

    log_access

    parse_credentials
    if [ "$IS_SETUP_AP" = "true" ]; then
        load_setup_urls
    fi

    trap handle_interrupt INT TERM

    display_header
    display_diagnostics
    display_credentials
    display_qr_code
    display_pin
    display_footer "$timeout"

    if [ "$IS_SETUP_AP" = "true" ]; then
        setup_ap_wait "$timeout"
    else
        countdown_timer "$timeout"
    fi

    cleanup_screen
}

main "$@"
