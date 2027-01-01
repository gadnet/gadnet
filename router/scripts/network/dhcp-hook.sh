#!/bin/bash

set -euo pipefail

EVENT_STAMP_JSON=null
if IFS= read -r event_boot_id 2>/dev/null < /proc/sys/kernel/random/boot_id &&
    read -r event_uptime _ 2>/dev/null < /proc/uptime &&
    [[ "$event_boot_id" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] &&
    [[ "$event_uptime" =~ ^[0-9]{1,12}\.[0-9]{2}$ ]]; then
    EVENT_STAMP_JSON="\"$event_boot_id:$event_uptime\""
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
_network_lib_dir="${SCRIPT_DIR}/../lib"
case "${SCRIPT_DIR}" in
    */router/scripts/network) _network_lib_dir="${SCRIPT_DIR%/router/scripts/network}/scripts/lib" ;;
esac
if [ -f "$_network_lib_dir/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "$_network_lib_dir/load-system-conf.sh"
    load_system_conf 2>/dev/null || true
fi
API_HOST="${GADNET_API_HOST:-127.0.0.1}"
API_PORT_VALUE="${GADNET_PORT:-8443}"
API_URL="${GADNET_API_URL:-https://${API_HOST}:${API_PORT_VALUE}}"
ENDPOINT="${API_URL}/internal/dhcp/event"
LOG_FILE="${DHCP_HOOK_LOG_FILE:-/var/log/gadnet/dhcp-hook.log}"

mkdir -p "$(dirname "$LOG_FILE")"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] $*" >> "$LOG_FILE"
}

SPOOL_DIR="${DHCP_HOOK_SPOOL_DIR_OVERRIDE:-${DHCP_EVENT_SPOOL_DIR:-/var/lib/gadnet/dhcp-spool}}"
SPOOL_MAX_AGE_SECONDS="${DHCP_EVENT_SPOOL_MAX_AGE_SECONDS:-900}"

post_event() {
    local payload="$1"
    local response curl_rc=0
    response=$(curl -s -X POST "$ENDPOINT" \
        --insecure \
        -H "Content-Type: application/json" \
        -d "$payload" \
        -w "\nHTTP_CODE:%{http_code}" \
        --max-time 5 \
        --connect-timeout 2) || curl_rc=$?
    HTTP_CODE=$(printf '%s' "$response" | grep "HTTP_CODE:" | cut -d: -f2) || HTTP_CODE=""
    BODY=$(printf '%s' "$response" | grep -v "HTTP_CODE:") || BODY=""
    if [ "$curl_rc" -ne 0 ]; then
        HTTP_CODE="${HTTP_CODE:-000} (curl rc=${curl_rc})"
    fi
    [ "$HTTP_CODE" = "200" ]
}

spool_event() {
    local payload="$1"
    local name
    name="$(date +%s)-$$.json"
    if mkdir -p "$SPOOL_DIR" 2>>"$LOG_FILE" && printf '%s\n' "$payload" > "$SPOOL_DIR/$name"; then
        log "SPOOLED: $name (API unreachable) - replayed by the next hook run or --drain"
    else
        log "ERROR: could not spool event to $SPOOL_DIR - event lost"
    fi
}

replay_spool() {
    [ -d "$SPOOL_DIR" ] || return 0
    local now f age claimed
    now=$(date +%s)
    for claimed in "$SPOOL_DIR"/*.json.sending; do
        [ -e "$claimed" ] || continue
        age=$(( now - $(stat -c %Y "$claimed" 2>/dev/null || echo "$now") ))
        [ "$age" -gt 60 ] && mv "$claimed" "${claimed%.sending}" 2>/dev/null
    done
    for f in "$SPOOL_DIR"/*.json; do
        [ -e "$f" ] || continue
        age=$(( now - $(stat -c %Y "$f" 2>/dev/null || echo "$now") ))
        if [ "$age" -gt "$SPOOL_MAX_AGE_SECONDS" ]; then
            rm -f "$f"
            log "SPOOL: dropped $(basename "$f") (older than ${SPOOL_MAX_AGE_SECONDS}s)"
            continue
        fi
        claimed="$f.sending"
        mv "$f" "$claimed" 2>/dev/null || continue
        if post_event "$(cat "$claimed")"; then
            rm -f "$claimed"
            log "SPOOL: replayed $(basename "$f")"
        else
            mv "$claimed" "$f" 2>/dev/null || true
            log "SPOOL: API still unreachable (HTTP ${HTTP_CODE:-none}) - $(basename "$f") kept"
            return 1
        fi
    done
    return 0
}

if [ "${1:-}" = "--drain" ]; then
    if replay_spool; then
        log "DRAIN: spool empty"
        exit 0
    fi
    log "DRAIN: spool not empty - API not reachable yet"
    exit 0
fi

ACTION="${1:-unknown}"
MAC="${2:-}"
IP="${3:-}"
HOSTNAME="${4:-unknown}"

log "DHCP Event: ACTION=$ACTION, MAC=$MAC, IP=$IP, HOSTNAME=$HOSTNAME, INTERFACE=${DNSMASQ_INTERFACE:-unknown}"

if [ "$ACTION" != "add" ] && [ "$ACTION" != "old" ] && [ "$ACTION" != "del" ]; then
    log "Ignoring action: $ACTION"
    exit 0
fi

if [[ ! "$MAC" =~ ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ ]]; then
    log "ERROR: Invalid MAC address format: $MAC"
    exit 1
fi

if [[ ! "$IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    log "ERROR: Invalid IP address format: $IP"
    exit 1
fi

log "Notifying API: MAC=$MAC, IP=$IP, HOSTNAME=$HOSTNAME"

HOSTNAME_SAFE=$(echo "$HOSTNAME" | tr -cd '[:alnum:].-' | cut -c1-64)

VENDOR_CLASS="${DNSMASQ_VENDOR_CLASS:-}"
VENDOR_CLASS_SAFE=$(echo "$VENDOR_CLASS" | tr -cd '[:alnum:]._/ -' | cut -c1-128)

CLIENT_ID="${DNSMASQ_CLIENT_ID:-}"
CLIENT_ID_SAFE=$(echo "$CLIENT_ID" | tr -cd '[:alnum:]:._-' | cut -c1-255)

REQUESTED_OPTIONS="${DNSMASQ_REQUESTED_OPTIONS:-}"
REQUESTED_OPTIONS_SAFE=$(echo "$REQUESTED_OPTIONS" | tr -cd '0-9,' | cut -c1-255)

SERVER_ID=$(ip -4 -o addr show dev "${DNSMASQ_INTERFACE:-}" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1) || true
SERVER_ID="${SERVER_ID:-${ROUTER_IP:-}}"
SERVER_ID_SAFE=$(echo "$SERVER_ID" | tr -cd '[:alnum:].' | cut -c1-15)

if [ -n "$SERVER_ID_SAFE" ]; then
    SERVER_ID_JSON="\"$SERVER_ID_SAFE\""
else
    SERVER_ID_JSON="null"
fi

MAX_RETRIES=4
RETRY_DELAY=2
JSON_PAYLOAD="{\"action\":\"$ACTION\",\"mac_address\":\"$MAC\",\"ip_address\":\"$IP\",\"hostname\":\"$HOSTNAME_SAFE\",\"interface\":\"${DNSMASQ_INTERFACE:-unknown}\",\"vendor_class\":\"$VENDOR_CLASS_SAFE\",\"client_id\":\"$CLIENT_ID_SAFE\",\"requested_options\":\"$REQUESTED_OPTIONS_SAFE\",\"server_id\":$SERVER_ID_JSON,\"event_stamp\":$EVENT_STAMP_JSON}"

replay_spool || true

HTTP_CODE=""
BODY=""
i=1
while [ "$i" -le "$MAX_RETRIES" ]; do
    if post_event "$JSON_PAYLOAD"; then
        log "SUCCESS: API notified (attempt $i/$MAX_RETRIES)"
        log "Response: $BODY"
        break
    fi

    if [ "$i" -lt "$MAX_RETRIES" ]; then
        log "WARNING: API call returned HTTP $HTTP_CODE on attempt $i/$MAX_RETRIES, retrying in ${RETRY_DELAY}s"
        sleep $RETRY_DELAY
        RETRY_DELAY=$((RETRY_DELAY * 2))
    else
        log "WARNING: API call failed after $MAX_RETRIES attempts (last HTTP $HTTP_CODE) - spooling"
        log "Response: $BODY"
        spool_event "$JSON_PAYLOAD"
    fi

    i=$((i + 1))
done

if [ -n "${DNSMASQ_INTERFACE:-}" ]; then
    if [ "$ACTION" = "del" ]; then
        ip neigh del "$IP" dev "$DNSMASQ_INTERFACE" 2>/dev/null || true
        log "Neighbor removed: $IP dev $DNSMASQ_INTERFACE"
    else
        if ip neigh replace "$IP" lladdr "$MAC" nud reachable dev "$DNSMASQ_INTERFACE" 2>>"$LOG_FILE"; then
            log "Neighbor primed: $IP lladdr $MAC dev $DNSMASQ_INTERFACE (reachable)"
        else
            log "WARNING: ip neigh replace failed for $IP lladdr $MAC dev $DNSMASQ_INTERFACE"
        fi
    fi
fi

exit 0
