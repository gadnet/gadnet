#!/bin/bash

DNS_COOKIE_DIR="/etc/unbound/cookie-secret.d"
DNS_COOKIE_FILE="${DNS_COOKIE_DIR}/cookie-secret"
DNS_COOKIE_DIR_MODE="0751"

setup_dns_cookies() {
    log "INFO" "Provisioning Unbound DNS Cookies secret (RFC 7873)..."

    if ! mkdir -p "$DNS_COOKIE_DIR" 2>/dev/null; then
        log "ERROR" "  [FAIL] Could not create $DNS_COOKIE_DIR"
        return 1
    fi

    if [ -s "$DNS_COOKIE_FILE" ]; then
        log "INFO" "  [OK] DNS Cookies secret already present (persisted via LBU)"
        chmod "$DNS_COOKIE_DIR_MODE" "$DNS_COOKIE_DIR" 2>/dev/null || true
        chmod 0640 "$DNS_COOKIE_FILE" 2>/dev/null || true
        return 0
    fi

    if ! head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$DNS_COOKIE_FILE"; then
        log "ERROR" "  [FAIL] Could not write $DNS_COOKIE_FILE"
        rm -f "$DNS_COOKIE_FILE" 2>/dev/null || true
        return 1
    fi
    printf '\n' >> "$DNS_COOKIE_FILE"

    chown -R unbound:unbound "$DNS_COOKIE_DIR" 2>/dev/null || true
    chmod "$DNS_COOKIE_DIR_MODE" "$DNS_COOKIE_DIR" 2>/dev/null || true
    chmod 0640 "$DNS_COOKIE_FILE" 2>/dev/null || true

    log "INFO" "  [OK] DNS Cookies secret generated at $DNS_COOKIE_FILE"
    log "INFO" "       (per-router unique; persisted by LBU via /etc/unbound)"
    return 0
}
