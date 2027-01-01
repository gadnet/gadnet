#!/bin/bash

_phase9_dmesg_snapshot() {
    local step="$1"
    local out="/var/log/gadnet/dmesg-phase9-pre-${step}.log"
    {
        echo "=== dmesg snapshot before phase 9 / ${step} ==="
        echo "=== captured ts=$(date '+%Y-%m-%d %H:%M:%S %Z') ==="
        dmesg -T --color=never 2>/dev/null \
            || dmesg -T 2>/dev/null \
            || dmesg 2>/dev/null \
            || echo "(dmesg unavailable)"
    } > "$out" 2>/dev/null || true
    if command -v sync_logs_immediate >/dev/null 2>&1; then
        sync_logs_immediate "phase9_dmesg_${step}" "full" 2>/dev/null || true
    fi
}

setup_network() {
    info "[NETWORK] Configuring DHCP/DNS (firewall deferred to post-reboot)..."

    _phase9_dmesg_snapshot "configure_unbound"

    if ! configure_unbound; then
        error "[NETWORK] configure_unbound failed — aborting Stage 1 network setup"
        return 1
    fi

    _phase9_dmesg_snapshot "configure_dhcp_dns"

    configure_dhcp_dns

    info "[SECURITY] Firewall configuration deferred to post-reboot (two-phase: iptables-base + iptables-zones)"
    info "  -> Phase 1: iptables-base applies basic security AFTER bridge-interfaces creates br-lan"
    info "  -> Phase 2: iptables-zones applies zone NAT AFTER gadnet/zones.py creates zone bridges"
    info "  -> This prevents first-boot hanging on Raspberry Pi 5 and ensures correct dependency order"

    log "INFO" "[OK] DHCP/DNS configuration completed (firewall will be configured after reboot in two phases)"
}

_install_embedded_root_hints() {
    local target_file="${1:-/etc/unbound/root.hints}"
    cat > "$target_file" << 'ROOTHINTS'
;       GADNET embedded fallback root hints
;       Based on https://www.internic.net/domain/named.root
;
.                        3600000      NS    A.ROOT-SERVERS.NET.
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4
A.ROOT-SERVERS.NET.      3600000      AAAA  2001:503:ba3e::2:30
.                        3600000      NS    B.ROOT-SERVERS.NET.
B.ROOT-SERVERS.NET.      3600000      A     170.247.170.2
B.ROOT-SERVERS.NET.      3600000      AAAA  2801:1b8:10::b
.                        3600000      NS    C.ROOT-SERVERS.NET.
C.ROOT-SERVERS.NET.      3600000      A     192.33.4.12
C.ROOT-SERVERS.NET.      3600000      AAAA  2001:500:2::c
.                        3600000      NS    D.ROOT-SERVERS.NET.
D.ROOT-SERVERS.NET.      3600000      A     199.7.91.13
D.ROOT-SERVERS.NET.      3600000      AAAA  2001:500:2d::d
.                        3600000      NS    E.ROOT-SERVERS.NET.
E.ROOT-SERVERS.NET.      3600000      A     192.203.230.10
E.ROOT-SERVERS.NET.      3600000      AAAA  2001:500:a8::e
.                        3600000      NS    F.ROOT-SERVERS.NET.
F.ROOT-SERVERS.NET.      3600000      A     192.5.5.241
F.ROOT-SERVERS.NET.      3600000      AAAA  2001:500:2f::f
.                        3600000      NS    G.ROOT-SERVERS.NET.
G.ROOT-SERVERS.NET.      3600000      A     192.112.36.4
G.ROOT-SERVERS.NET.      3600000      AAAA  2001:500:12::d0d
.                        3600000      NS    H.ROOT-SERVERS.NET.
H.ROOT-SERVERS.NET.      3600000      A     198.97.190.53
H.ROOT-SERVERS.NET.      3600000      AAAA  2001:500:1::53
.                        3600000      NS    I.ROOT-SERVERS.NET.
I.ROOT-SERVERS.NET.      3600000      A     192.36.148.17
I.ROOT-SERVERS.NET.      3600000      AAAA  2001:7fe::53
.                        3600000      NS    J.ROOT-SERVERS.NET.
J.ROOT-SERVERS.NET.      3600000      A     192.58.128.30
J.ROOT-SERVERS.NET.      3600000      AAAA  2001:503:c27::2:30
.                        3600000      NS    K.ROOT-SERVERS.NET.
K.ROOT-SERVERS.NET.      3600000      A     193.0.14.129
K.ROOT-SERVERS.NET.      3600000      AAAA  2001:7fd::1
.                        3600000      NS    L.ROOT-SERVERS.NET.
L.ROOT-SERVERS.NET.      3600000      A     199.7.83.42
L.ROOT-SERVERS.NET.      3600000      AAAA  2001:500:9f::42
.                        3600000      NS    M.ROOT-SERVERS.NET.
M.ROOT-SERVERS.NET.      3600000      A     202.12.27.33
M.ROOT-SERVERS.NET.      3600000      AAAA  2001:dc3::35
ROOTHINTS
    chmod 644 "$target_file"
}

_unbound_pki_bundle_valid() {
    local f
    for f in /etc/unbound/unbound_server.key /etc/unbound/unbound_control.key; do
        [ -s "$f" ] || return 1
        openssl pkey -in "$f" -noout 2>/dev/null || return 1
    done
    for f in /etc/unbound/unbound_server.pem /etc/unbound/unbound_control.pem; do
        [ -s "$f" ] || return 1
        openssl x509 -in "$f" -noout 2>/dev/null || return 1
    done
    return 0
}

_unbound_pki_bundle_provision() {
    info "  -> Provisioning unbound-control PKI bundle..."
    rm -f /etc/unbound/unbound_server.key /etc/unbound/unbound_server.pem \
          /etc/unbound/unbound_control.key /etc/unbound/unbound_control.pem
    if ! command -v openssl >/dev/null 2>&1; then
        error "  -> openssl not found in PATH — unbound-control-setup will fail"
        return 1
    fi
    local setup_log="/var/log/unbound-control-setup.log"
    if ! /usr/sbin/unbound-control-setup -d /etc/unbound >"$setup_log" 2>&1; then
        error "  -> unbound-control-setup failed; see $setup_log"
        while IFS= read -r _line; do error "       $_line"; done < "$setup_log"
        return 1
    fi
    chown unbound:unbound \
        /etc/unbound/unbound_server.key /etc/unbound/unbound_server.pem \
        /etc/unbound/unbound_control.key /etc/unbound/unbound_control.pem
    if ! _unbound_pki_bundle_valid; then
        error "  -> Generated bundle failed openssl validation"
        return 1
    fi
    info "  -> unbound-control PKI bundle provisioned and validated"
}

configure_unbound() {
    info "Configuring Unbound DNS resolver (DNSSEC + DNS-over-TLS)..."

    mkdir -p /etc/unbound
    mkdir -p /var/lib/unbound
    mkdir -p /var/log/unbound
    mkdir -p /run/unbound
    mkdir -p /var/lib/unbound/rpz
    mkdir -p /etc/unbound/conf.d
    mkdir -p /etc/unbound/resolver.d

    chown unbound:unbound /var/lib/unbound
    chown unbound:unbound /var/log/unbound
    chown unbound:unbound /run/unbound
    chown unbound:unbound /var/lib/unbound/rpz
    chmod 755 /var/lib/unbound
    chmod 755 /var/log/unbound
    chmod 755 /var/lib/unbound/rpz

    local unbound_template="${GADNET_DEPLOYMENT_DIR:-/opt/gadnet/scripts/deployment}/config-templates/unbound.conf"
    if [ -f "$unbound_template" ]; then
        cp "$unbound_template" /etc/unbound/unbound.conf
        local ub_port="${UNBOUND_PORT:-5353}"
        local ub_host="${UNBOUND_HOST:-127.0.0.1}"
        local ub_front_port="${UNBOUND_FRONT_PORT:-5335}"
        local ub_router_ip="${ROUTER_IP:-192.168.1.1}"
        local ub_router_subnet="${ROUTER_SUBNET:-192.168.1.0/24}"
        sed -i "s/^    port: [0-9]*/    port: ${ub_port}/" /etc/unbound/unbound.conf
        sed -i "s/^    interface: 127\.0\.0\.1$/    interface: ${ub_host}/" /etc/unbound/unbound.conf
        sed -i "s/^    interface: 192\.168\.1\.1@5335$/    interface: ${ub_router_ip}@${ub_front_port}/" /etc/unbound/unbound.conf
        sed -i "s|^    access-control: 192\.168\.1\.0/24 allow$|    access-control: ${ub_router_subnet} allow|" /etc/unbound/unbound.conf
        info "  -> Copied Unbound policy front from template (loopback ${ub_host}:${ub_port}, LAN ${ub_router_ip}@${ub_front_port})"
    else
        error "  -> Unbound template missing: $unbound_template"
        return 1
    fi

    local resolver_template="${GADNET_DEPLOYMENT_DIR:-/opt/gadnet/scripts/deployment}/config-templates/unbound-resolver.conf"
    local resolver_conf="${UNBOUND_RESOLVER_CONF:-/etc/unbound/unbound-resolver.conf}"
    if [ ! -f "$resolver_template" ]; then
        error "  -> Unbound resolver template missing: $resolver_template"
        return 1
    fi
    cp "$resolver_template" "$resolver_conf"
    local ub_resolver_port="${UNBOUND_RESOLVER_PORT:-5354}"
    sed -i "s/^    port: [0-9]*/    port: ${ub_resolver_port}/" "$resolver_conf"
    local ub_cache_mb="${DNS_CACHE_SIZE_MB:-16}"
    local ub_min_ttl="${DNS_CACHE_MIN_TTL:-0}"
    local ub_max_ttl="${DNS_CACHE_MAX_TTL:-86400}"
    sed -i "s/^    msg-cache-size: .*/    msg-cache-size: ${ub_cache_mb}m/" "$resolver_conf"
    sed -i "s/^    rrset-cache-size: .*/    rrset-cache-size: $((ub_cache_mb * 2))m/" "$resolver_conf"
    sed -i "s/^    cache-min-ttl: .*/    cache-min-ttl: ${ub_min_ttl}/" "$resolver_conf"
    sed -i "s/^    cache-max-ttl: .*/    cache-max-ttl: ${ub_max_ttl}/" "$resolver_conf"
    chmod 644 "$resolver_conf"
    info "  -> Copied Unbound resolver from template (127.0.0.1:${ub_resolver_port}, cache=${ub_cache_mb}m)"

    sed -i "s|^    name: \"gadnet.local\"|    name: \"${GADNET_HOSTNAME}\"|" \
        /etc/unbound/unbound.conf
    chmod 644 /etc/unbound/unbound.conf

    info "  -> Initializing DNSSEC trust anchor..."
    _anchor_log="/var/log/unbound-anchor-firstboot.log"
    if timeout 15 unbound-anchor -a /var/lib/unbound/root.key >"$_anchor_log" 2>&1; then
        info "  -> DNSSEC trust anchor current"
    else
        _rc=$?
        if [ "$_rc" = "1" ]; then
            info "  -> DNSSEC trust anchor updated (rc=1 = expected on first boot)"
        else
            warn "  -> unbound-anchor failed (rc=$_rc); see $_anchor_log"
            if [ -s /var/lib/unbound/root.key ]; then
                warn "  -> Keeping the anchor baked into the image; retry happens on a later boot"
            else
                warn "  -> No usable anchor present - DNSSEC will fail closed until repaired."
            fi
        fi
    fi
    chown unbound:unbound /var/lib/unbound/root.key 2>/dev/null || true
    [ ! -s /var/lib/unbound/root.key ] && \
        warn "  -> WARNING: /var/lib/unbound/root.key is EMPTY — DNSSEC-signed answers will SERVFAIL"

    if ! _unbound_pki_bundle_valid; then
        if ! _unbound_pki_bundle_provision; then
            error "  -> Unbound PKI bundle unrecoverable — Stage 1 must abort"
            return 1
        fi
    fi

    if [ "${FIRSTBOOT_ONLINE_ROOTHINTS:-false}" = "true" ]; then
        info "  -> Downloading DNS root hints..."
        if timeout 5 wget -q --timeout=3 -O /etc/unbound/root.hints https://www.internic.net/domain/named.root 2>/dev/null && \
           [ -s /etc/unbound/root.hints ]; then
            chown unbound:unbound /etc/unbound/root.hints
            info "  -> Root hints downloaded successfully"
        else
            warn "  -> Could not download root hints, installing embedded fallback..."
            _install_embedded_root_hints /etc/unbound/root.hints
            chown unbound:unbound /etc/unbound/root.hints
            info "  -> Embedded root hints installed"
        fi
    else
        info "  -> Installing embedded DNS root hints (offline-first; refresh via init.d/unbound)"
        _install_embedded_root_hints /etc/unbound/root.hints
        chown unbound:unbound /etc/unbound/root.hints
    fi

    local init_template="${GADNET_DEPLOYMENT_DIR:-/opt/gadnet/scripts/deployment}/init.d/unbound"
    if [ -f "$init_template" ]; then
        cp "$init_template" /etc/init.d/unbound
        chmod 755 /etc/init.d/unbound
        info "  -> Installed custom Unbound init script"
    fi
    local resolver_init="${GADNET_DEPLOYMENT_DIR:-/opt/gadnet/scripts/deployment}/init.d/unbound-resolver"
    if [ -f "$resolver_init" ]; then
        cp "$resolver_init" /etc/init.d/unbound-resolver
        chmod 755 /etc/init.d/unbound-resolver
        info "  -> Installed Unbound resolver init script"
    fi

    info "  -> Generating default conf.d configuration files..."

    cat > /etc/unbound/resolver.d/forward-upstream.conf << FORWARDEOF
# Generated by GADNET first-boot (default DoT configuration — operators
# tune the four DOT_* variables in /etc/gadnet/system.conf to override)
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: ${DOT_PRIMARY_SERVER:-1.1.1.1}@853#${DOT_PRIMARY_HOSTNAME:-cloudflare-dns.com}
    forward-addr: ${DOT_SECONDARY_SERVER:-8.8.8.8}@853#${DOT_SECONDARY_HOSTNAME:-dns.google}
FORWARDEOF
    chmod 644 /etc/unbound/resolver.d/forward-upstream.conf
    info "  -> Default forward-upstream.conf created (DoT: primary=${DOT_PRIMARY_SERVER:-1.1.1.1}, secondary=${DOT_SECONDARY_SERVER:-8.8.8.8})"

    cat > /etc/unbound/resolver.d/dnssec-settings.conf << DNSSECEOF
# Generated by GADNET first-boot (default DNSSEC configuration)
server:
    val-permissive-mode: no
    harden-dnssec-stripped: yes
    domain-insecure: "${GADNET_HOSTNAME}"
    private-domain: "${GADNET_HOSTNAME}"
DNSSECEOF
    chmod 644 /etc/unbound/resolver.d/dnssec-settings.conf
    info "  -> Default dnssec-settings.conf created (DNSSEC strict mode)"

    cat > /etc/unbound/conf.d/server-tls.conf << FRONTDNSSECEOF
# Generated by GADNET first-boot (front cache DNSSEC validation)
server:
    module-config: "respip validator iterator"
    trust-anchor-file: "${UNBOUND_TRUST_ANCHOR_PATH:-/var/lib/unbound/root.key}"
    val-permissive-mode: no
    domain-insecure: "${GADNET_HOSTNAME}"
    domain-insecure: "${LEGACY_HOSTNAME:-gadnet}"
FRONTDNSSECEOF
    chmod 644 /etc/unbound/conf.d/server-tls.conf

    cat > /etc/unbound/conf.d/doh-server.conf << 'DOHEOF'
# DoH Server disabled
DOHEOF
    chmod 644 /etc/unbound/conf.d/doh-server.conf

    local _checkconf_log="/var/log/unbound-checkconf-firstboot.log"
    if ! unbound-checkconf "$resolver_conf" > "$_checkconf_log" 2>&1; then
        error "[FAIL] unbound-checkconf rejected $resolver_conf"
        while IFS= read -r _line; do error "         $_line"; done < "$_checkconf_log"
        error "       Stage 1 aborts - dnsmasq forwards every query to this resolver."
        return 1
    fi
    if ! unbound-checkconf /etc/unbound/unbound.conf > "$_checkconf_log" 2>&1; then
        error "[FAIL] unbound-checkconf rejected /etc/unbound/unbound.conf"
        while IFS= read -r _line; do error "         $_line"; done < "$_checkconf_log"
        error "       Stage 1 aborts — a malformed config in the apkovl would"
        error "       boot-loop Stage 2 on every restart."
        return 1
    fi
    info "[OK] Unbound configuration validated via unbound-checkconf"

    log "INFO" "[OK] Unbound DNS resolver configured (DNSSEC + DoT enabled)"
}

configure_dhcp_dns() {
    info "Configuring DHCP/DNS for gadnet domains..."

    [ -f /etc/dnsmasq.conf ] && cp /etc/dnsmasq.conf /etc/dnsmasq.conf.backup

    local BASE_NAME="${GADNET_HOSTNAME%%.*}"

    local _dnsmasq_log_dhcp="log-dhcp"
    if [ -f /etc/gadnet/.first-boot-completed ]; then
        _dnsmasq_log_dhcp="# log-dhcp disabled after first boot (verbose option dump)"
    fi

    cat > /etc/dnsmasq.conf << EOF
# GADNET Zero Trust Network Router DHCP/DNS Configuration
# Explicitly listen on port 53 for DNS (default, but stated for clarity)
port=53
domain-needed
bogus-priv
no-resolv
stop-dns-rebind

# Audit T2.5: DNS Flag Day 2020 — cap EDNS(0) payload at 1232 bytes on the
# frontend so responses fit within a single unfragmented IPv6 packet
# (1280 MTU − 40 IPv6 header − 8 UDP header). Matches the unbound backend
# edns-buffer-size. Protects against IP-fragmentation amplification and
# prevents upstream-advertised buffer sizes >1232 from being honoured.
edns-packet-max=1232

# Upstream DNS: Use Unbound resolver (DNSSEC + DNS-over-TLS)
# Unbound listens on ${UNBOUND_HOST}:${UNBOUND_PORT} and handles external DNS queries
# with DNSSEC validation and encrypted upstream connections (DoT)
server=127.0.0.1#${UNBOUND_RESOLVER_PORT:-5354}

# Cache (reduced since Unbound handles caching)
cache-size=500

# Reloadable watchdog upstreams and static DNS extensions.
servers-file=/run/gadnet-dnsmasq-fallback.servers
conf-dir=/etc/dnsmasq.d,*.conf

# Bind to LAN interfaces only (strictly)
# SECURITY: Using bind-interfaces instead of bind-dynamic to prevent 
# port 53 conflicts with the temporary Setup AP dnsmasq instance.
bind-interfaces
except-interface=$WAN_IFACE
interface=br-lan
interface=lo

# Domain resolution for the router's own names. Exact names only (host-record),
# never a wildcard: 'address=/${BASE_NAME}/' answered EVERY *.${BASE_NAME}
# with the router IP, and a client that appends the DHCP search domain to a
# name the block list just answered NXDOMAIN for retried it as
# 'googleads.g.doubleclick.net.${BASE_NAME}' - 134 such queries on the
# 2026-10-01 card, each one a connection to this router's :443 instead of a
# fast failure. 'local=/<base>/' below keeps every other name under the
# domain NXDOMAIN and off the upstream. These names mirror
# router_host_names() in api/core/config.py (ROUTER_HOST_LABELS + onboarding).
host-record=${BASE_NAME},${ROUTER_IP:-192.168.1.1}
host-record=admin.${BASE_NAME},${ROUTER_IP:-192.168.1.1}
host-record=setup.${BASE_NAME},${ROUTER_IP:-192.168.1.1}
host-record=pki.${BASE_NAME},${ROUTER_IP:-192.168.1.1}
host-record=www.${BASE_NAME},${ROUTER_IP:-192.168.1.1}
host-record=user.${BASE_NAME},${ROUTER_IP:-192.168.1.1}
# PQC-A-ext T1-2 Phase 2 (sweep l, 2026-05-16) — co-resident hostname so
# operators opting into ML-DSA-65 leaf serving can SNI-target it.
address=/admin-pq.${BASE_NAME}/${ROUTER_IP:-192.168.1.1}
host-record=${GADNET_HOSTNAME},${ROUTER_IP:-192.168.1.1}
host-record=admin.${GADNET_HOSTNAME},${ROUTER_IP:-192.168.1.1}
host-record=setup.${GADNET_HOSTNAME},${ROUTER_IP:-192.168.1.1}
host-record=pki.${GADNET_HOSTNAME},${ROUTER_IP:-192.168.1.1}
host-record=www.${GADNET_HOSTNAME},${ROUTER_IP:-192.168.1.1}
host-record=user.${GADNET_HOSTNAME},${ROUTER_IP:-192.168.1.1}
# GADNET Browser installers (plan 6.F).
host-record=${ONBOARDING_HOST_LABEL:-onboarding}.${BASE_NAME},${ROUTER_IP:-192.168.1.1}
host-record=${ONBOARDING_HOST_LABEL:-onboarding}.${GADNET_HOSTNAME},${ROUTER_IP:-192.168.1.1}
# No admin-pq.\${GADNET_HOSTNAME} record: the PQ listener answers to exactly one
# name, CA_PQ_SERVER_HOSTNAME (published above). See pq-leaf-operator-guide.md.

# WPAD (device forensics 2026-09-13, D13-08). With exact host-records above
# wpad.* is already NXDOMAIN through 'local='; the explicit pins stay as the
# documented guard, and the empty DHCP option 252 tells the client not to
# look at all. This also closes the WPAD-hijack class: no LAN host can claim
# 'wpad' and become the proxy.
address=/wpad.${BASE_NAME}/
address=/wpad.${GADNET_HOSTNAME}/
dhcp-option=252,"\n"

# MANAGEMENT NETWORK (br-lan) - bootstrap range aligned with the TRUSTED pool.
# Pre-admin rule: before an admin exists, devices must NOT land in the isolation
# pool — the router must give full internet like Stage 1. The gadnet API rewrites
# this line via update_base_dnsmasq_for_flat_mode() once admin state is known:
#   - pre-admin (first boot) : UNTAGGED catch-all, 192.168.1.11 -192.168.1.50 , 5m
#   - post-admin             : tag:zone_isolation, 192.168.1.151-192.168.1.250,10m
# The bootstrap range MUST be untagged: /etc/dhcp/zones/isolation.conf's tag-if
# labels unknown clients with 'zone_isolation', so a range restricted by
# 'tag:zone_trusted' would be unreachable pre-admin (no client ever gets that
# tag) and dnsmasq would reply "no address available".
# Lease 5m (was 2m): gives the client enough time to complete OS captive-portal
# probes, DNS-hijack TTL refresh, and the setup UI handshake without a rebind
# mid-flow. Still short enough that post-admin transition reclaims the pool.
dhcp-range=${FLAT_TRUSTED_IP_START:-192.168.1.11},${FLAT_TRUSTED_IP_END:-192.168.1.50},255.255.255.0,5m
dhcp-authoritative
dhcp-option=option:router,${ROUTER_IP:-192.168.1.1}
dhcp-option=option:dns-server,${ROUTER_IP:-192.168.1.1}
# RFC 2131 §4.3.2 (Server Identifier, option 54): dnsmasq auto-manages this
# from the bind-interface IP and rejects any attempt to set it via
# dhcp-option. Stability is guaranteed here because dnsmasq only starts
# after Phase 8 has brought up br-lan with ROUTER_IP (192.168.1.1).

# RFC 8910: Captive Portal Identification (DHCP Option 114)
# NOTE: Global Option 114 is only added during initial setup (before admin registers).
# After setup completes, per-zone Option 114 in /etc/dhcp/zones/*.conf handles
# captive portal detection for individual device enrollment.
# See: iptables-base and stop_setup_ap() for .setup-complete marker lifecycle.

# ZONE NETWORKS - Dynamic configuration managed by zones.py
# Zone-specific configs are written by api/network/zones.py to /etc/dhcp/zones/*.conf
# This allows live updates without editing this file or restarting dnsmasq
conf-dir=/etc/dhcp/zones,*.conf

# Static hosts
dhcp-hostsfile=/etc/dhcp-hosts
dhcp-hostsdir=/etc/dhcp/hosts
dhcp-leasefile=/var/lib/dhcp/dhcpd.leases

# Local domain. Derived from GADNET_HOSTNAME (rule 50) - these two were
# hardcoded, so renaming the router in system.conf left dnsmasq forwarding
# the local zone upstream and handing clients a stale search domain.
local=/${GADNET_HOSTNAME}/
# The short base name too (legacy single-label hostname): without the
# wildcard record an unknown *.${BASE_NAME} would otherwise be forwarded.
local=/${BASE_NAME}/
# mdns-audit MDNS-HIGH-01: RFC 6762 §11 belt-and-braces — never forward
# any '*.local' upstream. Stops unicast leak of
# LAN service-discovery topology to public DoT resolvers. Companion
# safeguard: 'local-zone: "local." static' in unbound.conf.
local=/local/
domain=${GADNET_HOSTNAME}
expand-hosts

${_dnsmasq_log_dhcp}
log-queries=extra
log-facility=/var/log/dnsmasq.log

# DHCP event hook script - notifies gadnet API of DHCP events
# Used for zone transitions when devices get new IPs after admin setup
dhcp-script=/opt/gadnet/scripts/network/dhcp-hook.sh
EOF

    if [ ! -f /etc/gadnet/.setup-complete ]; then
        SETUP_DHCP_CAPTIVE_API_PREFIX="# "
        if [ "${SETUP_DHCP_CAPTIVE_API:-false}" = "true" ] &&
        [ "${CAPTIVE_PORTAL_API_TRUSTED:-false}" = "true" ]; then
            SETUP_DHCP_CAPTIVE_API_PREFIX=""
        fi
        cat >> /etc/dnsmasq.conf << EOF_CAPTIVE

# RFC 8910: Captive Portal Identification (DHCP Option 114) - SETUP MODE
# RFC 8908 §6 MUST: captive-portal API communication MUST be encrypted.
# RFC 8910 §2: URI SHOULD NOT be an IP literal — use setup.<GADNET_HOSTNAME>
# (dnsmasq resolves it above via address=/setup.\${BASE_NAME}/).
# RFC-B-03: hostname + admin port are interpolated from system.conf so a
# rebranded deployment (different GADNET_HOSTNAME) emits a URL that actually
# resolves. Mirrors api/network/zones/services/dhcp_service.py:_captive_portal_url().
# No warning is ever shown for it: the OS fetches the API in the background,
# and before setup no client trusts the router CA. An iPhone given 114 skips
# its captive.apple.com probe, so the line stays commented out unless
# SETUP_DHCP_CAPTIVE_API=true (system.conf; device logs 2026-10-11).
# dhcp-option-force (not dhcp-option): dnsmasq only sends unrequested options
# to clients that list them in their PRL. Windows does NOT list 114, so plain
# dhcp-option silently drops it. -force pushes it to every client regardless.
# Removed after initial setup by stop_setup_ap().
${SETUP_DHCP_CAPTIVE_API_PREFIX}dhcp-option-force=114,https://setup.${GADNET_HOSTNAME}:${GADNET_PORT:-8443}/.well-known/captive-portal

# Captive portal detection domains - SETUP MODE (LAN clients)
# Intercept OS connectivity-check domains so LAN (br-lan) clients trigger
# captive portal popup. Without this, DNS resolves to real IPs via unbound
# and the OS thinks internet is available (no popup).
# Cleaned up by stop_setup_ap() after admin registration completes.
address=/www.msftconnecttest.com/${ROUTER_IP:-192.168.1.1}
address=/www.msftncsi.com/${ROUTER_IP:-192.168.1.1}
address=/captive.apple.com/${ROUTER_IP:-192.168.1.1}
address=/connectivitycheck.gstatic.com/${ROUTER_IP:-192.168.1.1}
address=/connectivitycheck.android.com/${ROUTER_IP:-192.168.1.1}
address=/clients3.google.com/${ROUTER_IP:-192.168.1.1}
address=/detectportal.firefox.com/${ROUTER_IP:-192.168.1.1}

# Windows/Edge cert chain validation helpers - return NXDOMAIN so Windows
# falls back to its local cert store gracefully instead of interpreting a
# hijacked 192.168.1.1 response as a MITM of the Microsoft trust infra.
# Matches the pattern used in config/gadnet/dnsmasq-setup.conf for the
# Setup AP. Without these, Edge often hangs on SmartScreen/OCSP lookups
# before it ever gets to render the portal page.
address=/ctldl.windowsupdate.com/
address=/crl.microsoft.com/
address=/ocsp.digicert.com/
address=/ocsp.msocsp.com/
address=/oneocsp.microsoft.com/
address=/crl3.digicert.com/
address=/crl4.digicert.com/
address=/dns.msftncsi.com/

# A global catch-all (address=/#/${ROUTER_IP}) was considered to redirect
# any typed hostname to the portal during pre-admin. Rejected because the
# main dnsmasq also listens on "lo", so a catch-all would hijack router
# self-queries — notably chronyd NTP pool resolution during first boot,
# which would leave the clock badly skewed before admin registration.
# Setup AP gets away with its catch-all only because it is a separate
# dnsmasq instance bound to wlan0 only. Browser-typed domains still
# reach the real internet for HTTPS (→ setup_ap:lan_fwd_reject_443) and
# hit the captive portal only via the OS probe domains listed above.
EOF_CAPTIVE
        info "  Added global DHCP Option 114 + captive portal detection domains (initial setup mode)"
    else
        info "  Skipped global DHCP Option 114 (setup already complete)"
    fi

    mkdir -p /etc/iptables
    chmod 755 /etc/iptables

    mkdir -p /var/lib/dhcp
    mkdir -p /etc/dnsmasq.d
    touch /etc/dhcp-hosts
    touch /var/lib/dhcp/dhcpd.leases
    chmod 644 /etc/dhcp-hosts
    chmod 660 /var/lib/dhcp/dhcpd.leases
    chown root:dnsmasq /var/lib/dhcp/dhcpd.leases

    info "Creating /etc/dhcp/zones/ directory for dynamic zone management..."
    mkdir -p /etc/dhcp
    mkdir -p /etc/dhcp/zones
    chown gadnet:gadnet /etc/dhcp/zones
    chmod 755 /etc/dhcp/zones
    mkdir -p /etc/dhcp/hosts
    chown gadnet:gadnet /etc/dhcp/hosts
    chmod 755 /etc/dhcp/hosts
    info "[OK] DHCP zones and hosts directories created with gadnet user permissions"

    info "[CONFIG] Configuring dnsmasq dependencies..."
    mkdir -p /etc/conf.d
    cat > /etc/conf.d/dnsmasq << 'EOF'
# dnsmasq OpenRC configuration for GADNET
# dnsmasq needs gadnet-dnsmasq-guard, which waits for the live br-lan and
# fail-safes the config (dnsmasq --test) before dnsmasq starts. This replaces a
# direct 'need bridge-interfaces' so a crashed-but-up bridge or a bad zone
# fragment can never leave br-lan without a DHCP listener (incident 2026-07-01).
rc_need="gadnet-dnsmasq-guard"
rc_after="gadnet-dnsmasq-guard"
EOF

    chmod 644 /etc/conf.d/dnsmasq
    sh /opt/gadnet/scripts/security/dnsmasq-config.sh install-hook || return 1
    info "dnsmasq will require gadnet-dnsmasq-guard (live br-lan wait + config fail-safe)"
    log "INFO" "[OK] rc_need=gadnet-dnsmasq-guard set in /etc/conf.d/dnsmasq"
}
