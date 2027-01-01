#!/bin/sh
set -u

DC_MAIN="${DC_MAIN:-/etc/dnsmasq.conf}"
DC_DROPIN_DIR="${DC_DROPIN_DIR:-/etc/dnsmasq.d}"
DC_ZONES_DIR="${DC_ZONES_DIR:-/etc/dhcp/zones}"
DC_RUN_DIR="${DC_RUN_DIR:-/run/gadnet-dnsmasq}"
DC_OUT="$DC_RUN_DIR/dnsmasq.conf"
DC_BIN="${DC_BIN:-/usr/sbin/dnsmasq}"

DC_OPTIONS="
add-mac add-subnet address alias all-servers bind-dynamic bind-interfaces
bogus-nxdomain bogus-priv caa-record cache-size clear-on-reload cname
dhcp-authoritative dhcp-boot dhcp-broadcast dhcp-circuitid dhcp-client-update
dhcp-fqdn dhcp-generate-names dhcp-host dhcp-ignore dhcp-ignore-clid
dhcp-ignore-names dhcp-lease-max dhcp-mac dhcp-match dhcp-name-match
dhcp-no-override dhcp-option dhcp-option-force dhcp-range dhcp-rapid-commit
dhcp-relay dhcp-remoteid dhcp-reply-delay dhcp-sequential-ip dhcp-subscrid
dhcp-ttl dhcp-userclass dhcp-vendorclass dns-forward-max dns-loop-detect
dns-rr dnssec dnssec-check-unsigned dnssec-no-timecheck domain domain-needed
edns-packet-max enable-ra except-interface expand-hosts fast-dns-retry
filter-A filter-AAAA filter-rr filterwin2k host-record ignore-address
interface interface-name ipset listen-address local local-service local-ttl
localise-queries localmx log-async log-debug log-dhcp log-queries
max-cache-ttl max-port max-ttl min-cache-ttl min-port mx-host mx-target
naptr-record neg-ttl nftset no-dhcp-interface no-dhcpv4-interface
no-dhcpv6-interface no-hosts no-ident no-negcache no-ping no-poll no-resolv
no-round-robin port proxy-dnssec ptr-record query-port quiet-dhcp quiet-dhcp6
quiet-ra ra-param rebind-domain-ok rebind-localhost-ok rev-server selfmx
server servers-file shared-network srv-host stop-dns-rebind strict-order
strip-mac strip-subnet synth-domain tag-if trust-anchor txt-record
use-stale-cache
"
DC_PINNED="
dhcp-hostsdir=/etc/dhcp/hosts
dhcp-hostsfile=/etc/dhcp-hosts
dhcp-leasefile=/var/lib/dhcp/dhcpd.leases
dhcp-leasefile=/var/lib/dhcp/dhcpd-gadnet-setup.leases
dhcp-script=/opt/gadnet/scripts/network/dhcp-hook.sh
log-facility=/var/log/dnsmasq.log
log-facility=/var/log/dnsmasq-gadnet-setup.log
log-facility=/var/log/dnsmasq-setup-dns.log
pid-file=/run/dnsmasq-gadnet-setup.pid
"

_dc_log() {
    logger -t gadnet-dnsmasq-config -p "daemon.$1" -- "$2" 2>/dev/null || true
    printf 'dnsmasq-config: %s\n' "$2" >&2
}

_dc_filter() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 0
    dcf_name=$(printf '%s' "${1##*/}" | tr -c 'A-Za-z0-9._-' '?')
    dcf_refused=$(mktemp "$DC_RUN_DIR/.refused.XXXXXX") || return 1
    LC_ALL=C awk -v options="$DC_OPTIONS" -v pinned="$DC_PINNED" \
        -v inline_dirs="${2:-}" -v name="$dcf_name" -v refused="$dcf_refused" '
        function refuse(why) {
            if (++count <= 20) print name ": line " NR ": " why > refused
        }
        BEGIN {
            n = split(options, list, /[ \t\n]+/)
            for (i = 1; i <= n; i++) if (list[i] != "") allowed[list[i]] = 1
            n = split(pinned, list, /[ \t\n]+/)
            for (i = 1; i <= n; i++) if (list[i] != "") {
                fixed[list[i]] = 1
                sub(/=.*/, "", list[i])
                needs_value[list[i]] = 1
            }
        }
        {
            line = $0
            sub(/^[ \t]+/, "", line)
            sub(/[ \t]+$/, "", line)
            if (line == "" || substr(line, 1, 1) == "#") next
            if (length($0) > 1000) { refuse("too long"); next }
            if (line ~ /[^ -~\t]/) { refuse("control or non-ASCII character"); next }
            at = index(line, "=")
            key = at ? substr(line, 1, at - 1) : line
            value = at ? substr(line, at + 1) : ""
            sub(/[ \t]+$/, "", key)
            sub(/^[ \t]+/, "", value)
            if (key !~ /^[A-Za-z0-9][A-Za-z0-9-]*$/ || length(key) > 40) {
                refuse("not an option"); next
            }
            if (inline_dirs != "" && key == "conf-dir") {
                if (value ~ /^\/etc\/dnsmasq\.d\/?,\*\.conf$/) { print "@include dropin"; next }
                if (value ~ /^\/etc\/dhcp\/zones\/?,\*\.conf$/) { print "@include zones"; next }
            }
            if (key in allowed) { print line; next }
            if (key in needs_value && (key "=" value) in fixed) {
                print key "=" value; next
            }
            refuse("option " key (key in needs_value ? " with another value" : "") " is not allowed")
        }
        END { if (count > 20) print name ": " count - 20 " more lines" > refused }
    ' "$1"
    dcf_rc=$?
    while IFS= read -r dcf_line; do
        _dc_log warning "refused $dcf_line"
    done < "$dcf_refused"
    rm -f -- "$dcf_refused"
    return "$dcf_rc"
}

_dc_run_dir() {
    if [ ! -d "$DC_RUN_DIR" ] || [ -L "$DC_RUN_DIR" ]; then
        [ ! -L "$DC_RUN_DIR" ] || rm -f -- "$DC_RUN_DIR"
        mkdir -m 0755 -- "$DC_RUN_DIR" || return 1
    fi
    [ "$(stat -c '%u' "$DC_RUN_DIR")" = "$(id -u)" ] || {
        _dc_log err "$DC_RUN_DIR belongs to another account"
        return 1
    }
    chmod 0755 "$DC_RUN_DIR"
}

_dc_build() {
    dcb_main=$(_dc_filter "$DC_MAIN" include) || return 1
    [ -n "$dcb_main" ] || { _dc_log err "$DC_MAIN has no usable line"; return 1; }
    {
        echo "# Written by dnsmasq-config.sh from $DC_MAIN. Do not edit."
        printf '%s\n' "$dcb_main" | while IFS= read -r dcb_line; do
            case "$dcb_line" in
                "@include dropin") dcb_dir="$DC_DROPIN_DIR" ;;
                "@include zones") dcb_dir="$DC_ZONES_DIR" ;;
                *) printf '%s\n' "$dcb_line"; continue ;;
            esac
            for dcb_file in "$dcb_dir"/*.conf; do
                _dc_filter "$dcb_file"
            done
        done
    } > "$1" || return 1
    chmod 0644 "$1"
}

_dc_valid() {
    "$DC_BIN" --test --conf-file="$1" 2>&1
}

dc_render() {
    _dc_run_dir || return 1
    dcr_tmp=$(mktemp "$DC_RUN_DIR/.new.XXXXXX") || return 1
    if ! _dc_build "$dcr_tmp"; then
        rm -f -- "$dcr_tmp"
        return 1
    fi
    if ! dcr_out=$(_dc_valid "$dcr_tmp"); then
        if [ -s "$DC_OUT" ]; then
            _dc_log err "new configuration is invalid, keeping the previous one: $dcr_out"
            rm -f -- "$dcr_tmp"
            return 0
        fi
        _dc_log err "configuration is invalid, dnsmasq starts without DNS and DHCP: $dcr_out"
        printf 'port=0\n' > "$dcr_tmp" || { rm -f -- "$dcr_tmp"; return 1; }
        chmod 0644 "$dcr_tmp"
    fi
    mv -f -- "$dcr_tmp" "$DC_OUT"
}

dc_check() {
    _dc_run_dir || return 1
    dcc_tmp=$(mktemp "$DC_RUN_DIR/.check.XXXXXX") || return 1
    dcc_rc=1
    if _dc_build "$dcc_tmp" 2>/dev/null; then
        dcc_out=$(_dc_valid "$dcc_tmp")
        dcc_rc=$?
        printf '%s\n' "$dcc_out" >&2
    fi
    rm -f -- "$dcc_tmp"
    return "$dcc_rc"
}

dc_install_hook() {
    dci_conf="${1:-}/etc/conf.d/dnsmasq"
    [ ! -L "$dci_conf" ] || { _dc_log err "$dci_conf is a link"; return 1; }
    if [ -f "$dci_conf" ] && grep -q '^# GADNET dnsmasq-config hook v1$' "$dci_conf"; then
        return 0
    fi
    mkdir -p "${dci_conf%/*}" || return 1
    dci_tmp=$(mktemp "${dci_conf%/*}/.dnsmasq.XXXXXX") || return 1
    {
        [ ! -f "$dci_conf" ] || cat "$dci_conf"
        cat <<'HOOK'

# GADNET dnsmasq-config hook v1
# The service reads the root-owned copy that dnsmasq-config.sh makes, never
# the files the app accounts can write (SB-11).
if [ -r /opt/gadnet/scripts/security/dnsmasq-config.sh ]; then
    cfgfile=/run/gadnet-dnsmasq/dnsmasq.conf
    case "${RC_CMD:-}" in
        start|restart|reload|checkconfig)
            # Without this file the stock script would test the unfiltered one.
            /bin/sh /opt/gadnet/scripts/security/dnsmasq-config.sh render \
                || [ -s "$cfgfile" ] || exit 1
            ;;
    esac
fi
HOOK
    } > "$dci_tmp" && chmod 0644 "$dci_tmp" && mv -f -- "$dci_tmp" "$dci_conf" || {
        rm -f -- "$dci_tmp"
        return 1
    }
}

case "${1:-}" in
    render) dc_render ;;
    check) dc_check ;;
    filter)
        [ "$#" -eq 2 ] || exit 64
        _dc_run_dir || exit 1
        _dc_filter "$2"
        ;;
    install-hook) dc_install_hook "${2:-}" ;;
    *)
        echo "usage: dnsmasq-config.sh render|check|filter <file>|install-hook [root]" >&2
        exit 64
        ;;
esac
