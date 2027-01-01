#!/bin/sh

set -eu

LOG_TAG="gadnet-priv"

AUDIT_FALLBACK_LOG="/var/log/gadnet-priv-audit.log"

ALLOWED_DIRS="
/etc/gadnet
/etc/hostapd
/etc/dnsmasq.d
/etc/dnsmasq.conf
/etc/dnsmasq-setup.conf
/etc/unbound
/etc/avahi/avahi-daemon.conf
/opt/gadnet
/var/lib/gadnet
/var/lib/unbound
/var/lib/dhcp/dhcpd.leases
/var/lib/dhcp/dhcpd-gadnet-setup.leases
"

PROTECTED_PATHS="
/opt/gadnet/scripts
/opt/gadnet/api
/opt/gadnet/venv
/etc/conf.d/hostapd
/etc/gadnet/network-interfaces.conf
/etc/gadnet/wifi-control.conf
/etc/gadnet/ipv6-ce
/etc/gadnet/release-public-key-slhdsa.pem
/etc/gadnet/release-keys
/run/gadnet-dnsmasq
"

ALLOWED_TMP_SOURCES="
/tmp
/var/tmp
/run
"

ALLOWED_MODES="600 640 644 660 700 750 755 770 2770"

ALLOWED_OWNERS="root:gadnet gadnet:gadnet unbound:unbound"

ALLOWED_KILL_NAMES="dnsmasq hostapd unbound unbound-checkco unbound-control python python3 uvicorn"

_audit_fallback() {
    printf '%s gadnet-priv[%d] %s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$$" "$1" \
        >> "$AUDIT_FALLBACK_LOG" 2>/dev/null || true
}

log_audit() {
    if ! logger -t "$LOG_TAG" -p auth.info -- "$*" 2>/dev/null; then
        _audit_fallback "AUDIT $*"
    fi
}

die() {
    echo "gadnet-priv: $*" >&2
    if ! logger -t "$LOG_TAG" -p auth.warning -- "DENY: $*" 2>/dev/null; then
        _audit_fallback "DENY $*"
    fi
    exit 1
}

priv_root_dir() {
    [ ! -L "$1" ] || return 1
    if [ ! -d "$1" ]; then
        ( umask 077; mkdir "$1" ) 2>/dev/null || [ -d "$1" ] || return 1
        [ ! -L "$1" ] || return 1
    fi
    [ "$(stat -c %u "$1" 2>/dev/null)" = "0" ] || return 1
    chmod 700 "$1"
}

canonicalise_path() {
    cp_in="$1"
    if [ -e "$cp_in" ] || [ -L "$cp_in" ]; then
        readlink -f -- "$cp_in" 2>/dev/null || printf '%s' "$cp_in"
    else
        cp_parent=$(dirname -- "$cp_in")
        cp_base=$(basename -- "$cp_in")
        if [ -d "$cp_parent" ]; then
            cp_canon_parent=$(readlink -f -- "$cp_parent" 2>/dev/null || printf '%s' "$cp_parent")
            printf '%s/%s' "$cp_canon_parent" "$cp_base"
        else
            printf '%s' "$cp_in"
        fi
    fi
}

_check_shape() {
    label="$1"; p="$2"
    [ -n "$p" ] || die "$label: empty"
    case "$p" in
        /*) ;;
        *) die "$label: not absolute: '$p'" ;;
    esac
    case "$p" in
        */../*|*/..|../*) die "$label: '..' segment in '$p'" ;;
    esac
}

validate_path() {
    p="$1"
    _check_shape "validate_path" "$p"
    if [ -L "$p" ]; then
        die "validate_path: '$p' is a symlink (refusing to dereference)"
    fi
    canon=$(canonicalise_path "$p")
    _check_shape "validate_path[canonical]" "$canon"
    for allowed in $ALLOWED_DIRS; do
        case "$canon" in
            "$allowed"|"$allowed"/*) return 0 ;;
        esac
    done
    die "validate_path: '$p' (canonical '$canon') not in allowed directories"
}

validate_move_source() {
    p="$1"
    _check_shape "validate_move_source" "$p"
    if [ -L "$p" ]; then
        die "validate_move_source: '$p' is a symlink (refusing to dereference)"
    fi
    canon=$(canonicalise_path "$p")
    _check_shape "validate_move_source[canonical]" "$canon"
    for tmpdir in $ALLOWED_TMP_SOURCES; do
        case "$canon" in
            "$tmpdir"/*) return 0 ;;
        esac
    done
    for allowed in $ALLOWED_DIRS; do
        case "$canon" in
            "$allowed"|"$allowed"/*) return 0 ;;
        esac
    done
    die "validate_move_source: '$p' (canonical '$canon') not in /tmp /var/tmp /run nor allowed dirs"
}

_refuse_protected() {
    for prot in $PROTECTED_PATHS; do
        case "$2" in
            "$prot"|"$prot"/*|"$prot".*)
                die "refused: '$1' (canonical '$2') is root-executed or root-sourced ($prot)" ;;
        esac
        if [ "$3" != 1 ]; then
            case "$prot" in
                "$2"/*) die "refused: '$1' (canonical '$2') holds $prot" ;;
            esac
        fi
    done
}

validate_mutable() {
    validate_path "$1"
    _refuse_protected "$1" "$canon" "${2:-0}"
}

validate_file_pair() {
    [ -f "$1" ] && [ ! -L "$1" ] || die "$3: source '$1' is not a regular file"
    [ ! -d "$2" ] || die "$3: destination '$2' is a directory"
}

validate_mode() {
    for m in $ALLOWED_MODES; do
        [ "$1" = "$m" ] && return 0
    done
    die "validate_mode: '$1' not in allowed modes ($ALLOWED_MODES)"
}

validate_owner() {
    for o in $ALLOWED_OWNERS; do
        [ "$1" = "$o" ] && return 0
    done
    die "validate_owner: '$1' not in allowed owners ($ALLOWED_OWNERS)"
}

validate_pid() {
    pid="$1"
    case "$pid" in
        ''|*[!0-9]*) die "validate_pid: '$pid' not numeric" ;;
    esac
    [ "$pid" -gt 1 ] || die "validate_pid: '$pid' must be > 1"
    [ -d "/proc/$pid" ] || die "validate_pid: PID $pid does not exist"
    comm=""
    if [ -r "/proc/$pid/comm" ]; then
        comm=$(cat "/proc/$pid/comm" 2>/dev/null | tr -d '\n')
    fi
    for n in $ALLOWED_KILL_NAMES; do
        case "$comm" in
            "$n"|"$n":*) return 0 ;;
        esac
    done
    die "validate_pid: PID $pid (comm='$comm') not in allowed kill names ($ALLOWED_KILL_NAMES)"
}

usage() {
    cat <<EOF >&2
gadnet-priv: privileged helper for the gadnet service user.

Subcommands:
  write <path>              Read stdin, write atomically to <path>
  copy <src> <dst>          cp <src> <dst>
  move <src> <dst>          mv <src> <dst> (src may be /tmp /var/tmp /run)
  chmod <mode> <path>       chmod <mode> <path>
  chown <owner> [-R] <path> chown [-R] <owner> <path>
  read <path>               cat <path>
  remove [-f] <path>        rm [-f] <path>
  kill [-9] <pid>           kill [-9] <pid> (process name whitelisted)
  lbu_commit                Persist apkovl (power-safe wrapper, no arguments)
  verify_persist            Confirm apkovl persisted + FAT writable (pre-reboot)
  verify_boot_config [--mtime|--space|--space-detail]  Compare system.conf or read boot archive metadata
  maintenance_schedule [--launches]  Read GADNET cron schedules or recognized launch records
  wan_dhcp_lease             Read bounded DHCPv4 lease metadata for the active WAN
  threat_ip_member nftables <ip>              Check one address in the installed threat IP set
  arp_pin_sync              Rebuild GADNET_ARP_PIN (ebtables or nft bridge) from '<ipv4> <mac>' lines on stdin
  priority_tags             Normalize VID 0 on bridge members (fixed rules, no arguments)
  ip [-4|-6] <object> ...   ip, object one of link addr route rule neigh (no netns, exec, batch)
  ethtool [-i|-S|-g|-k|-P] <if> | -s <if> speed|duplex|autoneg <v>... | -K <if> <feature> on|off
  hostapd_cli [-i <if>] <cmd>  hostapd_cli all_sta | status | get_config | disassociate <mac>
  frr_status <bgp|ospf|bfd>  Read a fixed FRRouting JSON status view
  ipp_listener <port>       Read the address families of the IPP proxy listener
  dnsmasq_check             Test the filtered dnsmasq configuration (no arguments)
  setup_dns_start           Start the Setup AP DNS on the filtered config from stdin
  hostapd_ordering          Write the fixed root-owned OpenRC ordering
  tls_capture <if> <dual|ipv4>  Fixed TLS capture to stdout, dropping to gadnet
  switch_capture <bridge> <if>  Fixed LLDP and DHCP capture on a wired LAN port
  nmap <scan flags> <ipv4|cidr>  nmap with the scanner's flags only (no --script, -A, -iL, -o<file>)
  sysctl -n <net.key> | -w <net.key>=<numbers>  read or set one net.* kernel parameter
  reboot                 reboot system
  poweroff                  poweroff system

All paths must resolve under one of:
  $ALLOWED_DIRS
EOF
    exit 2
}

_gp_conf_value() {
    _gp_k="$1"
    _gp_dflt="$2"
    _gp_v=$(sed -n "s/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}${_gp_k}=\"\{0,1\}\([A-Za-z0-9._-]*\)\"\{0,1\}[[:space:]]*$/\2/p" /etc/gadnet/system.conf 2>/dev/null | tail -n 1)
    if [ -n "$_gp_v" ]; then
        printf '%s\n' "$_gp_v"
    else
        printf '%s\n' "$_gp_dflt"
    fi
}

_gp_quiesce_fat() {
    : "${FAT_BOOT_MOUNT:=/media/mmcblk0p1}"
    if [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ]; then
        # shellcheck source=/dev/null
        . /opt/gadnet/scripts/lib/fat-rw-window.sh 2>/dev/null || true
    fi
    if command -v fat_rw_quiesce >/dev/null 2>&1; then
        fat_rw_quiesce || true
    else
        mkdir -p /run/gadnet 2>/dev/null || true
        : > /run/gadnet/fat-rw-quiesced 2>/dev/null || true
        sync 2>/dev/null || true
        mount -o remount,ro,noatime "$FAT_BOOT_MOUNT" 2>/dev/null || true
    fi
}

WORKER_WRITE_PATHS="
/etc/dnsmasq.d/*
/etc/gadnet/ca/*.crl
/etc/gadnet/ca/crlnumber.txt
/etc/gadnet/ca/certificates.json
/var/lib/dhcp/dhcpd.leases
/var/lib/gadnet/encrypted
/var/lib/gadnet/encrypted/*
"
ENFORCER_WRITE_PATHS="
/etc/dnsmasq.conf
/etc/dnsmasq.d/*
/etc/unbound/*
/var/lib/unbound/*
/var/lib/gadnet/encrypted
/var/lib/gadnet/encrypted/*
"
SPLIT_READ_PATHS="
/etc/dnsmasq.conf
/etc/dnsmasq.d/*
/etc/unbound/*
/etc/gadnet/ca/*.crl
/etc/gadnet/ca/*.crt
/etc/gadnet/ca/crlnumber.txt
/etc/gadnet/ca/certificates.json
/var/lib/dhcp/*
/var/lib/unbound/*
"

_path_listed() {
    pl_canon=$(canonicalise_path "$1")
    pl_hit=1
    set -f
    for pl_pat in $2; do
        # shellcheck disable=SC2254
        case "$pl_canon" in
            $pl_pat) pl_hit=0; break ;;
        esac
    done
    set +f
    return "$pl_hit"
}

_split_allowed() {
    sa_user="$1"; sa_op="$2"; shift 2
    case "$sa_user" in
        gadnet-worker) sa_write="$WORKER_WRITE_PATHS" ;;
        *) sa_write="$ENFORCER_WRITE_PATHS" ;;
    esac
    case "$sa_op" in
        nft_apply|nft_list|arp_pin_sync|threat_ip_member|lbu_commit) return 0 ;;
        verify_boot_config|maintenance_schedule|wan_dhcp_lease|frr_status|ipp_listener) return 0 ;;
        unbound-control|unbound-checkconf|dnsmasq_check) return 0 ;;
        nmap) [ "$sa_user" = gadnet-worker ] ;;
        release_keyset_install) [ "$sa_user" = gadnet-worker ] ;;
        read) _path_listed "${1:-}" "$SPLIT_READ_PATHS" ;;
        write) _path_listed "${1:-}" "$sa_write" ;;
        chmod) _path_listed "${2:-}" "$sa_write" ;;
        chown)
            [ "${2:-}" != "-R" ] || shift
            _path_listed "${2:-}" "$sa_write"
            ;;
        remove)
            [ "${1:-}" != "-f" ] || shift
            _path_listed "${1:-}" "$sa_write"
            ;;
        copy|move)
            _path_listed "${2:-}" "$sa_write" || return 1
            _path_listed "${1:-}" "/tmp/* /var/tmp/* $sa_write"
            ;;
        kill)
            [ "${1:-}" != "-9" ] || shift
            case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
            case "$(cat "/proc/$1/comm" 2>/dev/null || true)" in
                unbound-checkco|unbound-control) return 0 ;;
            esac
            return 1
            ;;
        ip)
            case "${1:-}" in -4|-6) shift ;; esac
            case "${2:-show}" in show|list|lst|get) return 0 ;; esac
            return 1
            ;;
        hostapd_cli)
            [ "${1:-}" != "-i" ] || { [ "$#" -ge 2 ] || return 1; shift 2; }
            case "${1:-}" in all_sta|status) return 0 ;; esac
            return 1
            ;;
        ethtool) case "${1:-}" in -s|-K) return 1 ;; esac ;;
        sysctl) [ "${1:-}" = "-n" ] ;;
        tc)
            for sa_arg in "$@"; do
                case "$sa_arg" in
                    add|del|delete|change|replace|link) return 1 ;;
                esac
            done
            ;;
        *) return 1 ;;
    esac
}

_check_split_account() {
    case "${DOAS_USER:-}" in
        gadnet-worker|gadnet-enforcer) ;;
        *) return 0 ;;
    esac
    ! _split_allowed "$DOAS_USER" "$@" || return 0
    sc_call=$(printf '%s' "$*" | tr -c ' -~' '?' | cut -c1-200)
    if [ "$(_gp_conf_value GADNET_PRIV_SPLIT_MODE observe)" = enforce ]; then
        die "$DOAS_USER may not run: $sc_call"
    fi
    log_audit "OBSERVE: $DOAS_USER is not listed for: $sc_call"
}

# Dispatch

[ "$#" -ge 1 ] || usage
_check_split_account "$@"
op="$1"; shift

case "$op" in
    ipp_listener)
        [ "$#" -eq 1 ] || die "ipp_listener: expected one port"
        case "$1" in
            ''|0*|*[!0-9]*) die "ipp_listener: invalid port" ;;
        esac
        [ "${#1}" -le 5 ] || die "ipp_listener: invalid port"
        [ "$1" -le 65535 ] || die "ipp_listener: invalid port"
        log_audit "ipp_listener: $1"
        IPP_BIN=/usr/bin/ippeveprinter
        if [ ! -x "$IPP_BIN" ]; then
            printf '%s\n' missing
            exit 0
        fi
        SS_BIN=/sbin/ss
        [ -x "$SS_BIN" ] || SS_BIN=/usr/bin/ss
        [ -x "$SS_BIN" ] || die "ipp_listener: ss unavailable"
        for IPP_FAMILY in 4 6; do
            IPP_SOCKETS=$(LC_ALL=C timeout 1 "$SS_BIN" -H -ltnp "-$IPP_FAMILY" "sport = :$1") ||
                die "ipp_listener: socket inspection failed"
            IPP_PIDS=$(printf '%s\n' "$IPP_SOCKETS" | awk '
                {
                    while (match($0, /"ippeveprinter",pid=[0-9]+,fd=[0-9]+/)) {
                        owner = substr($0, RSTART, RLENGTH)
                        split(owner, fields, /[=,]/)
                        print fields[3]
                        $0 = substr($0, RSTART + RLENGTH)
                    }
                }')
            for IPP_PID in $IPP_PIDS; do
                [ "$(readlink "/proc/$IPP_PID/exe" 2>/dev/null)" = "$IPP_BIN" ] || continue
                printf '%s\n' "$IPP_FAMILY"
                break
            done
        done
        ;;
    frr_status)
        [ "$#" -eq 1 ] || die "frr_status: expected one protocol"
        case "$1" in
            bgp) FRR_DAEMON=bgpd; FRR_SHOW='show bgp summary json' ;;
            ospf) FRR_DAEMON=ospfd; FRR_SHOW='show ip ospf neighbor json' ;;
            bfd) FRR_DAEMON=bfdd; FRR_SHOW='show bfd peers json' ;;
            *) die "frr_status: unknown protocol" ;;
        esac
        [ -x /usr/bin/vtysh ] || die "frr_status: vtysh unavailable"
        log_audit "frr_status: $1"
        exec timeout 1 /usr/bin/vtysh -d "$FRR_DAEMON" -c "$FRR_SHOW"
        ;;
    hostapd_ordering)
        [ "$#" -eq 0 ] || die "hostapd_ordering: no arguments accepted"
        [ ! -L /etc/conf.d ] && [ -d /etc/conf.d ] || die "hostapd_ordering: unsafe conf.d"
        [ "$(readlink -f /etc/conf.d)" = /etc/conf.d ] || die "hostapd_ordering: redirected conf.d"
        [ "$(stat -c %u /etc/conf.d)" = 0 ] || die "hostapd_ordering: conf.d must belong to root"
        [ "$((0$(stat -c %a /etc/conf.d) & 022))" -eq 0 ] || die "hostapd_ordering: writable conf.d"
        [ ! -L /etc/conf.d/hostapd ] || die "hostapd_ordering: symlink refused"
        [ ! -e /etc/conf.d/hostapd ] || [ -f /etc/conf.d/hostapd ] || die "hostapd_ordering: not a regular file"
        HO_TMP=$(mktemp /etc/conf.d/.gadnet-hostapd.XXXXXX) || die "hostapd_ordering: staging failed"
        trap 'rm -f -- "$HO_TMP"' EXIT HUP INT TERM
        printf '%s\n' '# Managed by GADNET' 'rc_after="gadnet"' > "$HO_TMP"
        chown 0:0 "$HO_TMP"
        chmod 644 "$HO_TMP"
        mv -f -- "$HO_TMP" /etc/conf.d/hostapd
        log_audit "hostapd_ordering: fixed OpenRC ordering"
        ;;
    tls_capture)
        [ "$#" -eq 2 ] || die "tls_capture: usage: tls_capture <interface> <dual|ipv4>"
        TC_IF="$1"
        case "$TC_IF" in
            ""|-*|*[!A-Za-z0-9_.-]*) die "tls_capture: interface refused" ;;
        esac
        [ "${#TC_IF}" -le 15 ] || die "tls_capture: interface too long"
        TC_V4='tcp port 443 and (tcp[((tcp[12:1] & 0xf0) >> 2)] = 0x16) and (tcp[((tcp[12:1] & 0xf0) >> 2) + 5] = 0x01)'
        TC_V6='ip6 and ip6[6] = 6 and tcp port 443 and (ip6[40 + ((ip6[52] & 0xf0) >> 2)] = 0x16) and (ip6[40 + ((ip6[52] & 0xf0) >> 2) + 5] = 0x01)'
        case "$2" in
            dual) TC_FILTER="(ip and $TC_V4) or ($TC_V6)" ;;
            ipv4) TC_FILTER="$TC_V4" ;;
            *) die "tls_capture: profile refused" ;;
        esac
        TC_BIN=/usr/bin/tcpdump
        [ -x "$TC_BIN" ] || TC_BIN=/usr/sbin/tcpdump
        [ -x "$TC_BIN" ] || die "tls_capture: tcpdump missing"
        log_audit "tls_capture: $TC_IF $2"
        exec "$TC_BIN" -Z gadnet -i "$TC_IF" -w - -U -s 0 --immediate-mode "$TC_FILTER"
        ;;
    switch_capture)
        [ "$#" -eq 2 ] || die "switch_capture: usage: switch_capture <bridge> <interface>"
        for SC_NAME in "$@"; do
            case "$SC_NAME" in
                ""|-*|.|..|*[!A-Za-z0-9_.-]*) die "switch_capture: invalid interface" ;;
            esac
            [ "${#SC_NAME}" -le 15 ] || die "switch_capture: interface too long"
        done
        SC_LAN=$(awk -F '"' '/^export BRIDGE_LAN="[A-Za-z0-9_.-]+"$/ { name = $2 } END { print name }' \
            /etc/gadnet/system.conf 2>/dev/null)
        [ "$1" = "${SC_LAN:-br-lan}" ] || die "switch_capture: management LAN required"
        SC_PORT="/sys/class/net/$2"
        [ -d "/sys/class/net/$1/brif/$2" ] && [ -d "$SC_PORT/device" ] &&
            [ ! -e "$SC_PORT/wireless" ] && [ ! -e "$SC_PORT/phy80211" ] ||
            die "switch_capture: wired LAN member required"
        SC_BIN=/usr/bin/tcpdump
        [ -x "$SC_BIN" ] || SC_BIN=/usr/sbin/tcpdump
        [ -x "$SC_BIN" ] || die "switch_capture: tcpdump missing"
        log_audit "switch_capture: $1 $2"
        exec "$SC_BIN" -Z gadnet -p -Q in -i "$2" -w - -U -s 768 --immediate-mode \
            'ether proto 0x88cc or (ip and udp src port 68 and dst port 67)'
        ;;
    dnsmasq_check)
        [ "$#" -eq 0 ] || die "dnsmasq_check: takes no arguments"
        [ -r /opt/gadnet/scripts/security/dnsmasq-config.sh ] || die "dnsmasq_check: config filter missing"
        exec /bin/sh /opt/gadnet/scripts/security/dnsmasq-config.sh check
        ;;
    setup_dns_start)
        [ "$#" -eq 0 ] || die "setup_dns_start: takes no arguments"
        SD_TOOL=/opt/gadnet/scripts/security/dnsmasq-config.sh
        [ -r "$SD_TOOL" ] || die "setup_dns_start: config filter missing"
        priv_root_dir /run/gadnet-priv || die "setup_dns_start: no safe directory"
        SD_RAW=$(mktemp /run/gadnet-priv/setup-dns.XXXXXX) || die "setup_dns_start: no temporary file"
        SD_CONF=/run/gadnet-priv/dnsmasq-setup-dns.conf
        head -c 65536 > "$SD_RAW"
        if ! /bin/sh "$SD_TOOL" filter "$SD_RAW" > "$SD_CONF" || [ ! -s "$SD_CONF" ]; then
            rm -f -- "$SD_RAW" "$SD_CONF"
            die "setup_dns_start: no usable configuration"
        fi
        rm -f -- "$SD_RAW"
        log_audit "setup_dns_start"
        exec /usr/sbin/dnsmasq -C "$SD_CONF" --pid-file=/var/run/dnsmasq-setup-dns.pid
        ;;
    nightly_backup)
        [ "$#" -eq 0 ] || die "nightly_backup: no arguments accepted"
        log_audit "nightly_backup"
        exec timeout 1800 /bin/bash /opt/gadnet/scripts/deployment/maintenance/gadnet-backup.sh --all
        ;;
    write)
        [ "$#" -eq 1 ] || die "write: usage: write <path>"
        validate_mutable "$1"
        log_audit "write: $1"
        tee -- "$1" >/dev/null
        ;;
    copy)
        [ "$#" -eq 2 ] || die "copy: usage: copy <src> <dst>"
        validate_path "$1"
        validate_mutable "$2"
        validate_file_pair "$1" "$2" copy
        log_audit "copy: $1 -> $2"
        cp -- "$1" "$2"
        ;;
    move)
        [ "$#" -eq 2 ] || die "move: usage: move <src> <dst>"
        validate_move_source "$1"
        _refuse_protected "$1" "$canon" 0
        validate_mutable "$2"
        validate_file_pair "$1" "$2" move
        log_audit "move: $1 -> $2"
        mv -- "$1" "$2"
        ;;
    chmod)
        [ "$#" -eq 2 ] || die "chmod: usage: chmod <mode> <path>"
        validate_mode "$1"
        validate_mutable "$2" 1
        log_audit "chmod: $1 $2"
        chmod -- "$1" "$2"
        ;;
    chown)
        if [ "$#" -eq 2 ]; then
            validate_owner "$1"
            case "$1" in
                root:*) validate_mutable "$2" 1 ;;
                *) validate_mutable "$2" ;;
            esac
            log_audit "chown: $1 $2"
            chown -- "$1" "$2"
        elif [ "$#" -eq 3 ] && [ "$2" = "-R" ]; then
            validate_owner "$1"
            validate_mutable "$3"
            log_audit "chown -R: $1 $3"
            chown -R -- "$1" "$3"
        else
            die "chown: usage: chown <owner> [-R] <path>"
        fi
        ;;
    read)
        [ "$#" -eq 1 ] || die "read: usage: read <path>"
        validate_path "$1"
        case "$1" in
            /var/lib/dhcp/dhcpd.leases|/var/lib/dhcp/dhcpd-gadnet-setup.leases) : ;;
            *) log_audit "read: $1" ;;
        esac
        cat -- "$1"
        ;;
    remove)
        if [ "$#" -eq 1 ]; then
            validate_mutable "$1"
            log_audit "remove: $1"
            rm -- "$1"
        elif [ "$#" -eq 2 ] && [ "$1" = "-f" ]; then
            validate_mutable "$2"
            log_audit "remove -f: $2"
            rm -f -- "$2"
        else
            die "remove: usage: remove [-f] <path>"
        fi
        ;;
    kill)
        if [ "$#" -eq 1 ]; then
            validate_pid "$1"
            log_audit "kill TERM: $1"
            kill -- "$1"
        elif [ "$#" -eq 2 ] && [ "$1" = "-9" ]; then
            validate_pid "$2"
            log_audit "kill -9: $2"
            kill -9 -- "$2"
        else
            die "kill: usage: kill [-9] <pid>"
        fi
        ;;
    reboot)
        [ "$#" -eq 0 ] || die "reboot: takes no arguments"
        _gp_quiesce_fat
        log_audit "reboot (detached fallback chain)"
        _gp_d=$(_gp_conf_value SYSTEM_POWER_CMD_STEP_DELAY_SECONDS 5)
        case "$_gp_d" in *[!0-9]* | '') _gp_d=5 ;; esac
        _gp_sysrq=$(_gp_conf_value POWEROFF_ALLOW_SYSRQ true)
        [ "$_gp_sysrq" = "false" ] || _gp_sysrq=true
        setsid /bin/sh -c '
            d="${1:-5}"
            allow_sysrq="${2:-true}"
            logger -t gadnet-priv -p auth.info -- "reboot: trying reboot" 2>/dev/null || true
            reboot 2>/dev/null
            sleep "$d"
            logger -t gadnet-priv -p auth.warning -- "reboot: escalating to openrc-shutdown -r now" 2>/dev/null || true
            openrc-shutdown -r now 2>/dev/null
            sleep "$d"
            logger -t gadnet-priv -p auth.warning -- "reboot: escalating to reboot -f" 2>/dev/null || true
            # Forced reboot skips the shutdown runlevel entirely — fence dirty
            # FAT metadata first (incident-class 2026-07-02: a leaked rw window
            # plus reboot -f can tear the FAT). Bounded: a D-state sync must
            # not stall the escalation chain.
            if command -v timeout >/dev/null 2>&1; then
                timeout --kill-after=5 15 sync 2>/dev/null || true
            else
                sync 2>/dev/null || true
            fi
            reboot -f 2>/dev/null
            sleep "$d"
            if [ "$allow_sysrq" = "true" ]; then
                logger -t gadnet-priv -p auth.warning -- "reboot: last-resort sysrq b" 2>/dev/null || true
                echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
                # Emergency sync (async) before the immediate reboot; the 2s
                # gap is the standard idiom to let it run.
                echo s > /proc/sysrq-trigger 2>/dev/null || true
                sleep 2
                echo b > /proc/sysrq-trigger 2>/dev/null || true
            fi
        ' gadnet-priv-reboot "$_gp_d" "$_gp_sysrq" >/dev/null 2>&1 &
        exit 0
        ;;
    poweroff)
        [ "$#" -eq 0 ] || die "poweroff: takes no arguments"
        _gp_quiesce_fat
        log_audit "poweroff (detached fallback chain)"
        _gp_d=$(_gp_conf_value SYSTEM_POWER_CMD_STEP_DELAY_SECONDS 5)
        case "$_gp_d" in *[!0-9]* | '') _gp_d=5 ;; esac
        _gp_sysrq=$(_gp_conf_value POWEROFF_ALLOW_SYSRQ true)
        [ "$_gp_sysrq" = "false" ] || _gp_sysrq=true
        setsid /bin/sh -c '
            d="${1:-5}"
            allow_sysrq="${2:-true}"
            logger -t gadnet-priv -p auth.info -- "poweroff: trying poweroff" 2>/dev/null || true
            poweroff 2>/dev/null
            sleep "$d"
            logger -t gadnet-priv -p auth.warning -- "poweroff: escalating to openrc-shutdown -p now" 2>/dev/null || true
            openrc-shutdown -p now 2>/dev/null
            sleep "$d"
            logger -t gadnet-priv -p auth.warning -- "poweroff: escalating to halt -p" 2>/dev/null || true
            # halt -p skips the shutdown runlevel — fence dirty FAT metadata
            # first (bounded; see the reboot chain).
            if command -v timeout >/dev/null 2>&1; then
                timeout --kill-after=5 15 sync 2>/dev/null || true
            else
                sync 2>/dev/null || true
            fi
            halt -p 2>/dev/null
            sleep "$d"
            if [ "$allow_sysrq" = "true" ]; then
                logger -t gadnet-priv -p auth.warning -- "poweroff: last-resort sysrq o" 2>/dev/null || true
                echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
                echo s > /proc/sysrq-trigger 2>/dev/null || true
                sleep 2
                echo o > /proc/sysrq-trigger 2>/dev/null || true
            fi
        ' gadnet-priv-poweroff "$_gp_d" "$_gp_sysrq" >/dev/null 2>&1 &
        exit 0
        ;;
    lbu_commit)
        [ "$#" -eq 0 ] || die "lbu_commit: takes no arguments"
        log_audit "lbu_commit (power-safe wrapper)"

        if [ -f /run/gadnet/fat-rw-quiesced ]; then
            log_audit "lbu_commit: FAT already quiesced for power transition; skipping"
            exit 0
        fi
        lc_stamp=/run/gadnet-priv/lbu-commit.last-ok-start
        lc_requested=$(sed 's/ .*//; s/\.//' /proc/uptime 2>/dev/null || true)
        lc_locked=0
        if command -v flock >/dev/null 2>&1; then
            priv_root_dir /run/gadnet-priv || die "lbu_commit: no safe lock directory"
            exec 9>>/run/gadnet-priv/lbu-commit.lock \
                || die "lbu_commit: cannot open lock file"
            lc_wait=0
            until flock -n 9; do
                lc_wait=$((lc_wait + 1))
                [ "$lc_wait" -le 450 ] || die "lbu_commit: another commit still holds the lock"
                sleep 0.2 2>/dev/null || sleep 1
            done
            lc_locked=1
            if [ -f /run/gadnet/fat-rw-quiesced ]; then
                log_audit "lbu_commit: FAT quiesced while waiting for lock; skipping"
                exit 0
            fi
            lc_last=$(cat "$lc_stamp" 2>/dev/null || true)
            if [ -n "$lc_requested" ] && [ -n "$lc_last" ] \
                    && [ "$lc_last" -gt "$lc_requested" ] 2>/dev/null; then
                log_audit "lbu_commit: coalesced into a commit that started after this request"
                exit 0
            fi
        fi
        lc_started=$(sed 's/ .*//; s/\.//' /proc/uptime 2>/dev/null || true)

        if id -u gadnet >/dev/null 2>&1; then
            . /opt/gadnet/scripts/lib/lbu-store-lock.sh
            lbu_store_lock_acquire || die "lbu_commit: cannot lock encrypted store"
        fi

        HOSTNAME=$(hostname)
        TARGET=$(find /media -maxdepth 2 -name "${HOSTNAME}.apkovl.tar.gz" 2>/dev/null | head -n 1 || true)
        if [ -z "$TARGET" ] && [ -f "/boot/${HOSTNAME}.apkovl.tar.gz" ]; then
            TARGET="/boot/${HOSTNAME}.apkovl.tar.gz"
            : "${FAT_BOOT_MOUNT:=/boot}"
        fi

        if [ -z "$TARGET" ]; then
            lbu commit -d
            sync
            exit 0
        fi

        . "$(CDPATH= cd -- "$(dirname -- "$0")/../lib" && pwd)/lbu-package-workspace.sh"
        lc_stage_root=/var/lib/gadnet-lbu-staging
        priv_root_dir "$lc_stage_root" || die "lbu_commit: no safe staging directory"
        lc_previous_kb=$(( ($(stat -c %s "$TARGET" 2>/dev/null || echo 0) + 1023) / 1024 ))
        lc_disk_copies=$(lbu_stage_copies "$lc_stage_root")
        lc_disk_needed=$((lc_previous_kb * lc_disk_copies + LBU_STAGING_DISK_RESERVE_KIB))
        lc_disk_free=$(df -k "$lc_stage_root" | awk 'NR==2 {print $4}')
        [ "$lc_disk_free" -ge "$LBU_STAGING_DISK_RESERVE_KIB" ] 2>/dev/null \
            || die "lbu_commit: insufficient staging space on disk"

        lc_disk_stage=$lc_stage_root
        lc_ram_stage=/run/gadnet-priv/lbu-stage
        lc_ram_mounted=0
        lc_diag_dir=""
        TMP_PKG=""
        _gp_fatwin=0
        _lc_close_fat() {
            if [ "${_gp_fatwin:-0}" -eq 1 ]; then
                if fat_rw_end; then
                    _gp_fatwin=0
                else
                    return 1
                fi
            fi
        }
        _lc_release_ram() {
            if [ "$lc_ram_mounted" -eq 1 ]; then
                umount "$lc_ram_stage" || return 1
                lc_ram_mounted=0
            fi
        }
        _lc_cleanup() {
            _lc_close_fat || log_audit "lbu_commit: FAT window cleanup failed"
            if [ -n "$TMP_PKG" ]; then
                rm -f -- "$TMP_PKG" "${TMP_PKG}.new" \
                    || log_audit "lbu_commit: staging cleanup failed"
            fi
            _lc_release_ram || log_audit "lbu_commit: RAM staging unmount failed; retained bounded mount"
            if [ -n "$lc_diag_dir" ]; then
                rm -f -- "$lc_diag_dir/stderr" "$lc_diag_dir/pipe"
                rmdir -- "$lc_diag_dir" 2>/dev/null || true
            fi
        }
        trap '_lc_cleanup' EXIT
        trap 'exit 1' HUP INT TERM

        lc_mem_kb=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo 2>/dev/null) || lc_mem_kb=0
        case "$lc_mem_kb" in ''|*[!0-9]*) lc_mem_kb=0 ;; esac
        lc_existing_mount=$(awk '$5 == "/run/gadnet-priv/lbu-stage" {n++} END {print n+0}' /proc/self/mountinfo 2>/dev/null) || lc_existing_mount=1
        if [ "$lc_locked" -eq 1 ] && [ "$lc_mem_kb" -ge "$LBU_RAM_MIN_AVAILABLE_KIB" ] \
                && { [ "$lc_previous_kb" -le "$LBU_RAM_MAX_PREVIOUS_KIB" ] \
                    || { [ "$lc_previous_kb" -le "$LBU_RAM_SINGLE_COPY_MAX_PREVIOUS_KIB" ] \
                        && lbu_vendor_links_supported; }; } \
                && [ "$lc_existing_mount" = 0 ] \
                && priv_root_dir "$lc_ram_stage" \
                && lc_ram_contents=$(ls -A "$lc_ram_stage") \
                && [ -z "$lc_ram_contents" ]; then
            if mount -t tmpfs -o size=512m,nr_inodes=64,mode=0700,uid=0,gid=0,nosuid,nodev,noexec tmpfs "$lc_ram_stage"; then
                lc_ram_mounted=1
                lc_stage_root=$lc_ram_stage
                lc_ram_copies=$(lbu_stage_copies "$lc_ram_stage")
                if [ "$lc_ram_copies" -ne 1 ] && [ "$lc_previous_kb" -gt "$LBU_RAM_MAX_PREVIOUS_KIB" ]; then
                    _lc_release_ram || die "lbu_commit: cannot release unverified RAM staging"
                    lc_stage_root=$lc_disk_stage
                fi
            fi
        fi
        if [ "$lc_ram_mounted" -eq 0 ] && [ "$lc_disk_free" -lt "$lc_disk_needed" ]; then
            die "lbu_commit: insufficient staging space on disk"
        fi
        log_audit "lbu_commit: staging=$lc_stage_root mem_available_kb=$lc_mem_kb"

        TMP_PKG=$(umask 077; mktemp "$lc_stage_root/apkovl.XXXXXXXXXX") \
            || die "lbu_commit: cannot create staged package"
        _lc_package() {
            lc_diag_dir=$(umask 077; mktemp -d /run/gadnet-priv/lbu-diag.XXXXXXXXXX) \
                || die "lbu_commit: cannot create package diagnostics"
            mkfifo -m 600 "$lc_diag_dir/pipe" \
                || die "lbu_commit: cannot create diagnostic pipe"
            ({
                head -c 65536 | tee "$lc_diag_dir/stderr" || exit 1
                cat
            } < "$lc_diag_dir/pipe" >&2) &
            lc_diag_reader=$!
            lc_pkg_start=$(sed 's/ .*//; s/\.//' /proc/uptime)
            lc_pkg_rc=0
            lc_link_package=0
            if { [ "$lc_ram_mounted" -eq 0 ] && [ "$lc_disk_copies" -eq 1 ]; } \
                || { [ "$lc_ram_mounted" -eq 1 ] && [ "$lc_ram_copies" -eq 1 ]; }; then
                lc_link_package=1
            fi
            GADNET_LBU_STAGED_PACKAGE=1 GADNET_LBU_SINGLE_COPY="$lc_link_package" \
                lbu_with_workspace lbu package "$TMP_PKG" 2> "$lc_diag_dir/pipe" || lc_pkg_rc=$?
            lc_diag_ok=1
            wait "$lc_diag_reader" || lc_diag_ok=0
            lc_pkg_end=$(sed 's/ .*//; s/\.//' /proc/uptime)
            lc_pkg_cs=$((lc_pkg_end - lc_pkg_start))
            lc_diag_bytes=$(wc -c < "$lc_diag_dir/stderr")
            lc_diag_flags=""
            lc_missing_only=0
            lc_other_error=0
            for lc_kind in space changed missing permission io; do
                case "$lc_kind" in
                    space) lc_pattern='No space left on device' ;;
                    changed) lc_pattern='file changed as we read it' ;;
                    missing) lc_pattern='Cannot stat\|No such file or directory\|File removed before we read it' ;;
                    permission) lc_pattern='Permission denied\|Read-only file system' ;;
                    io) lc_pattern='Input/output error\|short write' ;;
                esac
                lc_flag=0
                if LC_ALL=C grep -q "$lc_pattern" "$lc_diag_dir/stderr"; then lc_flag=1; fi
                lc_diag_flags="$lc_diag_flags $lc_kind=$lc_flag"
                if [ "$lc_flag" -eq 1 ]; then
                    if [ "$lc_kind" = missing ]; then lc_missing_only=1
                    else lc_other_error=1; fi
                fi
            done
            for lc_kind in redis store config logs; do
                case "$lc_kind" in
                    redis) lc_pattern='var/lib/redis\|dump.rdb\|appendonly.aof' ;;
                    store) lc_pattern='var/lib/gadnet\|data/encrypted' ;;
                    config) lc_pattern='etc/' ;;
                    logs) lc_pattern='var/log/' ;;
                esac
                lc_flag=0
                if LC_ALL=C grep 'file changed as we read it\|Cannot stat\|No such file or directory\|Permission denied\|Read-only file system\|No space left on device\|Input/output error\|short write' "$lc_diag_dir/stderr" \
                    | LC_ALL=C grep -q "$lc_pattern"; then lc_flag=1; fi
                lc_diag_flags="$lc_diag_flags source_$lc_kind=$lc_flag"
            done
            if [ "$lc_diag_ok" -ne 1 ] || [ "$lc_diag_bytes" -ge 65536 ] \
                    || [ "$lc_other_error" -ne 0 ]; then
                lc_missing_only=0
            fi
            lc_location=disk
            [ "$lc_ram_mounted" -eq 0 ] || lc_location=ram
            log_audit "lbu_commit: package_attempt=$1 staging=$lc_location rc=$lc_pkg_rc elapsed_cs=$lc_pkg_cs diagnostic_ok=$lc_diag_ok prefix_bytes=$lc_diag_bytes$lc_diag_flags rebuild_eligible=$lc_missing_only"
            rm -f -- "$lc_diag_dir/stderr" "$lc_diag_dir/pipe"
            rmdir -- "$lc_diag_dir" || true
            lc_diag_dir=""
            return "$lc_pkg_rc"
        }
        _lbu_pkg_rc=0
        _lc_package 1 || _lbu_pkg_rc=$?

        if [ "$_lbu_pkg_rc" -ne 0 ]; then
            if [ "$lc_ram_mounted" -eq 1 ]; then
                rm -f -- "$TMP_PKG" "${TMP_PKG}.new"
                _lc_release_ram || die "lbu_commit: cannot release RAM staging"
                TMP_PKG=""
                lc_disk_free=$(df -k "$lc_disk_stage" | awk 'NR==2 {print $4}')
                [ "$lc_disk_free" -ge "$lc_disk_needed" ] 2>/dev/null \
                    || die "lbu_commit: RAM packaging failed and disk fallback lacks space"
                lc_stage_root=$lc_disk_stage
                TMP_PKG=$(umask 077; mktemp "$lc_stage_root/apkovl.XXXXXXXXXX") \
                    || die "lbu_commit: cannot create disk fallback package"
                log_audit "lbu_commit: RAM package failed; retrying disk staging"
            fi
            _lbu_pkg_rc=0
            _lc_package 2 || _lbu_pkg_rc=$?
        fi

        if [ "$_lbu_pkg_rc" -ne 0 ] && [ "$lc_missing_only" -eq 1 ] \
                && [ -f /etc/apk/protected_paths.d/lbu.list ]; then
            _lbu_gate_ok=1
            for _lbu_hook in /etc/lbu/pre-package.d/*; do
                [ -x "$_lbu_hook" ] || continue
                GADNET_LBU_STAGED_PACKAGE=1 "$_lbu_hook" >/dev/null 2>&1 || _lbu_gate_ok=0
            done
            _lbu_list=$(mktemp 2>/dev/null || echo /tmp/.lbu-priv-list)
            _lbu_excl="${_lbu_list}.exclude"
            sed -n 's/^+//p' /etc/apk/protected_paths.d/lbu.list > "$_lbu_list"
            sed -n 's/^-//p' /etc/apk/protected_paths.d/lbu.list \
                | sed 's|^/*||' > "$_lbu_excl"
            if [ "$_lbu_gate_ok" -eq 1 ] \
                && (cd / && tar -X "$_lbu_excl" -czf "$TMP_PKG" -T "$_lbu_list" 2>/dev/null); then
                _lbu_pkg_rc=0
                log_audit "lbu_commit: lbu package raced a vanishing path; rebuilt from lbu.list"
            fi
            rm -f "$_lbu_list" "$_lbu_excl"
        fi

        [ "$_lbu_pkg_rc" -eq 0 ] || die "lbu package failed"

        lc_size_helper=/opt/gadnet/scripts/lib/lbu-size.sh
        if [ ! -f "$lc_size_helper" ]; then
            lc_size_helper="$(dirname "$0")/../lib/lbu-size.sh"
        fi
        . "$lc_size_helper"
        lc_media_reserve=$(_gp_conf_value LBU_MEDIA_MIN_FREE_MB 512)
        _gp_prev_copy=$(_gp_conf_value LBU_APKOVL_PREV_COPY false)
        lbu_check_package_space "$TMP_PKG" "$(dirname "$TARGET")" "$lc_media_reserve" "$_gp_prev_copy" "$TARGET" \
            || die "lbu_commit: insufficient boot media space for compressed package"

        : "${FAT_BOOT_MOUNT:=/media/mmcblk0p1}"
        if [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ]; then
            # shellcheck source=/dev/null
            . /opt/gadnet/scripts/lib/fat-rw-window.sh
        else
            fat_rw_begin() { mount -o remount,rw,noatime "$FAT_BOOT_MOUNT" 2>/dev/null; }
            fat_rw_end()   { sync 2>/dev/null || true; mount -o remount,ro,noatime "$FAT_BOOT_MOUNT" 2>/dev/null || true; }
        fi
        _gp_fatwin=0
        if fat_rw_begin; then _gp_fatwin=1; fi

        if [ -r /opt/gadnet/scripts/lib/fat-atomic.sh ]; then
            # shellcheck source=/dev/null
            . /opt/gadnet/scripts/lib/fat-atomic.sh
        else
            fat_sync() { sync 2>/dev/null; }
            fat_verify_targz() {
                [ -f "$1" ] || return 1
                gzip -t "$1" 2>/dev/null && tar -tzf "$1" >/dev/null 2>&1
            }
            fat_atomic_install() {
                _fai_tmp="${2}.tmp.$$"
                cp -- "$1" "$_fai_tmp" 2>/dev/null || { rm -f "$_fai_tmp" 2>/dev/null; return 1; }
                sync 2>/dev/null || true
                mv -f -- "$_fai_tmp" "$2" 2>/dev/null || { rm -f "$_fai_tmp" 2>/dev/null; return 1; }
                sync 2>/dev/null || true
            }
            fat_atomic_write() {
                _faw_tmp="${1}.tmp.$$"
                cat > "$_faw_tmp" 2>/dev/null || { rm -f "$_faw_tmp" 2>/dev/null; return 1; }
                sync 2>/dev/null || true
                mv -f -- "$_faw_tmp" "$1" 2>/dev/null || { rm -f "$_faw_tmp" 2>/dev/null; return 1; }
                sync 2>/dev/null || true
            }
        fi
        cp -- "$TMP_PKG" "${TARGET}.new" || { _lc_close_fat || true; rm -f "$TMP_PKG"; die "failed to copy apkovl to media"; }
        if ! fat_sync "${TARGET}.new"; then
            rm -f -- "${TARGET}.new"
            die "lbu_commit: cannot flush staged apkovl"
        fi
        mv -- "${TARGET}.new" "$TARGET" || { _lc_close_fat || true; rm -f "$TMP_PKG"; die "failed to atomic replace apkovl"; }
        fat_sync "$TARGET" || die "lbu_commit: cannot flush installed apkovl"

        : "${LBU_APKOVL_SIG_SUFFIX:=.slhdsa.sig}"
        : "${BACKUP_SLHDSA_PRIV_KEY_PATH:=/data/encrypted/backup-slhdsa-priv.pem}"

        if ! fat_verify_targz "$TARGET"; then
            _lc_close_fat || true
            rm -f "$TMP_PKG"
            die "lbu_commit: freshly written apkovl failed integrity re-verify ($TARGET)"
        fi

        _gp_sig="${TARGET}${LBU_APKOVL_SIG_SUFFIX}"
        if [ -f "$BACKUP_SLHDSA_PRIV_KEY_PATH" ] && command -v openssl >/dev/null 2>&1; then
            if openssl pkeyutl -sign \
                    -inkey "$BACKUP_SLHDSA_PRIV_KEY_PATH" \
                    -rawin -in "$TARGET" \
                    -out "${_gp_sig}.tmp.$$" 2>/dev/null; then
                mv -f -- "${_gp_sig}.tmp.$$" "$_gp_sig" 2>/dev/null || rm -f "${_gp_sig}.tmp.$$" 2>/dev/null
                fat_sync
            else
                rm -f "${_gp_sig}.tmp.$$" 2>/dev/null
                logger -t gadnet-priv -p auth.warning -- "lbu_commit: SLH-DSA signing failed; removing stale sidecar" 2>/dev/null || true
                rm -f "$_gp_sig" 2>/dev/null
                fat_sync
            fi
        elif [ -f "$_gp_sig" ]; then
            logger -t gadnet-priv -p auth.warning -- "lbu_commit: signing key unavailable; removing stale sidecar to avoid false MISMATCH" 2>/dev/null || true
            rm -f "$_gp_sig" 2>/dev/null
            fat_sync
        fi

        _gp_refresh_prev() {
            if fat_atomic_install "$TARGET" "${TARGET}.prev"; then
                if [ -f "$_gp_sig" ]; then
                    fat_atomic_install "$_gp_sig" "${TARGET}.prev${LBU_APKOVL_SIG_SUFFIX}" 2>/dev/null || true
                else
                    rm -f "${TARGET}.prev${LBU_APKOVL_SIG_SUFFIX}" 2>/dev/null || true
                fi
            else
                logger -t gadnet-priv -p auth.warning -- "lbu_commit: could not refresh ${TARGET}.prev" 2>/dev/null || true
            fi
        }
        if [ "$_gp_prev_copy" = "true" ]; then
            _gp_refresh_prev
        fi
        _gp_backup_ok=0
        _gp_backup_dir="$(dirname "$TARGET")/.lbu-backup"
        if [ -d "$_gp_backup_dir" ] || mkdir -p "$_gp_backup_dir" 2>/dev/null; then
            _gp_b="$_gp_backup_dir/backup.apkovl.tar.gz"
            _gp_s="$LBU_APKOVL_SIG_SUFFIX"
            if [ -f "$_gp_b" ]; then
                if [ -f "$_gp_b.1" ]; then
                    mv -f -- "$_gp_b.1" "$_gp_b.2" 2>/dev/null || true
                    if [ -f "$_gp_b.1$_gp_s" ]; then
                        mv -f -- "$_gp_b.1$_gp_s" "$_gp_b.2$_gp_s" 2>/dev/null || true
                    else
                        rm -f -- "$_gp_b.2$_gp_s" 2>/dev/null || true
                    fi
                fi
                mv -f -- "$_gp_b" "$_gp_b.1" 2>/dev/null || true
                if [ -f "$_gp_b$_gp_s" ]; then
                    mv -f -- "$_gp_b$_gp_s" "$_gp_b.1$_gp_s" 2>/dev/null || true
                else
                    rm -f -- "$_gp_b.1$_gp_s" 2>/dev/null || true
                fi
                fat_sync
            fi
            if fat_atomic_install "$TARGET" "$_gp_backup_dir/backup.apkovl.tar.gz"; then
                _gp_backup_ok=1
                if [ -f "$_gp_sig" ]; then
                    fat_atomic_install "$_gp_sig" "$_gp_backup_dir/backup.apkovl.tar.gz${LBU_APKOVL_SIG_SUFFIX}" 2>/dev/null || true
                else
                    rm -f "$_gp_backup_dir/backup.apkovl.tar.gz${LBU_APKOVL_SIG_SUFFIX}" 2>/dev/null || true
                fi
            else
                logger -t gadnet-priv -p auth.warning -- "lbu_commit: could not refresh $_gp_backup_dir/backup.apkovl.tar.gz" 2>/dev/null || true
            fi
            if command -v md5sum >/dev/null 2>&1; then
                _gp_md5=$(md5sum "$TARGET" 2>/dev/null | awk '{print $1}')
                if [ -n "$_gp_md5" ]; then
                    printf '%s  %s\n' "$_gp_md5" "$TARGET" \
                        | fat_atomic_write "$_gp_backup_dir/overlay.md5" \
                        || logger -t gadnet-priv -p auth.warning -- "lbu_commit: could not refresh overlay.md5" 2>/dev/null || true
                fi
            fi
        fi
        if [ "$_gp_prev_copy" != "true" ]; then
            if [ "$_gp_backup_ok" -eq 1 ]; then
                rm -f "${TARGET}.prev" "${TARGET}.prev${LBU_APKOVL_SIG_SUFFIX}" 2>/dev/null || true
            else
                _gp_refresh_prev
            fi
        fi
        fat_sync

        _lc_close_fat || true
        rm -f "$TMP_PKG"
        lc_legacy="/tmp/${HOSTNAME}.apkovl.tar.gz"
        if [ ! -L "$lc_legacy" ] && [ -f "$lc_legacy" ] \
                && [ "$(stat -c %u "$lc_legacy" 2>/dev/null)" = 0 ] \
                && [ "$(stat -c %h "$lc_legacy" 2>/dev/null)" = 1 ]; then
            rm -f -- "$lc_legacy"
        fi
        if [ "$lc_locked" -eq 1 ] && [ -n "$lc_started" ]; then
            printf '%s\n' "$lc_started" > "$lc_stamp" 2>/dev/null || true
        fi
        ;;
    arp_pin_sync)
        [ "$#" -eq 0 ] || die "arp_pin_sync: takes no arguments (pins on stdin)"
        command -v nft >/dev/null 2>&1 || die "arp_pin_sync: nft not installed"
        AP_CHAIN="GADNET_ARP_PIN"
        AP_MAX=4096
        AP_PINS=""
        AP_N=0
        while IFS=' ' read -r ap_ip ap_mac ap_rest || [ -n "$ap_ip" ]; do
            [ -n "$ap_ip" ] || continue
            [ -z "$ap_rest" ] || die "arp_pin_sync: malformed line (extra field) for $ap_ip"
            printf '%s' "$ap_ip" | grep -Eq '^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$' \
                || die "arp_pin_sync: invalid IPv4 '$ap_ip'"
            printf '%s' "$ap_mac" | grep -Eq '^([0-9a-f]{2}:){5}[0-9a-f]{2}$' \
                || die "arp_pin_sync: invalid MAC '$ap_mac' for $ap_ip"
            AP_N=$((AP_N + 1))
            [ "$AP_N" -le "$AP_MAX" ] || die "arp_pin_sync: more than $AP_MAX pins"
            AP_PINS="$AP_PINS $ap_ip/$ap_mac"
        done

        if command -v flock >/dev/null 2>&1; then
            priv_root_dir /run/gadnet-priv || die "arp_pin_sync: no safe lock directory"
            exec 8>>/run/gadnet-priv/arp-pin-sync.lock \
                || die "arp_pin_sync: cannot open lock file"
            ap_wait=0
            until flock -n 8; do
                ap_wait=$((ap_wait + 1))
                [ "$ap_wait" -le 40 ] || die "arp_pin_sync: another sync still holds the lock"
                sleep 0.2 2>/dev/null || sleep 1
            done
        fi
        AP_TX=$(
            printf 'add table bridge gadnet_br\n'
            printf 'add chain bridge gadnet_br %s\n' "$AP_CHAIN"
            printf 'flush chain bridge gadnet_br %s\n' "$AP_CHAIN"
            for ap_tok in $AP_PINS; do
                printf 'add rule bridge gadnet_br %s ether type arp arp saddr ip %s arp saddr ether != %s counter drop\n' \
                    "$AP_CHAIN" "${ap_tok%/*}" "${ap_tok#*/}"
            done
        )
        printf '%s\n' "$AP_TX" | nft -f - || die "arp_pin_sync: nft rejected the transaction (previous chain kept)"
        log_audit "arp_pin_sync: $AP_N pin(s) (nft)"
        echo "OK $AP_N"
        exit 0
        ;;
    nft_apply)
        [ "$#" -eq 0 ] || die "nft_apply: takes no arguments (script on stdin)"
        command -v nft >/dev/null 2>&1 || die "nft_apply: nft not installed"
        NA_DIR=$(umask 077; mktemp -d /run/gadnet-priv-nft.XXXXXX) || die "nft_apply: cannot create staging directory"
        if [ -L "$NA_DIR" ] || [ "$(stat -c %u "$NA_DIR" 2>/dev/null)" != "0" ]; then
            die "nft_apply: unsafe staging directory"
        fi
        NA_FILE="$NA_DIR/apply.nft"
        trap 'rm -rf "$NA_DIR"' EXIT
        ( umask 077; head -c 16777217 > "$NA_FILE" ) || die "nft_apply: cannot stage script"
        [ "$(wc -c < "$NA_FILE")" -le 16777216 ] || die "nft_apply: script larger than 16 MiB"
        NA_BAD=$(awk '
            BEGIN { bad = "" }
            {
                line = $0
                sub(/^[ \t]+/, "", line); sub(/[ \t\r]+$/, "", line)
                if (line == "" || substr(line, 1, 1) == "#") next
                if (line ~ /\\/) { bad = NR ": backslash"; exit }
                gsub(/"[^"]*"/, "QSTR", line)
                if (line ~ /"/) { bad = NR ": unbalanced quote"; exit }
                if (line ~ /(^|[^A-Za-z_])(include|ruleset|table|define|redefine|undefine)([^A-Za-z_]|$)/ || line ~ /\$/) { bad = NR ": forbidden keyword"; exit }
                rest = line
                while (rest ~ /\{[^{}]*\}/) sub(/\{[^{}]*\}/, "", rest)
                if (rest ~ /[{};]/) { bad = NR ": unbalanced braces or ;"; exit }
                n = split(rest, w, /[ \t]+/)
                if (w[1] !~ /^(add|insert|replace|create|delete|destroy|flush)$/) { bad = NR ": verb " w[1]; exit }
                if (w[2] !~ /^(rule|chain|set|map|element)$/) { bad = NR ": object " w[2]; exit }
                ft = w[3] " " w[4]
                if (ft == "inet gadnet_wg_boot") {
                    if (n != 5 || w[1] != "flush" || w[2] != "chain" || w[5] != "G_WG_BOOT_OUTPUT") { bad = NR ": boot guard operation"; exit }
                    next
                }
                if (ft != "inet gadnet" && ft != "bridge gadnet_br" && ft != "arp gadnet_arp") { bad = NR ": table " ft; exit }
                if (w[5] !~ /^[A-Za-z][A-Za-z0-9_]*$/) { bad = NR ": name " w[5]; exit }
                if (w[5] ~ /^(input|forward|output|prerouting|nat_output|postrouting|mangle_forward|wg_prerouting|dhcp_source|wg_route_output|br_forward|arp_input)$/) { bad = NR ": base chain " w[5]; exit }
                if (w[2] == "chain" && line ~ /(^|[^A-Za-z_])(hook|policy|type|priority|device|devices)([^A-Za-z_]|$)/) { bad = NR ": chain declaration"; exit }
            }
            END { print bad }' "$NA_FILE")
        [ -z "$NA_BAD" ] || die "nft_apply: refused line $NA_BAD"
        NA_LINES=$(grep -cv '^[[:space:]]*\(#\|$\)' "$NA_FILE" || true)
        nft -f "$NA_FILE" || die "nft_apply: nft rejected the transaction (nothing applied)"
        log_audit "nft_apply: $NA_LINES command(s)"
        rm -rf "$NA_DIR"
        trap - EXIT
        ;;
    nft_list)
        command -v nft >/dev/null 2>&1 || die "nft_list: nft not installed"
        if [ "$#" -eq 2 ] && [ "$1" = "--text" ] && [ "$2" = "ruleset" ]; then
            exec nft -t list ruleset
        fi
        NL_FLAGS="-j"
        case "${1:-}" in
            --terse) NL_FLAGS="-j -t"; shift ;;
            --text)
                case "${2:-}" in set|map) NL_FLAGS="" ;; *) NL_FLAGS="-t" ;; esac
                shift ;;
        esac
        [ "$#" -ge 3 ] && [ "$#" -le 4 ] || die "nft_list: usage [--terse|--text] <table|chain|set|map> <family> <table> [name]"
        case "$1" in table|chain|set|map) ;; *) die "nft_list: object '$1'" ;; esac
        case "$2 $3" in
            "inet gadnet"|"bridge gadnet_br"|"arp gadnet_arp"|"inet gadnet_wg_boot") ;;
            *) die "nft_list: table '$2 $3'" ;;
        esac
        if [ "$1" = "table" ]; then
            [ "$#" -eq 3 ] || die "nft_list: table takes no name"
            # shellcheck disable=SC2086
            exec nft $NL_FLAGS list table "$2" "$3"
        fi
        [ "$#" -eq 4 ] || die "nft_list: $1 needs a name"
        printf '%s' "$4" | grep -Eq '^[A-Za-z][A-Za-z0-9_]{0,62}$' || die "nft_list: name '$4'"
        # shellcheck disable=SC2086
        exec nft $NL_FLAGS list "$1" "$2" "$3" "$4"
        ;;
    threat_ip_member)
        [ "$#" -eq 2 ] || die "threat_ip_member: expected backend and one address"
        exec /usr/bin/python3 -I -S - "$1" "$2" <<'PYTHREAT'
import ipaddress
import subprocess
import sys

backend, target = sys.argv[1:]
if backend != "nftables" or "%" in target or len(target) > 45:
    raise SystemExit("Invalid threat IP query")
try:
    ip = ipaddress.ip_address(target)
except ValueError:
    raise SystemExit("Invalid threat IP address") from None
address = str(ip)
name = f"G_THREAT_V{ip.version}"


def run(argv):
    return subprocess.run(
        argv, capture_output=True, text=True, timeout=0.4,
        env={"PATH": "/sbin:/usr/sbin:/bin:/usr/bin", "LC_ALL": "C"},
    )


try:
    result = run(["nft", "get", "element", "inet", "gadnet", name, "{", address, "}"])
    present = result.returncode == 0
    absent = (
        result.returncode == 1
        and result.stderr.splitlines()[:1] == [
            "Error: Could not process rule: No such file or directory"
        ]
        and run(["nft", "-t", "list", "set", "inet", "gadnet", name]).returncode == 0
    )
except (OSError, UnicodeError, subprocess.TimeoutExpired):
    raise SystemExit("Threat IP set lookup unavailable") from None

if not (present or absent):
    raise SystemExit("Threat IP set lookup unavailable")
print("present" if present else "absent")
PYTHREAT
        ;;
    wan_dhcp_lease)
        [ "$#" -eq 0 ] || die "wan_dhcp_lease: unexpected arguments"
        exec /usr/bin/python3 -I -S - <<'PYWANDHCP'
import ipaddress
import json
import os
import re
import signal
import stat
from pathlib import Path

ROLES = Path("/etc/gadnet/network-interfaces.conf")
LEASES = Path("/var/lib/dhcpcd")
LIMIT = 65536
INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")


def signature(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def read_owned(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != 0
            or before.st_mode & 0o022
            or not 0 < before.st_size <= LIMIT
        ):
            raise ValueError("Invalid source metadata")
        data = stream.read(LIMIT + 1)
        if len(data) != before.st_size or signature(before) != signature(os.fstat(stream.fileno())):
            raise ValueError("Source changed")
        if signature(before) != signature(path.lstat()):
            raise ValueError("Source replaced")
        return data, before


def read_roles():
    data, info = read_owned(ROLES)
    roles = {}
    for line in data.decode().splitlines():
        key, sep, value = line.strip().removeprefix("export ").partition("=")
        if sep and key in {"IFACE_DETECT_STATUS", "WAN_L3_IFACE", "WAN_IFACE"}:
            if key in roles:
                raise ValueError("Duplicate interface role")
            roles[key] = value.strip().strip("'").strip('"')
    if roles.get("IFACE_DETECT_STATUS") != "ok":
        raise ValueError("Unknown interface roles")
    interface = roles.get("WAN_L3_IFACE") or roles.get("WAN_IFACE") or None
    if interface is not None and not INTERFACE.fullmatch(interface):
        raise ValueError("Invalid interface")
    return interface, info


def options(block):
    fields = {}
    offset = 0
    while offset < len(block):
        code = block[offset]
        offset += 1
        if code == 255:
            return fields
        if code == 0:
            continue
        if offset == len(block):
            break
        end = offset + 1 + block[offset]
        if end > len(block):
            break
        if code in {51, 52, 53}:
            if code in fields:
                raise ValueError("Duplicate lease option")
            fields[code] = block[offset + 1:end]
        offset = end
    raise ValueError("Unterminated DHCP options")


def decode_lease(packet):
    if len(packet) < 241 or packet[0] != 2 or packet[236:240] != bytes.fromhex("63825363"):
        raise ValueError("Not a DHCPv4 reply")
    fields = options(packet[240:])
    overload = fields.pop(52, b"")
    if overload not in (b"", bytes([1]), bytes([2]), bytes([3])):
        raise ValueError("Invalid DHCP option overload")
    if overload:
        for mask, start, end in ((1, 108, 236), (2, 44, 108)):
            if overload[0] & mask:
                extra = options(packet[start:end])
                if 52 in extra or fields.keys() & extra.keys():
                    raise ValueError("Duplicate overloaded DHCP option")
                fields.update(extra)
    duration = fields.get(51, b"")
    if fields.get(53) != bytes([5]) or len(duration) != 4:
        raise ValueError("No DHCP acknowledgement with a lease duration")
    seconds = int.from_bytes(duration, "big")
    address = ipaddress.IPv4Address(packet[16:20])
    if not seconds or address.is_unspecified or address.is_multicast or address.is_loopback:
        raise ValueError("Invalid address or duration")
    return str(address), seconds


signal.alarm(2)
try:
    interface, roles_before = read_roles()
    if not interface:
        print(json.dumps({"status": "no_wan"}))
        raise SystemExit(0)
    lease_path = LEASES / (interface + ".lease")
    lease_dir = LEASES.lstat()
    if not stat.S_ISDIR(lease_dir.st_mode) or lease_dir.st_uid != 0 or lease_dir.st_mode & 0o022:
        raise ValueError("Invalid lease directory")
    try:
        packet, info = read_owned(lease_path)
    except FileNotFoundError:
        result = {"status": "no_saved_lease", "interface": interface}
    else:
        address, duration = decode_lease(packet)
        result = {
            "status": "recorded",
            "interface": interface,
            "address": address,
            "duration_seconds": duration,
            "modified_at": info.st_mtime,
        }
    if signature(roles_before) != signature(ROLES.lstat()):
        raise ValueError("WAN roles changed")
    print(json.dumps(result))
except (OSError, ValueError, UnicodeError):
    raise SystemExit("WAN DHCP lease evidence unavailable") from None
PYWANDHCP
        ;;
    maintenance_schedule)
        case "$#:${1:-}" in
            0:|1:--launches) ;;
            *) die "maintenance_schedule: accepts only --launches" ;;
        esac
        exec /usr/bin/python3 -I -S - "$@" <<'PYCRON'
import json
import os
import re
import signal
import stat
import sys
from datetime import datetime
from pathlib import Path

LIMIT = 65536
LOG_LIMIT = 2176 * 1024
LOG_NAMES = ('messages', *(f'messages.{index}' for index in range(5)))
SBIN = "/usr/local/sbin/"
TREE = "/opt/gadnet/scripts/"
JOBS = {
    (SBIN + "gadnet-service-guard.sh",): "service_guard",
    (TREE + "network/gadnet-dns-watchdog.sh",): "dns_watchdog",
    (TREE + "network/wireguard-launch.sh", "--server-maintain"): "wireguard",
    (TREE + "network/wireguard-helper.py", "--server-maintain"): "wireguard",
    (TREE + "network/gadnet-wan-failover.sh",): "wan_failover",
    (TREE + "service/gadnet-update-apply.sh", "window"): "updates",
    (SBIN + "gadnet-log-sync.sh",): "log_sync",
    (SBIN + "gadnet-log-sync.sh", "--setup-mode-only"): "setup_log_sync",
    (SBIN + "gadnet-fat-rw-watchdog.sh",): "boot_media",
    (SBIN + "gadnet-swclock-refresh.sh",): "boot_clock",
    (TREE + "deployment/maintenance/gadnet-verify-zone-enforcement.sh",): "zone_check",
    (SBIN + "gadnet-lbu-commit.sh",): "archive_save",
    (SBIN + "gadnet-redis-backup-remote.sh",): "ssh_backup",
    (SBIN + "gadnet-redis-backup-s3.sh",): "s3_backup",
    ("/usr/local/bin/gadnet-backup", "--all"): "local_backup",
    (SBIN + "gadnet-backup", "--all"): "local_backup",
    (SBIN + "gadnet-backup-config-warn.sh",): "backup_warning",
    (SBIN + "gadnet-backup-restore-smoketest.sh",): "restore_test",
    (SBIN + "gadnet-lbu-drift-check.sh",): "archive_drift",
    (TREE + "maintenance/check-active-sessions.sh",): "portal_sessions",
    **{
        (runner, "/etc/periodic/" + period): "periodic_" + period
        for runner in ("run-parts", "/usr/bin/run-parts", "/bin/run-parts")
        for period in ("15min", "hourly", "daily", "weekly", "monthly")
    },
}
MONTHS = "jan feb mar apr may jun jul aug sep oct nov dec".split()
DAYS = "sun mon tue wed thu fri sat".split()
RANGES = ((0, 59, ()), (0, 23, ()), (1, 31, ()), (1, 12, MONTHS), (0, 7, DAYS))
ATOM = r"(?:[0-9]{1,2}|[a-z]{3})"
PART = re.compile(rf"(?:\*|{ATOM}(?:-{ATOM})?)(?:/[1-9][0-9]?)?", re.ASCII)
CRON_LAUNCH = re.compile(
    rb"([A-Z][a-z]{2}) {1,2}([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) "
    rb"[^ \t]{1,253} cron\.info crond\[[0-9]{1,10}\]: "
    rb"USER (root|gadnet) pid {1,3}[1-9][0-9]{0,9} cmd ([ -~]{1,4096})"
)
REDIRECTION = re.compile(r"[0-9]*(?:>&[0-9-]+|>>?/[A-Za-z0-9_./-]+)")



def valid_field(field, low, high, names):
    if len(field) > 48:
        return False
    for part in field.split(","):
        if not PART.fullmatch(part):
            return False
        for atom in part.split("/", 1)[0].split("-"):
            if atom != "*" and atom not in names and (
                not atom.isdecimal() or not low <= int(atom) <= high
            ):
                return False
    return True


def project_line(line):
    fields = line.strip().split(None, 5)
    if len(fields) != 6:
        return None
    schedule = [value.lower() for value in fields[:5]]
    if not all(valid_field(value, *limits) for value, limits in zip(schedule, RANGES)):
        return None
    job = project_invocation(fields[5])
    return [job, *schedule] if job else None


def project_invocation(text, strict=False):
    words = text.split()
    if words and words[0] in ("/bin/sh", "/bin/bash"):
        words = words[1:]
    if words[:2] == ["/opt/gadnet/venv/bin/python3", "-I"]:
        words = words[2:]
    for index, word in enumerate(words):
        if re.match(r"[0-9]*[><]", word):
            if strict and not all(REDIRECTION.fullmatch(part) for part in words[index:]):
                return None
            return JOBS.get(tuple(words[:index]))
    return JOBS.get(tuple(words))


def read_crontab(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return None
            raw = stream.read(LIMIT + 1)
        if len(raw) > LIMIT:
            return None
        rows = [row for line in raw.decode("ascii", "replace").splitlines() if (row := project_line(line))]
        return rows if len(rows) <= 64 else None
    except FileNotFoundError:
        return []
    except OSError:
        return None


def root_file(path):
    try:
        info = path.lstat()
    except OSError:
        return None
    if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022:
        return info
    return None


def read_projection(directory, rotation_job, rotation_state):
    tab = directory.lstat()
    if not stat.S_ISDIR(tab.st_mode) or tab.st_uid != 0 or tab.st_mode & 0o022:
        raise ValueError("Untrusted crontab directory")
    executable = root_file(rotation_job)
    state = root_file(rotation_state)
    return {
        "root": read_crontab(directory / "root"),
        "gadnet": read_crontab(directory / "gadnet"),
        "logrotate": bool(executable and executable.st_mode & 0o111),
        "rotation_state_at": state.st_mtime_ns // 10**9 if state else None,
    }


def project_launch(line):
    if b" cron.info crond[" not in line or not (match := CRON_LAUNCH.fullmatch(line)):
        return None
    month, day, hour, minute, second, account, command = match.groups()
    job = project_invocation(command.decode("ascii"), strict=True)
    if job is None:
        return None
    try:
        index = MONTHS.index(month.decode("ascii").lower()) + 1
        stamp = datetime(2000, index, int(day), int(hour), int(minute), int(second))
    except ValueError:
        return None
    return job, account.decode("ascii"), stamp.strftime("%m-%d %H:%M:%S")


def read_log(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise OSError("Untrusted cron log")
        offset = max(0, info.st_size - LOG_LIMIT)
        stream.seek(offset)
        raw = stream.read(info.st_size - offset)
    lines = raw.split(b"\n")
    complete_lines = lines[1:-1] if offset else lines[:-1]
    partial = bool(offset or len(raw) != info.st_size - offset or lines[-1])
    return reversed(complete_lines), partial


def read_launches(directory):
    scope = directory.lstat()
    if not stat.S_ISDIR(scope.st_mode) or scope.st_uid != 0 or scope.st_mode & 0o022:
        raise ValueError("Untrusted cron log directory")
    latest = {}
    files_read = 0
    partial = False
    for name in LOG_NAMES:
        try:
            lines, truncated = read_log(directory / name)
        except FileNotFoundError:
            partial |= name == "messages"
            continue
        except OSError:
            partial = True
            continue
        files_read += 1
        partial |= truncated
        for line in lines:
            if row := project_launch(line):
                latest.setdefault((row[0], row[1]), row)
    return {"launches": list(latest.values()), "log_files_read": files_read, "partial": partial}


signal.alarm(2)
try:
    if sys.argv[1:] == ["--launches"]:
        result = read_launches(Path("/var/log"))
    else:
        result = read_projection(
            Path("/etc/crontabs"), Path("/etc/periodic/daily/logrotate"), Path("/var/lib/logrotate.status")
        )
    print(json.dumps(result))
except (OSError, ValueError):
    print("unavailable")
PYCRON
        ;;
    verify_boot_config)
        case "$#:${1:-}" in
            0:) MODE=compare ;;
            1:--mtime) MODE=mtime ;;
            1:--space) MODE=space ;;
            1:--space-detail) MODE=space-detail ;;
            *) die "verify_boot_config: accepts only --mtime, --space or --space-detail" ;;
        esac
        _vc_copies=2
        _vc_ram_ready=0
        case "$MODE" in
            space|space-detail)
                . "$(CDPATH= cd -- "$(dirname -- "$0")/../lib" && pwd)/lbu-package-workspace.sh"
                _vc_copies=$(lbu_stage_copies /var/lib/gadnet-lbu-staging)
                _vc_ram_max=$LBU_RAM_MAX_PREVIOUS_KIB
                if lbu_vendor_links_supported; then
                    _vc_ram_max=$LBU_RAM_SINGLE_COPY_MAX_PREVIOUS_KIB
                fi
                _vc_ram_stage=/run/gadnet-priv/lbu-stage
                if command -v flock >/dev/null 2>&1 \
                    && [ ! -e /run/gadnet/fat-rw-quiesced ] \
                    && [ ! -L /run/gadnet-priv ] \
                    && [ "$(stat -c %u /run/gadnet-priv 2>/dev/null)" = 0 ] \
                    && [ ! -L "$_vc_ram_stage" ] \
                    && [ "$(awk '$5 == "/run/gadnet-priv/lbu-stage" {n++} END {print n+0}' /proc/self/mountinfo)" = 0 ] \
                    && { [ ! -e "$_vc_ram_stage" ] \
                        || { [ -d "$_vc_ram_stage" ] \
                            && [ "$(stat -c %u "$_vc_ram_stage" 2>/dev/null)" = 0 ] \
                            && _vc_ram_contents=$(ls -A "$_vc_ram_stage") \
                            && [ -z "$_vc_ram_contents" ]; }; }; then
                    _vc_ram_ready=1
                fi
                ;;
        esac
        exec /usr/bin/python3 -I -S - "$MODE" "$_vc_copies" \
            "${_vc_ram_max:-}" "${LBU_RAM_MIN_AVAILABLE_KIB:-}" \
            "$_vc_ram_ready" "${LBU_STAGING_DISK_RESERVE_KIB:-}" <<'PY'
import fcntl
import gzip
import os
import re
import signal
import stat
import sys
import tarfile
import zlib
from pathlib import Path, PurePosixPath

MEMBER = PurePosixPath("etc/gadnet/system.conf")
CONFIG_LIMIT = 2 * 1024 * 1024
BLOCK_SIZE = 1024 * 1024


def identify_archive():
    hostname = os.uname().nodename
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", hostname):
        raise ValueError("Invalid archive hostname")
    name = f"{hostname}.apkovl.tar.gz"
    candidates = list(Path("/media").glob(f"*/{name}"))
    if len(candidates) > 1:
        raise ValueError("Ambiguous boot media")
    return candidates[0] if candidates else Path("/boot") / name


def open_regular(path):
    if path.resolve(strict=True) != path:
        raise ValueError("Expected a direct path")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(descriptor, "rb")
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise ValueError("Expected a regular file")
    return stream


def archive_metadata(path):
    if path.resolve(strict=True) != path:
        raise ValueError("Expected a direct archive path")
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Invalid archive metadata")
    return info


def archive_mtime(path):
    modified = archive_metadata(path).st_mtime_ns // 10**9
    if modified <= 0:
        raise ValueError("Invalid archive modification time")
    return f"mtime={modified}"


def staging_space(archive_path, staging_path, copies=2, ram_limits=None, *,
                  ram_ready=False, detail=True, reserve=65536):
    size = archive_metadata(archive_path).st_size
    if size <= 0 or staging_path.resolve(strict=True) != staging_path or not staging_path.is_dir():
        raise ValueError("Invalid archive or staging path")
    filesystem = os.statvfs(staging_path)
    available_kib = filesystem.f_bavail * filesystem.f_frsize // 1024
    archive_kib = (size + 1023) // 1024
    required_kib = copies * archive_kib + reserve
    if ram_limits is None:
        return f"archive_bytes={size} free_kib={available_kib} required_kib={required_kib}"
    meminfo = Path("/proc/meminfo").read_text(encoding="ascii")
    available = re.search(r"^MemAvailable:[ \t]+([0-9]+) kB$", meminfo, re.MULTILINE)
    if available is None and detail:
        raise ValueError("Available RAM was not reported")
    ram_max, ram_min = ram_limits
    mem_available_kib = int(available[1]) if available else 0
    ram_route = ram_ready and archive_kib <= ram_max and mem_available_kib >= ram_min
    if ram_route:
        required_kib = reserve
    summary = f"archive_bytes={size} free_kib={available_kib} required_kib={required_kib}"
    if not detail:
        return summary
    boot = os.statvfs(archive_path.parent)
    boot_free_kib = boot.f_bavail * boot.f_frsize // 1024
    ram_suffix = " ram_staging_route=1" if ram_route else ""
    return (
        f"{summary} boot_free_kib={boot_free_kib} mem_available_kib={mem_available_kib}"
        f" ram_max_archive_kib={ram_max} ram_min_available_kib={ram_min}{ram_suffix}"
    )


def staging_space_when_idle(archive_path, staging_path, copies, lock_path, ram_limits=None, **options):
    try:
        lock = open_regular(lock_path)
    except FileNotFoundError:
        return staging_space(archive_path, staging_path, copies, ram_limits, **options)
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return "busy"
        return staging_space(archive_path, staging_path, copies, ram_limits, **options)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class ArchiveEntry(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, buf, encoding, errors):
        # TarFile.next otherwise treats later malformed headers as end-of-archive.
        try:
            return super().frombuf(buf, encoding, errors)
        except (tarfile.InvalidHeaderError, tarfile.TruncatedHeaderError, tarfile.EmptyHeaderError):
            raise tarfile.ReadError("Invalid archive header") from None


def archived_config(source):
    config = None
    with gzip.GzipFile(fileobj=source) as compressed:
        # GzipFile skips entries sequentially without the tar stream's extra buffer copies.
        with tarfile.open(fileobj=compressed, mode="r:", tarinfo=ArchiveEntry) as archive:
            while (member := archive.next()) is not None:
                # Streaming readers before Python 3.13 still retain TarInfo objects.
                archive.members.clear()
                if PurePosixPath(member.name) != MEMBER:
                    continue
                if (
                    config is not None
                    or not member.isfile()
                    or member.issparse()
                    or not 0 <= member.size <= CONFIG_LIMIT
                ):
                    raise ValueError("Invalid or repeated system configuration")
                with archive.extractfile(member) as contents:
                    config = contents.read(CONFIG_LIMIT + 1)
        # The first end marker was consumed by tarfile. Check the second and gzip checksum.
        if compressed.read(tarfile.BLOCKSIZE) != bytes(tarfile.BLOCKSIZE):
            raise tarfile.ReadError("Missing archive end marker")
        while padding := compressed.read(BLOCK_SIZE):
            if padding.strip(b"\0"):
                raise tarfile.ReadError("Unexpected data after archive end")
    return config


def compare_configuration(config_path, archive_path):
    with open_regular(config_path) as current, open_regular(archive_path) as source:
        try:
            fcntl.flock(source, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "busy"
        config_before = identity(os.fstat(current.fileno()))
        archive_before = identity(os.fstat(source.fileno()))
        current_bytes = current.read(CONFIG_LIMIT + 1)
        if len(current_bytes) > CONFIG_LIMIT:
            return "unavailable"
        archived_bytes = archived_config(source)
        if (
            config_before != identity(config_path.stat(follow_symlinks=False))
            or archive_before != identity(archive_path.stat(follow_symlinks=False))
        ):
            return "unavailable"
    if archived_bytes is None:
        return "missing"
    return "match" if current_bytes == archived_bytes else "different"


signal.alarm(35 if sys.argv[1] == "compare" else 2)
try:
    archive_path = identify_archive()
    if sys.argv[1] == "mtime":
        print(archive_mtime(archive_path))
    elif sys.argv[1] in ("space", "space-detail"):
        limits = tuple(map(int, sys.argv[3:5]))
        print(staging_space_when_idle(
            archive_path, Path("/var/lib/gadnet-lbu-staging"), int(sys.argv[2]),
            Path("/run/gadnet-priv/lbu-commit.lock"), limits,
            ram_ready=sys.argv[5] == "1", detail=sys.argv[1] == "space-detail",
            reserve=int(sys.argv[6]),
        ))
    else:
        print(compare_configuration(Path("/etc/gadnet/system.conf"), archive_path))
except (OSError, EOFError, tarfile.TarError, ValueError, zlib.error):
    print("unavailable")
PY
        ;;
    verify_persist)
        [ "$#" -eq 0 ] || die "verify_persist: takes no arguments"

        : "${FAT_BOOT_MOUNT:=/media/mmcblk0p1}"
        [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ] || \
            die "verify_persist: fat-rw-window.sh unreadable — cannot prove media writable (fail-closed)"
        # shellcheck source=/dev/null
        . /opt/gadnet/scripts/lib/fat-rw-window.sh
        fat_rw_writable_probe || \
            die "verify_persist: FAT boot media not writable — config cannot persist (failing/write-protected SD card?)"

        VP_HOST=$(hostname)
        VP_TARGET=$(find /media -maxdepth 2 -name "${VP_HOST}.apkovl.tar.gz" 2>/dev/null | head -n 1)
        [ -n "$VP_TARGET" ] && [ -f "$VP_TARGET" ] || \
            die "verify_persist: live apkovl (${VP_HOST}.apkovl.tar.gz) not found under /media"

        VP_LIST=$(tar tzf "$VP_TARGET" 2>/dev/null) || \
            die "verify_persist: apkovl failed integrity check ($VP_TARGET) — torn/corrupt commit"
        printf '%s\n' "$VP_LIST" | grep -q '^etc/gadnet/\.first-boot-completed$' || \
            die "verify_persist: apkovl lacks etc/gadnet/.first-boot-completed — rebooting would re-run factory first-boot"

        log_audit "verify_persist: OK ($VP_TARGET)"
        echo "OK"
        ;;
    ip)
        [ "$#" -ge 1 ] || die "ip: missing arguments"
        for IP_ARG in "$@"; do
            case "$IP_ARG" in
                *[![:print:]]*) die "ip: control character in an argument" ;;
                netns|exec) die "ip: '$IP_ARG' is not allowed" ;;
                xdp|xdpgeneric|xdpdrv|xdpoffload|obj|object|bpf)
                    die "ip: '$IP_ARG' is not allowed" ;;
            esac
        done
        IP_FAMILY=""
        case "$1" in
            -4|-6) IP_FAMILY="$1"; shift ;;
            -*) die "ip: option '$1' is not allowed" ;;
        esac
        [ "$#" -ge 1 ] || die "ip: missing object"
        IP_OBJ="$1"; shift
        case "$IP_OBJ" in
            link|addr|address|route|rule|neigh|neighbor|neighbour) ;;
            *) die "ip: object '$IP_OBJ' is not allowed" ;;
        esac
        command -v ip >/dev/null 2>&1 || die "ip: ip not installed"
        case "${1:-show}" in
            show|list|lst|get) ;;
            *) log_audit "ip: ${IP_FAMILY:+$IP_FAMILY }$IP_OBJ $*" ;;
        esac
        if [ -n "$IP_FAMILY" ]; then
            exec ip "$IP_FAMILY" "$IP_OBJ" "$@"
        fi
        exec ip "$IP_OBJ" "$@"
        ;;
    hostapd_cli)
        HC_IF=""
        if [ "${1:-}" = "-i" ]; then
            [ "$#" -ge 2 ] || die "hostapd_cli: -i needs an interface"
            HC_IF="$2"
            shift 2
            case "$HC_IF" in
                ""|-*|*[!A-Za-z0-9_.-]*) die "hostapd_cli: interface name refused" ;;
            esac
            [ "${#HC_IF}" -le 15 ] || die "hostapd_cli: interface name refused"
        fi
        [ "$#" -ge 1 ] || die "hostapd_cli: missing command"
        case "$1" in
            all_sta|status|get_config)
                [ "$#" -eq 1 ] || die "hostapd_cli: $1 takes no arguments"
                ;;
            disassociate)
                [ "$#" -eq 2 ] || die "hostapd_cli: disassociate needs one MAC"
                case "$2" in
                    [0-9A-Fa-f][0-9A-Fa-f]:[0-9A-Fa-f][0-9A-Fa-f]:[0-9A-Fa-f][0-9A-Fa-f]:[0-9A-Fa-f][0-9A-Fa-f]:[0-9A-Fa-f][0-9A-Fa-f]:[0-9A-Fa-f][0-9A-Fa-f]) ;;
                    *) die "hostapd_cli: MAC refused" ;;
                esac
                log_audit "hostapd_cli: ${HC_IF:+-i $HC_IF }disassociate $2"
                ;;
            *) die "hostapd_cli: command not allowed" ;;
        esac
        command -v hostapd_cli >/dev/null 2>&1 || die "hostapd_cli: hostapd_cli not installed"
        if [ -n "$HC_IF" ]; then
            exec hostapd_cli -i "$HC_IF" "$@"
        fi
        exec hostapd_cli "$@"
        ;;
    ethtool)
        [ "$#" -ge 1 ] || die "ethtool: missing arguments"
        for ET_ARG in "$@"; do
            case "$ET_ARG" in
                *[![:print:]]*) die "ethtool: control character in an argument" ;;
            esac
        done
        ET_MODE="show"
        case "$1" in
            -i|-S|-g|-k|-P) ET_MODE="read"; ET_FLAG="$1"; shift ;;
            -s) ET_MODE="set"; ET_FLAG="-s"; shift ;;
            -K) ET_MODE="features"; ET_FLAG="-K"; shift ;;
            -*) die "ethtool: option '$1' is not allowed" ;;
        esac
        [ "$#" -ge 1 ] || die "ethtool: missing interface"
        ET_IF="$1"; shift
        case "$ET_IF" in
            ""|-*|*[!A-Za-z0-9_.-]*) die "ethtool: interface name refused" ;;
        esac
        [ "${#ET_IF}" -le 15 ] || die "ethtool: interface name too long"
        [ -d "/sys/class/net/$ET_IF" ] || die "ethtool: no interface '$ET_IF'"
        command -v ethtool >/dev/null 2>&1 || die "ethtool: ethtool not installed"
        case "$ET_MODE" in
            show)
                [ "$#" -eq 0 ] || die "ethtool: unexpected arguments"
                exec ethtool "$ET_IF"
                ;;
            read)
                [ "$#" -eq 0 ] || die "ethtool: unexpected arguments"
                exec ethtool "$ET_FLAG" "$ET_IF"
                ;;
            set)
                [ "$#" -ge 2 ] || die "ethtool -s: nothing to set"
                ET_REST=""
                while [ "$#" -ge 2 ]; do
                    case "$1:$2" in
                        speed:10|speed:100|speed:1000|speed:2500|speed:5000|speed:10000) ;;
                        duplex:half|duplex:full) ;;
                        autoneg:on|autoneg:off) ;;
                        *) die "ethtool -s: '$1 $2' is not allowed" ;;
                    esac
                    ET_REST="$ET_REST $1 $2"
                    shift 2
                done
                [ "$#" -eq 0 ] || die "ethtool -s: dangling argument"
                log_audit "ethtool: -s $ET_IF$ET_REST"
                # shellcheck disable=SC2086
                exec ethtool -s "$ET_IF" $ET_REST
                ;;
            features)
                [ "$#" -eq 2 ] || die "ethtool -K: usage: -K <if> <feature> on|off"
                case "$1" in
                    ""|-*|*[!a-z0-9-]*) die "ethtool -K: feature name refused" ;;
                esac
                case "$2" in on|off) ;; *) die "ethtool -K: value must be on or off" ;; esac
                log_audit "ethtool: -K $ET_IF $1 $2"
                exec ethtool -K "$ET_IF" "$1" "$2"
                ;;
        esac
        ;;
    nmap)
        [ "$#" -ge 2 ] || die "nmap: missing arguments"
        for NM_ARG in "$@"; do
            case "$NM_ARG" in
                *[![:print:]]*) die "nmap: control character in an argument" ;;
            esac
        done
        NM_ARGS=""
        while [ "$#" -gt 1 ]; do
            case "$1" in
                -sn|-sT|-sV|-O|--osscan-guess|-Pn|-T3|-T4|--no-stylesheet)
                    NM_ARGS="$NM_ARGS $1"
                    shift
                    ;;
                --top-ports)
                    [ "$#" -ge 3 ] || die "nmap: --top-ports needs a count and a target"
                    case "$2" in
                        ""|0*|*[!0-9]*) die "nmap: --top-ports count refused" ;;
                    esac
                    [ "${#2}" -le 4 ] || die "nmap: --top-ports count too large"
                    NM_ARGS="$NM_ARGS --top-ports $2"
                    shift 2
                    ;;
                -oX)
                    [ "$#" -ge 3 ] || die "nmap: -oX needs '-' and a target"
                    [ "$2" = "-" ] || die "nmap: -oX writes to stdout only"
                    NM_ARGS="$NM_ARGS -oX -"
                    shift 2
                    ;;
                *) die "nmap: option '$1' is not allowed" ;;
            esac
        done
        NM_TARGET="$1"
        case "$NM_TARGET" in
            ""|-*|*[!0-9./]*) die "nmap: target must be an IPv4 address or CIDR" ;;
        esac
        [ "${#NM_TARGET}" -le 18 ] || die "nmap: target too long"
        command -v nmap >/dev/null 2>&1 || die "nmap: nmap not installed"
        log_audit "nmap:$NM_ARGS $NM_TARGET"
        # shellcheck disable=SC2086
        exec nmap $NM_ARGS "$NM_TARGET"
        ;;
    sysctl)
        [ "$#" -eq 2 ] || die "sysctl: expected -n <key> or -w <key>=<value>"
        SC_FLAG="$1"
        SC_ARG="$2"
        case "$SC_ARG" in
            *[![:print:]]*) die "sysctl: control character in an argument" ;;
        esac
        [ "${#SC_ARG}" -le 128 ] || die "sysctl: argument too long"
        case "$SC_FLAG" in
            -n) SC_KEY="$SC_ARG"; SC_VALUE="" ;;
            -w)
                case "$SC_ARG" in
                    *=*) ;;
                    *) die "sysctl -w: expected <key>=<value>" ;;
                esac
                SC_KEY="${SC_ARG%%=*}"
                SC_VALUE="${SC_ARG#*=}"
                case "$SC_VALUE" in
                    ""|" "*|*" "|*[!0-9\ ]*) die "sysctl -w: value must be numbers" ;;
                esac
                ;;
            *) die "sysctl: option '$SC_FLAG' is not allowed" ;;
        esac
        case "$SC_KEY" in
            net.*) ;;
            *) die "sysctl: only net.* keys are allowed" ;;
        esac
        case "$SC_KEY" in
            *..*|*.|*[!A-Za-z0-9_.-]*) die "sysctl: key '$SC_KEY' refused" ;;
        esac
        command -v sysctl >/dev/null 2>&1 || die "sysctl: sysctl not installed"
        if [ "$SC_FLAG" = "-w" ]; then
            log_audit "sysctl:$SC_KEY=$SC_VALUE"
        fi
        exec sysctl "$SC_FLAG" "$SC_ARG"
        ;;
    unbound-control)
        [ "$#" -ge 1 ] || die "unbound-control: missing subcommand"
        UC_CONF=""
        if [ "$1" = "-c" ]; then
            [ "$#" -ge 3 ] || die "unbound-control: -c requires path and subcommand"
            case "$2" in
                /etc/unbound/unbound.conf|/etc/unbound/unbound-resolver.conf)
                    UC_CONF="$2"
                    shift 2
                    ;;
                *) die "unbound-control: config path '$2' is not allowed" ;;
            esac
        fi
        UC_SUB="$1"
        shift
        case "$UC_SUB" in
            reload|status|stats_noreset|flush_requestlist|flush_bogus|list_local_zones|list_forwards)
                [ "$#" -eq 0 ] || die "unbound-control: $UC_SUB takes no extra arguments"
                ;;
            flush|flush_zone|flush_negative)
                [ "$#" -eq 1 ] || die "unbound-control: $UC_SUB requires one domain"
                case "$1" in
                    ""|-*|*[!A-Za-z0-9._-]*) die "unbound-control: invalid domain '$1'" ;;
                esac
                ;;
            verbosity)
                [ "$#" -eq 1 ] || die "unbound-control: verbosity requires one level"
                case "$1" in
                    [0-5]) ;;
                    *) die "unbound-control: invalid verbosity '$1'" ;;
                esac
                ;;
            *) die "unbound-control: subcommand '$UC_SUB' is not allowed" ;;
        esac
        command -v unbound-control >/dev/null 2>&1 || die "unbound-control: not installed"
        if [ -n "$UC_CONF" ]; then
            exec /usr/sbin/unbound-control -c "$UC_CONF" "$UC_SUB" "$@"
        fi
        exec /usr/sbin/unbound-control "$UC_SUB" "$@"
        ;;
    unbound-checkconf)
        UCC_OPT=""
        UCC_KEY=""
        if [ "$#" -ge 2 ] && [ "$1" = "-o" ]; then
            case "$2" in
                private-address) UCC_OPT="-o"; UCC_KEY="$2"; shift 2 ;;
                *) die "unbound-checkconf: option '-o $2' is not allowed" ;;
            esac
        fi
        [ "$#" -le 1 ] || die "unbound-checkconf: too many arguments"
        UCC_PATH=""
        if [ "$#" -eq 1 ]; then
            [ ! -L "$1" ] || die "unbound-checkconf: symlink refused"
            UCC_REAL="$(readlink -f -- "$1")" || die "unbound-checkconf: cannot resolve path"
            case "$UCC_REAL" in
                /etc/unbound/*|/tmp/*) UCC_PATH="$UCC_REAL" ;;
                *) die "unbound-checkconf: path '$1' outside /etc/unbound or /tmp" ;;
            esac
        fi
        command -v unbound-checkconf >/dev/null 2>&1 || die "unbound-checkconf: not installed"
        if [ -n "$UCC_OPT" ]; then
            if [ -n "$UCC_PATH" ]; then
                exec /usr/sbin/unbound-checkconf "$UCC_OPT" "$UCC_KEY" "$UCC_PATH"
            fi
            exec /usr/sbin/unbound-checkconf "$UCC_OPT" "$UCC_KEY"
        elif [ -n "$UCC_PATH" ]; then
            exec /usr/sbin/unbound-checkconf "$UCC_PATH"
        fi
        exec /usr/sbin/unbound-checkconf
        ;;
    tc)
        [ "$#" -ge 1 ] || die "tc: missing arguments"
        for TC_ARG in "$@"; do
            case "$TC_ARG" in
                *[![:print:]]*) die "tc: control character in an argument" ;;
                -b|-batch|--batch|-force|--force) die "tc: option '$TC_ARG' is not allowed" ;;
            esac
        done
        TC_IDX=1
        TC_OBJ=""
        for TC_ARG in "$@"; do
            case "$TC_ARG" in
                -s|-j|-d|-p|-iec|-g|-n|-c|-nm) ;;
                -*) die "tc: flag '$TC_ARG' is not allowed" ;;
                *) TC_OBJ="$TC_ARG"; break ;;
            esac
            TC_IDX=$((TC_IDX + 1))
        done
        case "$TC_OBJ" in
            qdisc|class|filter|stat) ;;
            *) die "tc: object '$TC_OBJ' is not allowed" ;;
        esac
        command -v tc >/dev/null 2>&1 || die "tc: not installed"
        log_audit "tc:$*"
        exec tc "$@"
        ;;
    -h|--help|help)
        usage
        ;;
    wireguard)
        [ "$#" -eq 0 ] || die "wireguard: no arguments accepted"
        log_audit "wireguard: structured egress operation"
        exec /bin/sh /opt/gadnet/scripts/network/wireguard-launch.sh
        ;;
    priority_tags)
        [ "$#" -eq 0 ] || die "priority_tags: no arguments accepted"
        exec /usr/bin/python3 -I /opt/gadnet/scripts/network/priority-tags.py
        ;;
    fed_signer)
        [ "$#" -eq 0 ] || die "fed_signer: no arguments accepted"
        log_audit "fed_signer: start"
        exec /opt/gadnet/venv/bin/python3 -I /opt/gadnet/scripts/security/federation-signer.py
        ;;
    ipv6_ce)
        [ "$#" -eq 0 ] || die "ipv6_ce: no arguments accepted"
        log_audit "ipv6_ce: reconcile dedicated DHCPv6 client"
        exec /usr/bin/python3 -I /opt/gadnet/scripts/network/ipv6-ce-helper.py
        ;;
    release_keyset_install)
        [ "$#" -eq 2 ] || die "release_keyset_install: usage: release_keyset_install <payload> <sig>"
        _rk_stage="${UPDATE_STAGING_DIR:-/var/lib/gadnet/updates}"
        _rk_payload="$1"
        _rk_sig="$2"
        _rk_stage_canon=$(canonicalise_path "$_rk_stage")
        for _rk_f in "$_rk_payload" "$_rk_sig"; do
            [ -f "$_rk_f" ] && [ ! -L "$_rk_f" ] || die "release_keyset_install: staged file missing or symlink"
            _rk_canon=$(canonicalise_path "$_rk_f")
            case "$_rk_canon" in
                "${_rk_stage_canon}"/*) ;;
                *) die "release_keyset_install: staged file outside ${_rk_stage_canon}" ;;
            esac
        done
        _rk_max=$(_gp_read_conf UPDATE_KEYSET_MAX_KEYS 4)
        case "$_rk_max" in ''|*[!0-9]*|0) _rk_max=4 ;; esac
        log_audit "release_keyset_install:$_rk_payload"
        exec /usr/bin/python3 -I /opt/gadnet/scripts/security/release-keyset-verify.py \
            install /etc/gadnet-release-keys/keys \
            /etc/gadnet-release-keys/release-public-key-slhdsa.pem \
            "$_rk_payload" "$_rk_sig" "$_rk_max" openssl
        ;;

    *)
        die "unknown subcommand: '$op' (try 'gadnet-priv help')"
        ;;
esac
