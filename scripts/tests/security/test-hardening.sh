#!/bin/bash

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

PASS=0
FAIL=0

pass() {
    echo -e "${GREEN}✅ PASS:${NC} $1"
    PASS=$((PASS + 1))
}

fail() {
    echo -e "${RED}❌ FAIL:${NC} $1"
    FAIL=$((FAIL + 1))
}

info() {
    echo -e "${BLUE}ℹ️  $1${NC}"
}

echo "=========================================="
echo "Linux Security Hardening Compliance Test"
echo "Verifying: Alpine Linux Official Guidelines"
echo "=========================================="
echo

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NETWORK_FUNCTIONS="$SCRIPT_DIR/lib/network-functions.sh"

if [ ! -f "$NETWORK_FUNCTIONS" ]; then
    echo -e "${RED}ERROR: Cannot find network-functions.sh${NC}"
    exit 1
fi

info "Analyzing: $NETWORK_FUNCTIONS"
info "Reference: https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux"
echo

check_sysctl() {
    local setting="$1"
    local expected_value="$2"
    local description="$3"
    local reference_url="$4"

    if grep -q "^$setting = $expected_value" "$NETWORK_FUNCTIONS"; then
        pass "$description"
        info "     Setting: $setting = $expected_value"
        [ -n "$reference_url" ] && info "     Reference: $reference_url"
        return 0
    else
        fail "$description"
        info "     Expected: $setting = $expected_value"
        info "     Check: $NETWORK_FUNCTIONS"
        [ -n "$reference_url" ] && info "     Reference: $reference_url"
        return 0
    fi
}

echo "📡 IP Forwarding (Router Functionality)"
echo "----------------------------------------"

check_sysctl "net.ipv4.ip_forward" "1" \
    "IPv4 forwarding enabled" \
    "https://wiki.alpinelinux.org/wiki/Sysctl.conf"

check_sysctl "net.ipv6.conf.all.forwarding" "1" \
    "IPv6 forwarding enabled" \
    ""

echo

echo "🛡️  IP Spoofing Prevention"
echo "----------------------------------------"

check_sysctl "net.ipv4.conf.all.rp_filter" "1" \
    "Reverse path filtering enabled (prevents IP spoofing)" \
    "https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux"

check_sysctl "net.ipv4.conf.default.rp_filter" "1" \
    "Reverse path filtering for default" \
    ""

check_sysctl "net.ipv4.conf.all.accept_source_route" "0" \
    "Source routing disabled (prevents routing attacks)" \
    ""

check_sysctl "net.ipv4.conf.default.accept_source_route" "0" \
    "Source routing disabled for default" \
    ""

echo

echo "🔀 ICMP Redirect Protection"
echo "----------------------------------------"

check_sysctl "net.ipv4.conf.all.send_redirects" "0" \
    "Sending ICMP redirects disabled (prevents MITM)" \
    ""

check_sysctl "net.ipv4.conf.default.send_redirects" "0" \
    "Sending ICMP redirects disabled for default" \
    ""

check_sysctl "net.ipv4.conf.all.accept_redirects" "0" \
    "Accepting ICMP redirects disabled" \
    ""

check_sysctl "net.ipv4.conf.default.accept_redirects" "0" \
    "Accepting ICMP redirects disabled for default" \
    ""

check_sysctl "net.ipv4.conf.all.secure_redirects" "0" \
    "Secure ICMP redirects disabled" \
    ""

check_sysctl "net.ipv4.conf.default.secure_redirects" "0" \
    "Secure ICMP redirects disabled for default" \
    ""

echo

echo "📝 Logging Suspicious Packets"
echo "----------------------------------------"

check_sysctl "net.ipv4.conf.all.log_martians" "1" \
    "Martian packet logging enabled" \
    "https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux"

check_sysctl "net.ipv4.conf.default.log_martians" "1" \
    "Martian packet logging enabled for default" \
    ""

echo

echo "🚫 DDoS Protection"
echo "----------------------------------------"

check_sysctl "net.ipv4.tcp_syncookies" "1" \
    "SYN cookies enabled (SYN flood protection)" \
    "https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux"

check_sysctl "net.ipv4.tcp_syn_retries" "7" \
    "SYN retries >= 3 min (RFC 9293 MUST-23)" \
    ""

check_sysctl "net.ipv4.tcp_synack_retries" "2" \
    "SYN-ACK retries reduced" \
    ""

check_sysctl "net.ipv4.tcp_max_syn_backlog" "4096" \
    "SYN backlog increased (handle flood)" \
    ""

check_sysctl "net.ipv4.icmp_echo_ignore_broadcasts" "1" \
    "ICMP broadcast ignored (Smurf attack protection)" \
    ""

check_sysctl "net.ipv4.icmp_ignore_bogus_error_responses" "1" \
    "Bogus ICMP error responses ignored" \
    ""

echo

echo "🌐 IPv6 Security Hardening"
echo "----------------------------------------"

check_sysctl "net.ipv6.conf.all.accept_ra" "0" \
    "IPv6 router advertisements disabled" \
    ""

check_sysctl "net.ipv6.conf.default.accept_ra" "0" \
    "IPv6 router advertisements disabled for default" \
    ""

check_sysctl "net.ipv6.conf.all.accept_redirects" "0" \
    "IPv6 redirects disabled" \
    ""

check_sysctl "net.ipv6.conf.default.accept_redirects" "0" \
    "IPv6 redirects disabled for default" \
    ""

check_sysctl "net.ipv6.conf.all.accept_source_route" "0" \
    "IPv6 source routing disabled" \
    ""

check_sysctl "net.ipv6.conf.default.accept_source_route" "0" \
    "IPv6 source routing disabled for default" \
    ""

echo

echo "🔒 Kernel Security Hardening"
echo "----------------------------------------"

check_sysctl "kernel.dmesg_restrict" "1" \
    "dmesg restricted (prevents information disclosure)" \
    "https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux"

check_sysctl "kernel.kptr_restrict" "2" \
    "Kernel pointers hidden (prevents exploitation)" \
    ""

check_sysctl "kernel.yama.ptrace_scope" "1" \
    "ptrace restricted (prevents process inspection)" \
    ""

check_sysctl "kernel.kexec_load_disabled" "1" \
    "kexec disabled (prevents unsigned kernel loading)" \
    ""

check_sysctl "kernel.perf_event_paranoid" "2" \
    "Performance events restricted (prevents side-channel attacks)" \
    ""

check_sysctl "kernel.sysrq" "0" \
    "Magic SysRq key disabled (prevents console attacks)" \
    ""

echo

echo "🐝 eBPF Security"
echo "----------------------------------------"

check_sysctl "kernel.unprivileged_bpf_disabled" "1" \
    "Unprivileged eBPF disabled (prevents eBPF exploits)" \
    ""

check_sysctl "net.core.bpf_jit_harden" "2" \
    "eBPF JIT hardened (prevents side-channel attacks)" \
    ""

echo

echo "📁 File System Security"
echo "----------------------------------------"

check_sysctl "fs.protected_symlinks" "1" \
    "Symlinks protected (prevents symlink attacks)" \
    "https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux"

check_sysctl "fs.protected_hardlinks" "1" \
    "Hardlinks protected (prevents hardlink attacks)" \
    ""

check_sysctl "fs.protected_fifos" "2" \
    "FIFOs protected in world-writable directories" \
    ""

check_sysctl "fs.protected_regular" "2" \
    "Regular files protected in world-writable directories" \
    ""

check_sysctl "fs.suid_dumpable" "0" \
    "SUID core dumps disabled (prevents sensitive data leakage)" \
    ""

echo

echo "💾 Memory Protection"
echo "----------------------------------------"

check_sysctl "kernel.randomize_va_space" "2" \
    "Full ASLR enabled (Address Space Layout Randomization)" \
    "https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux"

check_sysctl "vm.overcommit_memory" "1" \
    "Memory overcommit enabled (required for Redis)" \
    ""

echo

echo "👁️  Inotify Limits (File Monitoring)"
echo "----------------------------------------"

check_sysctl "fs.inotify.max_user_watches" "524288" \
    "Inotify watches increased (better file monitoring)" \
    ""

check_sysctl "fs.inotify.max_user_instances" "512" \
    "Inotify instances increased" \
    ""

echo

echo "=========================================="
echo "Security Hardening Compliance Summary"
echo "=========================================="
echo -e "${GREEN}✅ Passed: $PASS${NC}"
echo -e "${RED}❌ Failed: $FAIL${NC}"
echo "=========================================="

if [ $FAIL -eq 0 ]; then
    echo -e "${GREEN}🎉 FULL COMPLIANCE WITH ALPINE LINUX SECURITY GUIDELINES!${NC}"
    echo
    echo "All recommended security settings are implemented:"
    echo "  ✅ IP spoofing prevention"
    echo "  ✅ DDoS protection (SYN flood, Smurf attack)"
    echo "  ✅ Kernel exploit mitigation"
    echo "  ✅ eBPF security hardening"
    echo "  ✅ File system protections"
    echo "  ✅ Memory protection (full ASLR)"
    echo
    echo "References verified:"
    echo "  📚 https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux"
    echo "  📚 https://wiki.alpinelinux.org/wiki/Sysctl.conf"
    echo
    exit 0
else
    echo -e "${RED}❌ SECURITY COMPLIANCE FAILED${NC}"
    echo "Some security settings are missing or incorrect."
    echo "Review failed checks above and update network-functions.sh"
    echo
    echo "References:"
    echo "  📚 https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux"
    echo "  📚 https://wiki.alpinelinux.org/wiki/Sysctl.conf"
    echo
    exit 1
fi
