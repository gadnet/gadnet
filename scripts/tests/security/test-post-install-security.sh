#!/bin/bash

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

PASS=0
FAIL=0
WARN=0

pass() {
    echo -e "${GREEN}✅ PASS:${NC} $1"
    PASS=$((PASS + 1))
}

fail() {
    echo -e "${RED}❌ FAIL:${NC} $1"
    FAIL=$((FAIL + 1))
}

warn() {
    echo -e "${YELLOW}⚠️  WARN:${NC} $1"
    WARN=$((WARN + 1))
}

info() {
    echo -e "${BLUE}ℹ️  $1${NC}"
}

echo "=========================================="
echo "Post-Installation Security Validation"
echo "=========================================="
echo ""

if [ -f /etc/alpine-release ]; then
    info "Running on Alpine Linux $(cat /etc/alpine-release)"
else
    fail "Not running on Alpine Linux - this test requires Alpine"
    exit 1
fi

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Test 1: Kernel Security Parameters"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

check_sysctl() {
    local param="$1"
    local expected="$2"
    local description="$3"

    local actual; actual=$(sysctl -n "$param" 2>/dev/null || echo "ERROR")

    if [ "$actual" = "$expected" ]; then
        pass "$description: $param = $expected"
    elif [ "$actual" = "ERROR" ]; then
        fail "$description: $param NOT FOUND"
    else
        fail "$description: $param = $actual (expected $expected)"
    fi
}

check_sysctl "net.ipv4.ip_forward" "1" "IPv4 forwarding enabled"

check_sysctl "net.ipv4.conf.all.rp_filter" "1" "Reverse path filtering"
check_sysctl "net.ipv4.conf.all.accept_source_route" "0" "Source routing disabled"

check_sysctl "net.ipv4.conf.all.send_redirects" "0" "ICMP redirects disabled"
check_sysctl "net.ipv4.conf.all.accept_redirects" "0" "ICMP accept disabled"

check_sysctl "net.ipv4.tcp_syncookies" "1" "SYN cookies enabled"

check_sysctl "kernel.dmesg_restrict" "1" "dmesg restricted"
check_sysctl "kernel.kptr_restrict" "2" "Kernel pointers hidden"
check_sysctl "kernel.yama.ptrace_scope" "1" "ptrace restricted"

check_sysctl "kernel.unprivileged_bpf_disabled" "1" "Unprivileged eBPF disabled"
check_sysctl "net.core.bpf_jit_harden" "2" "eBPF JIT hardened"

check_sysctl "fs.protected_symlinks" "1" "Symlinks protected"
check_sysctl "fs.protected_hardlinks" "1" "Hardlinks protected"

check_sysctl "kernel.randomize_va_space" "2" "Full ASLR enabled"

echo ""

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Test 2: Firewall Configuration"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if rc-service iptables-base status >/dev/null 2>&1; then
    pass "iptables-base firewall service is running"
else
    fail "iptables-base firewall service is NOT running"
fi

input_policy=$(nft list chain inet gadnet input 2>/dev/null | sed -n 's/.*policy \([a-z]*\);.*/\1/p' | tr 'a-z' 'A-Z')
forward_policy=$(nft list chain inet gadnet forward 2>/dev/null | sed -n 's/.*policy \([a-z]*\);.*/\1/p' | tr 'a-z' 'A-Z')
output_policy=$(nft list chain inet gadnet output 2>/dev/null | sed -n 's/.*policy \([a-z]*\);.*/\1/p' | tr 'a-z' 'A-Z')

if [ "$input_policy" = "DROP" ]; then
    pass "INPUT policy is DROP (secure default)"
else
    fail "INPUT policy is $input_policy (should be DROP)"
fi

if [ "$forward_policy" = "DROP" ]; then
    pass "FORWARD policy is DROP (secure default)"
else
    fail "FORWARD policy is $forward_policy (should be DROP)"
fi

if [ "$output_policy" = "ACCEPT" ]; then
    pass "OUTPUT policy is ACCEPT"
else
    warn "OUTPUT policy is $output_policy (expected ACCEPT)"
fi

nat_rules=$(nft list table inet gadnet 2>/dev/null | grep -c masquerade)
if [ "$nat_rules" -gt 0 ]; then
    pass "NAT rules configured ($nat_rules rules)"
else
    warn "No NAT rules found (may be intentional)"
fi

echo ""

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Test 3: Critical File Permissions"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

check_file_perms() {
    local file="$1"
    local expected_perms="$2"
    local description="$3"

    if [ ! -e "$file" ]; then
        warn "$description: $file does not exist"
        return
    fi

    local actual_perms; actual_perms=$(stat -c '%a' "$file" 2>/dev/null || stat -f '%Lp' "$file" 2>/dev/null)

    if [ "$actual_perms" = "$expected_perms" ]; then
        pass "$description: $file ($expected_perms)"
    else
        fail "$description: $file has $actual_perms (expected $expected_perms)"
    fi
}

check_file_perms "/etc/gadnet/certs" "700" "Certificate directory"
check_file_perms "/etc/gadnet/config.env" "640" "Configuration file"
check_file_perms "/etc/redis.conf" "640" "Redis configuration"
check_file_perms "/var/log/gadnet" "750" "Log directory"

if [ -d "/etc/gadnet/certs" ]; then
    for key_file in /etc/gadnet/certs/*.key; do
        if [ -f "$key_file" ]; then
            check_file_perms "$key_file" "600" "Private key: $(basename "$key_file")"
        fi
    done
fi

echo ""

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Test 4: Service Security Configuration"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if [ -f /etc/ssh/sshd_config ]; then
    if grep -q "^PermitRootLogin no" /etc/ssh/sshd_config; then
        pass "SSH root login disabled"
    else
        warn "SSH root login may be enabled (check /etc/ssh/sshd_config)"
    fi
else
    warn "SSH configuration file not found"
fi

if [ -f /etc/redis.conf ]; then
    if grep -q "^bind 127.0.0.1" /etc/redis.conf; then
        pass "Redis bound to localhost only"
    else
        fail "Redis may be listening on all interfaces (security risk)"
    fi

    if grep -q "^requirepass" /etc/redis.conf; then
        pass "Redis password authentication enabled"
    else
        fail "Redis password authentication NOT enabled"
    fi
else
    warn "Redis configuration file not found"
fi

echo ""

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Test 5: User and Group Security"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if id gadnet >/dev/null 2>&1; then
    pass "gadnet user exists"

    gadnet_shell=$(getent passwd gadnet | cut -d: -f7)
    if [ "$gadnet_shell" = "/sbin/nologin" ] || [ "$gadnet_shell" = "/bin/false" ]; then
        pass "gadnet user has restricted shell: $gadnet_shell"
    else
        warn "gadnet user has login shell: $gadnet_shell (may be intentional)"
    fi
else
    fail "gadnet user does not exist"
fi

if id admin >/dev/null 2>&1; then
    pass "admin user exists"
else
    warn "admin user does not exist (may not be created yet)"
fi

echo ""

echo "=========================================="
echo "Security Validation Summary"
echo "=========================================="
echo -e "${GREEN}✅ Passed: $PASS${NC}"
echo -e "${RED}❌ Failed: $FAIL${NC}"
echo -e "${YELLOW}⚠️  Warnings: $WARN${NC}"
echo "=========================================="

if [ $FAIL -eq 0 ]; then
    echo -e "${GREEN}🎉 ALL SECURITY CHECKS PASSED!${NC}"
    echo ""
    echo "System security hardening is properly applied:"
    echo "  ✅ Kernel parameters configured"
    echo "  ✅ Firewall rules active"
    echo "  ✅ File permissions secure"
    echo "  ✅ Services configured securely"
    echo ""
    exit 0
else
    echo -e "${RED}❌ SECURITY VALIDATION FAILED${NC}"
    echo ""
    echo "Some security checks failed. Review the failures above."
    echo "System may not be secure for production deployment."
    echo ""
    exit 1
fi
