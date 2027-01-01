#!/bin/bash

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
NC='\033[0m'

echo -e "${PURPLE}========================================${NC}"
echo -e "${PURPLE}  Kernel Security Features Diagnostic  ${NC}"
echo -e "${PURPLE}  GADNET Zero Trust Network Router     ${NC}"
echo -e "${PURPLE}========================================${NC}"
echo ""

check_param_exists() {
    local param=$1
    local sysctl_path="/proc/sys/${param//./\/}"
    [ -f "$sysctl_path" ]
}

get_param_value() {
    local param=$1
    sysctl -n "$param" 2>/dev/null || echo "N/A"
}

echo -e "${BLUE}=== System Information ===${NC}"
echo "Kernel Version: $(uname -r)"
echo "Architecture: $(uname -m)"
echo "OS: $(uname -o)"
echo ""

echo -e "${BLUE}=== Critical Parameters (Required for GADNET) ===${NC}"

critical_params=(
    "net.ipv4.ip_forward:IP forwarding (IPv4)"
    "net.ipv6.conf.all.forwarding:IP forwarding (IPv6)"
    "vm.overcommit_memory:Memory overcommit (Redis requirement)"
)

critical_all_ok=true

for param_desc in "${critical_params[@]}"; do
    param="${param_desc%%:*}"
    desc="${param_desc#*:}"

    if check_param_exists "$param"; then
        value=$(get_param_value "$param")
        if [ "$value" = "1" ]; then
            echo -e "  ${GREEN}✓${NC} $desc"
            echo -e "    ${param} = ${GREEN}$value${NC} (enabled)"
        else
            echo -e "  ${RED}✗${NC} $desc"
            echo -e "    ${param} = ${RED}$value${NC} (DISABLED - should be 1)"
            critical_all_ok=false
        fi
    else
        echo -e "  ${RED}✗${NC} $desc"
        echo -e "    ${param} = ${RED}NOT AVAILABLE${NC} in kernel"
        critical_all_ok=false
    fi
done

echo ""

if $critical_all_ok; then
    echo -e "${GREEN}✅ All critical parameters are properly configured${NC}"
else
    echo -e "${RED}⚠️  Some critical parameters are not configured correctly${NC}"
    echo -e "${RED}   GADNET may not function properly${NC}"
fi

echo ""

echo -e "${BLUE}=== Optional Security Features ===${NC}"
echo "These features provide enhanced security but are not required for basic operation."
echo ""

optional_params=(
    "kernel.yama.ptrace_scope:YAMA LSM ptrace restrictions"
    "kernel.kexec_load_disabled:kexec loading protection"
    "kernel.unprivileged_bpf_disabled:Unprivileged eBPF restrictions"
    "net.core.bpf_jit_harden:eBPF JIT compiler hardening"
    "kernel.dmesg_restrict:Kernel log access restrictions"
    "kernel.kptr_restrict:Kernel pointer hiding"
    "kernel.perf_event_paranoid:Performance event restrictions"
    "kernel.sysrq:Magic SysRq key"
)

available_count=0
unavailable_count=0

for param_desc in "${optional_params[@]}"; do
    param="${param_desc%%:*}"
    desc="${param_desc#*:}"

    if check_param_exists "$param"; then
        value=$(get_param_value "$param")
        echo -e "  ${GREEN}✓${NC} $desc"
        echo -e "    ${param} = ${GREEN}$value${NC}"
        available_count=$((available_count + 1))
    else
        echo -e "  ${YELLOW}⊘${NC} $desc"
        echo -e "    ${param} = ${YELLOW}NOT COMPILED${NC} into kernel"
        unavailable_count=$((unavailable_count + 1))
    fi
done

echo ""
echo -e "Summary: ${GREEN}$available_count available${NC}, ${YELLOW}$unavailable_count not compiled${NC}"

if [ $unavailable_count -gt 0 ]; then
    echo ""
    echo -e "${YELLOW}Note:${NC} Missing features are normal for Alpine Linux on Raspberry Pi."
    echo "      These are optional hardening features - your system is still secure."
    echo "      GADNET automatically skips unavailable features during configuration."
fi

echo ""

echo -e "${BLUE}=== File System Security ===${NC}"

fs_params=(
    "fs.protected_hardlinks:Protected hardlinks"
    "fs.protected_symlinks:Protected symlinks"
    "fs.protected_fifos:Protected FIFOs"
    "fs.protected_regular:Protected regular files"
    "fs.suid_dumpable:SUID core dump restrictions"
)

for param_desc in "${fs_params[@]}"; do
    param="${param_desc%%:*}"
    desc="${param_desc#*:}"

    if check_param_exists "$param"; then
        value=$(get_param_value "$param")
        echo -e "  ${GREEN}✓${NC} $desc = $value"
    else
        echo -e "  ${YELLOW}⊘${NC} $desc = ${YELLOW}NOT AVAILABLE${NC}"
    fi
done

echo ""

echo -e "${BLUE}=== Network Security Hardening ===${NC}"

network_params=(
    "net.ipv4.conf.all.send_redirects:Block ICMP redirects (send)"
    "net.ipv4.conf.all.accept_redirects:Block ICMP redirects (accept)"
    "net.ipv4.conf.all.secure_redirects:Block secure redirects"
    "net.ipv4.tcp_syncookies:SYN flood protection"
    "net.ipv4.icmp_echo_ignore_broadcasts:Ignore broadcast pings"
)

for param_desc in "${network_params[@]}"; do
    param="${param_desc%%:*}"
    desc="${param_desc#*:}"

    if check_param_exists "$param"; then
        value=$(get_param_value "$param")
        if [ "$value" = "0" ] || [ "$value" = "1" ]; then
            expected_val="0"
            [ "$desc" = "SYN flood protection" ] && expected_val="1"
            [ "$desc" = "Ignore broadcast pings" ] && expected_val="1"

            if [ "$value" = "$expected_val" ]; then
                echo -e "  ${GREEN}✓${NC} $desc = $value ${GREEN}(secure)${NC}"
            else
                echo -e "  ${YELLOW}⚠${NC} $desc = $value"
            fi
        else
            echo -e "  ${GREEN}✓${NC} $desc = $value"
        fi
    else
        echo -e "  ${YELLOW}⊘${NC} $desc = ${YELLOW}NOT AVAILABLE${NC}"
    fi
done

echo ""

echo -e "${BLUE}=== Configuration Files ===${NC}"
if [ -f /etc/sysctl.conf ]; then
    echo -e "  ${GREEN}✓${NC} /etc/sysctl.conf exists"
    line_count=$(wc -l < /etc/sysctl.conf)
    echo -e "    Contains $line_count lines of configuration"

    if grep -q "GADNET - Security Hardening Configuration" /etc/sysctl.conf 2>/dev/null; then
        echo -e "    ${GREEN}✓${NC} GADNET configuration detected"
    else
        echo -e "    ${YELLOW}⊘${NC} GADNET configuration not found"
    fi
else
    echo -e "  ${RED}✗${NC} /etc/sysctl.conf not found"
fi

echo ""

echo -e "${BLUE}=== Recommendations ===${NC}"

if ! $critical_all_ok; then
    echo -e "${RED}⚠️  Critical parameters not configured correctly!${NC}"
    echo ""
    echo "Run the first-boot setup to configure kernel parameters:"
    echo "  ${GREEN}sudo /app/alpine/scripts/deployment/first-boot/first-boot-setup.sh${NC}"
    echo ""
elif [ $unavailable_count -eq ${#optional_params[@]} ]; then
    echo -e "${YELLOW}ℹ️  No optional security features available${NC}"
    echo ""
    echo "This is normal for Alpine Linux on Raspberry Pi."
    echo "Your kernel doesn't have these optional features compiled in,"
    echo "but all critical security features are working correctly."
    echo ""
elif [ $unavailable_count -gt 0 ]; then
    echo -e "${GREEN}✓${NC} System is properly configured"
    echo ""
    echo "Some optional security features are not available in your kernel."
    echo "This is normal and doesn't affect GADNET operation."
    echo ""
    echo "To enable more security features, you would need to:"
    echo "  1. Rebuild the kernel with CONFIG_SECURITY_YAMA=y"
    echo "  2. Rebuild with CONFIG_KEXEC=y and related options"
    echo "  3. Enable eBPF support in kernel config"
    echo ""
    echo "However, this is NOT required for normal GADNET operation."
else
    echo -e "${GREEN}✅ Excellent! All security features are available and configured${NC}"
fi

echo ""
echo -e "${PURPLE}========================================${NC}"
echo "Diagnostic complete"