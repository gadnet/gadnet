#!/bin/bash

CVE_SCAN_ENABLED="${CVE_SCAN_ENABLED:-true}"
CVE_REPORT_DIR="${CVE_REPORT_DIR:-${BUILD_DIR:-/tmp}/security-reports}"
ALPINE_SECURITY_SCAN_STATUS=unknown

_dependency_audit_python() {
    local candidate root
    for root in "${PROJECT_ROOT:-}" "${GADNET_MAIN_CHECKOUT:-}"; do
        [[ -n "$root" ]] || continue
        for candidate in "$root/.venv-wsl/bin/python3" "$root/.sbom-venv-linux/bin/python3"; do
            if [[ -x "$candidate" ]] && "$candidate" -m pip_audit --version >/dev/null 2>&1; then
                printf '%s' "$candidate"
                return 0
            fi
        done
    done
    for candidate in python3 python; do
        if command -v "$candidate" >/dev/null 2>&1 && \
            "$candidate" -m pip_audit --version >/dev/null 2>&1; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    return 1
}

scan_python_cves() {
    local root="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
    if [[ "$CVE_SCAN_ENABLED" != "true" ]]; then
        warn "Dependency audit unavailable: CVE_SCAN_ENABLED=false"
        return 2
    fi
    local py
    if ! py=$(_dependency_audit_python); then
        error "Dependency audit unavailable: Python with pip-audit is missing"
        return 2
    fi
    mkdir -p "$CVE_REPORT_DIR" || return 2
    log "Auditing exact production locks (router and Browser Relay)..."
    "$py" "$root/scripts/dependency_audit.py" --project-root "$root" \
        --report "$CVE_REPORT_DIR/dependency-audit.json"
}

dependency_publication_gate() {
    local rc=0
    scan_python_cves || rc=$?
    local py root
    root="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
    if ! py=$(_dependency_audit_python) || ! "$py" "$root/scripts/vendor_forge.py" --check; then
        _ah_warn "Vendored cryptography could not be verified"
        rc=2
    fi
    if [[ "$ALPINE_SECURITY_SCAN_STATUS" != clean ]]; then
        _ah_warn "Alpine package check unavailable; publication cannot be verified"
        rc=2
    fi
    if (( rc == 0 )); then
        return 0
    fi
    local detail="Dependency advisories remain; see $CVE_REPORT_DIR/dependency-audit.json"
    (( rc == 2 )) && detail="Dependency audit unavailable; publication cannot be verified"
    _cve_record_verdict "unfit:dependency-audit" "$detail"
    _ah_warn "$detail"
    _cve_gate_stop_or_continue publication "Repair the locks or scanner and rebuild before publishing."
}

scan_alpine_cves() {
    ALPINE_SECURITY_SCAN_STATUS=error

    if [[ "$CVE_SCAN_ENABLED" != "true" ]]; then
        warn "Alpine package check disabled; result is unavailable"
        return 2
    fi

    if [[ -z "${MOUNT_DIR:-}" ]] || [[ ! -d "$MOUNT_DIR" ]]; then
        warn "  ⚠️  Cannot scan Alpine packages - MOUNT_DIR not available"
        return 2
    fi

    log "Checking Alpine packages for security updates..."

    mkdir -p "$CVE_REPORT_DIR"
    local report_file
    report_file="${CVE_REPORT_DIR}/alpine-security-report-$(date +%Y%m%d-%H%M%S).txt"

    local pending_upgrades simulation
    if ! simulation=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk upgrade --simulate 2>&1); then
        error "Alpine package check failed: $simulation"
        return 2
    fi
    pending_upgrades=$(printf '%s\n' "$simulation" | grep -E "(^|[[:space:]])(Upgrading|Installing|Purging) " || true)

    if [[ -n "$pending_upgrades" ]]; then
        {
            echo "Alpine Pending Upgrades Check - $(date)"
            echo "=========================================="
            echo "All pending upgrades are potentially security-relevant."
            echo ""
            echo "$pending_upgrades"
        } > "$report_file"

        local update_count
        update_count=$(echo "$pending_upgrades" | wc -l)
        warn "  ⚠️  $update_count Alpine package(s) have upgrades available (potentially security-relevant)"
        info "     Report: $report_file"
    else
        info "  ✓ All Alpine packages are at latest available version"
    fi

    local installed_packages
    installed_packages="${CVE_REPORT_DIR}/alpine-packages-$(date +%Y%m%d-%H%M%S).txt"
    if ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk list --installed > "$installed_packages"; then
        error "Alpine installed-package inventory unavailable"
        return 2
    fi
    if [[ ! -s "$installed_packages" ]]; then
        error "Alpine installed-package inventory is empty"
        return 2
    fi
    info "  ✓ Package list saved: $installed_packages"
    ALPINE_SECURITY_SCAN_STATUS=clean
    return 0
}

check_known_vulnerabilities() {
    log "Checking for known vulnerable package versions..."

    declare -A KNOWN_VULNERABLE=(
        ["log4j"]="2\.[0-9]\.[0-9]$|2\.1[0-4]\."
        ["pillow"]="^[0-8]\."
        ["cryptography"]="^[0-2]\.|^3\.[0-3]\."
    )

    local found_vulnerable=false

    for package in "${!KNOWN_VULNERABLE[@]}"; do
        local pattern="${KNOWN_VULNERABLE[$package]}"
        local requirements_file="${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}/requirements.txt"

        if [[ -f "$requirements_file" ]]; then
            local version
            version=$(grep -i "^${package}[=>~]" "$requirements_file" 2>/dev/null | \
                sed 's/.*[=>~]=\([0-9.]*\).*/\1/' | head -1)

            if [[ -n "$version" ]] && echo "$version" | grep -qE "$pattern"; then
                error "  ❌ Known vulnerable: $package==$version"
                found_vulnerable=true
            fi
        fi
    done

    if [[ "$found_vulnerable" == "true" ]]; then
        error "  ❌ Found packages with known vulnerabilities"
        return 1
    fi

    info "  ✓ No known vulnerable package versions detected"
    return 0
}

generate_security_report() {
    log "Generating security report..."

    mkdir -p "$CVE_REPORT_DIR"
    local report_file
    report_file="${CVE_REPORT_DIR}/security-summary-$(date +%Y%m%d-%H%M%S).md"

    cat > "$report_file" << EOF
# GADNET Build Security Report

**Generated:** $(date '+%Y-%m-%d %H:%M:%S')
**Build Environment:** ${ENVIRONMENT:-Unknown}
**Alpine Version:** ${ALPINE_VERSION:-Unknown}

## Scan Configuration

- CVE Scanning: ${CVE_SCAN_ENABLED}
- Python publication policy: every exact production lock must have a successful, clean audit

## Scan Results

### Python Packages
Exact dependency inventory and scan status: ${CVE_REPORT_DIR}/dependency-audit.json

### Alpine Packages
$(find "$CVE_REPORT_DIR" -maxdepth 1 -type f -name 'alpine-security-report-*.txt' | wc -l) scan(s) performed

## Recommendations

1. Review any identified vulnerabilities
2. Update packages with known CVEs when patches are available
3. Monitor Alpine security announcements: https://alpinelinux.org/posts/
4. Monitor Python security advisories: https://pypi.org/security/

---
*Report generated by GADNET build system*
EOF

    info "  ✓ Security report: $report_file"
}

run_security_scan() {
    if [[ "$CVE_SCAN_ENABLED" != "true" ]]; then
        info "  ℹ️  Security scanning disabled"
        return 0
    fi

    log "🔒 Running security vulnerability scans..."

    local scan_failures=0

    check_known_vulnerabilities || scan_failures=$((scan_failures + 1))
    scan_python_cves || scan_failures=$((scan_failures + 1))
    generate_security_report

    if [[ "$scan_failures" -gt 0 ]]; then
        error "  ❌ $scan_failures security scan(s) reported issues"
        return 1
    fi

    log "✅ Security scans completed"
    return 0
}

run_post_install_security_scan() {
    if [[ "$CVE_SCAN_ENABLED" != "true" ]]; then
        return 0
    fi

    log "🔒 Running post-installation security verification..."

    scan_alpine_cves || return $?
    generate_security_report

    log "✅ Post-installation security scan completed"
}

