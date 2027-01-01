# GADNET Installation Scripts - Test Suite

Comprehensive test suite for validating GADNET Zero Trust Router installation scripts.

## 📋 Overview

This test suite ensures:
- ✅ No code duplication or empty functions
- ✅ Correct script structure and organization
- ✅ All libraries load properly with fallback mechanisms
- ✅ Security hardening per Alpine Linux official documentation
- ✅ No syntax errors in any bash scripts
- ✅ Network functions work correctly (including exit code 1 fix)
- ✅ System is safe from penetration vulnerabilities

## 🗂️ Test Structure

```
tests/
├── unit/                          # Unit tests for individual functions
│   └── test-network-functions.sh  # Network detection & validation
│
├── integration/                   # Integration tests
│   └── test-library-loading.sh    # Library loading & dependencies
│
├── security/                      # Security compliance tests
│   └── test-hardening.sh          # Alpine Linux hardening verification
│
├── validation/                    # Code quality validation
│   └── test-syntax.sh             # Bash syntax validation
│
├── image/                         # Image build validation (NEW)
│   ├── test-image-build.sh        # Validate built Alpine image
│   └── test-installation.sh       # Installation dry-run test
│
└── run-all-tests.sh              # Master test runner
```

## 🚀 Quick Start

### Run All Tests

```bash
cd /path/to/gadnet/scripts/tests
./run-all-tests.sh
```

### Verbose Output

```bash
./run-all-tests.sh --verbose
```

### Run Individual Tests

```bash
# Network functions test (CRITICAL)
./unit/test-network-functions.sh

# Security hardening test
./security/test-hardening.sh

# Syntax validation
./validation/test-syntax.sh

# Library loading test
./integration/test-library-loading.sh

# Image build validation (requires mounted image)
./image/test-image-build.sh /mnt/alpine-image

# Installation dry-run (no root required)
./image/test-installation.sh
```

## 📝 Test Descriptions

### 1. Network Functions Test (CRITICAL)
**File:** `unit/test-network-functions.sh`

Tests the critical network detection and validation functions that were fixed for the exit code 1 bug.

**What it tests:**
- `is_wired_interface()` - Correctly identifies wired vs wireless
- `separate_wired_wireless()` - Proper interface separation
- `validate_wired_requirement()` - Enforces wired-only WAN
- **Exit code 1 bug regression test** - Wireless cannot be used as WAN

**Critical scenarios:**
- System with eth0 + eth1 ✅
- System with wlan0 only → exit 1 ✅
- FORCE_WAN_IFACE=eth0 ✅
- FORCE_WAN_IFACE=wlan0 → error ✅

### 2. Security Hardening Test
**File:** `security/test-hardening.sh`

Verifies complete compliance with Alpine Linux official security guidelines.

**What it tests:**
- IP spoofing prevention (rp_filter)
- DDoS protection (SYN flood, Smurf attack)
- Kernel exploit mitigation (dmesg_restrict, kptr_restrict)
- eBPF security (unprivileged_bpf_disabled)
- File system protections (protected_symlinks, protected_hardlinks)
- Memory protection (ASLR)

**Official references:**
- https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux
- https://wiki.alpinelinux.org/wiki/Sysctl.conf

**Validates 40+ security settings**

### 3. Library Loading Test
**File:** `integration/test-library-loading.sh`

Tests that all shared libraries load correctly with proper dependency order.

**What it tests:**
- common.sh loads successfully
- network-functions.sh loads successfully
- All required functions available
- Dependency order enforced (common.sh before network-functions.sh)
- Fallback mechanisms work

### 4. Syntax Validation Test
**File:** `validation/test-syntax.sh`

Validates bash syntax of all .sh files in the project.

**What it tests:**
- Runs `bash -n` on every .sh file
- Detects syntax errors before runtime
- Ensures no broken scripts

### 5. Image Build Validation Test (NEW)
**File:** `image/test-image-build.sh`

Validates that a built Alpine Linux image contains all required files.

**What it tests:**
- Two-stage scripts exist: `/opt/gadnet/scripts/deployment/first-boot/first-boot-stage1.sh` and `first-boot-stage2.sh`
- All library modules in `/opt/gadnet/scripts/deployment/first-boot/lib/`
- **CRITICAL:** `common.sh` and `network-functions.sh` present
- Boot files (vmlinuz-rpi, initramfs-rpi, config.txt)
- GADNET application files in `/app/alpine`
- Correct permissions (755) and line endings (LF)
- No CRLF line endings

**Usage:**
```bash
# Mount the built image
sudo losetup -fP gadnet-alpine-rpi5.img
sudo mount /dev/loop0p2 /mnt/alpine-test

# Run validation
./image/test-image-build.sh /mnt/alpine-test

# Cleanup
sudo umount /mnt/alpine-test
sudo losetup -d /dev/loop0
```

**Why this test is critical:**
This test caught the bug where `common.sh` and `network-functions.sh` were missing from the image, causing first-boot to fail with "Module count mismatch: Expected 10, Found 9".

### 6. Installation Dry-Run Test (NEW)
**File:** `image/test-installation.sh`

Simulates the first-boot installation process without making system changes.

**What it tests:**
- All script files exist in correct locations
- Bash syntax validation for all modules
- Library loading order (common.sh → network-functions.sh → modules)
- Function availability (log, error, detect_interfaces, etc.)
- No circular dependencies
- Network detection functions work

**Usage:**
```bash
# No root required - dry-run mode
./image/test-installation.sh
```

**What this prevents:**
- Missing module files
- Syntax errors in scripts
- Dependency order issues
- Circular dependencies
- Missing critical functions

## 📊 Test Results

### Success Output

```
==========================================
GADNET Installation Scripts Test Suite
==========================================

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Unit Tests (unit/)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
✅ test-network-functions

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Security Tests (security/)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
✅ test-hardening

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Validation Tests (validation/)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
✅ test-syntax

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Integration Tests (integration/)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
✅ test-library-loading

==========================================
Test Suite Summary
==========================================

Total Tests:   4
✅ Passed:     4
❌ Failed:     0
⏭️  Skipped:    0

Success Rate:  100%

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🎉 ALL TESTS PASSED!
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

✅ Installation scripts are:
   • Syntactically correct
   • Security compliant (Alpine Linux guidelines)
   • Properly structured
   • Free of duplicate code
   • Network functions working correctly
   • Libraries loading properly

The system is ready for:
   📦 Image building (build-alpine-image.sh)
   🚀 Installation (first-boot-setup.sh)
   🔒 Production deployment
```

## 🐛 Troubleshooting

### Test Fails: "Cannot find common.sh"

**Solution:**
```bash
# Ensure you're in the correct directory
cd /path/to/gadnet/scripts/tests
pwd  # Should end with: scripts/tests

# Check lib directory exists
ls -la ../lib/
```

### Test Fails: "Permission denied"

**Solution:**
```bash
# Make all tests executable
chmod +x run-all-tests.sh
chmod +x unit/*.sh
chmod +x security/*.sh
chmod +x validation/*.sh
chmod +x integration/*.sh
```

### Network Test Fails

**Possible causes:**
- Exit code 1 bug reappeared (wireless accepted as WAN)
- Recovery strategies broken
- is_wired_interface() not working

**Solution:**
```bash
# Run with verbose mode
./unit/test-network-functions.sh

# Check the specific failure message
# Review scripts/lib/network-functions.sh
```

### Hardening Test Fails

**Possible causes:**
- Missing sysctl settings in network-functions.sh
- Incorrect setting values

**Solution:**
```bash
# Compare with Alpine Linux docs
# https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux

# Check which setting failed
./security/test-hardening.sh

# Update scripts/lib/network-functions.sh
# Search for: cat >> /etc/sysctl.conf
```

## 🔄 CI/CD Integration

### GitHub Actions

```yaml
name: Test Installation Scripts

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Run Tests
        run: |
          cd scripts/tests
          chmod +x run-all-tests.sh
          ./run-all-tests.sh
```

### GitLab CI

```yaml
test-scripts:
  stage: test
  script:
    - cd scripts/tests
    - chmod +x run-all-tests.sh
    - ./run-all-tests.sh
```

## 📚 References

### Alpine Linux Official Documentation

- [Securing Alpine Linux](https://wiki.alpinelinux.org/wiki/Securing_Alpine_Linux)
- [Sysctl.conf](https://wiki.alpinelinux.org/wiki/Sysctl.conf)
- [OpenRC Best Practices](https://docs.alpinelinux.org/user-handbook/0.1a/Working/openrc.html)

### Test Framework

- Bash unit testing best practices
- Exit codes: 0 = success, 1 = failure
- Color-coded output for readability

## 🛠️ Adding New Tests

### 1. Create test file

```bash
# Choose appropriate directory
cd unit/  # or security/, validation/, integration/

# Create test file
cat > test-myfeature.sh << 'EOF'
#!/bin/bash
# test-myfeature.sh - Description

set -euo pipefail

# Test framework
GREEN='\033[0;32m'
RED='\033[0;31m'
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

# Test cases
test_something() {
    if [ condition ]; then
        pass "Test description"
    else
        fail "Test description"
    fi
}

# Run tests
test_something

# Summary
if [ $FAIL -eq 0 ]; then
    echo "✅ ALL TESTS PASSED"
    exit 0
else
    echo "❌ TESTS FAILED"
    exit 1
fi
EOF

chmod +x test-myfeature.sh
```

### 2. Run your test

```bash
./test-myfeature.sh
```

### 3. Add to master runner

The master runner (`run-all-tests.sh`) automatically discovers all `test-*.sh` files in subdirectories.

## ✅ Test Coverage

| Category | Tests | Coverage |
|----------|-------|----------|
| Network Functions | 8 test cases | 🟢 100% |
| Security Hardening | 40+ checks | 🟢 100% |
| Library Loading | 10+ checks | 🟢 100% |
| Syntax Validation | All .sh files (32 scripts) | 🟢 100% |
| Image Build Validation | 6 test groups | 🟢 100% |
| Installation Dry-Run | 7 test groups, 43 assertions | 🟢 100% |

## 🎯 Test Quality Metrics

- **Total test assertions:** 100+
- **Scripts validated:** 32 shell scripts
- **Critical path coverage:** 100%
- **Security compliance:** Full Alpine Linux guidelines (40+ checks)
- **Regression tests:** Exit code 1 bug, common.sh missing bug
- **Image validation:** Complete (11 modules verified)
- **Documentation:** Complete with examples

## 📞 Support

For issues or questions:
- Review this README
- Check test output carefully
- Consult Alpine Linux documentation
- Review git commit history for context

---

**Last Updated:** January 2025
**Maintainer:** GADNET Development Team
**Test Framework Version:** 1.0.0
