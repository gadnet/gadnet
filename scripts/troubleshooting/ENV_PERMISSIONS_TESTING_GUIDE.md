# .env Permission Auto-Fix Testing Guide

## Overview

This guide helps you test the automatic permission fixing functionality for .env file access issues on Raspberry Pi deployments.

## What Was Fixed

The following enhancements were added to automatically handle permission errors:

### 1. Python Auto-Fix (`api/core/env_initializer.py`)
- **New function**: `fix_env_permissions()` - Automatically diagnoses and fixes permission issues
- **Enhanced**: `_load_env_file()` - Now attempts auto-fix when permission errors are detected
- **Handles**:
  - Missing or broken symlinks
  - Incorrect file permissions (640 root:gadnet)
  - User not in correct group
  - Missing config.env file

### 2. Shell Script Auto-Fix (`router/system/init.d/gadnet`)
- **New function**: `fix_secrets_permissions()` - Bash equivalent of Python auto-fix
- **Enhanced**: Service startup validation - Attempts fixes before failing
- **Handles**:
  - User group membership issues
  - File permission problems
  - Broken symlinks
  - Ownership issues

### 3. Diagnostic Tool (`scripts/troubleshooting/diagnose-env-permissions.sh`)
- **New script**: Comprehensive diagnostic and repair tool
- **Usage**:
  - `./diagnose-env-permissions.sh` - Diagnostic mode (no changes)
  - `./diagnose-env-permissions.sh --fix` - Auto-fix mode
- **Features**:
  - Colorized output
  - Detailed diagnostics
  - Automatic repair capability
  - Summary reporting

## Testing Scenarios

### Scenario 1: Missing User in Group

**Simulate the problem:**
```bash
# On Raspberry Pi, run as root:
sudo gpasswd -d gadnet gadnet
```

**Expected behavior:**
1. Service fails to start with permission error
2. Auto-fix detects the issue
3. Adds user back to group automatically
4. Service starts successfully

**Test commands:**
```bash
# Check current state
id gadnet

# Try starting service
sudo rc-service gadnet start

# Check logs
tail -f /var/log/gadnet/stderr.log

# Verify fix
id gadnet | grep gadnet
```

**Expected output in logs:**
```
🔧 Checking and fixing secrets permissions...
  Fixing: Adding gadnet user to gadnet group...
  ✓ Added gadnet to gadnet group
✅ Fixed 1 permission issue(s)
```

---

### Scenario 2: Wrong Permissions on config.env

**Simulate the problem:**
```bash
# On Raspberry Pi, run as root:
sudo chmod 600 /etc/gadnet/config.env
```

**Expected behavior:**
1. Service detects incorrect permissions (600 instead of 640)
2. Auto-fix changes permissions to 640
3. Service starts successfully

**Test commands:**
```bash
# Check current permissions
ls -la /etc/gadnet/config.env

# Try starting service
sudo rc-service gadnet start

# Verify fix
ls -la /etc/gadnet/config.env
# Should show: -rw-r----- 1 root gadnet ... /etc/gadnet/config.env
```

**Expected output:**
```
⚠️  Permission issues detected - attempting automatic fix...
🔧 Checking and fixing secrets permissions...
  Fixing: Setting permissions on config.env to 640...
  ✓ Set permissions to 640
✅ Permission issues fixed automatically
```

---

### Scenario 3: Wrong Ownership on config.env

**Simulate the problem:**
```bash
# On Raspberry Pi, run as root:
sudo chown gadnet:gadnet /etc/gadnet/config.env
```

**Expected behavior:**
1. Service detects incorrect ownership
2. Auto-fix changes to root:gadnet
3. Service starts successfully

**Test commands:**
```bash
# Check ownership
ls -la /etc/gadnet/config.env

# Try starting service
sudo rc-service gadnet start

# Verify fix
ls -la /etc/gadnet/config.env
# Should show: -rw-r----- 1 root gadnet
```

---

### Scenario 4: Missing Symlink

**Simulate the problem:**
```bash
# On Raspberry Pi, run as root:
sudo rm /opt/gadnet/.env
```

**Expected behavior:**
1. Service detects missing symlink
2. Auto-fix recreates symlink with correct target and ownership
3. Service starts successfully

**Test commands:**
```bash
# Verify symlink is missing
ls -la /opt/gadnet/.env

# Try starting service
sudo rc-service gadnet start

# Verify fix
ls -la /opt/gadnet/.env
# Should show: lrwxrwxrwx 1 gadnet gadnet ... /opt/gadnet/.env -> /etc/gadnet/config.env
```

---

### Scenario 5: Broken Symlink (Wrong Target)

**Simulate the problem:**
```bash
# On Raspberry Pi, run as root:
sudo rm /opt/gadnet/.env
sudo ln -s /tmp/wrong-target /opt/gadnet/.env
```

**Expected behavior:**
1. Service detects symlink pointing to wrong location
2. Auto-fix removes bad symlink
3. Auto-fix creates correct symlink
4. Service starts successfully

**Test commands:**
```bash
# Create bad symlink
sudo rm /opt/gadnet/.env
sudo ln -s /tmp/wrong /opt/gadnet/.env
readlink /opt/gadnet/.env
# Shows: /tmp/wrong

# Try starting service
sudo rc-service gadnet start

# Verify fix
readlink /opt/gadnet/.env
# Should show: /etc/gadnet/config.env
```

---

### Scenario 6: Combined Issues (Multiple Problems)

**Simulate the problem:**
```bash
# On Raspberry Pi, run as root:
sudo gpasswd -d gadnet gadnet
sudo chmod 600 /etc/gadnet/config.env
sudo chown gadnet:gadnet /etc/gadnet/config.env
sudo rm /opt/gadnet/.env
```

**Expected behavior:**
1. Service detects all four issues
2. Auto-fix resolves them one by one
3. Summary shows all fixes applied
4. Service starts successfully

**Test commands:**
```bash
# Create all problems at once
sudo gpasswd -d gadnet gadnet && \
sudo chmod 600 /etc/gadnet/config.env && \
sudo chown gadnet:gadnet /etc/gadnet/config.env && \
sudo rm /opt/gadnet/.env

# Verify problems exist
id gadnet | grep -q gadnet || echo "User not in group"
ls -la /etc/gadnet/config.env
ls -la /opt/gadnet/.env 2>&1 | grep -q "No such file" && echo "Symlink missing"

# Try starting service
sudo rc-service gadnet start

# Verify all fixes
id gadnet | grep gadnet
ls -la /etc/gadnet/config.env
ls -la /opt/gadnet/.env
```

**Expected output:**
```
⚠️  Permission issues detected - attempting automatic fix...
🔧 Checking and fixing secrets permissions...
  Fixing: Adding gadnet user to gadnet group...
  ✓ Added gadnet to gadnet group
  Fixing: Setting permissions on config.env to 640...
  ✓ Set permissions to 640
  Fixing: Setting ownership on config.env to root:gadnet...
  ✓ Set ownership to root:gadnet
  Fixing: Creating/fixing symlink...
  ✓ Symlink created/fixed
✅ Fixed 4 permission issue(s)
✅ Permission issues fixed automatically
✓ Secrets file validated and accessible
```

---

## Using the Diagnostic Tool

### Diagnostic Mode (Read-Only)

```bash
# Run without making any changes
cd /opt/gadnet
sudo ./scripts/troubleshooting/diagnose-env-permissions.sh
```

**Output example:**
```
==========================================================================
GADNET .env Permission Diagnostic Tool
==========================================================================

ℹ Running in DIAGNOSTIC mode - no changes will be made
ℹ To apply fixes automatically, run: sudo ./diagnose-env-permissions.sh --fix

==========================================================================
1. Platform Detection
==========================================================================

✓ Detected: Alpine Linux v3.18
ℹ This diagnostic tool is designed for Alpine Linux deployments

==========================================================================
2. User and Group Validation
==========================================================================

✓ User 'gadnet' exists
ℹ UID: 1000
ℹ Primary GID: 1000
ℹ Groups: gadnet
✓ User 'gadnet' is in group 'gadnet'
✓ Group 'gadnet' exists

[... more output ...]

==========================================================================
Diagnostic Summary
==========================================================================

Total issues found: 0

✓ No issues detected - permissions are correctly configured!
```

### Auto-Fix Mode

```bash
# Run with automatic fixes
cd /opt/gadnet
sudo ./scripts/troubleshooting/diagnose-env-permissions.sh --fix
```

**Output with fixes:**
```
==========================================================================
GADNET .env Permission Diagnostic Tool
==========================================================================

ℹ Running in FIX mode - will attempt automatic repairs

[... diagnostic output ...]

✗ User 'gadnet' is NOT in group 'gadnet'
🔧 Attempting to fix: Add user to group
✓ Fixed: Add user to group

✗ Permissions: 600 (expected: 640)
🔧 Attempting to fix: Set permissions to 640
✓ Fixed: Set permissions to 640

==========================================================================
Diagnostic Summary
==========================================================================

Total issues found: 2
Issues fixed: 2
Issues remaining: 0

✓ All issues have been resolved!
ℹ Restart gadnet service: sudo rc-service gadnet restart
```

---

## Python-Level Testing

### Test Environment Initializer Directly

```python
# On Raspberry Pi, as gadnet user:
cd /opt/gadnet
source venv/bin/activate
python3

# In Python shell:
from api.core.env_initializer import EnvironmentInitializer

env_init = EnvironmentInitializer()

# Test permission fixing
success, message = env_init.fix_env_permissions()
print(f"Success: {success}")
print(f"Message: {message}")

# Test loading .env
env_init._load_env_file()

# Check if critical secrets loaded
import os
print("JWT_SECRET_KEY loaded:", bool(os.getenv('JWT_SECRET_KEY')))
```

### Test with Permission Error

```bash
# Simulate permission error
sudo chmod 600 /etc/gadnet/config.env

# Run Python test
cd /opt/gadnet
sudo -u gadnet venv/bin/python3 -c "
from api.core.env_initializer import EnvironmentInitializer
env = EnvironmentInitializer()
# Should trigger auto-fix in _load_env_file()
"
```

---

## Integration Testing

### Full Service Restart Test

```bash
# Stop service
sudo rc-service gadnet stop

# Simulate multiple issues
sudo gpasswd -d gadnet gadnet
sudo chmod 600 /etc/gadnet/config.env
sudo rm /opt/gadnet/.env

# Start service (should auto-fix all issues)
sudo rc-service gadnet start

# Verify service is running
sudo rc-service gadnet status

# Check API health
curl http://localhost:8001/health

# Verify logs show fixes
tail -n 50 /var/log/gadnet/stderr.log | grep -E "(Fixed|Permission)"
```

### Expected successful startup log:
```
🔧 Checking and fixing secrets permissions...
  ✓ Added gadnet to gadnet group
  ✓ Set permissions to 640
  ✓ Symlink created/fixed
✅ Fixed 3 permission issue(s)
✅ Permission issues fixed automatically
✓ Secrets file validated and accessible
🚀 ENVIRONMENT SECURITY INITIALIZATION - gadnet.pl
✅ All secrets are secure and ready!
```

---

## Troubleshooting Test Failures

### If auto-fix doesn't work:

1. **Check if running as root:**
   ```bash
   whoami  # Should be root for service start
   ```

2. **Check if config.env exists:**
   ```bash
   ls -la /etc/gadnet/config.env
   # If missing, run first-boot setup
   ```

3. **Check logs for detailed errors:**
   ```bash
   tail -f /var/log/gadnet/stderr.log
   ```

4. **Run diagnostic tool:**
   ```bash
   sudo ./scripts/troubleshooting/diagnose-env-permissions.sh
   ```

5. **Manual verification:**
   ```bash
   # Verify all permissions manually
   id gadnet                                    # User should be in gadnet group
   ls -la /etc/gadnet/config.env                # Should be: -rw-r----- root gadnet
   ls -la /opt/gadnet/.env                      # Should be: lrwx... gadnet gadnet -> /etc/gadnet/config.env
   sudo -u gadnet test -r /opt/gadnet/.env && echo "CAN READ" || echo "CANNOT READ"
   ```

---

## Verification Checklist

After running tests, verify:

- [ ] `id gadnet` shows user is in gadnet group
- [ ] `/etc/gadnet/config.env` has permissions `640` and ownership `root:gadnet`
- [ ] `/opt/gadnet/.env` is a symlink pointing to `/etc/gadnet/config.env`
- [ ] `/opt/gadnet/.env` has ownership `gadnet:gadnet`
- [ ] `sudo -u gadnet test -r /opt/gadnet/.env` succeeds
- [ ] `sudo rc-service gadnet start` succeeds without errors
- [ ] `curl http://localhost:8001/health` returns successful response
- [ ] Service logs show no permission errors

---

## Quick Test Script

Save this as `test-permission-autofix.sh`:

```bash
#!/bin/bash
# Quick permission auto-fix tester

echo "=== Testing Permission Auto-Fix ==="
echo ""

# Function to test a scenario
test_scenario() {
    local name="$1"
    local setup="$2"

    echo "Testing: $name"
    echo "Setting up problem..."
    eval "$setup"

    echo "Starting service..."
    if sudo rc-service gadnet restart 2>&1 | tee /tmp/gadnet-test.log | grep -q "Permission issues fixed"; then
        echo "✓ Auto-fix succeeded for: $name"
        return 0
    else
        echo "✗ Auto-fix failed for: $name"
        cat /tmp/gadnet-test.log
        return 1
    fi
}

# Test 1: User not in group
test_scenario "User not in group" "sudo gpasswd -d gadnet gadnet"

# Test 2: Wrong permissions
test_scenario "Wrong permissions" "sudo chmod 600 /etc/gadnet/config.env"

# Test 3: Missing symlink
test_scenario "Missing symlink" "sudo rm /opt/gadnet/.env"

# Test 4: All issues combined
test_scenario "Multiple issues" "sudo gpasswd -d gadnet gadnet && sudo chmod 600 /etc/gadnet/config.env && sudo rm /opt/gadnet/.env"

echo ""
echo "=== All Tests Complete ==="
```

Run with: `sudo bash test-permission-autofix.sh`

---

## Success Criteria

The auto-fix implementation is working correctly if:

1. ✅ All simulated permission errors are automatically fixed
2. ✅ Service starts successfully after each test scenario
3. ✅ No manual intervention is required
4. ✅ Diagnostic tool reports 0 remaining issues after --fix
5. ✅ Logs clearly show which issues were detected and fixed
6. ✅ API responds successfully to health check requests

---

## Deployment Notes

When deploying this fix to production:

1. **Backup current configuration:**
   ```bash
   sudo cp /etc/gadnet/config.env /etc/gadnet/config.env.backup
   ```

2. **Deploy updated files:**
   - `api/core/env_initializer.py`
   - `router/system/init.d/gadnet`
   - `scripts/troubleshooting/diagnose-env-permissions.sh`

3. **Set execute permissions:**
   ```bash
   sudo chmod +x /opt/gadnet/scripts/troubleshooting/diagnose-env-permissions.sh
   sudo chmod +x /etc/init.d/gadnet
   ```

4. **Run diagnostic before restart:**
   ```bash
   sudo /opt/gadnet/scripts/troubleshooting/diagnose-env-permissions.sh
   ```

5. **Restart service:**
   ```bash
   sudo rc-service gadnet restart
   ```

6. **Verify successful start:**
   ```bash
   sudo rc-service gadnet status
   curl http://localhost:8001/health
   ```

---

## Support

If you encounter issues not covered by this guide:

1. Run the diagnostic tool: `sudo ./scripts/troubleshooting/diagnose-env-permissions.sh`
2. Check service logs: `tail -n 100 /var/log/gadnet/stderr.log`
3. Verify file structure: Review the output of diagnostic tool
4. Check system logs: `sudo dmesg | tail -n 50`

For persistent issues, collect:
- Output of diagnostic tool
- Service logs from /var/log/gadnet/
- Output of `id gadnet`
- Output of `ls -laR /etc/gadnet/ /opt/gadnet/.env`
