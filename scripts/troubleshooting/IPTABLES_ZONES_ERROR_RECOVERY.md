# iptables-zones Service Error Recovery Guide

## Error Description

**Error:** `etap 1 błąd gendepends.sh /etc/init.d/../conf.d/ip-tables-zones`

This error occurs during Stage 1 first-boot when trying to enable the `iptables-zones` service with `rc-update add iptables-zones default`.

## Root Cause

The error message shows OpenRC's `gendepends.sh` script looking for a file with the wrong name:
- **Expected:** `/etc/conf.d/iptables-zones` (no hyphen between "ip" and "tables")
- **Error shows:** `/etc/init.d/../conf.d/ip-tables-zones` (WITH hyphen)

This path resolves to `/etc/conf.d/ip-tables-zones` which doesn't exist.

**Possible causes:**
1. CRLF (Windows) line endings in source files causing parsing issues
2. File copied with wrong filename during installation
3. OpenRC version-specific parsing bug
4. Display/encoding issue on the console

## Fix #1: Check Actual Filenames (Most Common)

SSH into the Alpine system and verify what files actually exist:

```bash
# Check both directories for iptables-related files
ls -la /etc/init.d/ | grep -i iptable
ls -la /etc/conf.d/ | grep -i iptable

# You should see:
# /etc/init.d/iptables-base
# /etc/init.d/iptables-zones
# /etc/conf.d/iptables-base
# /etc/conf.d/iptables-zones
```

**If you see files with wrong names** (e.g., `ip-tables-zones` with hyphen):

```bash
# Rename the files to correct names
mv /etc/init.d/ip-tables-zones /etc/init.d/iptables-zones 2>/dev/null
mv /etc/conf.d/ip-tables-zones /etc/conf.d/iptables-zones 2>/dev/null

# Fix permissions
chmod 755 /etc/init.d/iptables-zones
chmod 644 /etc/conf.d/iptables-zones
chown root:root /etc/init.d/iptables-zones
chown root:root /etc/conf.d/iptables-zones

# Clear OpenRC dependency cache
rm -f /run/openrc/deptree*
rc-update -u

# Retry enabling the service
rc-update add iptables-zones default
```

## Fix #2: Line Ending Issues (CRLF)

If files exist with correct names but the error persists, check for CRLF line endings:

```bash
# Check if files have CRLF (Windows) line endings
file /etc/conf.d/iptables-zones
file /etc/init.d/iptables-zones

# If you see "CRLF line terminators", fix them:
sed -i 's/\r$//' /etc/conf.d/iptables-zones
sed -i 's/\r$//' /etc/init.d/iptables-zones

# Verify the fix
file /etc/conf.d/iptables-zones
# Should show: "ASCII text" (without "CRLF")

# Clear cache and retry
rm -f /run/openrc/deptree*
rc-update -u
rc-update add iptables-zones default
```

## Fix #3: Reinstall Service Files

If the above fixes don't work, manually reinstall the service files:

```bash
# Source the system configuration
. /etc/gadnet/system.conf

# Copy fresh files from deployment directory
cp "$GADNET_DEPLOYMENT_DIR/init.d/iptables-zones" /etc/init.d/iptables-zones
cp "$GADNET_DEPLOYMENT_DIR/conf.d/iptables-zones" /etc/conf.d/iptables-zones

# Fix line endings
sed -i 's/\r$//' /etc/init.d/iptables-zones
sed -i 's/\r$//' /etc/conf.d/iptables-zones

# Set correct permissions
chmod 755 /etc/init.d/iptables-zones
chmod 644 /etc/conf.d/iptables-zones
chown root:root /etc/init.d/iptables-zones
chown root:root /etc/conf.d/iptables-zones

# Verify installation
ls -la /etc/init.d/iptables-zones
ls -la /etc/conf.d/iptables-zones

# Clear cache and enable
rm -f /run/openrc/deptree*
rc-update -u
rc-update add iptables-zones default
```

## Fix #4: Manual Service Enablement

If `rc-update add` continues to fail, you can enable the service manually:

```bash
# Create symlink manually in default runlevel
mkdir -p /etc/runlevels/default
ln -sf /etc/init.d/iptables-zones /etc/runlevels/default/iptables-zones

# Verify it's enabled
rc-update show default | grep iptables-zones

# Test the service
rc-service iptables-zones start
rc-service iptables-zones status
```

## Verification

After applying any fix, verify the service is properly configured:

```bash
# 1. Check service is enabled
rc-update show default | grep iptables-zones
# Should show: "iptables-zones | default"

# 2. Check dependencies are valid
rc-depend iptables-zones
# Should show dependencies without errors

# 3. Test service manually
rc-service iptables-zones start
rc-service iptables-zones status

# 4. Check firewall rules were applied
iptables -t nat -L POSTROUTING -n | grep MASQUERADE
iptables -L FORWARD -n | grep 192.168
```

## Prevention (For Future Deployments)

The following fixes have been implemented in the codebase to prevent this error:

1. **CRLF Fix:** All source files in `router/system/conf.d/` now use Unix (LF) line endings
2. **Diagnostic Logging:** Added filename verification during installation in `install_service_files()`
3. **Pre-flight Checks:** Added verification before `rc-update add` in `service-setup.sh`

These changes should appear in the logs:
```
INFO: Installed conf.d files:
INFO:   - /etc/conf.d/iptables-zones
INFO: Verifying iptables-zones files before enabling service...
INFO: Pre-flight checks passed: both init.d and conf.d files exist
```

## Getting Help

If none of these fixes work:

1. **Collect diagnostic information:**
   ```bash
   # Save this output to a file
   {
       echo "=== File Listing ==="
       ls -la /etc/init.d/ | grep -i iptable
       ls -la /etc/conf.d/ | grep -i iptable
       echo ""
       echo "=== File Types ==="
       file /etc/init.d/iptables-zones 2>&1
       file /etc/conf.d/iptables-zones 2>&1
       echo ""
       echo "=== OpenRC Version ==="
       rc-update --version 2>&1
       echo ""
       echo "=== Service Content Check ==="
       head -20 /etc/init.d/iptables-zones 2>&1
       echo ""
       echo "=== Dependency Tree ==="
       rc-depend iptables-zones 2>&1
   } > /tmp/iptables-zones-diagnostics.txt

   cat /tmp/iptables-zones-diagnostics.txt
   ```

2. **Check logs:**
   ```bash
   tail -100 /var/log/gadnet/first-boot.log
   tail -100 /var/log/messages | grep -i iptables
   dmesg | grep -i iptables
   ```

3. **Report issue with:**
   - Contents of `/tmp/iptables-zones-diagnostics.txt`
   - Relevant log excerpts showing the error
   - Alpine Linux version: `cat /etc/alpine-release`
   - OpenRC version: `rc-update --version`

## Related Files

- Source files: `router/system/init.d/iptables-zones`
- Source config: `router/system/conf.d/iptables-zones`
- Installation: `router/system/first-boot/first-boot-stage1.sh`
- Service setup: `router/system/first-boot/lib/services/service-setup.sh`
