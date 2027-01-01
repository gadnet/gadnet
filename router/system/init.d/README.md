# OpenRC Service Files for Alpine Linux

This directory contains OpenRC service files (init scripts) for the GADNET Alpine Zero Trust Router.

## CRITICAL WARNINGS

### ⚠️ POSIX Shell Compliance Required

**All service files MUST be POSIX sh compatible!**

Alpine Linux uses `/sbin/openrc-run` which executes services using POSIX sh (`/bin/sh`), **NOT bash**.

**DO NOT use bash-specific syntax:**
- ❌ Arrays: `local array=()`, `array+=(item)`, `${#array[@]}`
- ❌ Double parentheses: `((var++))`
- ❌ Bash test operators: `[[ ... ]]`
- ❌ Bash-only string operations

**Use POSIX-compliant alternatives:**
- ✅ String concatenation: `missing_files="$missing_files $item"`
- ✅ Arithmetic: `var=$((var + 1))`
- ✅ Single brackets: `[ ... ]`
- ✅ Word count: `echo $string | wc -w`

### 🗑️ Backup Files (.bak)

**NEVER commit `.bak` files to the repository!**

Backup files (`.bak`, `.old`, etc.) may contain:
- Outdated code with security vulnerabilities
- Bash-specific syntax incompatible with Alpine
- Broken dependencies or incorrect logic

**If you see `.bak` files:**
1. Review if they contain anything useful
2. Extract useful changes to the main file
3. **DELETE the `.bak` file**
4. Never deploy `.bak` files to production

**Historical Issue:**
- `overlay-check.bak` contained bash array syntax that caused syntax errors on Alpine
- This caused cascade failure: overlay-check → load-bridge-modules → gadnet → system boot failure

## Service Files

### Boot Runlevel (CRITICAL - Run Early)

These services run in the `boot` runlevel **before** the `default` runlevel:

| Service | Purpose | Dependencies |
|---------|---------|--------------|
| **mount-boot-media** | Mounts boot media (USB/SD) for overlay access | `localmount` |
| **overlay-check** | Verifies LBU overlay loaded correctly | `mount-boot-media` |
| **load-bridge-modules** | Loads kernel modules (bridge, br_netfilter) | `overlay-loaded` |

### Default Runlevel (Application Services)

These services run in the `default` runlevel after boot completes:

| Service | Purpose | Dependencies |
|---------|---------|--------------|
| **gadnet** | Main GADNET application (FastAPI/Uvicorn) | `overlay-loaded`, `redis`, `net`, `bridge-interfaces` |
| **bridge-interfaces** | Creates br-lan network bridge | `overlay-loaded`, `load-bridge-modules` |
| **iptables-base** | Base firewall rules | `overlay-loaded`, `bridge-interfaces` |
| **iptables-zones** | Zone-specific firewall rules | `gadnet` |
| **wifi-control** | Setup AP WiFi management | `overlay-loaded` |

### Special Services

| Service | Purpose | When Runs |
|---------|---------|-----------|
| **first-boot** | Pre-restart first-boot Stage 1 (runs `first-boot-stage1.sh`) | Boot runlevel on first boot only; self-removes after `.stage1-completed` flag appears |
| **first-boot-stage2** | Post-restart first-boot setup | Created by Stage 1, auto-runs after restart |

## Service Dependencies

```
mount-boot-media (boot)
    ↓
overlay-check (boot) → provides "overlay-loaded"
    ↓
load-bridge-modules (boot)
    ↓
bridge-interfaces (default)
    ↓
iptables-base (default)
    ↓
gadnet (default)
    ↓
iptables-zones (default)
```

### `after` vs `need` for `bridge-interfaces` (TBA-M-03)

`iptables-base` declares `after bridge-interfaces`, **not** `need
bridge-interfaces`. This is intentional and was audited as a
verified-safe pattern:

- `need` would block `iptables-base` start when `bridge-interfaces` is
  in `crashed` state (e.g. transient brcmfmac driver hiccup), leaving
  the router with **no firewall** until manual recovery.
- `after` keeps the boot-order constraint (we still run after
  bridge-interfaces tries to start) but tolerates the dependent service
  being degraded. We re-validate `br-lan` presence live in `start()`
  via `_verify_bridge_*` helpers and emit a clear `eerror` if the
  bridge is missing.

The trade-off is that *some* firewall rules (the `BR_LAN_IP`-keyed
gateway permissive ACCEPTs in the first-boot section) are silently
skipped when `br-lan` has no IP. The DROP-by-default chains still
load. This is preferable to a hard-failed boot that strands the router
without any iptables rules at all.

The same pattern applies to `dnsmasq-gadnet-setup` which uses `use
bridge-interfaces` (looser still) and live-validates `br-lan` UP +
addressed before binding.

### `keyword -shutdown` rationale (TBA-M-06)

Both `gadnet` and `dnsmasq-gadnet-setup` declare `keyword -shutdown`
to opt out of OpenRC's shutdown sequence. We rely on tmpfs unmount
(PID file in `/var/run` — see TBA-M-01) and SIGKILL during reboot
rather than running `stop()` because:

1. uvicorn / dnsmasq don't have shutdown hooks worth waiting for.
2. Running `stop()` during reboot races with sibling services on the
   same shutdown level — e.g. main `dnsmasq` starting up at the same
   time `dnsmasq-gadnet-setup` is being torn down, leading to "Address
   already in use" loops on 192.168.1.1:53.

If you ever need a graceful shutdown path (e.g. to flush a SQL write
queue), prefer a `pre-stop` hook that completes within ~1s rather
than removing `keyword -shutdown`.

Consequence: the app's lifespan teardown does not run on a reboot, so
anything it saves "on clean stop" is saved only on an app restart; a
reboot keeps what the periodic saves already put in Redis. That Redis
state reaches the next boot through `gadnet-shutdown-commit`, which
commits the overlay after Redis has stopped (2026-10-18).

## Installation

Services are deployed during:
1. **Image build**: `build-lib/gadnet-install.sh` (lines 210-242)
2. **First boot Stage 1**: `first-boot/lib/services/service-setup.sh`

## Testing Service Syntax

To verify a service file is POSIX-compliant:

```bash
# Method 1: sh syntax check
/bin/sh -n /etc/init.d/service-name

# Method 2: shellcheck with POSIX mode
shellcheck --shell=sh /etc/init.d/service-name

# Method 3: Test run (dry-run mode if available)
rc-service service-name status
```

## Common Issues

### Issue: Service fails with "syntax error near unexpected token"
**Cause:** Bash-specific syntax used in POSIX sh environment
**Solution:** Rewrite using POSIX-compliant alternatives (see warnings above)

### Issue: Service shows as "crashed" or "failed"
**Cause:** Dependency not satisfied (e.g., `overlay-loaded` not provided)
**Solution:** Check `rc-status boot` and `rc-status default` for failed dependencies

### Issue: Service enabled but doesn't run on boot
**Cause:** Runlevel symlink not in LBU overlay
**Solution:** Verify `/etc/runlevels/boot/service-name` exists and is in `lbu list`

## Development Guidelines

1. **Always test on Alpine Linux** - Ubuntu/Debian use bash by default
2. **Use `#!/sbin/openrc-run`** shebang for all service files
3. **Define dependencies** in `depend()` function
4. **Log to syslog** using `logger` command
5. **Use ebegin/eend** for user-friendly output
6. **Handle failures gracefully** - return proper exit codes
7. **Test in isolated environment** before deploying to production

## References

- [OpenRC Documentation](https://github.com/OpenRC/openrc)
- [Alpine Linux Service Management](https://wiki.alpinelinux.org/wiki/OpenRC)
- [POSIX Shell Specification](https://pubs.opengroup.org/onlinepubs/9699919799/utilities/V3_chap02.html)
