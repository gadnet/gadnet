# GADNET Scripts Documentation

See the [repository structure](../STRUCTURE.md) for shared scripts, [image building](../image/build-alpine-image.sh), [first-boot sources](../router/system/first-boot), and [router service scripts](../router/scripts/service).

---

## Primary Installation Scripts

These scripts are used during the main GADNET installation process:

### Deployment Scripts (`scripts/deployment/`)

#### **alpine-zero-trust-install.sh**
- **Purpose**: Main installer that orchestrates the entire GADNET deployment
- **Usage**: Called by `deploy.sh` (entry point)
- **Context**: Runs on Alpine Linux during first-boot
- **Key Functions**:
  - Deploys libraries to `/opt/gadnet/scripts/lib/`
  - Deploys templates (init.d, modules-load.d, sysctl.d)
  - Deploys `system.conf`
  - Launches `first-boot-stage1.sh`

#### **first-boot-stage1.sh**
- **Purpose**: Pre-restart configuration (14 phases)
- **Usage**: Automatically executed by `alpine-zero-trust-install.sh`
- **Context**: First boot, before system restart
- **Phases**: System requirements, hostname, hardware config, users, certificates, network (WAN), Redis, Python app, services, LBU commit

#### **first-boot-stage2.sh**
- **Purpose**: Post-restart configuration (12 phases)
- **Usage**: Automatically executed after restart via init service
- **Context**: After system restart, completes setup
- **Phases**: Stage 1 validation, network interfaces, bridges, Redis startup, firewall, GADNET app, zone bridges, additional services, health checks, finalization

#### **build-alpine-image.sh**
- **Purpose**: Builds bootable Alpine Linux image for Raspberry Pi 5
- **Usage**: `sudo bash image/build-alpine-image.sh`
- **Context**: Run on Linux build machine (NOT on target device)
- **Requirements**: Root access, internet connection, 4GB+ SD card

#### **health-check.sh**
- **Purpose**: Comprehensive system health validation
- **Usage**: Called by `first-boot-stage2.sh` (Phase 11)
- **Context**: Post-installation health verification
- **Checks**: Network connectivity, services, file permissions, Redis, GADNET API

---

## Utility Scripts

### Deployment Utilities

#### **preflight-check.sh**
- **Purpose**: Pre-deployment validation and environment checking
- **Usage**: `bash router/scripts/validation/preflight-check.sh`
- **Context**: Run BEFORE starting deployment to verify prerequisites
- **When to Use**: Before running build-alpine-image.sh to ensure all dependencies are met
- **Checks**: Required tools, file structure, permissions

#### **validate-line-endings.sh** (deployment)
- **Purpose**: Validates deployment files have Unix (LF) line endings, not Windows (CRLF)
- **Usage**: `bash image/tools/validate-line-endings.sh`
- **Context**: Pre-deployment validation (checks CRLF in deployment files only)
- **When to Use**: Before deployment to ensure files have correct Unix line endings
- **Checks**: first-boot scripts, init.d, modules-load.d, sysctl.d for CRLF issues

#### **test-boot-sequence.sh**
- **Purpose**: Tests and validates the boot sequence in development
- **Usage**: `./scripts/tests/test-boot-sequence.sh`
- **Context**: Development/testing only
- **When to Use**: During development to test boot flow without full deployment

#### **validate-system-conf.sh**
- **Purpose**: Validates system.conf configuration file
- **Usage**: `bash router/scripts/validation/validate-system-conf.sh`
- **Context**: Configuration validation utility
- **When to Use**: After editing system.conf to verify syntax and values

#### **verify-redis-boot.sh**
- **Purpose**: Verifies Redis starts correctly on boot
- **Usage**: `./router/scripts/maintenance/verify-redis-boot.sh`
- **Context**: Post-installation verification
- **When to Use**: Troubleshooting Redis autostart issues

#### **post-reboot-health-check.sh**
- **Purpose**: Health check specifically for post-reboot validation
- **Usage**: `bash router/scripts/validation/post-reboot-health-check.sh`
- **Context**: Post-reboot verification
- **When to Use**: After system restart to verify services started correctly
- **Note**: May overlap with health-check.sh

#### **gadnet-log-sync.sh**
- **Purpose**: Syncs GADNET logs to persistent storage
- **Usage**: `./router/scripts/maintenance/gadnet-log-sync.sh`
- **Context**: Log management utility
- **When to Use**: If logs need to be synced to external storage or backup location

---

### System Maintenance Utilities

#### **check-network-services.sh** (`router/scripts/network/`)
- **Purpose**: Diagnostic tool for network service status
- **Usage**: `./router/scripts/network/check-network-services.sh`
- **Context**: Post-installation diagnostics
- **When to Use**: Troubleshooting network connectivity or service issues
- **Checks**: Network interfaces, bridges, services, connectivity

#### **fix-env-permissions.sh** (`scripts/tools/`)
- **Purpose**: Fixes permissions on environment files
- **Usage**: `./scripts/tools/fix-env-permissions.sh`
- **Context**: Troubleshooting/maintenance utility
- **When to Use**: If config.env or other environment files have incorrect permissions
- **Fixes**: Sets correct ownership (root:gadnet) and permissions (640) on `/etc/gadnet/config.env`

#### **fix-network-autostart.sh** (`router/scripts/network/`)
- **Purpose**: Fixes network service autostart issues
- **Usage**: `./router/scripts/network/fix-network-autostart.sh`
- **Context**: Troubleshooting/maintenance utility
- **When to Use**: If network services fail to start on boot
- **Fixes**: Re-enables network-related OpenRC services

---

## Development Scripts (`dev/scripts/`)

#### **validate-source-tree.sh** (development)
- **Purpose**: Full project source-tree and dependency validation
- **Usage**: `./scripts/development/validate-source-tree.sh`
- **Context**: Development environment validation (comprehensive check)
- **When to Use**: During development to verify entire project structure
- **Checks**: API structure, Python requirements, version consistency, duplications, CRLF in all scripts

#### **setup-dev.sh**
- **Purpose**: Sets up development environment
- **Usage**: `./scripts/development/setup-dev.sh`
- **Context**: Developer workstation setup
- **When to Use**: First time setting up development environment

#### **start_gadnet.sh**
- **Purpose**: Starts GADNET application in development mode
- **Usage**: `./scripts/development/start_gadnet.sh`
- **Context**: Local development server
- **When to Use**: Testing GADNET application locally

---

## Testing Scripts (`scripts/tests/`)

All scripts in this directory are for automated testing. See `scripts/tests/README.md` for details.

Key scripts:
- **run-all-tests.sh**: Runs complete test suite
- **test-*.sh**: Individual test scripts for specific components

---

## Diagnostic Scripts (`scripts/diagnostics/`)

#### **check-*.sh**
- **Purpose**: Various diagnostic checks (network, services, overlay, etc.)
- **Usage**: `./scripts/diagnostics/check-<component>.sh`
- **Context**: Troubleshooting and diagnostics
- **When to Use**: Investigating specific system issues

#### **redis-*.sh**
- **Purpose**: Redis-specific diagnostics
- **Usage**: `./scripts/diagnostics/redis-<operation>.sh`
- **Context**: Redis troubleshooting
- **When to Use**: Debugging Redis connectivity or configuration issues

#### **startup-troubleshoot.sh**
- **Purpose**: Diagnoses startup and service issues
- **Usage**: `./scripts/diagnostics/startup-troubleshoot.sh`
- **Context**: Boot/startup troubleshooting
- **When to Use**: If system fails to complete first-boot or services don't start

---

## Router Maintenance Scripts (`router/scripts/maintenance/`)

- **Purpose**: System maintenance and cleanup utilities
- **Usage**: Run individually as needed for maintenance tasks
- **Context**: Ongoing system maintenance

---

## Security Scripts (`scripts/security/`)

- **Purpose**: Security-related utilities (certificate management, etc.)
- **Usage**: Run as needed for security operations
- **Context**: Security management and certificate operations

---

## Build Libraries (`image/build-lib/`)

These are library modules used by `build-alpine-image.sh`:

- **alpine-download.sh**: Downloads Alpine Linux tarball
- **alpine-install.sh**: Installs Alpine base system
- **alpine-packages.sh**: Installs Alpine packages
- **common-build.sh**: Common build functions
- **environment.sh**: Environment setup
- **gadnet-install.sh**: Installs GADNET application
- **image-creation.sh**: Creates disk image
- **image-finalize.sh**: Finalizes image
- **python-packages.sh**: Installs Python packages
- **requirements.sh**: Manages requirements
- **rpi-configuration.sh**: Raspberry Pi configuration
- **verification.sh**: Build verification

**Usage**: These are NOT run directly - they are sourced by `build-alpine-image.sh`

---

## Support Libraries (`scripts/lib/`)

Core library modules used by installation scripts:

- **common.sh**: Common functions (loaded by install.sh)
- **load-system-conf.sh**: Loads system.conf (loaded by stage scripts)
- **auto-detect-network-drivers.sh**: Auto-detects network drivers
- **generate-udev-rules.sh**: Generates udev rules
- **network-functions.sh**: Network utility functions
- ***-validation.sh** (5 modules): Validation functions

**Usage**: These are sourced by other scripts, NOT run directly

---

## Network Scripts (`router/scripts/network/`)

#### **setup-ap-control.sh**
- **Purpose**: Configures WiFi Access Point control
- **Usage**: Called by GADNET application
- **Context**: WiFi AP setup
- **When to Use**: Automatically called by GADNET app for AP configuration

---

## Usage Recommendations

### For Deployment:
1. **Pre-deployment**: Run `preflight-check.sh` and `validate-line-endings.sh` (deployment)
2. **Build image**: Run `build-alpine-image.sh`
3. **Post-installation**: Automatic via first-boot-stage1.sh and first-boot-stage2.sh

### For Development:
1. **Setup**: Run `dev/scripts/setup-dev.sh`
2. **Validation**: Run `dev/scripts/validate-source-tree.sh`
3. **Testing**: Run `scripts/tests/run-all-tests.sh`

### For Troubleshooting:
1. **Network issues**: Use `router/scripts/network/check-network-services.sh` or diagnostics scripts
2. **Service issues**: Use `scripts/diagnostics/startup-troubleshoot.sh`
3. **Permission issues**: Use `scripts/tools/fix-env-permissions.sh` or `router/scripts/network/fix-network-autostart.sh`
4. **Redis issues**: Use `scripts/diagnostics/redis-*.sh`

---

## Notes

- **Standalone vs Integrated**: Some scripts are standalone utilities (can be run anytime), others are part of the installation flow (run automatically)
- **Context Matters**: Check "Context" and "When to Use" before running any script
- **Development vs Production**: Development scripts should never be run on production systems
- **Deprecated/Legacy**: Some scripts may be legacy - check status before use

## Licensing of `scripts/node_modules`

The `scripts/` tree installs developer-only npm dependencies (`sharp`,
`lucide-static`, `@cyclonedx/cyclonedx-npm`). `sharp` transitively ships
`libvips`, which is **LGPL-3.0**. Per audit 01 I-01.3, this is only used
locally to generate icons and SBOMs — nothing in `scripts/node_modules/`
is copied into the Alpine image or distributed with GADNET. If that ever
changes, the LGPL-3.0 obligations (source availability + relinking
rights for the user) must be honoured.

---

Last Updated: 2026-04-24
