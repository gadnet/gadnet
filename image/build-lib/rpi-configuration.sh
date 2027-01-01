#!/bin/bash

_release_key_id() (
    set -o pipefail
    local der_hex digest
    der_hex=$(sed '/^-----/d' "$1" | tr -d '\r\n' | base64 -d | od -An -v -tx1 | tr -d '[:space:]') || return 1
    [[ "$der_hex" =~ ^3030300b0609608648016503040314032100[0-9a-f]{64}$ ]] || return 1
    digest=$(sed '/^-----/d' "$1" | tr -d '\r\n' | base64 -d | sha256sum | cut -d' ' -f1) || return 1
    printf 'sha256:%s' "$digest"
)

_verify_release_seed_signature() {
    local anchor="$1" manifest="$2" signature="$3"
    if [[ -n "${MOUNT_DIR:-}" ]]; then
        chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/openssl pkeyutl \
            -verify -pubin -inkey "${anchor#"$MOUNT_DIR"}" -rawin \
            -in "${manifest#"$MOUNT_DIR"}" -sigfile "${signature#"$MOUNT_DIR"}"
    else
        openssl pkeyutl -verify -pubin -inkey "$anchor" -rawin -in "$manifest" -sigfile "$signature"
    fi
}

seed_release_key_store() (
    local anchor="$1" store="$2"
    local seed="${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}/config/release-keys"
    local anchor_id current pem pem_id stage
    if ! anchor_id="$(_release_key_id "$anchor")"; then
        error "CRITICAL: The baked anchor must be an SLH-DSA-SHA2-128s public key"
        return 1
    fi
    if [[ ! -f "$seed/keyset.json" ]]; then
        warn "  config/release-keys/keyset.json absent - trust store ships empty"
        return 0
    fi
    if [[ ! -f "$seed/keyset.json.slhdsa.sig" ]]; then
        error "CRITICAL: config/release-keys/keyset.json has no .slhdsa.sig beside it"
        return 1
    fi
    stage=$(mktemp -d "$store/.verify.XXXXXX") || return 1
    trap 'rm -rf -- "$stage"' EXIT
    cp -- "$seed/keyset.json" "$seed/keyset.json.slhdsa.sig" "$stage/" || return 1
    current="$(grep -oE '"current": *"sha256:[0-9a-f]{64}"' "$stage/keyset.json" \
        | grep -oE 'sha256:[0-9a-f]{64}')" || current=""
    if [[ "$current" != "$anchor_id" ]]; then
        error "CRITICAL: The baked anchor and the key set's current key must change together"
        return 1
    fi
    if ! _verify_release_seed_signature "$anchor" "$stage/keyset.json" "$stage/keyset.json.slhdsa.sig"; then
        error "CRITICAL: The seeded release key set signature does not verify against the baked anchor"
        return 1
    fi
    for pem in "$seed"/*.pem; do
        [[ -f "$pem" ]] || continue
        cp -- "$pem" "$stage/" || return 1
        if ! pem_id="$(_release_key_id "$stage/$(basename "$pem")")"; then
            error "CRITICAL: $pem must hold an SLH-DSA-SHA2-128s public key"
            return 1
        fi
        if [[ "$(basename "$pem" .pem)" != "${pem_id:7:16}" ]]; then
            error "CRITICAL: $pem does not hold the key its name claims ($pem_id)"
            return 1
        fi
        if ! grep -qF "\"id\": \"$pem_id\"" "$stage/keyset.json"; then
            error "CRITICAL: $pem ($pem_id) is not listed in the seeded key set"
            return 1
        fi
    done
    chmod 644 "$stage"/* || return 1
    mv -- "$stage"/* "$store/" || return 1
    info "  ✓ Release key store seeded and verified (current $current)"
)

configure_system() {

    log "⚙️ Configuring system settings..."

    local GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"
    local DEFAULT_FQDN="${DEFAULT_HOSTNAME:-gadnet.lan}"
    local DEFAULT_HOSTNAME="${DEFAULT_FQDN%%.*}"
    local ROUTER_IP="${ROUTER_IP:-192.168.1.1}"
    local ADMIN_HOSTNAME="${ADMIN_HOSTNAME:-admin.${DEFAULT_FQDN}}"
    local DEFAULT_DNS_PRIMARY="${DEFAULT_DNS_PRIMARY:-1.1.1.1}"
    local DEFAULT_DNS_SECONDARY="${DEFAULT_DNS_SECONDARY:-8.8.8.8}"

    echo "$DEFAULT_HOSTNAME" > "$MOUNT_DIR/etc/hostname"

    cat > "$MOUNT_DIR/etc/hosts" << EOF
127.0.0.1    localhost localhost.localdomain
$ROUTER_IP  $DEFAULT_FQDN $DEFAULT_HOSTNAME ${DEFAULT_HOSTNAME}.local $ADMIN_HOSTNAME www.$DEFAULT_FQDN
::1          localhost ipv6-localhost ipv6-loopback
EOF

    mkdir -p "$MOUNT_DIR/etc/ssh/gadnet/authorized_keys" "$MOUNT_DIR/etc/ssh/gadnet/principals"
    cat > "$MOUNT_DIR/etc/ssh/sshd_config" << 'EOF'
# GADNET admin SSH - baseline from the image build. Turn SSH on from the
# admin panel (Settings > SSH access); gadnet-ssh-apply.sh rewrites this file.
Port 22
AddressFamily inet
ListenAddress 127.0.0.1
HostKey /etc/ssh/ssh_host_ed25519_key
HostKeyAlgorithms ssh-ed25519
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PermitRootLogin no
AllowUsers admin
AuthorizedKeysFile /etc/ssh/gadnet/authorized_keys/%u
DisableForwarding yes
PermitTunnel no
PermitUserEnvironment no
StrictModes yes
LoginGraceTime 30
MaxAuthTries 3
MaxSessions 2
MaxStartups 3:50:10
ClientAliveInterval 300
ClientAliveCountMax 2
LogLevel VERBOSE
EOF
    info "  ✓ SSH configured for key-only authentication"

    mkdir -p "$MOUNT_DIR/etc/ssh/ssh_config.d"
    cat > "$MOUNT_DIR/etc/ssh/ssh_config.d/gadnet-pqc.conf" << 'EOF'
# GADNET PQ KEX preference — PQC-A-ext T0-3 (2026-05-16)
# See audit-reports/pqc-expansion-roadmap.md §T0-3 for rationale.
Host *
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
EOF
    info "  ✓ SSH PQ KEX configured (mlkem768x25519 / sntrup761x25519 hybrid-first)"

    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/passwd -d root
    info "Root password left empty (console access only)"

    cat > "$MOUNT_DIR/etc/network/interfaces" << EOF
# Basic network configuration - created during image build
auto lo
iface lo inet loopback

# WAN interface - DHCP from internet router
auto eth0
iface eth0 inet dhcp
    hostname $DEFAULT_HOSTNAME
    dns-nameservers $DEFAULT_DNS_PRIMARY $DEFAULT_DNS_SECONDARY
EOF
    info "  ✓ eth0 configured for auto-start with DHCP"

    cat > "$MOUNT_DIR/etc/resolv.conf" << EOF
nameserver $DEFAULT_DNS_PRIMARY
nameserver $DEFAULT_DNS_SECONDARY
EOF

    mkdir -p "$MOUNT_DIR/etc/udhcpc"
    cat > "$MOUNT_DIR/etc/udhcpc/udhcpc.conf" << 'EOF'
RESOLV_CONF="yes"
EOF

    if [[ -n "${BOOT_UUID:-}" ]] && [[ -n "${ROOT_UUID:-}" ]]; then
        cat > "$MOUNT_DIR/etc/fstab" <<EOF
UUID=${ROOT_UUID}  /      ext4  defaults,noatime,errors=remount-ro  0 1
UUID=${BOOT_UUID}  /boot  vfat  defaults,noatime,ro,uid=0,gid=0,fmask=0177,dmask=0077  0 2
tmpfs              /tmp   tmpfs nosuid,nodev,size=512M               0 0
tmpfs              /run   tmpfs nosuid,nodev,mode=0755               0 0
EOF
        info "  ✓ /etc/fstab created with UUID pinning (boot=$BOOT_UUID root=$ROOT_UUID)"
    else
        warn "  ⚠ BOOT_UUID/ROOT_UUID unset — falling back to /dev/mmcblk0p* (brittle)"
        cat > "$MOUNT_DIR/etc/fstab" << 'EOF'
/dev/mmcblk0p2  /      ext4  defaults,noatime,errors=remount-ro  0 1
/dev/mmcblk0p1  /boot  vfat  defaults,noatime,ro,uid=0,gid=0,fmask=0177,dmask=0077  0 2
tmpfs           /tmp   tmpfs nosuid,nodev,size=512M               0 0
tmpfs           /run   tmpfs nosuid,nodev,mode=0755               0 0
EOF
    fi

    log "Saving build timestamp..."
    mkdir -p "$MOUNT_DIR/etc/gadnet"

    local BUILD_UNIX
    if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
        BUILD_UNIX="$SOURCE_DATE_EPOCH"
    else
        BUILD_UNIX=$(git -C "${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}" log -1 --format=%ct HEAD 2>/dev/null || echo 0)
        _now_unix=$(date -u +%s)
        if [ -z "$BUILD_UNIX" ] || [ "$BUILD_UNIX" -lt "$_now_unix" ] 2>/dev/null; then
            BUILD_UNIX="$_now_unix"
        fi
    fi
    local BUILD_TIMESTAMP BUILD_YEAR
    BUILD_TIMESTAMP=$(date -u -d "@$BUILD_UNIX" '+%Y-%m-%d %H:%M:%S')
    BUILD_YEAR=$(date -u -d "@$BUILD_UNIX" '+%Y')

    cat > "$MOUNT_DIR/etc/gadnet/build-timestamp" << EOF
BUILD_DATE="$BUILD_TIMESTAMP"
BUILD_YEAR="$BUILD_YEAR"
BUILD_UNIX="$BUILD_UNIX"
EOF
    chmod 644 "$MOUNT_DIR/etc/gadnet/build-timestamp"
    info "  ✓ Build timestamp saved: $BUILD_TIMESTAMP UTC (deterministic, epoch=$BUILD_UNIX)"

    local pubkey_src="${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}/config/release-public-key-slhdsa.pem"
    if [[ -f "$pubkey_src" ]]; then
        local trust_root="$MOUNT_DIR/etc/gadnet-release-keys"
        install -d -o root -g root -m 755 "$trust_root" || return 1
        local installed_pubkey="$trust_root/release-public-key-slhdsa.pem"
        install -o root -g root -m 644 "$pubkey_src" "$installed_pubkey" || return 1
        info "  ✓ Release public key installed (root-only trust store)"

        install -d -o root -g root -m 755 "$trust_root/keys" || return 1
        info "  ✓ Release key store prepared"
        seed_release_key_store "$installed_pubkey" "$trust_root/keys" || return 1
    else
        local update_enabled
        update_enabled=$(sed -n 's/^export UPDATE_ENABLED="\([^"]*\)".*/\1/p' \
            "${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}/config/system.conf" 2>/dev/null | head -n 1)

        if [[ "${update_enabled:-true}" == "true" ]]; then
            error "CRITICAL: config/release-public-key-slhdsa.pem is absent"
            error "  UPDATE_ENABLED=true, so this image would ship a signed-update"
            error "  client with no trust anchor: every update FAILS CLOSED."
            error "  Generate the release key offline:"
            error "    sh scripts/deployment/gen-release-key.sh <private-key-output-path>"
            error "  See docs/security/release-signing.md."
            error "  To build deliberately without the updater, set"
            error "    UPDATE_ENABLED=\"false\" in config/system.conf."
            exit 1
        fi

        warn "  config/release-public-key-slhdsa.pem is absent"
        warn "  UPDATE_ENABLED=false, so the updater is off and this is expected"
    fi

    rm -f "$MOUNT_DIR/etc/gadnet/fleet-attestation.key"
    info "  ✓ Update-server registration is configured from the administrator panel"

    local anchors_src="${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}/config/federation-anchors"
    mkdir -p "$MOUNT_DIR/etc/gadnet/federation-anchors"
    chmod 755 "$MOUNT_DIR/etc/gadnet/federation-anchors"
    if compgen -G "$anchors_src/*.json" > /dev/null; then
        install -o root -g root -m 644 "$anchors_src"/*.json \
            "$MOUNT_DIR/etc/gadnet/federation-anchors/" || return 1
        info "  ✓ Official fleet anchors installed"
    else
        warn "  config/federation-anchors has no anchor; no fleet is marked official"
    fi

    cat > "$MOUNT_DIR/etc/motd" << 'EOF'
  ____            _            _
 / ___| __ _  __| |_ __   ___| |_
| |  _ / _` |/ _` | '_ \ / _ \ __|
| |_| | (_| | (_| | | | |  __/ |_
 \____|\__,_|\__,_|_| |_|\___|\__|

Welcome to GADNET Zero Trust Network Router

Access: https://gadnet | https://admin.gadnet

==========================================
Getting Started
==========================================
1. Enable WiFi Setup AP and view QR codes:
   $ sudo gadnet-wifi

2. Create your admin account:
   • Connect to WiFi (use QR from step 1)
   • Open: https://admin.gadnet/setup
   • Follow WebAuthn setup wizard

For help: gadnet-wifi --help
==========================================
EOF

    log "Configuring software clock for Raspberry Pi 5..."
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/rc-update del hwclock boot 2>/dev/null || true
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/rc-update add swclock boot 2>/dev/null || true
    info "  ✓ swclock enabled (software time persistence)"

    mkdir -p "$MOUNT_DIR/var/lib/misc"
    touch -d "@$BUILD_UNIX" "$MOUNT_DIR/var/lib/misc/openrc-shutdowntime"
    info "  ✓ swclock time file seeded with build time (openrc-shutdowntime mtime=$BUILD_UNIX)"

    log "✅ System configuration completed"
}

_component_inventory_dest() {
    printf '%s%s' "$MOUNT_DIR" "${UPDATE_SBOM_PATH:-/etc/gadnet/sbom/components.json}"
}

_component_inventory_shipped_copy() {
    printf '%s/components.shipped.json' "${OUTPUT_DIR:-${BUILD_DIR:-/tmp}}"
}

install_component_inventory() {
    local src="$1" dest
    if ! jq -e 'type == "object" and (.components | type == "array" and length > 0)' "$src" >/dev/null 2>&1; then
        error "  Component inventory is empty or invalid: $src"
        return 1
    fi
    dest=$(_component_inventory_dest)
    mkdir -p "$(dirname "$dest")" || return 1
    cp "$src" "${dest}.tmp" || return 1
    chmod 644 "${dest}.tmp" || return 1
    mv -f "${dest}.tmp" "$dest" || return 1
    cp "$src" "$(_component_inventory_shipped_copy)" 2>/dev/null \
        || warn "  Could not keep a copy of the shipped inventory; Phase 11 cannot cross-check it"
    info "  ✓ Component inventory installed ($(wc -c < "$src") bytes)"
}

install_known_vulnerabilities() {
    local inventory="$1" version="$2" dest py
    local script
    script="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/scripts/known_vulns_manifest.py"
    dest="${MOUNT_DIR}${UPDATE_KNOWN_VULNS_PATH:-/etc/gadnet/sbom/known-vulnerabilities.json}"
    if declare -f _sbom_detect_python_cmd >/dev/null 2>&1; then
        py=$(_sbom_detect_python_cmd 2>/dev/null) || py=""
    fi
    [[ -n "${py:-}" ]] || py=$(command -v python3 || command -v python || true)
    if [[ -z "$py" ]]; then
        warn "  No Python interpreter - the setup wizard cannot disclose waived vulnerabilities"
        return 1
    fi
    if ! "$py" "$script" --inventory "$inventory" \
            --cve-report "${SBOM_OUTPUT_DIR}/cve-${version}.json" --out "$dest"; then
        warn "  Known-vulnerabilities manifest could not be generated"
        return 1
    fi
    chmod 644 "$dest"
    info "  ✓ Known-vulnerabilities manifest installed ($(jq '.items | length' "$dest" 2>/dev/null || echo '?') component(s))"
}

_stage_known_vulnerabilities() {
    local inventory="$1" version="$2"
    install_known_vulnerabilities "$inventory" "$version" && return 0
    if [[ "${GADNET_RELEASE_BUILD:-0}" == "1" ]]; then
        error "  A release image must carry its known-vulnerabilities manifest"
        return 1
    fi
    return 0
}

_release_rootfs_bind_mounts() {
    local cache_mount
    for cache_mount in opt/wheels var/cache/apk; do
        if mountpoint -q "$MOUNT_DIR/$cache_mount"; then
            umount "$MOUNT_DIR/$cache_mount" || return 1
        fi
    done
    export WHEEL_CACHE_MOUNTED=false APK_CACHE_MOUNTED=false
    if [[ "${PIP_CACHE_MOUNTED:-false}" == "true" ]]; then
        umount "$MOUNT_DIR/root/.cache/pip" 2>/dev/null || true
        export PIP_CACHE_MOUNTED=false
    fi
    if [[ "${CHROOT_MOUNTED:-false}" == "true" ]]; then
        umount "$MOUNT_DIR/sys" 2>/dev/null || true
        umount "$MOUNT_DIR/proc" 2>/dev/null || true
        umount "$MOUNT_DIR/dev" 2>/dev/null || true
        export CHROOT_MOUNTED=false
    fi
    local m
    for m in proc sys dev root/.cache/pip opt/wheels var/cache/apk; do
        if mountpoint -q "$MOUNT_DIR/$m" 2>/dev/null; then
            warn "  $MOUNT_DIR/$m is still mounted - a syft scan would index the host tree"
            return 1
        fi
    done
    return 0
}

stage_component_inventory() {
    : "${MOUNT_DIR:?MOUNT_DIR must be set}"
    local release="${GADNET_RELEASE_BUILD:-0}"
    local version src
    version=$(_sbom_project_version)
    src="${SBOM_OUTPUT_DIR}/sbom-condensed-${version}.json"

    log "📋 Phase 9a: Component inventory from this build's package set..."
    rm -f "$(_component_inventory_shipped_copy)" 2>/dev/null || true

    local fresh=0
    if [[ "${SBOM_SKIP:-0}" == "1" ]]; then
        warn "  SBOM_SKIP=1 - the inventory cannot be regenerated"
    elif ! command -v jq >/dev/null 2>&1; then
        warn "  jq not installed - the inventory cannot be regenerated"
    elif ! _release_rootfs_bind_mounts; then
        warn "  Bind mounts could not be released - not scanning the rootfs"
    else
        local epoch surfaces_ok=1
        epoch=$(_sbom_source_date_epoch)
        export SOURCE_DATE_EPOCH="$epoch"
        mkdir -p "$SBOM_OUTPUT_DIR"
        generate_sbom_alpine_pre_unmount || surfaces_ok=0
        generate_sbom_python "$version" || surfaces_ok=0
        generate_sbom_pwa "$version" || surfaces_ok=0
        if [[ "$surfaces_ok" != "1" ]]; then
            if [[ "$release" == "1" ]]; then
                error "  A surface SBOM failed to generate - a release image must not ship an inventory built from committed copies"
                return 1
            fi
            warn "  A surface SBOM failed to generate; the inventory reuses the committed copy for that surface"
        fi
        if generate_sbom_condensed "$version"; then
            fresh=1
        fi
    fi

    if [[ "$fresh" == "1" ]]; then
        install_component_inventory "$src" || return 1
        _stage_known_vulnerabilities "$src" "$version" || return 1
        return 0
    fi

    if [[ "$release" == "1" ]]; then
        error "  Component inventory could not be generated from this build - release aborted"
        return 1
    fi
    if [[ -f "$src" ]] && jq -e '.components | length > 0' "$src" >/dev/null 2>&1; then
        warn "  Shipping the COMMITTED inventory - it describes the previous build, not this image"
        install_component_inventory "$src" || return 1
        _stage_known_vulnerabilities "$src" "$version" || return 1
    else
        warn "  No usable inventory at $src - the updates panel will report it as unavailable"
        rm -f "$(_component_inventory_shipped_copy)" 2>/dev/null || true
    fi
    return 0
}

verify_shipped_component_inventory() {
    local release="${GADNET_RELEASE_BUILD:-0}"
    local shipped version artifact
    shipped=$(_component_inventory_shipped_copy)
    version=$(_sbom_project_version)
    artifact="${SBOM_OUTPUT_DIR}/sbom-condensed-${version}.json"

    if [[ "${SBOM_SKIP:-0}" == "1" ]]; then
        return 0
    fi
    if [[ ! -f "$shipped" ]]; then
        if [[ "$release" == "1" ]]; then
            error "  No component inventory went into the image"
            return 1
        fi
        warn "  No component inventory went into the image - nothing to cross-check"
        return 0
    fi
    if [[ ! -f "$artifact" ]]; then
        warn "  $artifact missing after Phase 11 - cannot cross-check the shipped inventory"
        [[ "$release" == "1" ]] && return 1
        return 0
    fi
    local shipped_set artifact_set
    shipped_set=$(jq -cS '.components' "$shipped" 2>/dev/null || true)
    artifact_set=$(jq -cS '.components' "$artifact" 2>/dev/null || true)
    if [[ -n "$shipped_set" && "$shipped_set" != "null" && "$shipped_set" == "$artifact_set" ]]; then
        info "  ✓ Shipped component inventory matches the committed artifact ($(jq '.components | length' "$shipped") components)"
        return 0
    fi
    if [[ "$release" == "1" ]]; then
        error "  The image's component inventory differs from artifacts/sbom-condensed-${version}.json"
        error "    The panel would describe a package set other than the one committed; rebuild."
        return 1
    fi
    warn "  The image's component inventory differs from artifacts/sbom-condensed-${version}.json"
    return 0
}

configure_rpi_boot() {

    log "🥧 Configuring Raspberry Pi 5 boot settings..."

    cat > "$MOUNT_DIR/boot/config.txt" << 'EOF'
# GADNET Raspberry Pi 5 Configuration

[pi5]
arm_64bit=1

# RP1 PCI Controller support (GPIO, I2C, SPI, UART)
dtoverlay=rp1

# Alpine Linux kernel and initramfs
kernel=vmlinuz-rpi
initramfs initramfs-rpi followkernel

# GPU memory
gpu_mem=128

# Display: KMS driver (vc4; the initramfs loads it, first-boot/gui-display.sh
# loads its suppliers - no udev before Stage 2). Without it the screen
# is only the firmware simple-framebuffer:
# /sys/class/drm has no HDMI connector, so the local configuration GUI cannot
# tell a monitor is attached and always fell back to the console chooser.
# noaudio: an HDMI port with audio binds only once the hdmi-audio-codec
# driver is loaded, which nothing does without udev. vc4 has removed the
# firmware framebuffer by then, so the screen stayed black through the whole
# first boot (2026-10-08 card, monitor on HDMI 1). A router needs no HDMI audio.
dtoverlay=vc4-kms-v3d-pi5,noaudio

# HDMI Configuration
hdmi_force_hotplug=1
hdmi_drive=2
disable_overscan=1

# Hardware RNG
dtparam=random=on

# I2C, SPI
dtparam=i2c_arm=on
dtparam=spi=on

# WiFi (BCM43455/CYW43455 via RP1 SDIO)
dtparam=wifi=on

# Audio (disable to save resources)
dtparam=audio=off

# Performance settings.
# over_voltage was a Pi4 parameter and is inert on a Pi 5, which uses
# over_voltage_delta. It is removed rather than translated: an overclock
# stanza has no place in a router image, and leaving one here meant anyone who
# later dropped the [pi5] filter to widen board support would silently apply a
# real overclock to a Pi 4 - a classic source of random hangs that present as
# kernel panics. arm_freq is left at stock for the same reason.
gpu_freq=750

# Hardware watchdog
dtparam=watchdog=on

# USB settings
# (max_usb_current is a Pi4 parameter, inert on a Pi 5 - removed.)
dtoverlay=dwc2

# UART Serial Console (emergency terminal access via GPIO)
enable_uart=1

# Network interface LEDs
dtparam=eth_led0=4
dtparam=eth_led1=8
EOF

    local _console_opts
    if [[ "${BOOT_CONSOLE_VERBOSE:-false}" == "true" ]]; then
        _console_opts="loglevel=${BOOT_CONSOLE_LOGLEVEL:-7} printk.devkmsg=on"
        info "  ✓ verbose boot console enabled (BOOT_CONSOLE_VERBOSE=true)"
    else
        _console_opts="quiet loglevel=3"
    fi

    if [[ -n "${ROOT_UUID:-}" ]]; then
        cat > "$MOUNT_DIR/boot/cmdline.txt" <<EOF
console=serial0,115200 console=tty1 ${_console_opts} root=UUID=${ROOT_UUID} rootfstype=ext4 fsck.repair=yes rootwait panic=10 ovl_dev=mmcblk0p1 modules-load=dwc2,brcmfmac cgroup_enable=cpuset cgroup_memory=1 cgroup_enable=memory swapaccount=1
EOF
        info "  ✓ /boot/cmdline.txt root=UUID=${ROOT_UUID}"
    else
        warn "  ⚠ ROOT_UUID unset — falling back to /dev/mmcblk0p2 in cmdline.txt"
        cat > "$MOUNT_DIR/boot/cmdline.txt" <<EOF
console=serial0,115200 console=tty1 ${_console_opts} root=/dev/mmcblk0p2 rootfstype=ext4 fsck.repair=yes rootwait panic=10 ovl_dev=mmcblk0p1 modules-load=dwc2,brcmfmac cgroup_enable=cpuset cgroup_memory=1 cgroup_enable=memory swapaccount=1
EOF
    fi

    if [[ ! -f "$MOUNT_DIR/boot/overlays/rp1.dtbo" ]]; then
        log "rp1.dtbo not found, downloading from RPi firmware repository..."
        mkdir -p "$MOUNT_DIR/boot/overlays"
        local RP1_URL="https://github.com/raspberrypi/firmware/raw/master/boot/overlays/rp1.dtbo"
        if curl -fsL -o "$MOUNT_DIR/boot/overlays/rp1.dtbo" "$RP1_URL" 2>/dev/null; then
            chmod 644 "$MOUNT_DIR/boot/overlays/rp1.dtbo"
            info "  ✓ rp1.dtbo downloaded and installed"
        else
            warn "Could not download rp1.dtbo — removing dtoverlay=rp1 from config.txt"
            sed -i '/^dtoverlay=rp1$/d' "$MOUNT_DIR/boot/config.txt"
            info "  ✓ Removed dtoverlay=rp1 (base DTB has RP1 support for kernel 6.12)"
        fi
    else
        info "  ✓ rp1.dtbo already present"
    fi

    if [[ ! -f "$MOUNT_DIR/boot/overlays/vc4-kms-v3d-pi5.dtbo" ]]; then
        log "vc4-kms-v3d-pi5.dtbo not found, downloading from RPi firmware repository..."
        mkdir -p "$MOUNT_DIR/boot/overlays"
        local KMS_URL="https://github.com/raspberrypi/firmware/raw/master/boot/overlays/vc4-kms-v3d-pi5.dtbo"
        if curl -fsL -o "$MOUNT_DIR/boot/overlays/vc4-kms-v3d-pi5.dtbo" "$KMS_URL" 2>/dev/null; then
            chmod 644 "$MOUNT_DIR/boot/overlays/vc4-kms-v3d-pi5.dtbo"
            info "  ✓ vc4-kms-v3d-pi5.dtbo downloaded and installed"
        else
            warn "Could not download vc4-kms-v3d-pi5.dtbo - local configuration GUI will not start"
            sed -i '/^dtoverlay=vc4-kms-v3d-pi5\(,.*\)\?$/d' "$MOUNT_DIR/boot/config.txt"
        fi
    else
        info "  ✓ vc4-kms-v3d-pi5.dtbo present"
    fi

    log "Cleaning up unneeded boot overlays..."
    local overlays_dir="$MOUNT_DIR/boot/overlays"
    if [[ -d "$overlays_dir" ]]; then
        local total_before
        total_before=$(find "$overlays_dir" -name "*.dtbo" | wc -l)
        find "$overlays_dir" -name "*.dtbo" \
            ! -name "dwc2.dtbo" \
            ! -name "rp1.dtbo" \
            ! -name "sdio.dtbo" \
            ! -name "mmc.dtbo" \
            ! -name "vc4-kms-v3d-pi5.dtbo" \
            -delete
        local total_after
        total_after=$(find "$overlays_dir" -name "*.dtbo" | wc -l)
        info "  ✓ Removed $((total_before - total_after)) unneeded overlays (kept $total_after)"
        info "  Preserved overlays: $(for f in "$overlays_dir"/*.dtbo; do [ -e "$f" ] && printf '%s ' "${f##*/}"; done)"
    fi

    log "✅ Raspberry Pi 5 boot configuration completed"
}

create_default_iptables_rules() {

    log "🔒 Creating default iptables rules for first boot..."

    mkdir -p "$MOUNT_DIR/etc/iptables"
    chmod 755 "$MOUNT_DIR/etc/iptables"

    cat > "$MOUNT_DIR/etc/iptables/rules-save" << 'EOF'
# Default iptables rules for GADNET - FAIL-SECURE DENY-ALL (manual fallback)
# NOT auto-restored: the stock iptables service was removed 2026-07-09. The live
# floor is iptables-base's own INPUT/FORWARD policy DROP (init.d/iptables-base).
# Allows only loopback + established/related.

*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]

-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

COMMIT

*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]

COMMIT
EOF

    chmod 644 "$MOUNT_DIR/etc/iptables/rules-save"
    chown root:root "$MOUNT_DIR/etc/iptables/rules-save"

    cat > "$MOUNT_DIR/etc/iptables/rules6-save" << 'EOF'
# Default ip6tables rules for GADNET - FAIL-SECURE DENY-ALL (manual fallback)
# Mirrors rules-save for IPv6. NOT auto-restored (stock iptables service removed
# 2026-07-09); iptables-base sets the live INPUT/FORWARD policy DROP floor.

*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]

-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# ICMPv6 is required for IPv6 to function (NDP, PMTUD). Rate-limited.
-A INPUT -p ipv6-icmp -m limit --limit 10/sec --limit-burst 20 -j ACCEPT

COMMIT
EOF

    chmod 644 "$MOUNT_DIR/etc/iptables/rules6-save"
    chown root:root "$MOUNT_DIR/etc/iptables/rules6-save"

    if [[ -f "$MOUNT_DIR/etc/iptables/rules-save" ]] && [[ -f "$MOUNT_DIR/etc/iptables/rules6-save" ]]; then
        log "✅ Default iptables/ip6tables rules created successfully"
        info "    Rules are DENY-ALL (fail-secure) during first boot"
    else
        error "Failed to create iptables rules file"
        exit 1
    fi
}

