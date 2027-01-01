#!/bin/bash

install_alpine() {

    log "🏔️ Installing Alpine Linux base system..."

    local alpine_file="${BUILD_DIR}/alpine-minirootfs.tar.gz"

    mkdir -p "$MOUNT_DIR"

    ensure_filesystem_support "ext4" "ext4" || {
        error "Cannot continue without ext4 support"
        exit 1
    }

    log "Mounting root partition..."
    mount "$ROOT_PARTITION" "$MOUNT_DIR" || {
        error "Failed to mount root partition: $ROOT_PARTITION"
        error "Filesystem type: ext4"
        exit 1
    }
    info "  ✓ Root partition mounted: $MOUNT_DIR"

    log "Extracting Alpine Linux minirootfs..."
    tar -xzf "$alpine_file" -C "$MOUNT_DIR" || {
        error "Failed to extract Alpine Linux minirootfs"
        umount "$MOUNT_DIR" 2>/dev/null || true
        exit 1
    }
    info "  ✓ Alpine minirootfs extracted to root partition"

    mkdir -p "$MOUNT_DIR/boot"

    if [[ "${USE_MTOOLS_FOR_BOOT:-false}" == "true" ]]; then
        info "  ℹ Boot partition will be populated with mtools (not mounted)"
        export BOOT_NEEDS_MTOOLS_COPY=true
    else
        ensure_filesystem_support "vfat" "vfat (FAT32)" || {
            error "Cannot continue without vfat support for boot partition"
            umount "$MOUNT_DIR" 2>/dev/null || true
            exit 1
        }

        log "Mounting boot partition..."
        mount "$BOOT_PARTITION" "$MOUNT_DIR/boot" || {
            error "Failed to mount boot partition: $BOOT_PARTITION"
            error "Filesystem type: vfat (FAT32)"
            error ""
            error "This is a common issue in WSL. See solutions above."
            umount "$MOUNT_DIR" 2>/dev/null || true
            exit 1
        }
        info "  ✓ Boot partition mounted: $MOUNT_DIR/boot"
        export BOOT_NEEDS_MTOOLS_COPY=false
    fi

    cp /usr/bin/qemu-aarch64-static "$MOUNT_DIR/usr/bin/"

    log "✅ Alpine Linux base system installed"
}

setup_chroot_environment() {

    log "🔧 Setting up chroot environment for package installation..."

    log "Mounting system directories..."
    mount --bind /dev "$MOUNT_DIR/dev" || {
        error "Failed to bind mount /dev"
        exit 1
    }
    mount --bind /proc "$MOUNT_DIR/proc" || {
        error "Failed to bind mount /proc"
        umount "$MOUNT_DIR/dev" 2>/dev/null || true
        exit 1
    }
    mount --bind /sys "$MOUNT_DIR/sys" || {
        error "Failed to bind mount /sys"
        umount "$MOUNT_DIR/proc" 2>/dev/null || true
        umount "$MOUNT_DIR/dev" 2>/dev/null || true
        exit 1
    }

    log "Copying DNS configuration..."
    if [[ -f /etc/resolv.conf ]]; then
        cp /etc/resolv.conf "$MOUNT_DIR/etc/resolv.conf" || {
            warn "Failed to copy /etc/resolv.conf"
        }
        info "  ✓ DNS configuration copied"
    else
        warn "No /etc/resolv.conf found, creating fallback DNS configuration..."
        cat > "$MOUNT_DIR/etc/resolv.conf" << 'EOF'
nameserver 1.1.1.1
nameserver 8.8.8.8
EOF
        info "  ✓ Fallback DNS configuration created (1.1.1.1, 8.8.8.8)"
    fi

    info "  ✓ Chroot environment ready (/dev, /proc, /sys mounted)"

    export CHROOT_MOUNTED=true

    log "✅ Chroot environment setup completed"
}

