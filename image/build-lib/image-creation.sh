#!/bin/bash
# shellcheck disable=SC2155

ensure_filesystem_support() {
    local fs_type="$1"
    local fs_name="${2:-$fs_type}"

    if grep -qi "$fs_type" /proc/filesystems 2>/dev/null; then
        return 0
    fi

    warn "$fs_name filesystem not loaded, attempting to load module..."
    if modprobe "$fs_type" 2>/dev/null; then
        info "  ✓ $fs_name module loaded successfully"
        return 0
    fi

    if grep -qi "$fs_type" /proc/filesystems 2>/dev/null; then
        return 0
    fi

    echo
    error "❌ Failed to load $fs_name filesystem support!"
    error ""
    error "   Cannot mount partition with $fs_name filesystem."
    error ""

    if [[ "$IS_WSL" == "true" ]]; then
        local fs_type_upper
        fs_type_upper=$(echo "$fs_type" | tr '[:lower:]' '[:upper:]')

        error "   WSL kernel does not have $fs_name support compiled in."
        error ""
        error "   Solutions:"
        error "   1. Update WSL and kernel: wsl --update"
        error "   2. Use a different WSL distribution"
        error "   3. Build custom WSL kernel with CONFIG_${fs_type_upper}_FS enabled"
        error "   4. Use native Linux instead of WSL"
        error ""
        error "   Current kernel: $(uname -r)"
        error "   Check config: zcat /proc/config.gz 2>/dev/null | grep CONFIG_${fs_type_upper}_FS"
    else
        error "   Install kernel module package or rebuild kernel."
        error "   For Debian/Ubuntu: sudo apt install linux-modules-extra-$(uname -r)"
    fi
    echo

    return 1
}

_mtools_copy_recursive() {
    local src_dir="$1"
    local boot_partition="$2"
    local dest_prefix="$3"
    local depth="${4:-0}"
    local max_depth=5

    if [[ $depth -ge $max_depth ]]; then
        warn "Max recursion depth ($max_depth) reached at $src_dir, skipping" >&2
        echo "0"
        return
    fi

    local item_count=0
    for item in "$src_dir"/*; do
        [[ -e "$item" ]] || continue
        [[ -L "$item" ]] && continue
        local name=$(basename "$item")
        if [[ -f "$item" ]]; then
            mcopy -i "$boot_partition" -o "$item" "${dest_prefix}${name}" 2>/dev/null || {
                warn "Warning: Failed to copy ${dest_prefix}${name}" >&2
            }
            item_count=$((item_count + 1))
        elif [[ -d "$item" ]]; then
            mmd -i "$boot_partition" "${dest_prefix}${name}" 2>/dev/null || true
            local sub_count
            sub_count=$(_mtools_copy_recursive "$item" "$boot_partition" "${dest_prefix}${name}/" $((depth + 1)))
            item_count=$((item_count + 1 + sub_count))
        fi
    done
    echo "$item_count"
}

copy_to_boot_with_mtools() {
    local boot_source_dir="$1"
    local boot_partition="$2"

    log "📦 Copying boot files using mtools (vfat mount not available)..."

    if [[ ! -d "$boot_source_dir" ]]; then
        error "Boot source directory not found: $boot_source_dir"
        return 1
    fi

    if [[ ! -b "$boot_partition" ]]; then
        error "Boot partition device not found: $boot_partition"
        return 1
    fi

    info "  Copying files from $boot_source_dir to boot partition..."

    export MTOOLS_SKIP_CHECK=1

    local file_count=0
    for file in "$boot_source_dir"/*; do
        [[ -L "$file" ]] && continue
        if [[ -f "$file" ]]; then
            local filename=$(basename "$file")
            mcopy -i "$boot_partition" -o "$file" "::/$filename" 2>/dev/null || {
                error "Failed to copy $filename to boot partition"
                return 1
            }
            file_count=$((file_count + 1))
            info "    ✓ $filename"
        elif [[ -d "$file" ]]; then
            local dirname=$(basename "$file")
            mmd -i "$boot_partition" "::/$dirname" 2>/dev/null || true
            local sub_count
            sub_count=$(_mtools_copy_recursive "$file" "$boot_partition" "::/$dirname/")
            file_count=$((file_count + 1))
            info "    ✓ $dirname/ ($sub_count items, recursive)"
        fi
    done

    unset MTOOLS_SKIP_CHECK

    if [[ $file_count -eq 0 ]]; then
        warn "No files found in $boot_source_dir"
        return 1
    fi

    info "  ✓ Copied $file_count items to boot partition using mtools"
    return 0
}

_ensure_loop_partition_node() {
    local device="$1"
    local major minor

    [[ -b "$device" ]] && return 0
    IFS=: read -r major minor 2>/dev/null < "/sys/class/block/${device##*/}/dev" || return 1
    [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] || return 1

    if mknod -m 0600 "$device" b "$major" "$minor" 2>/dev/null; then
        info "  Created missing partition device node: $device ($major:$minor)"
    fi
    [[ -b "$device" ]]
}

create_base_image() {

    log "💾 Creating base image file..."

    local image_file="${BUILD_DIR}/${IMAGE_NAME}.img"

    [[ -f "$image_file" ]] && rm -f "$image_file"

    log "Allocating ${IMAGE_SIZE} disk space..."
    if fallocate -l "$IMAGE_SIZE" "$image_file" 2>/dev/null; then
        info "  ✓ Using fallocate (fast allocation)"
    else
        warn "  fallocate not supported on this filesystem, using dd (slower)"
        warn "  This is normal in WSL on Windows filesystem"

        local size_value="${IMAGE_SIZE%[GMK]}"
        local size_unit="${IMAGE_SIZE: -1}"
        local dd_count

        case "$size_unit" in
            G) dd_count=$((size_value * 1024)) ;;
            M) dd_count=$size_value ;;
            K) dd_count=$((size_value / 1024)) ;;
            *)
                error "Invalid IMAGE_SIZE format: $IMAGE_SIZE"
                exit 1
                ;;
        esac

        dd if=/dev/zero of="$image_file" bs=1M count=$dd_count status=progress 2>&1 | grep -v records || true
        info "  ✓ Image file created with dd"
    fi

    local loop_device
    log "Setting up loop device with partition scanning..."
    loop_device=$(losetup --find --show -P "$image_file")
    trap 'losetup -d "$loop_device" 2>/dev/null || true' RETURN

    log "Using loop device: $loop_device"
    info "  ✓ Loop device created with automatic partition scanning (-P flag)"

    log "Creating partitions..."

    local boot_size="${BOOT_PARTITION_SIZE:-4096M}"
    fdisk "$loop_device" << EOF
o
n
p
1

+${boot_size}
t
c
n
p
2


w
EOF

    log "Refreshing partition table..."
    if command -v partprobe &>/dev/null; then
        partprobe "$loop_device" 2>/dev/null || warn "partprobe failed, trying partx..."
    fi
    if command -v partx &>/dev/null; then
        partx -u "$loop_device" 2>/dev/null || partx -a "$loop_device" 2>/dev/null ||
            warn "partx failed, waiting for kernel..."
    fi

    local boot_partition="${loop_device}p1"
    local root_partition="${loop_device}p2"

    sleep 2

    log "Verifying partition devices..."
    local retry_count=0
    local max_retries=5

    while [[ $retry_count -lt $max_retries ]]; do
        if _ensure_loop_partition_node "$boot_partition" && _ensure_loop_partition_node "$root_partition"; then
            info "  ✓ Partition devices found: $boot_partition, $root_partition"
            break
        fi

        retry_count=$((retry_count + 1))

        if [[ $retry_count -eq 2 ]]; then
            warn "  Partition devices still not found, trying recovery..."
            warn "  Re-attaching loop device with partition scanning..."

            local image_file_path="$image_file"
            if [[ -z "$image_file_path" ]]; then
                image_file_path="${BUILD_DIR}/${IMAGE_NAME}.img"
            fi

            losetup -d "$loop_device" 2>/dev/null || true
            sleep 1
            loop_device=$(losetup --find --show -P "$image_file_path")

            boot_partition="${loop_device}p1"
            root_partition="${loop_device}p2"

            info "  Loop device re-attached: $loop_device"
            sleep 1
            continue
        fi

        if [[ $retry_count -lt $max_retries ]]; then
            warn "  Partition devices not ready, waiting... (attempt $retry_count/$max_retries)"
            sleep 1
        fi
    done

    if [[ ! -b "$boot_partition" ]] || [[ ! -b "$root_partition" ]]; then
        echo
        error "❌ Partition devices not found after creating partitions!"
        error ""
        error "   Expected devices:"
        error "   - Boot partition: $boot_partition"
        error "   - Root partition: $root_partition"
        error ""
        error "   Loop device: $loop_device"
        error ""
        error "   Loop device status:"
        losetup -l 2>/dev/null || true
        echo
        error "   Available partition devices:"
        ls -la /dev/loop*p* 2>/dev/null || error "   No partition devices found"
        error "   Kernel partition device numbers:"
        cat "/sys/class/block/${boot_partition##*/}/dev" "/sys/class/block/${root_partition##*/}/dev" 2>&1 || true
        echo
        error "   All loop devices:"
        ls -la /dev/loop* 2>/dev/null | head -20 || true
        echo
        error "   This may be due to:"
        error "   1. WSL kernel lacking proper loop device support"
        error "   2. Loop device created without -P (partition scan) flag"
        error "   3. Kernel module 'loop' not loaded with max_part parameter"
        error "   4. Permissions issue with loop devices"
        error ""
        error "   Try:"
        error "   - Update WSL: wsl --update"
        error "   - Check WSL version: wsl --version"
        error "   - Ensure WSL2 kernel 5.10.16.3 or newer"
        error "   - Check loop module: cat /sys/module/loop/parameters/max_part"
        echo
        losetup -d "$loop_device" 2>/dev/null || true
        exit 1
    fi

    log "Formatting partitions..."
    mkfs.fat -F 32 -n "BOOT" "$boot_partition"
    mkfs.ext4 -L "rootfs" -m 1 "$root_partition"
    tune2fs -e remount-ro "$root_partition"

    local boot_uuid root_uuid
    boot_uuid=$(blkid -s UUID -o value "$boot_partition" 2>/dev/null || true)
    root_uuid=$(blkid -s UUID -o value "$root_partition" 2>/dev/null || true)
    if [[ -z "$boot_uuid" ]] || [[ -z "$root_uuid" ]]; then
        error "Failed to read UUIDs (boot='$boot_uuid' root='$root_uuid') — aborting"
        losetup -d "$loop_device" 2>/dev/null || true
        return 1
    fi
    info "  ✓ Boot UUID: $boot_uuid"
    info "  ✓ Root UUID: $root_uuid"

    export LOOP_DEVICE="$loop_device"
    export BOOT_PARTITION="$boot_partition"
    export ROOT_PARTITION="$root_partition"
    export BOOT_UUID="$boot_uuid"
    export ROOT_UUID="$root_uuid"
    export IMAGE_FILE="$image_file"

    trap - RETURN

    log "✅ Base image created"
}

