#!/bin/bash

_root_fs_size_bytes() {
    local dev="$1" _dump blocks bsize kb
    if command -v dumpe2fs >/dev/null 2>&1; then
        _dump=$(dumpe2fs -h "$dev" 2>/dev/null) || _dump=""
        blocks=$(printf '%s\n' "$_dump" | sed -n 's/^Block count:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
        bsize=$(printf '%s\n' "$_dump" | sed -n 's/^Block size:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
        if [ -n "$blocks" ] && [ -n "$bsize" ] && [ "$blocks" -gt 0 ] && [ "$bsize" -gt 0 ]; then
            echo $(( blocks * bsize ))
            return 0
        fi
    fi
    if command -v df >/dev/null 2>&1; then
        kb=$(df -k "$dev" 2>/dev/null | awk 'NR==2 {print $2}')
        if [ -n "$kb" ] && [ "$kb" -gt 0 ]; then
            echo $(( kb * 1024 ))
            return 0
        fi
    fi
    return 1
}

expand_root_partition() {
    local root_disk="${ROOT_DISK:-/dev/mmcblk0}"
    local root_part
    case "$root_disk" in
        *[0-9]) root_part="${root_disk}p2" ;;
        *) root_part="${root_disk}2" ;;
    esac
    local root_partnum=2

    if ! command -v sfdisk >/dev/null 2>&1; then
        error "sfdisk not found - cannot expand partition (install util-linux)"
        return 1
    fi
    if ! command -v resize2fs >/dev/null 2>&1; then
        error "resize2fs not found - cannot expand filesystem (install e2fsprogs-extra)"
        return 1
    fi
    if ! command -v blockdev >/dev/null 2>&1; then
        error "blockdev not found - cannot read disk geometry (install util-linux)"
        return 1
    fi
    if ! command -v partx >/dev/null 2>&1 && ! command -v partprobe >/dev/null 2>&1; then
        error "neither partx nor partprobe found - cannot refresh kernel partition table (install util-linux or parted)"
        return 1
    fi

    local disk_sectors part_start part_size
    disk_sectors=$(blockdev --getsz "$root_disk" 2>/dev/null) || true
    if [ -z "$disk_sectors" ] || [ "$disk_sectors" -eq 0 ]; then
        error "Could not read disk size for $root_disk - skipping expand"
        return 1
    fi
    local _sfdisk_dump
    _sfdisk_dump=$(sfdisk -d "$root_disk" 2>/dev/null) || true
    part_start=$(printf '%s\n' "$_sfdisk_dump" | grep "${root_part}" | sed -n 's/.*start=\s*\([0-9]*\).*/\1/p') || true
    part_size=$(printf '%s\n' "$_sfdisk_dump" | grep "${root_part}" | sed -n 's/.*size=\s*\([0-9]*\).*/\1/p') || true

    if [ -z "$part_start" ] || [ -z "$part_size" ]; then
        error "Could not read partition table for $root_part - skipping expand"
        return 1
    fi

    local available=$(( disk_sectors - part_start ))
    if [ "$available" -le 0 ] || [ "$part_size" -le 0 ] || [ "$part_size" -gt "$available" ]; then
        error "Invalid root partition geometry on $root_disk"
        return 1
    fi
    local minimum_sectors=$(( available - 2048 ))
    local disk_mb=$(( disk_sectors * 512 / 1048576 ))
    local boot_mb=$(( part_start * 512 / 1048576 ))
    local current_mb=$(( part_size * 512 / 1048576 ))
    local available_mb=$(( available * 512 / 1048576 ))

    info "Disk geometry:"
    info "  Total disk: ${disk_mb} MB"
    info "  Boot offset (incl. p1): ${boot_mb} MB"
    info "  Root current: ${current_mb} MB"
    info "  Root max available: ${available_mb} MB"

    if [ "$part_size" -ge "$minimum_sectors" ]; then
        local current_fs_bytes
        current_fs_bytes=$(_root_fs_size_bytes "$root_part") || current_fs_bytes=0
        if [ $((current_fs_bytes / 512 * 100 / available)) -ge 95 ]; then
            info "Root partition and filesystem already expanded (${current_mb} MB / ${available_mb} MB) - skipping"
            return 0
        fi
        info "Root partition already expanded; resuming filesystem expansion"
    else
        info "Expanding root partition to fill SD card..."

        local _sfdisk_out _sfdisk_rc
        _sfdisk_out=$(echo ", +" | sfdisk -N "$root_partnum" "$root_disk" --no-reread 2>&1); _sfdisk_rc=$?
        [ -n "$_sfdisk_out" ] && printf '%s\n' "$_sfdisk_out" | while IFS= read -r line; do
            info "  sfdisk: $line"
        done
        if [ "$_sfdisk_rc" -ne 0 ]; then
            error "sfdisk failed to expand $root_part"
            return 1
        fi
    fi
    local refreshed=0
    if command -v partx >/dev/null 2>&1; then
        local _partx_out _partx_rc
        _partx_out=$(partx -u --nr "$root_partnum" "$root_disk" 2>&1); _partx_rc=$?
        [ -n "$_partx_out" ] && printf '%s\n' "$_partx_out" | while IFS= read -r line; do
            info "  partx: $line"
        done
        [ "$_partx_rc" -eq 0 ] && refreshed=1
    fi
    if [ "$refreshed" -eq 0 ] && command -v partprobe >/dev/null 2>&1; then
        local _pp_out _pp_rc
        _pp_out=$(partprobe "$root_disk" 2>&1); _pp_rc=$?
        [ -n "$_pp_out" ] && printf '%s\n' "$_pp_out" | while IFS= read -r line; do
            info "  partprobe: $line"
        done
        [ "$_pp_rc" -eq 0 ] && refreshed=1
    fi
    if [ "$refreshed" -eq 0 ]; then
        error "Failed to refresh kernel partition table for $root_disk (tried partx, partprobe)"
        return 1
    fi

    command -v udevadm >/dev/null 2>&1 && udevadm settle --timeout=5 2>/dev/null || true
    sleep 1

    local pre_bytes pre_sectors
    pre_bytes=$(blockdev --getsize64 "$root_part" 2>/dev/null) || true
    if [ -z "$pre_bytes" ] || [ "$pre_bytes" -eq 0 ]; then
        error "Could not read kernel partition size for $root_part after refresh"
        return 1
    fi
    pre_sectors=$(( pre_bytes / 512 ))
    if [ "$pre_sectors" -lt "$minimum_sectors" ]; then
        error "Kernel partition table not refreshed for $root_part:"
        error "  Kernel sees: $((pre_bytes / 1048576)) MB"
        error "  Disk has:    ${available_mb} MB"
        error "  partx/partprobe reported success but the kernel still sees the old size."
        error "  This usually means BLKPG_RESIZE_PARTITION was rejected on the live root partition."
        return 1
    fi

    local _r2fs_out _r2fs_rc
    _r2fs_out=$(resize2fs "$root_part" 2>&1); _r2fs_rc=$?
    [ -n "$_r2fs_out" ] && printf '%s\n' "$_r2fs_out" | while IFS= read -r line; do
        info "  resize2fs: $line"
    done
    if [ "$_r2fs_rc" -ne 0 ]; then
        error "resize2fs failed for $root_part"
        return 1
    fi

    local fs_bytes fs_sectors new_mb
    fs_bytes=$(_root_fs_size_bytes "$root_part") || true
    if [ -z "$fs_bytes" ] || [ "$fs_bytes" -eq 0 ]; then
        error "Could not read post-resize filesystem size for $root_part"
        error "  Neither dumpe2fs nor df could report the ext4 size."
        return 1
    fi
    fs_sectors=$(( fs_bytes / 512 ))
    new_mb=$(( fs_bytes / 1048576 ))

    info "  Filesystem now: ${new_mb} MB"

    if [ $((fs_sectors * 100 / available)) -lt 95 ]; then
        error "Expansion verification failed: ${new_mb} MB / ${available_mb} MB (<95%)"
        error "sfdisk and resize2fs reported success but the FILESYSTEM did not grow."
        error "  The partition was resized; ext4 still spans ${new_mb} MB."
        error "  Recover with: resize2fs ${root_part}"
        return 1
    fi

    info "Expansion verified: ${new_mb} MB / ${available_mb} MB ($(( fs_sectors * 100 / available ))%)"
    return 0
}
