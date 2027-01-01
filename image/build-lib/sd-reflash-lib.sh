#!/bin/bash


# shellcheck source=../../scripts/lib/card-restore.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../../scripts/lib" && pwd)/card-restore.sh"

REFLASH_MNT_BASE="${GADNET_REFLASH_MNT:-/run/gadnet-reflash}"
REFLASH_BOOT_DIR=""
REFLASH_ROOT_DIR=""
REFLASH_WORK=""

reflash_part() {
    case "$1" in
        *[0-9]) printf '%sp%s' "$1" "$2" ;;
        *)      printf '%s%s' "$1" "$2" ;;
    esac
}

reflash_settle() {
    sync
    command -v partprobe >/dev/null 2>&1 && partprobe "$1" 2>/dev/null || true
    command -v udevadm >/dev/null 2>&1 && udevadm settle 2>/dev/null || true
    local _try
    for _try in 1 2 3 4 5 6 7 8 9 10; do
        [[ -b "$(reflash_part "$1" 1)" && -b "$(reflash_part "$1" 2)" ]] && return 0
        sleep 1
    done
    error "partitions of $1 did not appear ($(reflash_part "$1" 1), $(reflash_part "$1" 2))"
    return 1
}

reflash_mount_card() {
    local dev="$1" mode="$2"
    reflash_settle "$dev" || return 1
    REFLASH_BOOT_DIR="$REFLASH_MNT_BASE/boot"
    REFLASH_ROOT_DIR="$REFLASH_MNT_BASE/root"
    mkdir -p "$REFLASH_BOOT_DIR" "$REFLASH_ROOT_DIR"
    if ! mount -o "$mode" "$(reflash_part "$dev" 1)" "$REFLASH_BOOT_DIR" 2>/dev/null; then
        error "cannot mount boot partition $(reflash_part "$dev" 1)"
        return 1
    fi
    if ! mount -o "$mode" "$(reflash_part "$dev" 2)" "$REFLASH_ROOT_DIR" 2>/dev/null; then
        REFLASH_ROOT_DIR=""
    fi
    return 0
}

reflash_umount_card() {
    sync
    [[ -n "${REFLASH_ROOT_DIR:-}" ]] && mountpoint -q "$REFLASH_ROOT_DIR" 2>/dev/null && umount "$REFLASH_ROOT_DIR"
    [[ -n "${REFLASH_BOOT_DIR:-}" ]] && mountpoint -q "$REFLASH_BOOT_DIR" 2>/dev/null && umount "$REFLASH_BOOT_DIR"
    return 0
}

reflash_card_is_provisioned() {
    local dev="$1" rc=1
    case "$dev" in WINDISK:*) return 1 ;; esac
    [[ -b "$dev" ]] || return 1
    reflash_mount_card "$dev" ro >/dev/null 2>&1 || return 1
    if ls "$REFLASH_BOOT_DIR"/*.apkovl.tar.gz >/dev/null 2>&1 || [[ -f "$REFLASH_BOOT_DIR/.gadnet-provisioned" ]]; then
        rc=0
    fi
    reflash_umount_card
    return $rc
}

reflash_choose_mode() {
    local dev="$1" mode="${GADNET_FLASH_MODE:-}"
    case "$mode" in
        clean|keep) echo "$mode"; return 0 ;;
        "") ;;
        *) warn "GADNET_FLASH_MODE='$mode' is not clean|keep - asking"; mode="" ;;
    esac
    if ! reflash_card_is_provisioned "$dev"; then
        echo clean
        return 0
    fi
    if [[ ! -t 0 ]]; then
        warn "the card holds a configured router but there is no terminal to ask on - flashing CLEAN (set GADNET_FLASH_MODE=keep to keep the configuration)"
        echo clean
        return 0
    fi
    echo >&2
    info "This card holds a configured GADNET router."
    echo >&2
    echo "   [1] Clean system   - write the image only; the router runs the setup wizard again" >&2
    echo "   [2] Update         - keep the configuration (CA, admin, zones, Redis data) on the new image" >&2
    echo >&2
    local answer
    read -rp "  Choose [1/2] (default 2): " answer || answer=""
    answer="${answer%$'\r'}"
    case "$answer" in
        1) echo clean ;;
        ""|2) echo keep ;;
        *) warn "'$answer' is not 1 or 2 - flashing CLEAN"; echo clean ;;
    esac
}

reflash_expand() {
    local dev="$1" dry_run="${2:-}" part
    part="$(reflash_part "$dev" 2)"
    reflash_settle "$dev" || return 1
    if [[ "$dry_run" == "--dry-run" ]]; then
        log "dry run: would expand and verify the partition and filesystem on $part"
        return 0
    fi
    command -v findmnt >/dev/null 2>&1 || { error "findmnt is required for safe offline expansion"; return 1; }
    if findmnt -rn -S "$part" >/dev/null; then
        error "$part is mounted - refusing offline filesystem check"
        return 1
    fi
    local check_rc=0
    e2fsck -f -p "$part" || check_rc=$?
    if [[ $check_rc -ne 0 && $check_rc -ne 1 ]]; then
        error "filesystem check failed for $part (rc=$check_rc) - the harvest is intact"
        return 1
    fi
    local expand_lib
    expand_lib="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../router/system/first-boot/lib/system" && pwd)/partition-expand.sh"
    . "$expand_lib" || return 1
    # shellcheck disable=SC2034
    local ROOT_DISK="$dev"
    expand_root_partition
}

reflash_flash_keep() {
    local image="$1" dev="$2" work="${3:-}"
    case "$dev" in WINDISK:*) error "keep mode needs the card as a Linux block device, not $dev"; return 1 ;; esac
    [[ -n "$work" ]] || work="${PROJECT_ROOT:-$(pwd)}/scripts/deployment/build/reflash-work-$(date +%Y%m%d-%H%M%S)"
    # shellcheck disable=SC2034
    REFLASH_WORK="$work"

    reflash_mount_card "$dev" ro || return 1
    if ! reflash_harvest "$REFLASH_BOOT_DIR" "$REFLASH_ROOT_DIR" "$work"; then
        reflash_umount_card
        return 1
    fi
    reflash_umount_card

    flash_image "$image" "$dev" || { error "flash failed - the harvest in $work is intact"; return 1; }
    verify_flash "$image" "$dev" || { error "flash verification failed - the harvest in $work is intact"; return 1; }

    reflash_expand "$dev" || { error "root expansion failed - the harvest in $work is intact"; return 1; }

    reflash_mount_card "$dev" rw || return 1
    if [[ -z "$REFLASH_ROOT_DIR" ]]; then
        reflash_umount_card
        error "the freshly flashed root partition did not mount - the harvest in $work is intact"
        return 1
    fi
    local rc=0
    reflash_restore "$REFLASH_BOOT_DIR" "$REFLASH_ROOT_DIR" "$work" || rc=1
    reflash_umount_card
    [[ $rc -eq 0 ]] || return 1
    log "Update complete - the card boots into the configured router. Old configuration kept in $work; delete it once the router is up."
    return 0
}
