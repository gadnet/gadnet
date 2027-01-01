#!/bin/bash
# sd-reflash-keep-data.sh - reflash a GADNET SD card to a new image and keep
# the router's configuration (the offline update path).
#
# A release that changes the Python dependency lock cannot be applied over the
# network (api/updates/planner.py: "Reflash or use the offline SD-card path").
# This is that path. The same thing is offered as the "[2] Update" choice by
# `sudo ./deploy.sh flash` and by the image build's flash step whenever the
# card in the reader already holds a configured router; this script exists
# for the pieces run one at a time and for a card already visible as a block
# device. All logic is in build-lib/sd-reflash-lib.sh.
#
# Usage (as root, in WSL Debian or any Linux with the card as a block device):
#   sudo bash tools/router-recovery/sd-reflash-keep-data.sh all <image.img.gz> [--work DIR] [--device /dev/sdX] [--no-expand]
#   sudo bash tools/router-recovery/sd-reflash-keep-data.sh harvest --device /dev/sdX --work DIR
#   sudo bash tools/router-recovery/sd-reflash-keep-data.sh restore --device /dev/sdX --work DIR [--no-expand]
#   sudo bash tools/router-recovery/sd-reflash-keep-data.sh expand  --device /dev/sdX
#   # directory mode (no devices; what the tests run):
#   bash tools/router-recovery/sd-reflash-keep-data.sh harvest --boot-dir B --root-dir R --work DIR
#   bash tools/router-recovery/sd-reflash-keep-data.sh restore --boot-dir B --root-dir R --work DIR [--no-chown] [--dry-run]
#
# The WORK directory holds the router's secrets in clear (CA passphrase,
# signing key, Redis dump) and the untouched old overlay as a fallback. It is
# created 0700; delete it when the router is back up.
#
# Without --device the card is detected like the image build does it
# (build-lib/sd-flash.sh). Under WSL that needs an elevated Windows side so the
# disk can be attached with `wsl --mount --bare`; the PowerShell direct-write
# fallback (WINDISK) has no partitions to mount and is refused here.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export PROJECT_ROOT

# shellcheck source=image/build-lib/common-build.sh
source "$PROJECT_ROOT/image/build-lib/common-build.sh"
# shellcheck source=image/build-lib/environment.sh
source "$PROJECT_ROOT/image/build-lib/environment.sh"
# shellcheck source=image/build-lib/sd-flash.sh
source "$PROJECT_ROOT/image/build-lib/sd-flash.sh"
# shellcheck source=image/build-lib/sd-reflash-lib.sh
source "$PROJECT_ROOT/image/build-lib/sd-reflash-lib.sh"
detect_environment

CMD="${1:-}"
[[ -n "$CMD" ]] || { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
shift
IMAGE=""
DEVICE=""
WORK=""
BOOT_DIR=""
ROOT_DIR=""
NO_EXPAND=0
EXTRA=()
case "$CMD" in
    all) IMAGE="${1:-}"; [[ -n "$IMAGE" ]] || die "all: image path required"; shift ;;
    harvest|restore|expand) ;;
    *) die "unknown command '$CMD' (all | harvest | restore | expand)" ;;
esac
while [[ $# -gt 0 ]]; do
    case "$1" in
        --work)      WORK="$2"; shift 2 ;;
        --device)    DEVICE="$2"; shift 2 ;;
        --boot-dir)  BOOT_DIR="$2"; shift 2 ;;
        --root-dir)  ROOT_DIR="$2"; shift 2 ;;
        --no-expand) NO_EXPAND=1; shift ;;
        --no-chown|--dry-run) EXTRA+=("$1"); shift ;;
        *) die "unknown option '$1'" ;;
    esac
done
[[ -z "$WORK" && "$CMD" != "expand" ]] && WORK="$PROJECT_ROOT/scripts/deployment/build/reflash-work-$(date +%Y%m%d-%H%M%S)"

_need_root() { [[ $EUID -eq 0 ]] || die "$CMD on a device needs root (sudo)"; }

_detect_device() {
    [[ -n "$DEVICE" ]] && return 0
    check_flash_requirements || die "flash requirements not met"
    local rc=0
    _detect_or_wait_sd_card || rc=$?
    [[ $rc -eq 0 ]] || die "no SD card detected (rc=$rc); pass --device /dev/sdX"
    DEVICE="$SD_TARGET_DEVICE"
    case "$DEVICE" in
        WINDISK:*) die "the card is only reachable through the PowerShell fallback ($DEVICE); this path needs 'wsl --mount --bare' so the partitions are Linux block devices" ;;
    esac
    info "card: $DEVICE"
}

trap 'reflash_umount_card' EXIT

case "$CMD" in
    harvest)
        if [[ -n "$BOOT_DIR" ]]; then
            reflash_harvest "$BOOT_DIR" "$ROOT_DIR" "$WORK"
        else
            _need_root; _detect_device
            reflash_mount_card "$DEVICE" ro
            reflash_harvest "$REFLASH_BOOT_DIR" "$REFLASH_ROOT_DIR" "$WORK"
            reflash_umount_card
        fi
        ;;
    restore)
        if [[ -n "$BOOT_DIR" ]]; then
            [[ -n "$ROOT_DIR" ]] || die "restore in directory mode needs --root-dir"
            reflash_restore "$BOOT_DIR" "$ROOT_DIR" "$WORK" "${EXTRA[@]}"
        else
            _need_root; _detect_device
            [[ $NO_EXPAND -eq 1 ]] || reflash_expand "$DEVICE"
            reflash_mount_card "$DEVICE" rw
            [[ -n "$REFLASH_ROOT_DIR" ]] || die "root partition of $DEVICE did not mount"
            reflash_restore "$REFLASH_BOOT_DIR" "$REFLASH_ROOT_DIR" "$WORK" "${EXTRA[@]}"
            reflash_umount_card
        fi
        ;;
    expand)
        _need_root; _detect_device; reflash_expand "$DEVICE"
        ;;
    all)
        _need_root
        [[ -f "$IMAGE" ]] || die "image not found: $IMAGE"
        check_flash_requirements || die "flash requirements not met"
        _detect_device
        validate_not_system_disk "$DEVICE" || die "refusing to flash $DEVICE"
        if [[ $NO_EXPAND -eq 1 ]]; then
            reflash_expand() { info "expansion skipped (--no-expand)"; }
        fi
        reflash_flash_keep "$IMAGE" "$DEVICE" "$WORK"
        ;;
esac
