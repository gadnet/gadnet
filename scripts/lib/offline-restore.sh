#!/bin/bash

OFFLINE_HANDOFF="gadnet-offline.json"
OFFLINE_OVERLAY="gadnet-offline-overlay.tgz"
OFFLINE_EXTRAS="gadnet-offline-extras.tar"
OFFLINE_READY="gadnet-offline-ready.json"
OFFLINE_RC_RESTORED=3

OFFLINE_BOOT_DEV="${GADNET_OFFLINE_BOOT_DEV:-/dev/mmcblk0p1}"
OFFLINE_BOOT_MOUNT="/media/mmcblk0p1"
OFFLINE_MBM_WAIT_SEC="${GADNET_OFFLINE_MBM_WAIT_SEC:-420}"

_offline_lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

_offline_mbm_starting() { [ -e /run/openrc/starting/mount-boot-media ]; }

offline_boot_dir() {
    if [ -n "${GADNET_OFFLINE_BOOT_DIR:-}" ]; then
        [ -f "$GADNET_OFFLINE_BOOT_DIR/$OFFLINE_READY" ] || return 1
        printf '%s' "$GADNET_OFFLINE_BOOT_DIR"
        return 0
    fi
    local waited=0
    while _offline_mbm_starting && [ "$waited" -lt "$OFFLINE_MBM_WAIT_SEC" ]; do
        sleep 1
        waited=$((waited + 1))
    done
    if ! mountpoint -q "$OFFLINE_BOOT_MOUNT" 2>/dev/null && [ -b "$OFFLINE_BOOT_DEV" ]; then
        mkdir -p "$OFFLINE_BOOT_MOUNT" 2>/dev/null
        mount -t vfat -o ro,noatime,uid=0,gid=0,fmask=0177,dmask=0077 \
            "$OFFLINE_BOOT_DEV" "$OFFLINE_BOOT_MOUNT" 2>/dev/null || true
    fi
    local d
    for d in "$OFFLINE_BOOT_MOUNT" /media/sda1 /media/sdb1 /media/usb /run/media/mmcblk0p1 /boot; do
        if mountpoint -q "$d" 2>/dev/null && [ -f "$d/$OFFLINE_READY" ]; then
            printf '%s' "$d"
            return 0
        fi
    done
    return 1
}

_offline_root_rw() {
    [ "$1" = / ] || return 0
    awk '$2 == "/" { print $4 }' /proc/mounts 2>/dev/null | tail -n 1 | grep -q '^rw' && return 0
    mount -o remount,rw / 2>/dev/null
}

_offline_sha256() { sha256sum "$1" | cut -d' ' -f1; }

offline_status() {
    info "[$(date '+%Y-%m-%d %H:%M:%S %Z')] $*"
    if [ "${GADNET_OFFLINE_ROOT_DIR:-/}" = / ] && [ -w /dev/console ]; then
        printf 'GADNET offline update: %s\n' "$*" >/dev/console 2>/dev/null || true
    fi
    sync
}

_offline_staging() {
    if [ -n "${GADNET_OFFLINE_STAGING:-}" ]; then
        printf '%s' "$GADNET_OFFLINE_STAGING"
        return 0
    fi
    local root="${1%/}" rel
    for rel in var var/lib var/lib/gadnet-update var/lib/gadnet-update/offline-restore; do
        [ ! -L "$root/$rel" ] || { echo "offline restore: unsafe staging symlink: $root/$rel" >&2; return 1; }
    done
    local base="$root/var/lib/gadnet-update/offline-restore"
    mkdir -p "$base" && chown 0:0 "$root/var/lib/gadnet-update" "$base" &&
        chmod 0700 "$root/var/lib/gadnet-update" "$base" || return 1
    printf '%s' "$base"
}

_offline_json() {
    "${REFLASH_PYTHON:-python3}" - "$@" <<'PY'
import json, sys
try:
    v = json.load(open(sys.argv[1], encoding="utf-8"))
    for k in sys.argv[2:]:
        v = v.get(k) if isinstance(v, dict) else None
except (OSError, ValueError):
    v = None
print("" if v is None else v)
PY
}

_offline_nft_capable() {
    case "${GADNET_OFFLINE_NFT_CAPABLE:-}" in
        1) return 0 ;;
        0) return 1 ;;
    esac
    # shellcheck source=nft-common.sh
    (. "$_offline_lib_dir/nft-common.sh" && nft_capable)
}

offline_release_steps() {
    local root="$1" harvest="$2"
    local conf="$root/etc/gadnet/system.conf"
    [ -f "$conf" ] || return 0
    # shellcheck source=release-requirements.sh
    . "$_offline_lib_dir/release-requirements.sh" || return 0

    RR_SYSTEM_CONF="$conf" RR_DEFAULTS_FILE="$_offline_lib_dir/release-default-migrations.conf" \
        release_defaults_migrate
    RR_SYSTEM_CONF="$conf" RR_UNBOUND_DIR="$root/etc/unbound" release_unbound_migrate
    RR_DNSMASQ_TOOL="$_offline_lib_dir/../security/dnsmasq-config.sh" \
    RR_DNSMASQ_CONF="$root/etc/dnsmasq.conf" RR_DNSMASQ_LEGACY="$root/etc/dnsmasq.d/fallback-dns.conf" \
        release_dnsmasq_fallback_migrate || _rr_log "WARNING: restored dnsmasq config left unchanged"

    local old_factory
    old_factory="$(_offline_json "$harvest/harvest.json" old_factory_firewall_backend)"
    if [ "$(_rr_conf_value "$conf" FIREWALL_BACKEND)" = iptables ] &&
        { [ -z "$old_factory" ] || [ "$old_factory" = iptables ]; }; then
        if _offline_nft_capable; then
            printf 'FIREWALL_BACKEND iptables nftables\n' >"$harvest/firewall-engine.conf"
            RR_SYSTEM_CONF="$conf" RR_DEFAULTS_FILE="$harvest/firewall-engine.conf" \
                release_defaults_migrate
        else
            warn "the image cannot run nftables, the only firewall engine - system.conf left unchanged"
        fi
    fi

    [ "$root" = / ] || return 0
    # shellcheck source=privileged-tree.sh
    if . "$_offline_lib_dir/privileged-tree.sh"; then
        harden_app_tree /opt/gadnet || warn "could not clear group/other write in /opt/gadnet"
        install_session_checker_cron /opt/gadnet || warn "session checker cron not moved"
        ensure_lbu_excludes /etc/apk/protected_paths.d/lbu.list || warn "could not update the lbu.list excludes"
        refresh_root_copies /opt/gadnet || warn "could not refresh a root copy"
    fi
    # shellcheck source=boot-media.sh
    if . "$_offline_lib_dir/boot-media.sh"; then
        boot_media_fstab_harden /etc/fstab || warn "could not update /etc/fstab"
    fi
    # shellcheck source=update-state.sh
    if . "$_offline_lib_dir/update-state.sh"; then
        local refreshed
        refreshed="$(ust_refresh_sbin_copies /opt/gadnet)"
        [ -z "$refreshed" ] || info "refreshed /usr/local/sbin: $refreshed"
        # shellcheck source=hostname-migrate.sh
        if . "$_offline_lib_dir/hostname-migrate.sh"; then
            mkdir -p /var/lib/gadnet/offline-restore
            hostname_migrate /etc/gadnet/system.conf /etc/dnsmasq.conf \
                /var/lib/gadnet/offline-restore/hostname >/dev/null ||
                warn "the router hostname was not migrated"
        fi
    fi
    return 0
}

offline_restore() {
    local boot="$1" root="$2"
    local handoff="$boot/$OFFLINE_HANDOFF"
    # shellcheck source=card-restore.sh
    . "$_offline_lib_dir/card-restore.sh"

    local f want got overlay_sha=""
    for f in "$OFFLINE_HANDOFF" "$OFFLINE_OVERLAY" "$OFFLINE_EXTRAS"; do
        [ -f "$boot/$f" ] || { error "offline restore armed but $f is missing on $boot"; return 1; }
    done
    want="$(_offline_json "$boot/$OFFLINE_READY" handoff_sha256)"
    got="$(_offline_sha256 "$handoff")"
    if [ "$(_offline_json "$handoff" schema)" != 1 ] ||
        [ "$(_offline_json "$boot/$OFFLINE_READY" schema)" != 1 ] ||
        [ -z "$want" ] || [ "$want" != "$got" ]; then
        error "offline handoff manifest is incomplete or its checksum does not match"
        return 1
    fi
    for f in "$OFFLINE_OVERLAY" "$OFFLINE_EXTRAS"; do
        want="$(_offline_json "$handoff" files "$f")"
        got="$(_offline_sha256 "$boot/$f")"
        if [ -z "$want" ] || [ "$want" != "$got" ]; then
            error "$f checksum mismatch (handoff ${want:0:12}, card ${got:0:12}) - the copy on the card is damaged; run the Card Updater again"
            return 1
        fi
        if [ "$f" = "$OFFLINE_OVERLAY" ]; then
            overlay_sha="$got"
        fi
    done
    local ov
    ov="$(_offline_json "$handoff" router overlay)"
    case "$ov" in
        *.apkovl.tar.gz) ;;
        *) error "handoff names no overlay file (router.overlay='$ov')"; return 1 ;;
    esac
    case "$ov" in */*) error "overlay name '$ov' is not a plain file name"; return 1 ;; esac

    local shipped new_version target
    shipped="$(_reflash_shipped_conf "$root")"
    new_version="$(_reflash_conf_version "$shipped")"
    target="$(_offline_json "$handoff" image version)"
    info "offline update: $(_offline_json "$handoff" router hostname) $(_offline_json "$handoff" router version) -> image $new_version"
    if [ -z "$target" ] || [ "$new_version" != "$target" ]; then
        error "image version mismatch: card=$new_version, handoff=$target"
        return 1
    fi

    if [ "${GADNET_OFFLINE_NO_EXPAND:-0}" = "1" ]; then
        info "root partition expansion skipped (GADNET_OFFLINE_NO_EXPAND=1)"
    elif ! offline_expand; then
        error "root partition expansion failed - not restoring onto the image-size root"
        return 1
    else
        info "root partition expanded before configuration restore"
    fi

    local work staging
    staging="$(_offline_staging "$root")" || return 1
    work="$(mktemp -d "$staging/gadnet-offline-restore.XXXXXX")" || { error "cannot create private offline restore workspace"; return 1; }
    chmod 0700 "$work"
    mkdir -p "$work/old/boot" "$work/old/root"
    if ! tar --numeric-owner -xpf "$boot/$OFFLINE_EXTRAS" -C "$work/old"; then
        error "cannot unpack $OFFLINE_EXTRAS"
        rm -rf "$work"
        return 1
    fi
    ln -s "$boot/$OFFLINE_OVERLAY" "$work/old/boot/$ov" || { rm -rf "$work"; return 1; }
    offline_status "Restoring startup configuration"
    local rc=0
    if ! "$REFLASH_PYTHON" "$REFLASH_MIGRATE_PY" harvest --offline-boot --out "$work/harvest" \
        --old-boot "$work/old/boot" --extras-root "$work/old/root" >"$work/harvest.out" 2>&1; then
        error "harvest of the copied settings failed: $(tail -n 3 "$work/harvest.out")"
        rc=1
    elif ! reflash_restore "$boot" "$root" "$work/harvest"; then
        rc=1
    else
        offline_status "Verifying release migrations and restored services"
        offline_release_steps "$root" "$work/harvest" || rc=1
    fi
    if [ "$rc" -eq 0 ]; then
        if (umask 077; cp "$boot/$OFFLINE_OVERLAY" "$work/pending.tgz") &&
            mv -f "$work/pending.tgz" "$staging/pending-$overlay_sha.tgz" &&
            sync; then
            info "Historical data queued for recovery after startup"
        else
            error "could not save historical data for recovery"
            rc=1
        fi
    fi
    rm -rf "$work"
    return $rc
}

offline_expand() {
    # shellcheck source=../deployment/first-boot/lib/system/partition-expand.sh
    . "$_offline_lib_dir/../deployment/first-boot/lib/system/partition-expand.sh" || return 1
    expand_root_partition
}

offline_restore_main() {
    local boot root="${GADNET_OFFLINE_ROOT_DIR:-/}"
    boot="$(offline_boot_dir)" || return 0
    local stamp log
    stamp="$(date '+%Y%m%d-%H%M%S')"
    if ! _offline_root_rw "$root"; then
        echo "offline restore: / cannot be made writable - not restoring" >&2
        return 1
    fi
    local window=0
    if mountpoint -q "$boot" 2>/dev/null; then
        # shellcheck disable=SC2034
        FAT_BOOT_MOUNT="$boot"
        # shellcheck disable=SC2034
        FAT_RW_WINDOW_MAX_SEC=1800
        # shellcheck source=fat-rw-window.sh
        . "$_offline_lib_dir/fat-rw-window.sh"
        fat_rw_begin || { echo "offline restore: $boot cannot be made writable - not restoring" >&2; return 1; }
        window=1
    fi
    mkdir -p "$boot/.gadnet-logs" 2>/dev/null || true
    log="$boot/.gadnet-logs/offline-restore-$stamp.txt"
    touch "$boot/.gadnet-provisioned" 2>/dev/null || true

    local rc=0
    {
        echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] offline restore from $boot"
        if offline_restore "$boot" "$root"; then
            if rm -f "$boot/$OFFLINE_READY" "$boot/$OFFLINE_OVERLAY" "$boot/$OFFLINE_EXTRAS" "$boot/$OFFLINE_HANDOFF"; then
                echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] startup restore complete - rebooting into the configured router"
            else
                rc=1
                echo "RESTORE FAILED - could not retire the offline handoff"
            fi
        else
            rc=1
            echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] RESTORE FAILED - the files stay on the card; see above"
        fi
    } >"$log" 2>&1
    sync
    [ $window -eq 1 ] && fat_rw_end
    [ $rc -eq 0 ] || return 1
    [ "${GADNET_OFFLINE_NO_REBOOT:-0}" = "1" ] && return $OFFLINE_RC_RESTORED
    reboot
    return $OFFLINE_RC_RESTORED
}

offline_recover_main() {
    local root="${GADNET_OFFLINE_ROOT_DIR:-/}" staging
    staging="$(_offline_staging "$root")" || return 1
    umask 077
    {
        date -u '+[%Y-%m-%dT%H:%M:%SZ] Recovering historical data'
        python3 "$_offline_lib_dir/apkovl_migrate.py" recover-offline-data \
            --root "$root" --staging "$staging"
    } >>"$staging/recovery.log" 2>&1
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    case "${1:-}" in
        run) offline_restore_main ;;
        recover) offline_recover_main ;;
        *) echo "usage: $0 run | recover" >&2; exit 2 ;;
    esac
fi
