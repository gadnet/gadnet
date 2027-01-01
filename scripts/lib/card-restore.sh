#!/bin/bash

declare -F log >/dev/null 2>&1 || log() { printf '%s\n' "$*"; }
declare -F info >/dev/null 2>&1 || info() { printf '%s\n' "$*"; }
declare -F warn >/dev/null 2>&1 || warn() { printf 'WARNING: %s\n' "$*" >&2; }
declare -F error >/dev/null 2>&1 || error() { printf 'ERROR: %s\n' "$*" >&2; }

REFLASH_MIGRATE_PY="${GADNET_APKOVL_MIGRATE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/apkovl_migrate.py}"
REFLASH_PYTHON="${PYTHON:-python3}"
REFLASH_SIGN_IMAGE="${GADNET_SIGN_IMAGE:-alpine:3.24}"
REFLASH_SIG_SUFFIX=".slhdsa.sig"
REFLASH_SYSTEM_CONF_REL="etc/gadnet/system.conf"
REFLASH_PRIVILEGED_TREE_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/privileged-tree.sh"
REFLASH_RUNTIME_PERMISSIONS_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/runtime-permissions.sh"
REFLASH_SHIPPED_CONF_REL="opt/gadnet/config/system.conf"

_reflash_shipped_conf() {
    if [[ -f "$1/$REFLASH_SHIPPED_CONF_REL" ]]; then printf '%s' "$1/$REFLASH_SHIPPED_CONF_REL"
    elif [[ -f "$1/$REFLASH_SYSTEM_CONF_REL" ]]; then printf '%s' "$1/$REFLASH_SYSTEM_CONF_REL"
    fi
}

_reflash_json() {
    "$REFLASH_PYTHON" - "$1" "$2" <<'PY'
import json, sys
v = json.load(open(sys.argv[1], encoding="utf-8")).get(sys.argv[2])
print("" if v is None else v)
PY
}

_reflash_conf_version() {
    sed -n 's/^\(export[[:space:]]\{1,\}\)\{0,1\}GADNET_VERSION="\([^"]*\)".*/\2/p' "$1" | head -n 1
}

reflash_harvest() {
    local boot="$1" root="$2" work="$3"
    [[ -d "$boot" ]] || { error "boot dir $boot missing"; return 1; }
    [[ -f "$REFLASH_MIGRATE_PY" ]] || { error "apkovl_migrate.py not found at $REFLASH_MIGRATE_PY"; return 1; }
    mkdir -p "$work" && chmod 0700 "$work"
    local root_arg=()
    if [[ -n "$root" && -f "$root/$REFLASH_SYSTEM_CONF_REL" ]]; then
        root_arg=(--old-root "$root")
    else
        warn "old root not readable - harvesting from the overlay alone (bytes as of the last lbu commit)"
    fi
    log "Harvesting the old card into $work"
    "$REFLASH_PYTHON" "$REFLASH_MIGRATE_PY" harvest --out "$work" --old-boot "$boot" "${root_arg[@]}" >"$work/harvest.out" || {
        error "harvest failed: $(tail -n 3 "$work/harvest.out" 2>/dev/null)"
        return 1
    }
    info "  overlay: $(_reflash_json "$work/harvest.json" overlay_name)  version: $(_reflash_json "$work/harvest.json" old_version)  members: $(_reflash_json "$work/harvest.json" members) (from root: $(_reflash_json "$work/harvest.json" members_from_root))"
    info "  gadnet uid:gid $(_reflash_json "$work/harvest.json" gadnet_uid):$(_reflash_json "$work/harvest.json" gadnet_gid)  hostname: $(_reflash_json "$work/harvest.json" hostname)"
    local ov
    ov="$(_reflash_json "$work/harvest.json" overlay_name)"
    if [[ -n "$ov" && -f "$boot/$ov" ]]; then
        cp -p "$boot/$ov" "$work/boot/$ov"
        [[ -f "$boot/$ov$REFLASH_SIG_SUFFIX" ]] && cp -p "$boot/$ov$REFLASH_SIG_SUFFIX" "$work/boot/$ov$REFLASH_SIG_SUFFIX"
    fi
    sync
    info "  harvest complete (keep $work until the router is back up)"
    return 0
}

_reflash_sign_overlay() {
    local overlay="$1" key="$2"
    if command -v openssl >/dev/null 2>&1 && openssl list -signature-algorithms 2>/dev/null | grep -qi 'SLH-DSA'; then
        openssl pkeyutl -sign -inkey "$key" -rawin -in "$overlay" -out "$overlay$REFLASH_SIG_SUFFIX" 2>/dev/null && return 0
    fi
    if command -v docker >/dev/null 2>&1; then
        local d k
        d="$(cd "$(dirname "$overlay")" && pwd)"
        k="$(cd "$(dirname "$key")" && pwd)"
        MSYS_NO_PATHCONV=1 docker run --rm -v "$d:/ov" -v "$k:/key:ro" "$REFLASH_SIGN_IMAGE" \
            sh -c "apk add --no-cache -q openssl >/dev/null && openssl pkeyutl -sign -inkey /key/$(basename "$key") -rawin -in /ov/$(basename "$overlay") -out /ov/$(basename "$overlay")$REFLASH_SIG_SUFFIX" \
            >/dev/null 2>&1 && return 0
    fi
    return 1
}

_reflash_mount_uuid() {
    local src
    src="$(findmnt -n -o SOURCE "$1" 2>/dev/null)" || return 0
    case "$src" in /dev/*) blkid -s UUID -o value "$src" 2>/dev/null || true ;; esac
}

_reflash_copy_boot_files() {
    local boot="$1" work="$2" list f rc=0
    [[ -d "$work/boot" ]] || return 0
    list="$(mktemp "$work/boot-files.XXXXXX")" || return 1
    if ! (cd "$work/boot" && find . -type f ! -name '*.apkovl.tar.gz*' -print0) >"$list"; then
        rm -f "$list"
        return 1
    fi
    while IFS= read -r -d '' f; do
        if ! mkdir -p "$boot/$(dirname "$f")" || ! cp "$work/boot/$f" "$boot/$f"; then
            rc=1
            break
        fi
    done <"$list"
    rm -f "$list"
    return "$rc"
}

_reflash_harden_scripts() {
    local root="$1" no_chown="$2"
    [[ $no_chown -eq 0 ]] || return 0
    # shellcheck source=privileged-tree.sh
    . "$REFLASH_PRIVILEGED_TREE_LIB" || return 1
    harden_privileged_script_tree "$root/opt/gadnet" "$root/var/lib/gadnet-update" || return 1
    harden_app_tree "$root/opt/gadnet"
}

reflash_restore() {
    local boot="$1" root="$2" work="$3"
    shift 3
    local no_chown=0 dry_run=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --no-chown) no_chown=1 ;;
            --dry-run) dry_run=1 ;;
        esac
        shift
    done
    [[ -f "$work/harvest.json" && -f "$work/state.tar" ]] || { error "no harvest in $work"; return 1; }
    local shipped
    shipped="$(_reflash_shipped_conf "$root")"
    [[ -n "$shipped" ]] || { error "$root is not a flashed GADNET root (no $REFLASH_SHIPPED_CONF_REL)"; return 1; }
    local new_version ov
    new_version="$(_reflash_conf_version "$shipped")"
    [[ -n "$new_version" ]] || { error "the new image's system.conf names no GADNET_VERSION"; return 1; }
    ov="$(_reflash_json "$work/harvest.json" overlay_name)"
    [[ -n "$ov" ]] || { error "harvest.json names no overlay"; return 1; }
    log "Restoring the configuration onto the $new_version image (overlay $ov)"

    local out="$work/$ov"
    local uuid_args=() _uuid
    _uuid="$(_reflash_mount_uuid "$root")"; [[ -n "$_uuid" ]] && uuid_args+=(--root-uuid "$_uuid")
    _uuid="$(_reflash_mount_uuid "$boot")"; [[ -n "$_uuid" ]] && uuid_args+=(--boot-uuid "$_uuid")
    "$REFLASH_PYTHON" "$REFLASH_MIGRATE_PY" migrate --work "$work" --out "$out" \
        --new-version "$new_version" --new-root "$root" --shipped-system-conf "$shipped" \
        "${uuid_args[@]}" >"$work/migrate.out" || {
        error "overlay rewrite failed: $(tail -n 3 "$work/migrate.out" 2>/dev/null)"
        return 1
    }
    info "  overlay rewritten: kept $(_reflash_json "$work/migrate.json" members_kept), dropped $(_reflash_json "$work/migrate.json" members_dropped) member(s); system.conf keys appended: $(_reflash_json "$work/migrate.json" system_conf_keys_appended)"
    local skipped
    skipped="$(_reflash_json "$work/migrate.json" system_conf_keys_skipped_unsafe)"
    [[ -z "$skipped" || "$skipped" == "[]" ]] || warn "  system.conf keys left out (value not safe to source): $skipped"

    local key="$work/root-extras/data/encrypted/backup-slhdsa-priv.pem"
    rm -f "$out$REFLASH_SIG_SUFFIX"
    if [[ -f "$key" ]] && _reflash_sign_overlay "$out" "$key"; then
        info "  overlay signed (SLH-DSA)"
    else
        warn "  overlay NOT signed - overlay-check boots it in warn mode (OVERLAY_SIG_ENFORCE=warn, the default) and the next lbu commit re-signs it"
    fi

    if [[ $dry_run -eq 1 ]]; then
        log "dry run: would copy $out to $boot/$ov and the root extras to $root"
        return 0
    fi

    if ! "$REFLASH_PYTHON" "$REFLASH_MIGRATE_PY" check-root-space --overlay "$out" --root "$root" \
        >"$work/capacity.out" 2>&1; then
        error "root capacity check failed: $(tail -n 3 "$work/capacity.out")"
        return 1
    fi
    info "  root free space and inodes verified before configuration merge"

    rm -f "$boot"/*.apkovl.tar.gz "$boot"/*.apkovl.tar.gz"$REFLASH_SIG_SUFFIX" 2>/dev/null || true
    cp "$out" "$boot/$ov"
    [[ -f "$out$REFLASH_SIG_SUFFIX" ]] && cp "$out$REFLASH_SIG_SUFFIX" "$boot/$ov$REFLASH_SIG_SUFFIX"
    _reflash_copy_boot_files "$boot" "$work" || {
        error "could not restore boot extras (including the overlay verifier key)"
        return 1
    }
    touch "$boot/.gadnet-provisioned"
    info "  boot partition: $ov$( [[ -f "$boot/$ov$REFLASH_SIG_SUFFIX" ]] && printf ' + signature'), tombstone, verifier key"

    local tar_owner=()
    [[ $EUID -eq 0 ]] || tar_owner=(--no-same-owner)
    if tar --numeric-owner -xzpf "$out" -C "$root" "${tar_owner[@]}" 2>"$work/merge.err"; then
        if [[ -f "$root/etc/gadnet/.first-boot-completed" || -f "$root/etc/gadnet/.stage1-completed" ]]; then
            info "  overlay merged onto the root filesystem (completion markers in place)"
        else
            error "overlay merged but no completion marker landed in $root/etc/gadnet - the router would run first boot"
            return 1
        fi
    else
        error "could not merge the overlay onto $root: $(tail -n 3 "$work/merge.err" 2>/dev/null)"
        return 1
    fi
    rm -f "$work/merge.err"
    [[ -s "$root/etc/machine-id" ]] || {
        error "the overlay carried no /etc/machine-id - refusing to replace the router identity"
        return 1
    }

    local uid gid
    uid="$(_reflash_json "$work/harvest.json" gadnet_uid)"
    gid="$(_reflash_json "$work/harvest.json" gadnet_gid)"
    local chown_arg=()
    [[ $no_chown -eq 1 ]] && chown_arg=(--no-chown)
    if ! "$REFLASH_PYTHON" "$REFLASH_MIGRATE_PY" restore-extras --work "$work" --root "$root" \
        "${chown_arg[@]}" >"$work/extras.out" 2>&1; then
        error "could not restore the root extras: $(tail -n 3 "$work/extras.out" 2>/dev/null)"
        return 1
    fi
    info "  root extras restored: $(_reflash_json "$work/extras.out" restored | tr -d "[]'," )"
    local extras_warn
    extras_warn="$(_reflash_json "$work/extras.out" warnings)"
    [[ -z "$extras_warn" || "$extras_warn" == "[]" ]] || warn "  $extras_warn"

    if [[ $no_chown -eq 0 && -n "$uid" && -n "$gid" && -d "$root/opt/gadnet" ]]; then
        if chown -R "$uid:$gid" "$root/opt/gadnet" 2>/dev/null; then
            info "  /opt/gadnet owned by $uid:$gid"
        else
            warn "  could not chown /opt/gadnet to $uid:$gid (not root?)"
        fi
    fi
    if ! _reflash_harden_scripts "$root" "$no_chown"; then
        error "could not restore root ownership of privileged scripts"
        return 1
    fi
    _reflash_stage1_paths "$root" "$no_chown" || return 1
    # shellcheck source=runtime-permissions.sh
    . "$REFLASH_RUNTIME_PERMISSIONS_LIB" || return 1
    if ! gadnet_repair_runtime_permissions "$root" "$no_chown"; then
        error "could not restore Stage 1/2 runtime permissions"
        return 1
    fi
    if ! "$REFLASH_PYTHON" "$REFLASH_MIGRATE_PY" restore-services --root "$root" \
        "${chown_arg[@]}" >"$work/services.out" 2>&1; then
        error "could not restore Stage 1/2 services: $(tail -n 3 "$work/services.out")"
        return 1
    fi
    info "  Stage 1/2 scripts, service registration and executable permissions verified"
    sync
    log "Restore complete: the card boots straight into the configured router"
    return 0
}

_reflash_stage1_paths() {
    local root="$1" no_chown="$2" gid=""
    mkdir -p "$root/var/lib/dhcp" "$root/etc/dnsmasq.d" || return 1
    [[ -e "$root/etc/dhcp-hosts" ]] || { : >"$root/etc/dhcp-hosts" && chmod 644 "$root/etc/dhcp-hosts"; } || return 1
    [[ -e "$root/var/lib/dhcp/dhcpd.leases" ]] || : >"$root/var/lib/dhcp/dhcpd.leases" || return 1
    [[ -e "$root/var/lib/dhcp/dhcpd-gadnet-setup.leases" ]] || : >"$root/var/lib/dhcp/dhcpd-gadnet-setup.leases" || return 1
    chmod 660 "$root/var/lib/dhcp/dhcpd.leases" || return 1
    chmod 664 "$root/var/lib/dhcp/dhcpd-gadnet-setup.leases" || return 1
    gid="$(awk -F: '$1 == "dnsmasq" { print $3; exit }' "$root/etc/group" 2>/dev/null || true)"
    if [[ $no_chown -eq 0 && -n "$gid" ]]; then
        chown "0:$gid" "$root/var/lib/dhcp/dhcpd.leases" "$root/var/lib/dhcp/dhcpd-gadnet-setup.leases" || return 1
    fi
    info "  Stage 1 paths: /var/lib/dhcp (lease files), /etc/dnsmasq.d, /etc/dhcp-hosts"
}
