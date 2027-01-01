#!/bin/bash

voice_runtime_chroot() {
    if [[ "${1:-}" != /* ]]; then
        warn "voice_runtime_chroot requires an absolute binary path (got '${1:-}')"
        return 1
    fi
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static "$@"
}

voice_runtime_cache_dir() {
    local runtime="$1"
    local cache_key="$2"
    printf '%s/%s/prebuilt/%s\n' "$CACHE_DIR" "$runtime" "$cache_key"
}

voice_runtime_cache_key() {
    local runtime="$1"
    local abi_pkgs_raw="$2"
    shift 2
    local arch="${ALPINE_ARCH:-aarch64}"
    local alpine_release
    if [[ -r "$MOUNT_DIR/etc/alpine-release" ]]; then
        alpine_release=$(tr -d '\r\n' < "$MOUNT_DIR/etc/alpine-release")
    else
        alpine_release="${ALPINE_VERSION:-unknown}"
    fi
    local -a abi_pkgs=()
    read -r -a abi_pkgs <<< "$abi_pkgs_raw"
    local abi_versions=""
    if (( ${#abi_pkgs[@]} > 0 )); then
        if ! abi_versions=$(voice_runtime_chroot /sbin/apk list --installed "${abi_pkgs[@]}" | LC_ALL=C sort); then
            warn "Could not query installed ABI packages for $runtime"
            return 1
        fi
        if [[ -z "$abi_versions" ]]; then
            warn "No installed ABI package versions returned for $runtime (${abi_pkgs[*]})"
            return 1
        fi
    fi
    local recipe_hashes=""
    local file
    for file in "$@"; do
        [[ -f "$file" ]] || return 1
        local digest
        digest=$(sha256sum "$file" | awk '{print $1}') || return 1
        recipe_hashes+="${file##*/}:${digest}"$'\n'
    done
    printf 'runtime=%s\narch=%s\nalpine_release=%s\nabi:\n%s\nrecipes:\n%s' \
        "$runtime" "$arch" "$alpine_release" "$abi_versions" "$recipe_hashes" \
        | sha256sum | awk '{print $1}'
}

voice_runtime_cache_prune() {
    local prebuilt_root="$1"
    local keep="${2:-2}"
    [[ -d "$prebuilt_root" ]] || return 0
    local -a entries=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && entries+=("$line")
    done < <(find "$prebuilt_root" -mindepth 1 -maxdepth 1 -type d ! -name '.tmp.*' -printf '%T@ %p\n' 2>/dev/null | sort -rn | awk '{print $2}')
    local idx
    for (( idx = keep; idx < ${#entries[@]}; idx++ )); do
        rm -rf "${entries[idx]:?}"
    done
}

voice_runtime_cache_invalidate() {
    local runtime="$1"
    local cache_key="$2"
    local entry
    entry=$(voice_runtime_cache_dir "$runtime" "$cache_key")
    rm -rf "${entry:?}"
    if [[ -n "${GADNET_MAIN_CHECKOUT:-}" && -n "${PROJECT_ROOT:-}" && "$GADNET_MAIN_CHECKOUT" != "$PROJECT_ROOT" ]]; then
        local main_entry="$GADNET_MAIN_CHECKOUT/scripts/deployment/.cache/$runtime/prebuilt/$cache_key"
        rm -rf "${main_entry:?}"
    fi
}

voice_runtime_cache_restore() {
    local runtime="$1"
    local cache_key="$2"
    shift 2
    if [[ "${GADNET_REBUILD_VOICE_RUNTIMES:-0}" == "1" ]]; then
        log "GADNET_REBUILD_VOICE_RUNTIMES=1 set; rebuilding $runtime from source"
        return 1
    fi
    local entry
    entry=$(voice_runtime_cache_dir "$runtime" "$cache_key")
    [[ -d "$entry" && -f "$entry/SHA256SUMS" ]] || return 1
    if ! (cd "$entry" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
        warn "Cached $runtime prebuilt checksum mismatch ($cache_key); invalidating"
        voice_runtime_cache_invalidate "$runtime" "$cache_key"
        return 1
    fi
    local spec cache_rel dest_rel mode
    for spec in "$@"; do
        IFS=':' read -r cache_rel dest_rel mode <<< "$spec"
        [[ -f "$entry/$cache_rel" ]] || {
            warn "Cached $runtime prebuilt missing $cache_rel ($cache_key); invalidating"
            voice_runtime_cache_invalidate "$runtime" "$cache_key"
            return 1
        }
        install -D -m"$mode" "$entry/$cache_rel" "$MOUNT_DIR/$dest_rel" || return 1
    done
    return 0
}

voice_runtime_cache_store() {
    local runtime="$1"
    local cache_key="$2"
    shift 2
    local prebuilt_root="$CACHE_DIR/$runtime/prebuilt"
    local entry="$prebuilt_root/$cache_key"
    mkdir -p "$prebuilt_root" || return 1
    local tmp_dir
    tmp_dir=$(mktemp -d "$prebuilt_root/.tmp.XXXXXX") || return 1
    local -a rel_files=()
    local spec cache_rel src_path
    for spec in "$@"; do
        IFS=':' read -r cache_rel src_path <<< "$spec"
        [[ -f "$src_path" ]] || {
            rm -rf "${tmp_dir:?}"
            return 1
        }
        mkdir -p "$tmp_dir/$(dirname "$cache_rel")" || {
            rm -rf "${tmp_dir:?}"
            return 1
        }
        cp -a "$src_path" "$tmp_dir/$cache_rel" || {
            rm -rf "${tmp_dir:?}"
            return 1
        }
        rel_files+=("$cache_rel")
    done
    (cd "$tmp_dir" && sha256sum "${rel_files[@]}" > SHA256SUMS) || {
        rm -rf "${tmp_dir:?}"
        return 1
    }
    rm -rf "${entry:?}"
    mv "$tmp_dir" "$entry" || {
        rm -rf "${tmp_dir:?}"
        return 1
    }
    voice_runtime_cache_prune "$prebuilt_root" 2
    if [[ -n "${GADNET_MAIN_CHECKOUT:-}" && -n "${PROJECT_ROOT:-}" && "$GADNET_MAIN_CHECKOUT" != "$PROJECT_ROOT" ]]; then
        local main_root="$GADNET_MAIN_CHECKOUT/scripts/deployment/.cache/$runtime/prebuilt"
        local main_entry="$main_root/$cache_key"
        mkdir -p "$main_root" || return 0
        local main_tmp
        main_tmp=$(mktemp -d "$main_root/.tmp.XXXXXX") || return 0
        if cp -a "$entry/." "$main_tmp/"; then
            rm -rf "${main_entry:?}"
            mv "$main_tmp" "$main_entry" || rm -rf "${main_tmp:?}"
            voice_runtime_cache_prune "$main_root" 2
        else
            rm -rf "${main_tmp:?}"
        fi
    fi
}
