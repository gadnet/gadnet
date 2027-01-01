#!/bin/bash
if ! declare -F voice_runtime_cache_key >/dev/null 2>&1; then
    # shellcheck source=voice-runtime-cache.sh
    source "${BASH_SOURCE[0]%/*}/voice-runtime-cache.sh"
fi

install_voice_runtime() {
    # shellcheck source=../../config/llama-runtime.conf
    source "$PROJECT_ROOT/config/llama-runtime.conf"
    local archive_dir="$CACHE_DIR/llama-runtime"
    local archive="$archive_dir/$LLAMA_RUNTIME_COMMIT.tar.gz"
    local source_dir="/tmp/gadnet-llama-source"
    local work_root="${GADNET_TMP_CACHE_ROOT:-$CACHE_DIR}"
    local cache_key=""
    if cache_key=$(voice_runtime_cache_key "llama-runtime" "musl libstdc++ libgcc openblas" \
        "$PROJECT_ROOT/config/llama-runtime.conf" \
        "$PROJECT_ROOT/image/build-lib/build-llama-runtime.sh"); then
        if voice_runtime_cache_restore "llama-runtime" "$cache_key" \
            "llama-server:usr/local/bin/llama-server:755" \
            "LICENSE:usr/local/share/licenses/llama.cpp/LICENSE:644"; then
            install -D -m644 "$PROJECT_ROOT/config/llama-runtime.conf" \
                "$MOUNT_DIR/usr/local/share/gadnet/llama-runtime.conf" || return 1
            if voice_runtime_chroot /usr/local/bin/llama-server --version >/dev/null 2>&1; then
                log "Reused cached llama.cpp $LLAMA_RUNTIME_VERSION binary ($cache_key)"
                return 0
            fi
            warn "Cached llama.cpp binary failed smoke test; invalidating and rebuilding"
            voice_runtime_cache_invalidate "llama-runtime" "$cache_key"
        fi
    else
        warn "Skipping llama.cpp binary cache lookup: could not compute cache key"
    fi
    mkdir -p "$archive_dir" "$MOUNT_DIR$source_dir" "$work_root"
    if [[ ! -f "$archive" ]]; then
        curl --fail --location --retry 3 \
            "https://codeload.github.com/ggml-org/llama.cpp/tar.gz/$LLAMA_RUNTIME_COMMIT" \
            --output "$archive.tmp"
        mv "$archive.tmp" "$archive"
    fi
    if ! printf '%s  %s\n' "$LLAMA_RUNTIME_SHA256" "$archive" | sha256sum -c -; then
        error "llama.cpp source checksum mismatch"
        return 1
    fi
    local work_dir
    work_dir=$(mktemp -d "$work_root/llama-build.XXXXXX") || return 1
    tar -xzf "$archive" --strip-components=1 -C "$work_dir" || return 1
    cp "$PROJECT_ROOT/image/build-lib/build-llama-runtime.sh" \
        "$work_dir/build-runtime.sh" || return 1
    mount --bind "$work_dir" "$MOUNT_DIR$source_dir" || return 1
    log "Building llama.cpp $LLAMA_RUNTIME_VERSION for Alpine ARM64..."
    local build_rc=0
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh \
        "$source_dir/build-runtime.sh" "$source_dir" /usr/local/bin/llama-server || build_rc=$?
    umount "$MOUNT_DIR$source_dir" || return 1
    if [[ "$build_rc" != 0 ]]; then
        error "llama.cpp compilation failed; scratch preserved at $work_dir"
        return "$build_rc"
    fi
    install -D -m644 "$PROJECT_ROOT/config/llama-runtime.conf" \
        "$MOUNT_DIR/usr/local/share/gadnet/llama-runtime.conf"
    install -D -m644 "$work_dir/LICENSE" \
        "$MOUNT_DIR/usr/local/share/licenses/llama.cpp/LICENSE"
    if [[ -n "$cache_key" ]]; then
        if voice_runtime_cache_store "llama-runtime" "$cache_key" \
            "llama-server:$MOUNT_DIR/usr/local/bin/llama-server" \
            "LICENSE:$work_dir/LICENSE"; then
            log "Stored llama.cpp $LLAMA_RUNTIME_VERSION binary in cache ($cache_key)"
        else
            warn "Could not store llama.cpp binary in cache"
        fi
    fi
    rm -rf "${work_dir:?}"
    rm -rf "${MOUNT_DIR:?}$source_dir"
}
