#!/bin/bash
if ! declare -F voice_runtime_cache_key >/dev/null 2>&1; then
    # shellcheck source=voice-runtime-cache.sh
    source "${BASH_SOURCE[0]%/*}/voice-runtime-cache.sh"
fi

install_whisper_runtime() {
    source "$PROJECT_ROOT/config/whisper-runtime.conf"
    voice_runtime_chroot /sbin/apk add --no-cache libstdc++ libgomp || return 1
    local archive_dir="$CACHE_DIR/whisper-runtime"
    local archive="$archive_dir/whisper-$WHISPER_RUNTIME_VERSION.tar.gz"
    local source_dir="/tmp/gadnet-whisper-source"
    local work_root="${GADNET_TMP_CACHE_ROOT:-$CACHE_DIR}"
    local cache_key=""
    if cache_key=$(voice_runtime_cache_key "whisper-runtime" "musl libstdc++ libgcc libgomp" \
        "$PROJECT_ROOT/config/whisper-runtime.conf" \
        "$PROJECT_ROOT/image/build-lib/build-whisper-runtime.sh" \
        "$PROJECT_ROOT/image/build-lib/whisper-worker/CMakeLists.txt" \
        "$PROJECT_ROOT/image/build-lib/whisper-worker/worker.cpp"); then
        if voice_runtime_cache_restore "whisper-runtime" "$cache_key" \
            "whisper-cli:usr/local/bin/whisper-cli:755" \
            "gadnet-whisper-worker:usr/local/bin/gadnet-whisper-worker:755" \
            "LICENSE:usr/local/share/licenses/whisper.cpp/LICENSE:644"; then
            install -D -m644 "$PROJECT_ROOT/config/whisper-runtime.conf" \
                "$MOUNT_DIR/usr/local/share/gadnet/whisper-runtime.conf" || return 1
            if [[ -x "$MOUNT_DIR/usr/local/bin/gadnet-whisper-worker" ]] \
                && voice_runtime_chroot /usr/local/bin/whisper-cli --version >/dev/null 2>&1; then
                log "Reused cached Whisper $WHISPER_RUNTIME_VERSION binaries ($cache_key)"
                return 0
            fi
            warn "Cached Whisper binaries failed smoke test; invalidating and rebuilding"
            voice_runtime_cache_invalidate "whisper-runtime" "$cache_key"
        fi
    else
        warn "Skipping Whisper binary cache lookup: could not compute cache key"
    fi
    mkdir -p "$archive_dir" "$MOUNT_DIR$source_dir" "$work_root" || return 1
    if [[ ! -f "$archive" ]]; then
        curl --fail --location --retry 3 \
            "https://codeload.github.com/ggml-org/whisper.cpp/tar.gz/refs/tags/v$WHISPER_RUNTIME_VERSION" \
            --output "$archive.tmp" || return 1
        mv "$archive.tmp" "$archive" || return 1
    fi
    printf '%s  %s\n' "$WHISPER_RUNTIME_SHA256" "$archive" | sha256sum -c - || return 1
    local work_dir
    work_dir=$(mktemp -d "$work_root/whisper-build.XXXXXX") || return 1
    tar -xzf "$archive" --strip-components=1 -C "$work_dir" --no-same-owner || return 1
    cp "$PROJECT_ROOT/image/build-lib/build-whisper-runtime.sh" "$work_dir/build-runtime.sh" || return 1
    cp -R "$PROJECT_ROOT/image/build-lib/whisper-worker" "$work_dir/gadnet-worker" || return 1
    mount --bind "$work_dir" "$MOUNT_DIR$source_dir" || return 1
    local build_rc=0
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh \
        "$source_dir/build-runtime.sh" "$source_dir" || build_rc=$?
    umount "$MOUNT_DIR$source_dir" || return 1
    if [[ "$build_rc" != 0 ]]; then
        error "Whisper compilation failed; scratch preserved at $work_dir"
        return "$build_rc"
    fi
    install -D -m644 "$PROJECT_ROOT/config/whisper-runtime.conf" \
        "$MOUNT_DIR/usr/local/share/gadnet/whisper-runtime.conf" || return 1
    install -D -m644 "$work_dir/LICENSE" \
        "$MOUNT_DIR/usr/local/share/licenses/whisper.cpp/LICENSE" || return 1
    if [[ -n "$cache_key" ]]; then
        if voice_runtime_cache_store "whisper-runtime" "$cache_key" \
            "whisper-cli:$MOUNT_DIR/usr/local/bin/whisper-cli" \
            "gadnet-whisper-worker:$MOUNT_DIR/usr/local/bin/gadnet-whisper-worker" \
            "LICENSE:$work_dir/LICENSE"; then
            log "Stored Whisper $WHISPER_RUNTIME_VERSION binaries in cache ($cache_key)"
        else
            warn "Could not store Whisper binaries in cache"
        fi
    fi
    rm -rf "${work_dir:?}"
    rm -rf "${MOUNT_DIR:?}$source_dir"
}
