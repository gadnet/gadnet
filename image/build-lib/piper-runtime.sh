#!/bin/bash
if ! declare -F voice_runtime_cache_key >/dev/null 2>&1; then
    # shellcheck source=voice-runtime-cache.sh
    source "${BASH_SOURCE[0]%/*}/voice-runtime-cache.sh"
fi

install_piper_runtime() {
    source "$PROJECT_ROOT/config/piper-runtime.conf"
    voice_runtime_chroot /sbin/apk add --no-cache onnxruntime espeak-ng || return 1
    local archive_dir="$CACHE_DIR/piper-runtime"
    local archive="$archive_dir/piper-$PIPER_RUNTIME_VERSION.tar.gz"
    local source_dir="/tmp/gadnet-piper-source"
    local work_root="${GADNET_TMP_CACHE_ROOT:-$CACHE_DIR}"
    local cache_key=""
    if cache_key=$(voice_runtime_cache_key "piper-runtime" "musl libstdc++ libgcc onnxruntime espeak-ng" \
        "$PROJECT_ROOT/config/piper-runtime.conf" \
        "$PROJECT_ROOT/image/build-lib/build-piper-runtime.sh" \
        "$PROJECT_ROOT/image/build-lib/piper-native.cmake"); then
        if voice_runtime_cache_restore "piper-runtime" "$cache_key" \
            "piper:usr/local/bin/piper:755" \
            "libpiper.so:usr/local/lib/libpiper.so:755" \
            "COPYING:usr/local/share/licenses/piper/COPYING:644"; then
            ln -sfn /usr/share/espeak-ng-data "$MOUNT_DIR/usr/local/bin/espeak-ng-data" || return 1
            install -D -m644 "$PROJECT_ROOT/config/piper-runtime.conf" \
                "$MOUNT_DIR/usr/local/share/gadnet/piper-runtime.conf" || return 1
            install -D -m644 "$PROJECT_ROOT/config/piper-voices.json" \
                "$MOUNT_DIR/usr/local/share/gadnet/piper-voices.json" || return 1
            if voice_runtime_chroot /usr/local/bin/piper --version >/dev/null 2>&1; then
                log "Reused cached Piper $PIPER_RUNTIME_VERSION binaries ($cache_key)"
                return 0
            fi
            warn "Cached Piper binaries failed smoke test; invalidating and rebuilding"
            voice_runtime_cache_invalidate "piper-runtime" "$cache_key"
        fi
    else
        warn "Skipping Piper binary cache lookup: could not compute cache key"
    fi
    mkdir -p "$archive_dir" "$MOUNT_DIR$source_dir" "$work_root" || return 1
    if [[ ! -f "$archive" ]]; then
        curl --fail --location --retry 3 \
            "https://codeload.github.com/OHF-Voice/piper1-gpl/tar.gz/refs/tags/v$PIPER_RUNTIME_VERSION" \
            --output "$archive.tmp" || return 1
        mv "$archive.tmp" "$archive" || return 1
    fi
    printf '%s  %s\n' "$PIPER_RUNTIME_SHA256" "$archive" | sha256sum -c - || return 1
    local work_dir
    work_dir=$(mktemp -d "$work_root/piper-build.XXXXXX") || return 1
    tar -xzf "$archive" --strip-components=1 -C "$work_dir" || return 1
    cp "$PROJECT_ROOT/image/build-lib/build-piper-runtime.sh" \
        "$PROJECT_ROOT/image/build-lib/piper-native.cmake" "$work_dir/" || return 1
    mount --bind "$work_dir" "$MOUNT_DIR$source_dir" || return 1
    local build_rc=0
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh \
        "$source_dir/build-piper-runtime.sh" "$source_dir" || build_rc=$?
    umount "$MOUNT_DIR$source_dir" || return 1
    if [[ "$build_rc" != 0 ]]; then
        error "Piper compilation failed; scratch preserved at $work_dir"
        return "$build_rc"
    fi
    install -D -m644 "$PROJECT_ROOT/config/piper-runtime.conf" \
        "$MOUNT_DIR/usr/local/share/gadnet/piper-runtime.conf" || return 1
    install -D -m644 "$PROJECT_ROOT/config/piper-voices.json" \
        "$MOUNT_DIR/usr/local/share/gadnet/piper-voices.json" || return 1
    install -D -m644 "$work_dir/COPYING" \
        "$MOUNT_DIR/usr/local/share/licenses/piper/COPYING" || return 1
    if [[ -n "$cache_key" ]]; then
        if voice_runtime_cache_store "piper-runtime" "$cache_key" \
            "piper:$MOUNT_DIR/usr/local/bin/piper" \
            "libpiper.so:$MOUNT_DIR/usr/local/lib/libpiper.so" \
            "COPYING:$work_dir/COPYING"; then
            log "Stored Piper $PIPER_RUNTIME_VERSION binaries in cache ($cache_key)"
        else
            warn "Could not store Piper binaries in cache"
        fi
    fi
    rm -rf "${work_dir:?}"
    rm -rf "${MOUNT_DIR:?}$source_dir"
}
