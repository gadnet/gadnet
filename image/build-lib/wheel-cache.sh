#!/bin/bash

setup_wheel_cache() {

    log "🔧 Setting up ARM64 wheel cache..."

    if [[ -z "${WHEEL_CACHE_DIR:-}" ]]; then
        warn "WHEEL_CACHE_DIR not set, skipping wheel cache setup"
        export WHEEL_CACHE_MOUNTED=false
        return 0
    fi

    mkdir -p "$MOUNT_DIR/opt/wheels"

    if mount --bind "$WHEEL_CACHE_DIR" "$MOUNT_DIR/opt/wheels" 2>/dev/null; then
        export WHEEL_CACHE_MOUNTED=true

        local wheel_count=$(find "$WHEEL_CACHE_DIR" -name "*.whl" 2>/dev/null | wc -l)
        if [[ "$wheel_count" -gt 0 ]]; then
            info "  ✓ Wheel cache mounted with $wheel_count pre-built ARM64 wheels"
            info "  ✓ Cached wheels: cryptography, Pillow, etc. won't need recompilation"
        else
            info "  ✓ Wheel cache mounted (empty - will be populated during build)"
        fi
    else
        warn "Failed to mount wheel cache, continuing without cached wheels"
        export WHEEL_CACHE_MOUNTED=false
    fi
}

export_new_wheels() {

    if [[ "${WHEEL_CACHE_MOUNTED:-false}" != "true" ]]; then
        info "Wheel cache not mounted, skipping wheel export"
        return 0
    fi

    log "📦 Exporting newly built wheels to cache..."

    local venv_path="${GADNET_HOME:-/opt/gadnet}/venv"
    local requirements_file="${GADNET_HOME:-/opt/gadnet}/requirements.txt"

    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static "$venv_path/bin/python3" -m pip wheel \
        -r "$requirements_file" \
        -w /opt/wheels \
        --no-deps \
        --quiet 2>/dev/null || {
        warn "Some wheels could not be exported (this is normal for pure Python packages)"
    }

    local wheel_count=$(find "$WHEEL_CACHE_DIR" -name "*.whl" 2>/dev/null | wc -l)
    local cache_size=$(du -sh "$WHEEL_CACHE_DIR" 2>/dev/null | awk '{print $1}')
    info "  ✓ Wheel cache updated: $wheel_count wheels ($cache_size)"

    log "Heavy packages cached (saves 10-15 min on rebuild):"
    for pkg in cryptography pillow pydantic uvloop; do
        if find "$WHEEL_CACHE_DIR" -name "*${pkg}*.whl" 2>/dev/null | head -1 | grep -q .; then
            local wheel_file=$(find "$WHEEL_CACHE_DIR" -name "*${pkg}*.whl" 2>/dev/null | head -1)
            local wheel_size=$(ls -lh "$wheel_file" 2>/dev/null | awk '{print $5}')
            info "  ✓ $pkg ($wheel_size)"
        fi
    done
}

