#!/bin/bash
# shellcheck disable=SC2155

detect_environment() {
    if grep -qi microsoft /proc/version 2>/dev/null || grep -qi wsl /proc/version 2>/dev/null; then
        IS_WSL=true
    else
        IS_WSL=false
    fi

    HOST_ARCH="$(uname -m)"

    if [[ "$IS_WSL" == "true" ]]; then
        ENVIRONMENT="WSL (Windows Subsystem for Linux)"
        export CMAKE_BUILD_PARALLEL_LEVEL="${CMAKE_BUILD_PARALLEL_LEVEL:-1}"
    else
        ENVIRONMENT="Native Linux"
    fi

    export IS_WSL
    export HOST_ARCH
    export ENVIRONMENT
}

remove_stale_build_dirs() {
    local root="$1" dir pid
    for dir in "$root"/gadnet-build-*; do
        [[ -d "$dir" ]] || continue
        pid="${dir##*-}"
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        kill -0 "$pid" 2>/dev/null && continue
        grep -q " $dir" /proc/mounts 2>/dev/null && continue
        if command -v losetup >/dev/null 2>&1 && losetup -j "$dir/${IMAGE_NAME:-gadnet-alpine-rpi5}.img" 2>/dev/null | grep -q .; then
            continue
        fi
        rm -rf -- "$dir"
        info "Removed the leftover of an interrupted build: $dir" >&2
    done
}

pick_build_root() {
    local need_kb=$(( ${GADNET_BUILD_MIN_FREE_GB:-10} * 1024 * 1024 ))
    local candidate free_kb
    for candidate in /tmp /var/tmp; do
        [[ -d "$candidate" ]] || continue
        remove_stale_build_dirs "$candidate"
        free_kb=$(df -Pk "$candidate" 2>/dev/null | awk 'NR==2 {print $4}')
        if [[ -n "$free_kb" && "$free_kb" -ge "$need_kb" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    warn "Neither /tmp nor /var/tmp has ${GADNET_BUILD_MIN_FREE_GB:-10} GB free; building in /var/tmp" >&2
    printf '%s\n' /var/tmp
}

setup_build_directories() {

    if [[ "$IS_WSL" == "true" ]]; then
        local build_root="${GADNET_BUILD_ROOT:-}"
        if [[ -n "$build_root" ]]; then
            remove_stale_build_dirs "$build_root"
        else
            build_root=$(pick_build_root)
        fi
        BUILD_DIR="${build_root}/gadnet-build-$$"
        info "🪟 Running in WSL - using native Linux filesystem for build: $BUILD_DIR"
    else
        BUILD_DIR="${OUTPUT_DIR}"
        info "🐧 Running in native Linux - building in project directory: $BUILD_DIR"
    fi

    MOUNT_DIR="${BUILD_DIR}/mnt"

    export BUILD_DIR
    export MOUNT_DIR

    mkdir -p "$BUILD_DIR"
    mkdir -p "$OUTPUT_DIR"
}

setup_cache_directory() {

    log "💾 Setting up persistent cache directory..."

    mkdir -p "${CACHE_DIR}/alpine"
    mkdir -p "${CACHE_DIR}/gpg"

    if [[ "$IS_WSL" == "true" ]]; then
        PIP_CACHE_DIR="${GADNET_TMP_CACHE_ROOT:-/tmp}/gadnet-pip-cache"
        info "🪟 WSL detected - using native Linux filesystem for pip cache: $PIP_CACHE_DIR"
    else
        PIP_CACHE_DIR="${CACHE_DIR}/pip"
        info "🐧 Native Linux - using project directory for pip cache: $PIP_CACHE_DIR"
    fi
    mkdir -p "$PIP_CACHE_DIR"
    chmod 0700 "$PIP_CACHE_DIR" 2>/dev/null || true

    if [[ ! -f "${CACHE_DIR}/.gitignore" ]]; then
        cat > "${CACHE_DIR}/.gitignore" << 'EOF'
# Ignore all cache contents except this .gitignore
*
!.gitignore
EOF
        info "  ✓ Created .gitignore for cache directory"
    fi

    local alpine_cache="${CACHE_DIR}/alpine/alpine-minirootfs-${ALPINE_VERSION}.0-${ALPINE_ARCH}.tar.gz"
    if [[ -f "$alpine_cache" ]]; then
        local cache_size=$(ls -lh "$alpine_cache" | awk '{print $5}')
        log "✅ Cache directory ready - Alpine Linux cached ($cache_size)"
        info "  ✓ Cache location: ${CACHE_DIR}"
        info "  ✓ Will use cached Alpine instead of downloading"
    else
        log "✅ Cache directory ready - no cached Alpine yet"
        info "  ✓ Cache location: ${CACHE_DIR}"
        info "  ✓ First build will download and cache Alpine Linux"
    fi

    local pip_cache_size=$(du -sh "$PIP_CACHE_DIR" 2>/dev/null | awk '{print $1}')
    if [[ -n "$pip_cache_size" ]] && [[ "$pip_cache_size" != "0" ]] && [[ "$pip_cache_size" != "4.0K" ]]; then
        info "  ✓ Pip cache found: $pip_cache_size (will speed up Python package installation)"
    else
        info "  ✓ Pip cache empty (first build will populate cache)"
    fi
    info "  ✓ Pip cache location: $PIP_CACHE_DIR"

    if [[ "$IS_WSL" == "true" ]]; then
        APK_CACHE_DIR="${GADNET_TMP_CACHE_ROOT:-/tmp}/gadnet-apk-cache"
        info "🪟 WSL detected - using native Linux filesystem for APK cache: $APK_CACHE_DIR"
    else
        APK_CACHE_DIR="${CACHE_DIR}/apk-cache"
        info "🐧 Native Linux - using project directory for APK cache: $APK_CACHE_DIR"
    fi
    mkdir -p "$APK_CACHE_DIR"
    chmod 0700 "$APK_CACHE_DIR" 2>/dev/null || true

    local apk_cache_size=$(du -sh "$APK_CACHE_DIR" 2>/dev/null | awk '{print $1}')
    if [[ -n "$apk_cache_size" ]] && [[ "$apk_cache_size" != "0" ]] && [[ "$apk_cache_size" != "4.0K" ]]; then
        info "  ✓ APK cache found: $apk_cache_size (will speed up package installation)"
    else
        info "  ✓ APK cache empty (first build will populate cache)"
    fi
    info "  ✓ APK cache location: $APK_CACHE_DIR"

    if [[ "$IS_WSL" == "true" ]]; then
        WHEEL_CACHE_DIR="${GADNET_TMP_CACHE_ROOT:-/tmp}/gadnet-wheel-cache"
        info "🪟 WSL detected - using native Linux filesystem for wheel cache: $WHEEL_CACHE_DIR"
    else
        WHEEL_CACHE_DIR="${CACHE_DIR}/wheels-aarch64"
        info "🐧 Native Linux - using project directory for wheel cache: $WHEEL_CACHE_DIR"
    fi
    mkdir -p "$WHEEL_CACHE_DIR"
    chmod 0700 "$WHEEL_CACHE_DIR" 2>/dev/null || true

    local wheel_cache_count=$(find "$WHEEL_CACHE_DIR" -name "*.whl" 2>/dev/null | wc -l)
    if [[ "$wheel_cache_count" -gt 0 ]]; then
        info "  ✓ Wheel cache found: $wheel_cache_count pre-built ARM64 wheels"
    else
        info "  ✓ Wheel cache empty (first build will save compiled wheels)"
    fi
    info "  ✓ Wheel cache location: $WHEEL_CACHE_DIR"

    export CACHE_DIR
    export PIP_CACHE_DIR
    export APK_CACHE_DIR
    export WHEEL_CACHE_DIR
}

