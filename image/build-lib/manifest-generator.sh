#!/bin/bash

MANIFEST_DIR="${BUILD_DIR:-/tmp}/manifests"

json_escape() {
    local str="$1"
    str="${str//\\/\\\\}"
    str="${str//\"/\\\"}"
    str="${str//$'\n'/\\n}"
    str="${str//$'\r'/\\r}"
    str="${str//$'\t'/\\t}"
    printf '%s' "$str"
}

_get_version() {
    local output
    output=$("$@" 2>/dev/null) || output=""
    printf '%s' "$output"
}

_manifest_source_date_epoch() {
    local epoch
    if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
        printf '%s' "$SOURCE_DATE_EPOCH"
        return
    fi
    epoch=$(git -C "${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}" log -1 --format=%ct HEAD 2>/dev/null || true)
    if [[ -n "$epoch" ]]; then
        printf '%s' "$epoch"
    else
        date +%s
    fi
}

_manifest_project_version() {
    local pyproject="${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}/config/pyproject.toml"
    if [[ -f "$pyproject" ]]; then
        awk -F'"' '/^version[[:space:]]*=/ {print $2; exit}' "$pyproject"
    else
        echo "unknown"
    fi
}

generate_build_manifest() {

    log "📋 Generating build manifest..."

    mkdir -p "$MANIFEST_DIR"
    local epoch
    epoch=$(_manifest_source_date_epoch)
    local version
    version=$(_manifest_project_version)
    local image_name="${IMAGE_NAME:-gadnet-alpine-rpi5}"
    local manifest_file="${MANIFEST_DIR}/${image_name}-${version}.manifest.json"

    local build_host build_user
    if [[ "${GADNET_MANIFEST_INCLUDE_HOST:-0}" == "1" ]]; then
        build_host=$(hostname 2>/dev/null || echo "unknown")
        build_user=$(whoami 2>/dev/null || echo "unknown")
    else
        build_host="redacted"
        build_user="redacted"
    fi
    local build_date
    build_date=$(date -u -d "@$epoch" -Iseconds 2>/dev/null || date -u -Iseconds)
    local git_commit; git_commit=$(git -C "${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}" rev-parse HEAD 2>/dev/null || echo "unknown")
    local git_branch; git_branch=$(git -C "${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "unknown")

    local safe_host; safe_host=$(json_escape "$build_host")
    local safe_user; safe_user=$(json_escape "$build_user")
    local safe_commit; safe_commit=$(json_escape "$git_commit")
    local safe_branch; safe_branch=$(json_escape "$git_branch")
    local safe_env; safe_env=$(json_escape "${ENVIRONMENT:-unknown}")
    local safe_alpine_ver; safe_alpine_ver=$(json_escape "${ALPINE_VERSION:-unknown}")
    local safe_image_size; safe_image_size=$(json_escape "${IMAGE_SIZE:-unknown}")

    cat > "$manifest_file" << EOF
{
  "manifest_version": "1.0",
  "build_info": {
    "timestamp": "$build_date",
    "host": "$safe_host",
    "user": "$safe_user",
    "environment": "$safe_env",
    "git_commit": "$safe_commit",
    "git_branch": "$safe_branch"
  },
  "alpine": {
    "version": "$safe_alpine_ver",
    "arch": "${ALPINE_ARCH:-aarch64}",
    "image_size": "$safe_image_size"
  },
EOF

    echo '  "alpine_packages": {' >> "$manifest_file"

    if [[ -n "${MOUNT_DIR:-}" ]] && [[ -d "$MOUNT_DIR" ]]; then
        local first_pkg=true

        while IFS= read -r line; do
            local pkg_name pkg_version
            IFS=$'\t' read -r pkg_name pkg_version < <(awk '{
                f = $1
                name = f; sub(/-[0-9].*/, "", name)
                ver = f; sub(/^[^-]*-/, "", ver)
                print name "\t" ver
            }' <<< "$line")

            if [[ -n "$pkg_name" ]] && [[ -n "$pkg_version" ]]; then
                if [[ "$first_pkg" == "true" ]]; then
                    first_pkg=false
                else
                    echo "," >> "$manifest_file"
                fi
                printf '    "%s": "%s"' "$(json_escape "$pkg_name")" "$(json_escape "$pkg_version")" >> "$manifest_file"
            fi
        done < <(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk list --installed 2>/dev/null | head -100)

        echo "" >> "$manifest_file"
    fi

    echo '  },' >> "$manifest_file"

    echo '  "python_packages": {' >> "$manifest_file"

    local requirements_file="${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}/requirements.txt"
    if [[ -f "$requirements_file" ]]; then
        local first_py=true

        while IFS= read -r line; do
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            [[ -z "$line" ]] && continue

            local pkg_name; pkg_name=$(echo "$line" | sed 's/[=>~<].*//' | tr -d ' ')
            local pkg_version; pkg_version=$(echo "$line" | sed -n 's/.*[=>~]=\([0-9.]*\).*/\1/p' | head -1)

            if [[ -n "$pkg_name" ]]; then
                if [[ "$first_py" == "true" ]]; then
                    first_py=false
                else
                    echo "," >> "$manifest_file"
                fi
                printf '    "%s": "%s"' "$(json_escape "$pkg_name")" "$(json_escape "${pkg_version:-unspecified}")" >> "$manifest_file"
            fi
        done < "$requirements_file"

        echo "" >> "$manifest_file"
    fi

    echo '  },' >> "$manifest_file"

    echo '  "binary_versions": {' >> "$manifest_file"

    if [[ -n "${MOUNT_DIR:-}" ]] && [[ -d "$MOUNT_DIR" ]]; then
        local redis_ver; redis_ver=$(_get_version chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/redis-server --version)
        redis_ver=$(echo "$redis_ver" | sed -n 's/.*v=\([0-9.]*\).*/\1/p')
        : "${redis_ver:=unknown}"
        echo "    \"redis\": \"$(json_escape "$redis_ver")\"," >> "$manifest_file"

        local python_ver; python_ver=$(_get_version chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 --version)
        python_ver=$(echo "$python_ver" | sed -n 's/Python \(.*\)/\1/p')
        : "${python_ver:=unknown}"
        echo "    \"python\": \"$(json_escape "$python_ver")\"," >> "$manifest_file"

        local openssl_ver; openssl_ver=$(_get_version chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/openssl version)
        openssl_ver=$(echo "$openssl_ver" | sed -n 's/OpenSSL \([0-9.a-z]*\).*/\1/p')
        : "${openssl_ver:=unknown}"
        echo "    \"openssl\": \"$(json_escape "$openssl_ver")\"," >> "$manifest_file"

        local hostapd_ver; hostapd_ver=$(_get_version sh -c "chroot \"$MOUNT_DIR\" /usr/bin/qemu-aarch64-static /usr/sbin/hostapd -v 2>&1")
        hostapd_ver=$(echo "$hostapd_ver" | head -1 | sed -n 's/.*v\([0-9.]*\).*/\1/p')
        : "${hostapd_ver:=unknown}"
        echo "    \"hostapd\": \"$(json_escape "$hostapd_ver")\"," >> "$manifest_file"

        local unbound_ver; unbound_ver=$(_get_version chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/sbin/unbound -V)
        unbound_ver=$(echo "$unbound_ver" | head -1 | sed -n 's/.*Version \([0-9.]*\).*/\1/p')
        : "${unbound_ver:=unknown}"
        echo "    \"unbound\": \"$(json_escape "$unbound_ver")\"," >> "$manifest_file"

        local kernel_ver; kernel_ver=$(_get_version chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/ls /lib/modules)
        kernel_ver=$(echo "$kernel_ver" | head -1)
        : "${kernel_ver:=unknown}"
        echo "    \"kernel\": \"$(json_escape "$kernel_ver")\"" >> "$manifest_file"
    else
        echo "    \"note\": \"chroot not available\"" >> "$manifest_file"
    fi

    echo '  },' >> "$manifest_file"

    echo '  "cache_info": {' >> "$manifest_file"
    local pip_cache_size; pip_cache_size=$(du -sh "${PIP_CACHE_DIR:-/tmp}" 2>/dev/null | awk '{print $1}')
    : "${pip_cache_size:=0}"
    local apk_cache_size; apk_cache_size=$(du -sh "${APK_CACHE_DIR:-/tmp}" 2>/dev/null | awk '{print $1}')
    : "${apk_cache_size:=0}"
    local wheel_cache_count; wheel_cache_count=$(find "${WHEEL_CACHE_DIR:-/tmp}" -name "*.whl" 2>/dev/null | wc -l)
    wheel_cache_count=$(echo "$wheel_cache_count" | grep -o '[0-9]*' | head -1)
    : "${wheel_cache_count:=0}"
    echo "    \"pip_cache_size\": \"$(json_escape "$pip_cache_size")\"," >> "$manifest_file"
    echo "    \"apk_cache_size\": \"$(json_escape "$apk_cache_size")\"," >> "$manifest_file"
    echo "    \"wheel_cache_count\": $wheel_cache_count" >> "$manifest_file"
    echo '  },' >> "$manifest_file"

    echo '  "checksums": {' >> "$manifest_file"
    if [[ -f "${BUILD_DIR}/gadnet-alpine-rpi5.img" ]]; then
        local img_sha256; img_sha256=$(sha256sum "${BUILD_DIR}/gadnet-alpine-rpi5.img" 2>/dev/null | awk '{print $1}' || echo "unknown")
        echo "    \"image_sha256\": \"$img_sha256\"" >> "$manifest_file"
    else
        echo "    \"image_sha256\": \"not_yet_generated\"" >> "$manifest_file"
    fi
    echo '  }' >> "$manifest_file"

    echo '}' >> "$manifest_file"

    if command -v python3 >/dev/null 2>&1; then
        if python3 -m json.tool "$manifest_file" >/dev/null 2>&1; then
            info "  ✓ Manifest validated (JSON syntax OK)"
        else
            warn "  ⚠️  Manifest JSON validation failed - may contain syntax errors"
        fi
    fi

    info "  ✓ Build manifest: $manifest_file"

    export GADNET_BUILD_MANIFEST_FILE="$manifest_file"

    create_manifest_summary "$manifest_file"

    log "✅ Build manifest generated"
}

create_manifest_summary() {
    local manifest_file="$1"
    local summary_file="${manifest_file%.json}.txt"

    local epoch
    epoch=$(_manifest_source_date_epoch)
    local generated_at
    generated_at=$(date -u -d "@$epoch" -Iseconds 2>/dev/null || date -u -Iseconds)

    cat > "$summary_file" << EOF
GADNET Build Manifest Summary
==============================
Generated: $generated_at

Build Information:
  - Environment: ${ENVIRONMENT:-unknown}
  - Git Commit: $(git -C "${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}" rev-parse --short HEAD 2>/dev/null || echo "unknown")
  - Git Branch: $(git -C "${PROJECT_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "unknown")

Alpine Linux:
  - Version: ${ALPINE_VERSION:-unknown}
  - Architecture: ${ALPINE_ARCH:-aarch64}
  - Image Size: ${IMAGE_SIZE:-unknown}

Key Component Versions:
EOF

    if [[ -n "${MOUNT_DIR:-}" ]] && [[ -d "$MOUNT_DIR" ]]; then
        echo "  - Redis: $(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/redis-server --version 2>/dev/null | sed -n 's/.*v=\([0-9.]*\).*/\1/p' || echo 'unknown')" >> "$summary_file"
        echo "  - Python: $(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 --version 2>/dev/null | sed 's/Python //' || echo 'unknown')" >> "$summary_file"
        echo "  - OpenSSL: $(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/openssl version 2>/dev/null | sed 's/OpenSSL \([0-9.a-z]*\).*/\1/' || echo 'unknown')" >> "$summary_file"
    fi

    cat >> "$summary_file" << EOF

Cache Status:
  - Pip Cache: $(du -sh "${PIP_CACHE_DIR:-/tmp}" 2>/dev/null | awk '{print $1}' || echo '0')
  - APK Cache: $(du -sh "${APK_CACHE_DIR:-/tmp}" 2>/dev/null | awk '{print $1}' || echo '0')
  - Wheel Cache: $(find "${WHEEL_CACHE_DIR:-/tmp}" -name "*.whl" 2>/dev/null | wc -l || echo '0') wheels

Full manifest: $manifest_file
EOF

    info "  ✓ Summary: $summary_file"
}

