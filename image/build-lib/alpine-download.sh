#!/bin/bash

readonly ALPINE_SIGNER_FPR="0482D84022F52DF1C4E7CD43293ACD0907D9495A"

setup_alpine_keys() {

    log "Setting up Alpine Linux GPG keys..."

    local keyring_dir
    keyring_dir=$(mktemp -d -t gadnet-gpg-XXXXXX) || {
        error "Failed to create temporary GNUPGHOME directory"
        exit 1
    }
    chmod 700 "$keyring_dir"

    export GNUPGHOME="$keyring_dir"

    local imported=false

    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    local local_key_file="${script_dir}/../../scripts/deployment/keys/alpine-release.asc"

    if [[ -f "$local_key_file" ]]; then
        log "Importing Alpine release key from local keyring (${local_key_file##*/})..."
        if gpg --batch --import "$local_key_file"; then
            imported=true
        else
            warn "Shipped Alpine key at ${local_key_file} failed to import; falling back to keyservers"
        fi
    fi

    if [[ "$imported" != "true" ]]; then
        log "Local keyring unavailable — falling back to public keyservers"
        for keyserver in hkps://keys.openpgp.org hkps://keyserver.ubuntu.com hkps://pgp.mit.edu; do
            local attempt
            for attempt in 1 2; do
                log "Importing Alpine release key from ${keyserver} (attempt ${attempt}/2)..."
                if gpg --batch --keyserver "$keyserver" --recv-keys "$ALPINE_SIGNER_FPR" 2>/dev/null; then
                    imported=true
                    break 2
                fi
                [[ "$attempt" -lt 2 ]] && sleep 1
            done
        done
    fi

    if [[ "$imported" != "true" ]]; then
        error "SECURITY: Could not import Alpine GPG key from any source."
        error "Refusing to continue with an unverified keyring."
        exit 1
    fi

    if ! gpg --list-keys --with-colons "$ALPINE_SIGNER_FPR" 2>/dev/null \
        | awk -F: '$1 == "fpr" { print $10 }' \
        | grep -qx "$ALPINE_SIGNER_FPR"; then
        error "SECURITY: Imported GPG key does not match pinned fingerprint!"
        error "Expected: $ALPINE_SIGNER_FPR"
        error "A compromised keyserver or MITM could be substituting a rogue key."
        exit 1
    fi

    log "[OK] Alpine Linux GPG key verified: $ALPINE_SIGNER_FPR"
}

check_alpine_freshness() {
    local cached_file="$1"
    local remote_url="$2"

    if [[ ! -f "$cached_file" ]]; then
        return 1
    fi

    log "Checking if cached Alpine Linux is still current..."

    local remote_date
    remote_date=$(curl -sSfI "$remote_url" 2>/dev/null | grep -i "Last-Modified" | sed 's/Last-Modified: //i' | tr -d '\r')

    if [[ -z "$remote_date" ]]; then
        warn "Could not retrieve Last-Modified header, using cached version"
        return 0
    fi

    local remote_epoch
    remote_epoch=$(date -d "$remote_date" +%s 2>/dev/null || echo "0")

    local local_epoch
    local_epoch=$(stat -c %Y "$cached_file" 2>/dev/null || echo "0")

    if [[ "$remote_epoch" -eq 0 ]] || [[ "$local_epoch" -eq 0 ]]; then
        warn "Could not compare timestamps, using cached version"
        return 0
    fi

    if [[ "$remote_epoch" -gt "$local_epoch" ]]; then
        info "  ⚠️  Newer Alpine Linux version available on server"
        info "  ✓ Remote: $remote_date"
        info "  ✓ Local:  $(date -d @$local_epoch '+%a, %d %b %Y %H:%M:%S %Z')"
        return 1
    else
        info "  ✓ Cached Alpine Linux is current ($(date -d @$local_epoch '+%Y-%m-%d'))"
        return 0
    fi
}

verify_alpine_integrity() {
    local alpine_file="$1"
    local sig_file="$2"
    local sha256_file="$3"

    log "🔐 Verifying Alpine Linux integrity..."

    local strict_gpg="${STRICT_GPG:-1}"
    local verification_passed=false
    local gpg_attempted=false

    if [[ -f "$sig_file" ]]; then
        gpg_attempted=true
        log "Verifying GPG signature..."
        if gpg --batch --verify "$sig_file" "$alpine_file" 2>/dev/null; then
            log "✅ GPG signature verification passed"
            verification_passed=true
        else
            error "GPG signature verification FAILED"
            if [[ "$strict_gpg" = "1" ]]; then
                error "Refusing to proceed (STRICT_GPG=1, default)."
                error "Set STRICT_GPG=0 to allow SHA256-only fallback (local dev only)."
                rm -f -- "${alpine_file}.verified"
                exit 1
            fi
            warn "STRICT_GPG=0 — falling back to SHA256-only verification"
        fi
    else
        if [[ "$strict_gpg" = "1" ]]; then
            error "Alpine .asc signature file missing; STRICT_GPG=1 requires GPG."
            error "  Alpine uploads the tarball hours before its signature; if this is a"
            error "  fresh patch release, re-run later — the cached tarball is kept and"
            error "  the missing .asc is fetched on the next attempt."
            error "  Set STRICT_GPG=0 to allow SHA256-only verification (local dev)."
            rm -f -- "${alpine_file}.verified"
            exit 1
        fi
        warn ".asc signature file absent; STRICT_GPG=0 — using SHA256 only"
    fi

    if [[ "$verification_passed" == "false" ]] && [[ -f "$sha256_file" ]]; then
        log "Verifying SHA256 checksum..."
        local expected_checksum
        expected_checksum=$(awk '{print $1}' "$sha256_file" | head -n1)

        if [[ -n "$expected_checksum" ]]; then
            local actual_checksum
            actual_checksum=$(sha256sum "$alpine_file" | awk '{print $1}')

            if [[ "$expected_checksum" == "$actual_checksum" ]]; then
                log "✅ SHA256 checksum verification passed"
                verification_passed=true
            else
                error "SHA256 checksum verification failed!"
                error "Expected: $expected_checksum"
                error "Actual:   $actual_checksum"
            fi
        else
            warn "Could not extract checksum from SHA256 file"
        fi
    fi

    if [[ "$verification_passed" == "false" ]]; then
        error "SECURITY: Could not verify Alpine Linux integrity!"
        error "This could indicate a compromised download or man-in-the-middle attack."
        error "Refusing to proceed with unverified Alpine Linux image."
        rm -f -- "${alpine_file}.verified"
        exit 1
    fi
    [[ "$gpg_attempted" = "true" ]] || warn "GPG signature was not verified — relying on SHA256 only"

    : > "${alpine_file}.verified" || :
    sha256sum "$alpine_file" 2>/dev/null >> "${alpine_file}.verified" || :

    log "✅ Alpine Linux integrity verification completed successfully"
}

detect_latest_alpine_patch() {
    local releases_url="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}/releases/${ALPINE_ARCH}/"
    local strict_gpg="${STRICT_GPG:-1}"

    log "Detecting latest Alpine ${ALPINE_VERSION}.x patch version..." >&2

    local index
    index=$(curl -sSfL "$releases_url" 2>/dev/null)

    local candidates
    candidates=$(printf '%s\n' "$index" | \
        grep -oE "alpine-minirootfs-${ALPINE_VERSION}\.[0-9]+-${ALPINE_ARCH}\.tar\.gz" | \
        sed "s/alpine-minirootfs-\(.*\)-${ALPINE_ARCH}\.tar\.gz/\1/" | \
        sort -uV | tac)

    local latest_patch="" candidate
    for candidate in $candidates; do
        if [[ "$strict_gpg" = "1" ]] && ! printf '%s\n' "$index" | \
            grep -qF "alpine-minirootfs-${candidate}-${ALPINE_ARCH}.tar.gz.asc"; then
            warn "  ⚠️  Alpine ${candidate} is on the mirror without its .asc signature yet (release still propagating) — skipping" >&2
            continue
        fi
        latest_patch="$candidate"
        break
    done

    if [[ -n "$latest_patch" ]]; then
        info "  ✓ Latest Alpine patch version: $latest_patch" >&2
        echo "$latest_patch"
    else
        warn "  ⚠️  Could not detect latest patch version, falling back to ${ALPINE_VERSION}.0" >&2
        echo "${ALPINE_VERSION}.0"
    fi
}

fetch_alpine_companions() {
    local sig_url="$1" sig_file="$2" sha256_url="$3" sha256_file="$4"

    if [[ ! -f "$sig_file" ]]; then
        curl -fL -o "$sig_file" "$sig_url" || {
            rm -f -- "$sig_file"
            warn "GPG signature file not available"
        }
    fi

    if [[ ! -f "$sha256_file" ]]; then
        curl -fL -o "$sha256_file" "$sha256_url" || {
            rm -f -- "$sha256_file"
            warn "SHA256 checksum file not available"
        }
    fi
}

download_alpine() {

    log "📥 Downloading Alpine Linux ${ALPINE_VERSION} for ${ALPINE_ARCH}..."

    local alpine_patch_version
    alpine_patch_version=$(detect_latest_alpine_patch)
    export ALPINE_PATCH_VERSION="$alpine_patch_version"

    local alpine_url="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}/releases/${ALPINE_ARCH}/alpine-minirootfs-${alpine_patch_version}-${ALPINE_ARCH}.tar.gz"
    local alpine_file="${CACHE_DIR}/alpine/alpine-minirootfs-${alpine_patch_version}-${ALPINE_ARCH}.tar.gz"
    local alpine_sig_url="${alpine_url}.asc"
    local alpine_sig_file="${alpine_file}.asc"
    local alpine_sha256_url="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}/releases/${ALPINE_ARCH}/alpine-minirootfs-${alpine_patch_version}-${ALPINE_ARCH}.tar.gz.sha256"
    local alpine_sha256_file="${alpine_file}.sha256"

    mkdir -p "${CACHE_DIR}/alpine"

    setup_alpine_keys

    local need_download=false

    if [[ ! -f "$alpine_file" ]]; then
        log "No cached Alpine Linux found, will download..."
        need_download=true
    elif ! check_alpine_freshness "$alpine_file" "$alpine_url"; then
        log "Cached Alpine Linux is outdated, updating..."
        rm -f "$alpine_file" "$alpine_sig_file" "$alpine_sha256_file"
        need_download=true
    fi

    if [[ "$need_download" == "true" ]]; then
        log "Downloading Alpine Linux and verification files..."

        rm -f -- "${alpine_file}.verified"

        curl -fL -o "$alpine_file" "$alpine_url" || {
            error "Failed to download Alpine Linux"
            exit 1
        }

        fetch_alpine_companions "$alpine_sig_url" "$alpine_sig_file" \
            "$alpine_sha256_url" "$alpine_sha256_file"

        verify_alpine_integrity "$alpine_file" "$alpine_sig_file" "$alpine_sha256_file"
    elif [[ -f "${alpine_file}.verified" ]] && \
         [[ "${alpine_file}.verified" -nt "$alpine_file" ]]; then
        log "Using cached Alpine Linux (verified at $(date -r "${alpine_file}.verified" '+%Y-%m-%d %H:%M:%S'))"
    else
        log "Using cached Alpine Linux, re-verifying integrity (no valid marker)..."
        fetch_alpine_companions "$alpine_sig_url" "$alpine_sig_file" \
            "$alpine_sha256_url" "$alpine_sha256_file"
        verify_alpine_integrity "$alpine_file" "$alpine_sig_file" "$alpine_sha256_file"
    fi

    log "✅ Alpine Linux download and verification completed"
}

copy_from_cache_to_build() {

    log "📋 Copying Alpine Linux from cache to build directory..."

    local patch_ver="${ALPINE_PATCH_VERSION:-${ALPINE_VERSION}.0}"
    local alpine_cache="${CACHE_DIR}/alpine/alpine-minirootfs-${patch_ver}-${ALPINE_ARCH}.tar.gz"
    local alpine_build="${BUILD_DIR}/alpine-minirootfs.tar.gz"

    if [[ ! -f "$alpine_cache" ]]; then
        error "Alpine Linux not found in cache: $alpine_cache"
        error "This should not happen - download_alpine() should have created it."
        exit 1
    fi

    if [[ ! -f "${alpine_cache}.verified" ]] || \
       [[ "${alpine_cache}.verified" -ot "$alpine_cache" ]]; then
        error "SECURITY: ${alpine_cache} has no valid .verified marker"
        error "Run download_alpine() first, or delete the cache to force re-download"
        exit 1
    fi

    local cache_size; cache_size=$(du -h -- "$alpine_cache" | cut -f1)
    log "Copying Alpine Linux tarball ($cache_size)..."
    info "  Source: ${CACHE_DIR}/alpine/"
    info "  Destination: ${BUILD_DIR}/"

    cp "$alpine_cache" "$alpine_build" || {
        error "Failed to copy Alpine Linux from cache to build directory"
        exit 1
    }

    info "  ✓ Alpine Linux copied successfully"
    log "✅ Cache copy completed - ready for installation"
}

