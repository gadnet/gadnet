#!/bin/bash

enforce_lf_and_lbu_hardening() {

    log "🔧 Enforcing LF line endings on all packaged scripts..."

    local target dirs
    dirs=(
        "$MOUNT_DIR/etc/init.d"
        "$MOUNT_DIR/etc/local.d"
        "$MOUNT_DIR/etc/lbu/hooks"
        "$MOUNT_DIR/etc/conf.d"
    )
    for target in "${dirs[@]}"; do
        [[ -d "$target" ]] || continue
        find "$target" -type f -print0 | xargs -0 -r sed -i 's/\r$//' 2>/dev/null || :
    done

    local offenders
    offenders=$(find "${dirs[@]}" -type f -exec grep -l $'\r' {} + 2>/dev/null || :)
    if [[ -n "$offenders" ]]; then
        error "CRLF line endings found in packaged scripts — build aborted."
        error "Offending files:"
        printf '%s\n' "$offenders" | while IFS= read -r f; do printf '  %s\n' "$f" >&2; done
        exit 1
    fi
    info "  ✓ No CRLF survivors in init.d / local.d / lbu-hooks / conf.d"

    log "🔒 Adding /etc/runlevels + /etc/init.d to LBU protected paths..."
    local lbu_list="$MOUNT_DIR/etc/apk/protected_paths.d/lbu.list"
    mkdir -p "$(dirname "$lbu_list")"
    touch "$lbu_list"
    local line
    for line in \
        '+etc/runlevels' \
        '+etc/init.d' \
        '+etc/conf.d' \
        '+etc/doas.conf' \
        '+etc/doas.d' \
        '+etc/ssh' \
        '+etc/gadnet' \
        '+etc/redis.conf' \
        '+etc/unbound' \
        '+etc/zt-keys' \
        '+etc/gadnet-fedkey' \
        '+etc/gadnet-release-keys' \
        '+etc/hostapd' \
        '+etc/avahi/services' \
        '+var/lib/gadnet' \
        '+var/lib/redis' \
        '+var/lib/unbound' \
        '+root' \
        '-var/lib/gadnet/encrypted/*.tmp' \
        '-var/lib/gadnet/encrypted/general/cache_*' \
        '-var/lib/gadnet/encrypted/general/setup_*' \
        '-var/lib/gadnet/encrypted/general/csrf_token_*' \
        '-etc/gadnet/pin-sessions' \
        '-etc/gadnet/ca/.keypass' \
        '-opt/gadnet/venv' \
        '-var/lib/gadnet/backups' \
        '-var/lib/gadnet/history'; do
        if ! grep -qxF "$line" "$lbu_list" 2>/dev/null; then
            printf '%s\n' "$line" >> "$lbu_list"
            info "  ✓ Added ${line} to LBU protected paths"
        fi
    done
}

_fs_looks_mounted() {
    [[ -d "$1" ]] || return 1
    command -v mountpoint >/dev/null 2>&1 || return 0
    mountpoint -q "$1" 2>/dev/null
}

report_image_filesystem_usage() {
    local fs used_mb size_mb pct

    if ! command -v df >/dev/null 2>&1; then
        warn "  df unavailable - skipping image filesystem usage report"
        return 0
    fi

    log "📏 Image filesystem usage (pre-unmount):"
    for fs in "$MOUNT_DIR" "$MOUNT_DIR/boot"; do
        _fs_looks_mounted "$fs" || continue
        used_mb=$(df -m --output=used "$fs" 2>/dev/null | tail -1 | tr -d ' ')
        size_mb=$(df -m --output=size "$fs" 2>/dev/null | tail -1 | tr -d ' ')
        if [[ -z "$used_mb" || -z "$size_mb" || "$size_mb" -le 0 ]]; then
            warn "  Could not measure $fs"
            continue
        fi
        pct=$(( used_mb * 100 / size_mb ))
        info "  ${fs}: ${used_mb} MB used of ${size_mb} MB (${pct}%), $(( size_mb - used_mb )) MB free"
    done

    if _fs_looks_mounted "$MOUNT_DIR/boot"; then
        info "  /boot contents (MB, largest first):"
        du -ms "$MOUNT_DIR"/boot/* 2>/dev/null | sort -rn | head -12 \
            | while IFS=$'\t' read -r _sz _path; do
                info "    ${_sz} MB  $(basename -- "$_path")"
            done
    fi

    return 0
}

assert_first_boot_ready() {
    log "🔎 Asserting first-boot Stage 1 is actually reachable in the image..."

    local stage1_script="$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/first-boot-stage1.sh"
    if [[ ! -x "$stage1_script" ]]; then
        error "first-boot-stage1.sh missing or not executable in image: $stage1_script"
        exit 1
    fi

    local svc="$MOUNT_DIR/etc/init.d/first-boot"
    if [[ ! -x "$svc" ]]; then
        error "OpenRC service /etc/init.d/first-boot missing or not executable in image: $svc"
        exit 1
    fi

    local runlevel_link="$MOUNT_DIR/etc/runlevels/boot/first-boot"
    if [[ ! -L "$runlevel_link" ]]; then
        error "Runlevel symlink /etc/runlevels/boot/first-boot missing — Stage 1 will never auto-start on first boot."
        error "  This is the footgun the install_initd_service post-check now guards against; build aborted."
        exit 1
    fi

    local sentinel
    for sentinel in \
        "$MOUNT_DIR/etc/gadnet/.stage1-completed" \
        "$MOUNT_DIR/etc/gadnet/.first-boot-completed"; do
        if [[ -e "$sentinel" ]]; then
            error "Sentinel leaked into image: $sentinel"
            error "  Presence of this file causes first-boot-stage1.sh re-run guard to silently exit 0 on real first boot."
            error "  Remove from the build chroot before flashing; build aborted."
            exit 1
        fi
    done

    info "  ✓ /etc/init.d/first-boot present and executable"
    info "  ✓ /etc/runlevels/boot/first-boot symlink present"
    info "  ✓ No leaked .stage1-completed / .first-boot-completed sentinels"
}

seed_apk_rollback_material() {
    : "${MOUNT_DIR:?MOUNT_DIR must be set}"
    if [[ "${GADNET_SEED_APK_ROLLBACK:-1}" != "1" ]]; then
        warn "GADNET_SEED_APK_ROLLBACK=0 - device starts with no apk rollback material"
        return 0
    fi
    local root_rel="/var/lib/gadnet-update"
    local repo_rel="${root_rel}/apk/rollback"
    local repo="${MOUNT_DIR}${repo_rel}"
    local apk=(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk)

    log "📦 Seeding apk rollback material into ${repo_rel}..."
    local started=$SECONDS
    mkdir -p "$repo" || { warn "  cannot create $repo"; return 0; }
    chown 0:0 "${MOUNT_DIR}${root_rel}" 2>/dev/null || true
    chmod 0700 "${MOUNT_DIR}${root_rel}" 2>/dev/null || true

    local installed nv name installed_count=0 specs=()
    installed=$("${apk[@]}" info -v 2>/dev/null | sort) || true
    if [[ -z "$installed" ]]; then
        warn "  apk info -v returned nothing - rollback material not seeded"
        return 0
    fi
    for nv in $installed; do
        installed_count=$((installed_count + 1))
        [[ -f "$repo/${nv}.apk" ]] && continue
        name="${nv%-*}"
        name="${name%-*}"
        specs+=("${name}=${nv#"${name}-"}")
    done

    local err; err=$(mktemp) || err="/tmp/gadnet-apk-fetch-err.$$"
    if ((${#specs[@]})); then
        if ! "${apk[@]}" update >"$err" 2>&1; then
            warn "  apk update failed in the chroot - fetch will likely resolve nothing:"
            tail -n 5 "$err" | while IFS= read -r line; do warn "    $line"; done
        fi
        info "  fetching ${#specs[@]} packages (several minutes, apk prints nothing here)"
    fi
    local fetch_rc=0 fetched=0
    if ((${#specs[@]})); then
        "${apk[@]}" fetch --recursive --output "$repo_rel" "${specs[@]}" >"$err" 2>&1 || fetch_rc=$?
        for nv in $installed; do
            [[ ! -f "$repo/${nv}.apk" ]] || fetched=$((fetched + 1))
        done
    fi
    if ((${#specs[@]} && (fetch_rc != 0 || fetched < installed_count))); then
        warn "  batch fetch incomplete (rc=$fetch_rc, files=$fetched); apk said:"
        tail -n 5 "$err" | while IFS= read -r line; do warn "    $line"; done
        local chunk=25 i spec bad=()
        for ((i = 0; i < ${#specs[@]}; i += chunk)); do
            local part=("${specs[@]:i:chunk}")
            "${apk[@]}" fetch --recursive --output "$repo_rel" "${part[@]}" >"$err" 2>&1 || true
            for spec in "${part[@]}"; do
                nv="${spec%%=*}-${spec#*=}"
                [[ ! -f "$repo/${nv}.apk" ]] || continue
                "${apk[@]}" fetch --recursive --output "$repo_rel" "$spec" >"$err" 2>&1 || true
                if [[ ! -f "$repo/${nv}.apk" ]]; then
                    bad+=("$spec")
                fi
            done
        done
        if ((${#bad[@]})); then
            warn "  unresolvable in the mirror index: ${bad[*]}"
        fi
    fi
    rm -f "$err"

    local total=0 missing=()
    for nv in $installed; do
        total=$((total + 1))
        [[ -f "$repo/${nv}.apk" ]] || missing+=("$nv")
    done
    local size; size=$(du -sh "$repo" 2>/dev/null | awk '{print $1}')
    if ((total == ${#missing[@]})); then
        warn "  no rollback archives were saved for any of $total packages - refusing an unusable image"
        return 1
    fi
    log "  ✓ rollback material for $((total - ${#missing[@]}))/${total} packages (${size:-?}, $((SECONDS - started))s)"
    if ((${#missing[@]})); then
        warn "  no rollback material (these stay pinned until a newer image): ${missing[*]}"
    fi
    return 0
}

bake_client_apps() {
    : "${MOUNT_DIR:?MOUNT_DIR must be set}"
    local platforms="${GADNET_BAKE_CLIENT_APPS:-android,windows}"
    if [[ "$platforms" == "0" || -z "$platforms" ]]; then
        warn "GADNET_BAKE_CLIENT_APPS=0 - image ships no GADNET Browser installer"
        return 0
    fi
    local us_repo="${GADNET_UPDATE_SERVER_REPO:-$PROJECT_ROOT/../gadnet-strona/update-server}"
    local releases="$us_repo/releases/${GADNET_PUBLISH_CHANNEL:-stable}"
    local dest_rel="${CLIENT_APPS_DIR:-}"
    if [[ -z "$dest_rel" ]]; then
        dest_rel=$(awk -F'"' '/^[[:space:]]*export[[:space:]]+CLIENT_APPS_DIR=/ {print $2; exit}' \
            "$PROJECT_ROOT/config/system.conf" 2>/dev/null)
    fi
    if [[ -z "$dest_rel" || "$dest_rel" != /* ]]; then
        warn "CLIENT_APPS_DIR not found in system.conf - no installer baked"
        return 0
    fi
    if [[ ! -f "$releases/manifest.json" ]]; then
        warn "No update-server manifest at $releases (set GADNET_UPDATE_SERVER_REPO) - no installer baked"
        return 0
    fi

    log "📱 Baking GADNET Browser installers ($platforms) into ${dest_rel}..."
    local out
    if out=$(python3 "$PROJECT_ROOT/image/build-lib/bake_client_apps.py" \
            --manifest "$releases/manifest.json" --releases "$releases" \
            --dest "${MOUNT_DIR}${dest_rel}" \
            --router-version "${GADNET_VERSION:-0.0.0}" \
            --platforms "$platforms" 2>&1); then
        while IFS= read -r line; do log "  ✓ $line"; done <<< "$out"
        chmod -R u=rwX,g=rX,o= "${MOUNT_DIR}${dest_rel}" 2>/dev/null || true
    else
        while IFS= read -r line; do warn "  $line"; done <<< "$out"
        warn "  installers not baked - the router fetches them on its first update check"
        rm -rf "${MOUNT_DIR:?}${dest_rel}"
    fi
    return 0
}

clear_machine_id() {
    : "${MOUNT_DIR:?MOUNT_DIR must be set}"
    rm -f "$MOUNT_DIR/etc/machine-id" "$MOUNT_DIR/var/lib/dbus/machine-id"
    : > "$MOUNT_DIR/etc/machine-id"
    chmod 0444 "$MOUNT_DIR/etc/machine-id"
}

_sign_release_image_slhdsa() (
    local sums="$1.sha256" signing_key="$2" anchor="$3" stage
    (cd "$(dirname "$sums")" && sha256sum --quiet -c "$(basename "$sums")") || return 1
    stage=$(mktemp "${sums}.slhdsa.sig.XXXXXX") || return 1
    trap 'rm -f -- "$stage"' EXIT
    openssl pkeyutl -sign -inkey "$signing_key" -rawin -in "$sums" -out "$stage" || return 1
    openssl pkeyutl -verify -pubin -inkey "$anchor" -rawin -in "$sums" -sigfile "$stage" || return 1
    chmod 644 "$stage" || return 1
    mv -f -- "$stage" "${sums}.slhdsa.sig"
)

cleanup_and_finalize() {

    : "${MOUNT_DIR:?MOUNT_DIR must be set}"
    : "${LOOP_DEVICE:?LOOP_DEVICE must be set}"
    : "${IMAGE_FILE:?IMAGE_FILE must be set}"
    : "${BUILD_DIR:?BUILD_DIR must be set}"
    : "${OUTPUT_DIR:?OUTPUT_DIR must be set}"
    : "${IMAGE_NAME:?IMAGE_NAME must be set}"

    log "🧹 Cleaning up and finalizing image..."

    rm -f "$MOUNT_DIR/usr/bin/qemu-aarch64-static"

    rm -rf "$MOUNT_DIR/var/cache/apk"/*

    if [ -e "$MOUNT_DIR/etc/apk/cache" ] && [ ! -L "$MOUNT_DIR/etc/apk/cache" ]; then
        local cache_size
        cache_size=$(du -sh "$MOUNT_DIR/etc/apk/cache" 2>/dev/null | awk '{print $1}')
        if find "$MOUNT_DIR/etc/apk/cache" -maxdepth 1 -mindepth 1 | read -r _; then
            error "/etc/apk/cache is a non-empty regular directory (${cache_size:-unknown size})"
            error "  Persisting it via lbu would bloat the apkovl tarball."
            error "  Either clear it or symlink to /tmp before image finalize."
            return 1
        fi
    fi

    find "$MOUNT_DIR/var/log" -type f -exec truncate -s 0 {} \;

    clear_machine_id || return 1

    enforce_lf_and_lbu_hardening
    repair_image_ownership || return 1

    assert_first_boot_ready

    if [[ "${BOOT_NEEDS_MTOOLS_COPY:-false}" == "true" ]]; then
        log "📋 Syncing boot partition with mtools..."
        copy_to_boot_with_mtools "$MOUNT_DIR/boot" "$BOOT_PARTITION" || {
            error "Failed to copy boot files with mtools"
            umount "$MOUNT_DIR" 2>/dev/null || true
            losetup -d "$LOOP_DEVICE" 2>/dev/null || true
            exit 1
        }
    fi

    local cache_mount
    for cache_mount in opt/wheels var/cache/apk; do
        if mountpoint -q "$MOUNT_DIR/$cache_mount"; then
            umount "$MOUNT_DIR/$cache_mount" || {
                error "Cannot release build cache: $cache_mount"
                return 1
            }
        fi
    done
    export WHEEL_CACHE_MOUNTED=false APK_CACHE_MOUNTED=false

    if [[ "${PIP_CACHE_MOUNTED:-false}" == "true" ]]; then
        log "Unmounting pip cache..."
        umount "$MOUNT_DIR/root/.cache/pip" 2>/dev/null || true
        info "  ✓ Pip cache unmounted (cache preserved for next build)"
    fi

    if [[ "${CHROOT_MOUNTED:-false}" == "true" ]]; then
        log "Unmounting chroot bind mounts..."
        umount "$MOUNT_DIR/sys" 2>/dev/null || true
        umount "$MOUNT_DIR/proc" 2>/dev/null || true
        umount "$MOUNT_DIR/dev" 2>/dev/null || true
        info "  ✓ Chroot bind mounts unmounted"
    fi

    log "💾 Syncing filesystem before unmount..."
    sync
    info "  ✓ All filesystem changes flushed to disk"

    if declare -F generate_sbom_alpine_pre_unmount >/dev/null 2>&1; then
        log "📋 Phase 9b: Alpine SBOM (pre-unmount)..."
        generate_sbom_alpine_pre_unmount \
            || warn "  Pre-unmount Alpine SBOM failed; Phase 11 will retry and may abort the build"
    fi

    report_image_filesystem_usage

    local release_anchor=""
    if [[ -n "${GADNET_SLHDSA_SIGN_KEY:-}" ]]; then
        release_anchor=$(mktemp "$BUILD_DIR/.release-anchor.XXXXXX") || return 1
        if ! cp -- "$MOUNT_DIR/etc/gadnet-release-keys/release-public-key-slhdsa.pem" "$release_anchor"; then
            rm -f -- "$release_anchor"
            return 1
        fi
    fi

    log "Unmounting filesystems..."
    if [[ "${BOOT_NEEDS_MTOOLS_COPY:-false}" == "false" ]]; then
        umount "$MOUNT_DIR/boot" || true
    fi
    umount "$MOUNT_DIR" || {
        error "Rootfs still mounted - refusing recursive build cleanup"
        return 1
    }
    info "  ✓ Filesystems unmounted"

    log "Detaching loop device..."
    losetup -d "$LOOP_DEVICE"
    info "  ✓ Loop device detached"

    verify_factory_image_file "$IMAGE_FILE" || return 1

    if command -v bmaptool >/dev/null 2>&1; then
        log "Generating block map for fast SD card flashing..."
        if bmaptool create "$IMAGE_FILE" -o "${BUILD_DIR}/${IMAGE_NAME}.bmap"; then
            local mapped_blocks total_blocks
            mapped_blocks=$(grep -o 'MappedBlocksCount>[0-9]*' "${BUILD_DIR}/${IMAGE_NAME}.bmap" 2>/dev/null | grep -o '[0-9]*' || echo "?")
            total_blocks=$(grep -o 'BlocksCount>[0-9]*' "${BUILD_DIR}/${IMAGE_NAME}.bmap" 2>/dev/null | grep -o '[0-9]*' || echo "?")
            info "  ✓ Block map generated: ${IMAGE_NAME}.bmap"
            info "    Mapped blocks: ${mapped_blocks} / ${total_blocks} (only these will be written to SD card)"
        else
            warn "  bmap generation failed (non-blocking)"
        fi
    elif [ "${GADNET_BMAP_OPTIONAL:-0}" = "1" ] || [ "${GADNET_RELEASE_BUILD:-0}" != "1" ]; then
        warn "  bmaptool is not installed - skipping bmap generation"
        warn "  SD card flashing will be slower; install: apt install bmap-tools"
    else
        error "bmaptool is required for fast SD card flashing but is not installed."
        error "  Install with: sudo apt install bmap-tools  (Debian/Ubuntu)"
        error "  Or:           apk add bmap-tools           (Alpine)"
        error "  Override with GADNET_BMAP_OPTIONAL=1 to ship without a .bmap file."
        return 1
    fi

    log "Compressing final image..."
    if command -v pigz >/dev/null 2>&1; then
        info "  Using pigz (parallel gzip) for faster compression"
        pigz -c "$IMAGE_FILE" > "${IMAGE_FILE}.gz"
    else
        info "  Using gzip (install pigz for faster compression)"
        gzip -c "$IMAGE_FILE" > "${IMAGE_FILE}.gz"
    fi

    (cd "$BUILD_DIR" && sha256sum "${IMAGE_NAME}.img.gz" > "${IMAGE_NAME}.img.gz.sha256")

    if [[ -n "${GADNET_GPG_SIGN_KEY:-}" ]]; then
        if command -v gpg >/dev/null 2>&1; then
            log "🔏 Signing image with GPG (key=${GADNET_GPG_SIGN_KEY})..."
            if gpg --batch --yes --detach-sign --armor \
                   --local-user "$GADNET_GPG_SIGN_KEY" \
                   --output "${BUILD_DIR}/${IMAGE_NAME}.img.gz.asc" \
                   "${BUILD_DIR}/${IMAGE_NAME}.img.gz"; then
                info "  ✓ Signature: ${IMAGE_NAME}.img.gz.asc"
            else
                error "GPG signing failed — release blocked."
                error "  Verify GADNET_GPG_SIGN_KEY identifies an importable secret key."
                return 1
            fi
        else
            error "GADNET_GPG_SIGN_KEY set but gpg is not installed."
            error "  Install gnupg or unset GADNET_GPG_SIGN_KEY for an unsigned dev build."
            return 1
        fi
    else
        warn "GADNET_GPG_SIGN_KEY not set — image will ship unsigned (provenance gap, REL-CRIT-03)"
        warn "  See docs/security/release-signing.md for the release-key workflow."
    fi

    if [[ -n "${GADNET_SLHDSA_SIGN_KEY:-}" ]]; then
        log "🔏 Signing and verifying the image with SLH-DSA-SHA2-128s..."
        if ! _sign_release_image_slhdsa "${BUILD_DIR}/${IMAGE_NAME}.img.gz" \
                "$GADNET_SLHDSA_SIGN_KEY" "$release_anchor"; then
            rm -f -- "$release_anchor"
            error "SLH-DSA signing or verification against the image anchor failed. Release blocked."
            return 1
        fi
        rm -f -- "$release_anchor"
        info "  ✓ SLH-DSA signature: ${IMAGE_NAME}.img.gz.sha256.slhdsa.sig"
    fi

    if [[ "$BUILD_DIR" != "$OUTPUT_DIR" ]]; then
        log "📦 Copying final image to project directory..."
        mkdir -p "$OUTPUT_DIR"
        cp "${BUILD_DIR}/${IMAGE_NAME}.img.gz" "$OUTPUT_DIR/"
        cp "${BUILD_DIR}/${IMAGE_NAME}.img.gz.sha256" "$OUTPUT_DIR/"
        [[ -f "${BUILD_DIR}/${IMAGE_NAME}.bmap" ]] && cp "${BUILD_DIR}/${IMAGE_NAME}.bmap" "$OUTPUT_DIR/"
        [[ -f "${BUILD_DIR}/${IMAGE_NAME}.img.gz.asc" ]] && cp "${BUILD_DIR}/${IMAGE_NAME}.img.gz.asc" "$OUTPUT_DIR/"
        if [[ -n "${GADNET_SLHDSA_SIGN_KEY:-}" ]]; then
            cp "${BUILD_DIR}/${IMAGE_NAME}.img.gz.sha256.slhdsa.sig" "$OUTPUT_DIR/" || return 1
        fi
        if [[ -n "${GADNET_BUILD_MANIFEST_FILE:-}" ]] && [[ -f "$GADNET_BUILD_MANIFEST_FILE" ]]; then
            cp "$GADNET_BUILD_MANIFEST_FILE" "$OUTPUT_DIR/"
            local _manifest_summary="${GADNET_BUILD_MANIFEST_FILE%.json}.txt"
            [[ -f "$_manifest_summary" ]] && cp "$_manifest_summary" "$OUTPUT_DIR/"
            info "  ✓ Manifest copied to: $OUTPUT_DIR/$(basename "$GADNET_BUILD_MANIFEST_FILE")"
        fi
        info "  ✓ Image copied to: $OUTPUT_DIR"
    fi

    log "════════════════════════════════════════════════════════════════"
    log "✅ BUILD SUCCESSFUL - Image is ready!"
    log "════════════════════════════════════════════════════════════════"

    if [[ "$BUILD_DIR" != "$OUTPUT_DIR" ]]; then
        log "Cleaning up temporary build directory..."
        rm -rf "$BUILD_DIR" 2>/dev/null || warn "  ⚠️  Could not fully clean temp directory (mount points busy - safe to ignore)"
    fi

    local final_location
    if [[ "$BUILD_DIR" != "$OUTPUT_DIR" ]]; then
        final_location="$OUTPUT_DIR"
    else
        final_location="$BUILD_DIR"
    fi

    echo
    info "╔════════════════════════════════════════════════════════════════╗"
    info "║                    Build Complete!                             ║"
    info "╚════════════════════════════════════════════════════════════════╝"
    echo
    info "📁 Final image location:"
    info "   ${final_location}/${IMAGE_NAME}.img.gz"
    echo
    info "🔍 SHA256 checksum:"
    info "   ${final_location}/${IMAGE_NAME}.img.gz.sha256"
    echo
    info "💾 Image size: $(du -h -- "${final_location}/${IMAGE_NAME}.img.gz" | cut -f1)"
    echo
    log "🎉 GADNET Alpine Linux image ready for Raspberry Pi 5!"

    play_success_sound

    echo
    echo -e "${PURPLE}Next steps:${NC}"
    echo "1. Flash image to SD card:"
    echo "   sudo ./deploy.sh flash"
    echo "   (uses bmaptool for fast verified flashing with auto SD card detection)"
    echo
    echo "   Manual alternative:"
    echo "   sudo bmaptool copy --bmap build/${IMAGE_NAME}.bmap build/${IMAGE_NAME}.img.gz /dev/sdX"
    echo
    echo "2. Insert SD card into Raspberry Pi 5 and power on"
    echo "3. Wait 5-10 minutes for first-boot setup"
    echo "4. Access dashboard at: https://gadnet"
    echo
}

