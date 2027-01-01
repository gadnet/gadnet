#!/bin/bash

verify_boot_files() {

    log "🔍 Verifying Raspberry Pi boot files..."

    local boot_dir="$MOUNT_DIR/boot"
    local errors_found=false

    if [[ -f "$boot_dir/vmlinuz-rpi" ]]; then
        info "  ✓ vmlinuz-rpi found (Alpine Linux kernel)"
        local kernel_size=$(ls -lh "$boot_dir/vmlinuz-rpi" | awk '{print $5}')
        info "    Size: $kernel_size"
    else
        error "  ✗ vmlinuz-rpi NOT FOUND!"
        error "    This will cause boot error 7 (kernel not found)"
        errors_found=true
    fi

    if [[ -f "$boot_dir/initramfs-rpi" ]]; then
        info "  ✓ initramfs-rpi found"
        local initramfs_size=$(ls -lh "$boot_dir/initramfs-rpi" | awk '{print $5}')
        info "    Size: $initramfs_size"
    else
        error "  ✗ initramfs-rpi NOT FOUND!"
        error "    This will cause boot failure - Alpine requires initramfs"
        errors_found=true
    fi

    local dtb_count=$(find "$boot_dir" -name "*.dtb" 2>/dev/null | wc -l)
    if [[ $dtb_count -gt 0 ]]; then
        info "  ✓ Found $dtb_count device tree (.dtb) files"
    else
        warn "  ⚠ No device tree (.dtb) files found"
    fi

    if [[ -f "$boot_dir/start4.elf" ]] || [[ -f "$boot_dir/start.elf" ]]; then
        info "  ✓ Bootloader files found"
    else
        warn "  ⚠ Bootloader files (start*.elf) not found"
    fi

    if [[ -d "$boot_dir/overlays" ]]; then
        local overlay_count=$(find "$boot_dir/overlays" -name "*.dtbo" 2>/dev/null | wc -l)
        info "  ✓ overlays/ directory found ($overlay_count .dtbo files)"
        if [[ -f "$boot_dir/overlays/dwc2.dtbo" ]]; then
            info "  ✓ dwc2.dtbo overlay found (required by config.txt)"
        else
            error "  ✗ dwc2.dtbo overlay NOT FOUND!"
            error "    config.txt has dtoverlay=dwc2 but overlay file is missing"
            errors_found=true
        fi
    else
        error "  ✗ overlays/ directory NOT FOUND!"
        error "    Device tree overlays are required for RPi 5 hardware support"
        errors_found=true
    fi

    if [[ "$errors_found" == "true" ]]; then
        echo
        error "❌ Critical boot files are missing!"
        error "   The image will NOT boot on Raspberry Pi 5."
        exit 1
    fi

    log "✅ Boot files verification completed"
}

verify_first_boot_scripts() {

    log "🔍 Verifying first-boot setup scripts installation..."

    local errors_found=false
    local first_boot_dir="$GADNET_HOME/scripts/deployment/first-boot"
    local stage1_script="$MOUNT_DIR$first_boot_dir/first-boot-stage1.sh"
    local stage2_script="$MOUNT_DIR$first_boot_dir/first-boot-stage2.sh"
    local lib_dir="$MOUNT_DIR$first_boot_dir/lib"

    local expected_subdirs=(
        "apps" "core" "lbu" "network" "services" "stages" "system" "validation"
    )

    if [[ -f "$stage1_script" ]]; then
        info "  ✓ Stage 1 script found: $first_boot_dir/first-boot-stage1.sh"
        local stage1_size=$(ls -lh "$stage1_script" | awk '{print $5}')
        info "    Size: $stage1_size"

        if [[ -x "$stage1_script" ]]; then
            info "    Executable: YES"
        else
            error "  ✗ Stage 1 script is NOT executable!"
            errors_found=true
        fi

        local shebang_raw; shebang_raw=$(head -n1 "$stage1_script")
        local shebang_clean=${shebang_raw%$'\r'}
        shebang_clean=${shebang_clean%%[[:space:]]}
        if [[ "$shebang_clean" =~ ^#!/bin/(bash|sh)$ ]]; then
            info "    Shebang: $shebang_clean"
        else
            error "  ✗ Invalid shebang: '$shebang_clean'"
            errors_found=true
        fi
    else
        error "  ✗ Stage 1 script NOT FOUND: $stage1_script"
        errors_found=true
    fi

    if [[ -f "$stage2_script" ]]; then
        info "  ✓ Stage 2 script found: $first_boot_dir/first-boot-stage2.sh"
        local stage2_size=$(ls -lh "$stage2_script" | awk '{print $5}')
        info "    Size: $stage2_size"

        if [[ -x "$stage2_script" ]]; then
            info "    Executable: YES"
        else
            error "  ✗ Stage 2 script is NOT executable!"
            errors_found=true
        fi
    else
        error "  ✗ Stage 2 script NOT FOUND: $stage2_script"
        errors_found=true
    fi

    if [[ ! -d "$lib_dir" ]]; then
        error "  ✗ Library directory NOT FOUND: $lib_dir"
        errors_found=true
    else
        info "  ✓ Library directory found: $first_boot_dir/lib/"

        local missing_subdirs=()
        for subdir in "${expected_subdirs[@]}"; do
            local subdir_path="$lib_dir/$subdir"
            if [[ -d "$subdir_path" ]]; then
                local file_count=$(find "$subdir_path" -type f -name "*.sh" | wc -l)
                info "    ✓ $subdir/ ($file_count .sh files)"
            else
                error "    ✗ $subdir/ (MISSING)"
                missing_subdirs+=("$subdir")
                errors_found=true
            fi
        done

        local total_modules
        total_modules=$(find "$lib_dir" -type f -name "*.sh" | wc -l)
        info "  ✓ Total library modules: $total_modules files in subdirectories"

        local non_executable
        non_executable=$(find "$lib_dir" -type f -name "*.sh" ! -perm -111 | wc -l)
        if [[ $non_executable -gt 0 ]]; then
            warn "  ⚠ Warning: $non_executable .sh files are not executable"
        fi
    fi

    if [[ "$errors_found" == "true" ]]; then
        echo
        error "❌ First-boot scripts verification FAILED!"
        exit 1
    fi

    log "✅ First-boot scripts verification passed"
}

verify_final_image_integrity() {

    log "🔍 Performing final image integrity verification..."

    local errors_found=false
    local GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

    # shellcheck source=/dev/null
    . "$(dirname "${BASH_SOURCE[0]}")/../../scripts/lib/openrc-base.sh"
    gadnet_verify_base_runlevels "$MOUNT_DIR" || {
        error "Base Alpine OpenRC service verification failed"
        exit 1
    }

    log "Checking OpenRC service configuration..."

    local boot_services=("networking" "syslog" "hostname" "swclock" "first-boot" "load-bridge-modules" "modules")
    for service in "${boot_services[@]}"; do
        if [[ -L "$MOUNT_DIR/etc/runlevels/boot/$service" ]]; then
            info "  ✓ $service enabled in boot runlevel"
        else
            if [[ "$service" == "first-boot" ]] || [[ "$service" == "load-bridge-modules" ]]; then
                error "  ✗ $service NOT enabled in boot runlevel (CRITICAL!)"
                error "     → $service is required for proper system boot"
                if [[ "$service" == "load-bridge-modules" ]]; then
                    error "     → Without this, br_netfilter won't load before sysctl"
                    error "     → This will cause bridge netfilter configuration to fail"
                fi
                errors_found=true
            else
                info "  ℹ️  $service not enabled (will be enabled during first-boot)"
            fi
        fi
    done

    local default_services=("redis" "dnsmasq" "chronyd" "crond")
    for service in "${default_services[@]}"; do
        if [[ -L "$MOUNT_DIR/etc/runlevels/default/$service" ]]; then
            info "  ✓ $service enabled in default runlevel"
        else
            info "  ℹ️  $service not enabled (will be enabled during first-boot)"
        fi
    done

    local nft_skel="$MOUNT_DIR/opt/gadnet/scripts/deployment/nftables/gadnet.nft"
    local nft_lib="$MOUNT_DIR/opt/gadnet/scripts/lib/nft-common.sh"
    if [[ ! -r "$nft_lib" ]]; then
        error "  ✗ $nft_lib is missing (CRITICAL!)"
        errors_found=true
    fi
    if [[ -f "$nft_skel" ]]; then
        info "  ✓ nftables skeleton present"
        if ! grep -q '^add rule inet gadnet dhcp_source .* ip saddr set 0\.0\.0\.0$' "$nft_skel"; then
            error "  ✗ $nft_skel lacks the dhcp_source rewrite: switches on a factory address get no lease (CRITICAL!)"
            errors_found=true
        fi
    else
        error "  ✗ nftables skeleton $nft_skel is missing (CRITICAL!)"
        errors_found=true
    fi
    if [[ ! -x "$MOUNT_DIR/usr/sbin/nft" && ! -x "$MOUNT_DIR/sbin/nft" ]]; then
        error "  ✗ nft binary is not in the image (CRITICAL!)"
        errors_found=true
    fi
    if [[ -f "$MOUNT_DIR/lib/apk/db/installed" ]] \
        && ! grep -qx 'P:dnsmasq-dnssec-nftset' "$MOUNT_DIR/lib/apk/db/installed"; then
        error "  ✗ dnsmasq-dnssec-nftset is not installed (CRITICAL!)"
        errors_found=true
    fi

    log "Checking critical directory structure..."
    local critical_dirs=(
        "$GADNET_HOME" "$GADNET_HOME/api" "/var/log/gadnet" "/var/lib/gadnet"
        "/usr/local/bin" "$GADNET_HOME/scripts/deployment/first-boot/lib" "/etc/gadnet"
    )

    for dir in "${critical_dirs[@]}"; do
        if [[ -d "$MOUNT_DIR$dir" ]]; then
            info "  ✓ $dir exists"
        else
            error "  ✗ $dir MISSING (CRITICAL!)"
            errors_found=true
        fi
    done

    log "Checking static assets directories..."
    local static_dirs=(
        "$GADNET_HOME/api/static"
        "$GADNET_HOME/api/static/css"
        "$GADNET_HOME/api/static/js"
        "$GADNET_HOME/api/static/images"
        "$GADNET_HOME/api/templates"
    )

    for dir in "${static_dirs[@]}"; do
        if [[ -d "$MOUNT_DIR$dir" ]]; then
            local file_count=$(find "$MOUNT_DIR$dir" -maxdepth 1 -type f | wc -l)
            if [[ $file_count -gt 0 ]]; then
                info "  ✓ $dir exists ($file_count files)"
            else
                local subdir_count=$(find "$MOUNT_DIR$dir" -mindepth 1 -type d | wc -l)
                if [[ $subdir_count -gt 0 ]]; then
                    info "  ✓ $dir exists ($subdir_count subdirs)"
                else
                    error "  ✗ $dir exists but is EMPTY!"
                    errors_found=true
                fi
            fi
        else
            error "  ✗ $dir MISSING (CRITICAL for captive portal!)"
            errors_found=true
        fi
    done

    log "Checking captive portal static assets..."
    local portal_files=(
        "$GADNET_HOME/api/static/css/setup-portal.css"
        "$GADNET_HOME/api/static/manifest.json"
        "$GADNET_HOME/api/templates/captive_portal.html"
        "$GADNET_HOME/api/templates/http_captive_portal.html"
    )

    for file in "${portal_files[@]}"; do
        if [[ -f "$MOUNT_DIR$file" ]]; then
            info "  ✓ $file exists"
        else
            error "  ✗ $file MISSING (Captive portal will not work!)"
            errors_found=true
        fi
    done

    log "Checking /etc/fstab..."
    if [[ -f "$MOUNT_DIR/etc/fstab" ]]; then
        local has_root=0 has_boot=0
        if grep -Eq '^[^#[:space:]][^[:space:]]*[[:space:]]+/[[:space:]]+ext4[[:space:]]' "$MOUNT_DIR/etc/fstab"; then
            has_root=1
        fi
        if grep -Eq '^[^#[:space:]][^[:space:]]*[[:space:]]+/boot[[:space:]]+vfat[[:space:]]' "$MOUNT_DIR/etc/fstab"; then
            has_boot=1
        fi
        if [[ $has_root -eq 1 && $has_boot -eq 1 ]]; then
            if grep -q '^UUID=' "$MOUNT_DIR/etc/fstab"; then
                info "  ✓ /etc/fstab present with root (ext4) + /boot (vfat) entries (UUID-pinned)"
            else
                info "  ✓ /etc/fstab present with root (ext4) + /boot (vfat) entries (/dev/mmcblk0p* fallback)"
            fi
        else
            error "  ✗ /etc/fstab present but missing required mounts (root_ext4=$has_root boot_vfat=$has_boot)"
            error "    Boot partition won't be mounted, LBU overlay will fail"
            errors_found=true
        fi
    else
        error "  ✗ /etc/fstab MISSING (CRITICAL!)"
        error "    Without fstab, boot partition is not mounted and ovl_dev= won't work"
        errors_found=true
    fi

    log "Checking config.txt initramfs directive..."
    if [[ -f "$MOUNT_DIR/boot/config.txt" ]]; then
        if grep -q "initramfs.*followkernel" "$MOUNT_DIR/boot/config.txt"; then
            info "  ✓ config.txt has initramfs with followkernel directive"
        else
            error "  ✗ config.txt initramfs line missing 'followkernel' directive!"
            error "    RPi 5 firmware requires 'initramfs initramfs-rpi followkernel'"
            errors_found=true
        fi
    fi

    log "Checking critical files..."
    local critical_files=(
        "$GADNET_HOME/scripts/deployment/first-boot/first-boot-stage1.sh:755"
        "$GADNET_HOME/scripts/deployment/first-boot/first-boot-stage2.sh:755"
        "/etc/init.d/first-boot:755"
        "/boot/config.txt:644"
        "/boot/cmdline.txt:644"
    )

    for file_spec in "${critical_files[@]}"; do
        local file_path="${file_spec%:*}"
        local expected_perms="${file_spec#*:}"
        local full_path="$MOUNT_DIR$file_path"

        if [[ -f "$full_path" ]]; then
            local actual_perms=$(stat -c "%a" "$full_path" 2>/dev/null || stat -f "%OLp" "$full_path" 2>/dev/null)
            if [[ "$actual_perms" == "$expected_perms" ]]; then
                info "  ✓ $file_path (permissions: $actual_perms)"
            else
                warn "  ⚠ $file_path (permissions: $actual_perms, expected: $expected_perms)"
            fi
        else
            error "  ✗ $file_path MISSING (CRITICAL!)"
            errors_found=true
        fi
    done

    log "Checking networking tools..."
    local networking_tools=(
        "/usr/bin/nmap"
    )

    for tool_path in "${networking_tools[@]}"; do
        if [[ -f "$MOUNT_DIR$tool_path" ]]; then
            info "  ✓ $tool_path exists"
        else
            error "  ✗ $tool_path MISSING (required for network scanning!)"
            errors_found=true
        fi
    done

    log "Checking Python virtual environment..."
    if [[ -d "$MOUNT_DIR$GADNET_HOME/venv" ]]; then
        if [[ -f "$MOUNT_DIR$GADNET_HOME/venv/bin/python3" ]]; then
            info "  ✓ Python virtual environment exists with python3"
        else
            warn "  ⚠ Virtual environment exists but python3 binary missing"
        fi
    else
        error "  ✗ Python virtual environment MISSING!"
        errors_found=true
    fi

    log "Checking application files..."
    if [[ -f "$MOUNT_DIR$GADNET_HOME/api/main.py" ]]; then
        info "  ✓ api/main.py"
    else
        error "  ✗ api/main.py MISSING!"
        errors_found=true
    fi

    if [[ -f "$MOUNT_DIR$GADNET_HOME/requirements.txt" ]]; then
        info "  ✓ requirements.txt"
    else
        error "  ✗ requirements.txt MISSING!"
        errors_found=true
    fi

    local _ww
    _ww=$(find "$MOUNT_DIR$GADNET_HOME" ! -type l \( -perm -0002 -o -perm -0020 \) 2>/dev/null | head -5)
    if [[ -n "$_ww" ]]; then
        error "  ✗ group/other-writable files under $GADNET_HOME (first 5):"
        # shellcheck disable=SC2086
        printf '      %s\n' $_ww
        errors_found=true
    else
        info "  ✓ no group/other-writable file under $GADNET_HOME"
    fi

    local foreign_owner
    foreign_owner=$(find "$MOUNT_DIR$GADNET_HOME" ! -uid 0 -print -quit)
    if [[ -n "$foreign_owner" ]]; then
        error "  ✗ application path is not owned by root: $foreign_owner"
        errors_found=true
    fi

    if [[ "$errors_found" == "true" ]]; then
        echo
        error "❌ Final image integrity verification FAILED!"
        exit 1
    fi

    log "✅ Final image integrity verification PASSED"
    info "   All critical components verified and present"
    info "   Image is ready for deployment to Raspberry Pi 5"
}

ensure_go_env() {
    local root="${GADNET_TMP_CACHE_ROOT:-/var/tmp}"
    export GOPATH="${GOPATH:-$root/gadnet-go}"
    export GOMODCACHE="${GOMODCACHE:-$root/gadnet-go-modcache}"
    export GOCACHE="${GOCACHE:-$root/gadnet-go-buildcache}"
    mkdir -p "$GOPATH" "$GOMODCACHE" "$GOCACHE"
}

verify_factory_image_file() {
    local image="$1" libraries
    command -v go >/dev/null 2>&1 || { error "Go 1.27+ is required for Card Updater factory-image validation"; return 1; }
    ensure_go_env
    libraries=$(cd "$PROJECT_ROOT/router/system/first-boot/lib" && find . -type f -name '*.sh' | LC_ALL=C sort | sed 's#^./##' | paste -sd, -)
    [[ -n "$libraries" ]] || return 1
    log "Verifying actual factory image with Card Updater..."
    (cd "$PROJECT_ROOT/tools/card-updater" &&
        GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=0 \
        go run -ldflags "-X gadnet.lan/card-updater/internal/card.firstBootLibraries=$libraries" ./cmd/check-factory "$image")
}
