#!/bin/bash

assert_no_key_material() {
    local dir="$1"
    local found
    found=$(find "$dir" -name '.keypass' -o -name '*.key' 2>/dev/null)
    if [[ -n "$found" ]]; then
        error "FATAL: private key material found under $dir:"
        error "$found"
        error "  The device mints its own CA at first boot - these must never ship."
        return 1
    fi
    return 0
}

assert_browser_remote_sources() {
    local root="$1" path
    [[ ! -d "$root/router/api" ]] || root="$root/router"
    for path in \
        api/browser/remote_config.py api/browser/remote_connector.py \
        api/browser/remote_transport.py api/browser/remote_policy.py \
        api/browser/remote_routes.py api/browser/remote_unlock.html \
        api/browser/remote_unlock.js api/admin/routes/browser_remote.py \
        api/static/js/browser-remote.js; do
        if [[ ! -s "$root/$path" || -L "$root/$path" ]]; then
            error "FATAL: missing or invalid remote LAN component: $path"
            return 1
        fi
    done
}

verify_priority_tag_modules() {
    local root="$1" home="$2" kernel_dir kernel_abi
    for kernel_dir in "$root"/lib/modules/*; do
        [[ -d "$kernel_dir" ]] || continue
        kernel_abi=${kernel_dir##*/}
        if [[ -n "$(find "$kernel_dir" -name 'act_vlan.ko*' -print -quit)" ]] ||
            grep -q '/act_vlan\.ko$' "$kernel_dir/modules.builtin" 2>/dev/null; then
            continue
        fi
        if [[ ! -s "$root$home/scripts/lib/kernel-modules/$kernel_abi/act_vlan.ko" ]]; then
            error "FATAL: VLAN action missing for $kernel_abi; rebuild the matching priority-tags module"
            return 1
        fi
    done
}

install_initd_service() {
    local source_file="$1"
    local service_name="$2"
    local runlevel="${3:-}"

    if [[ ! -f "$source_file" ]]; then
        error "CRITICAL: $service_name init script not found at $source_file"
        exit 1
    fi

    local dest_file="$MOUNT_DIR/etc/init.d/$service_name"
    cp "$source_file" "$dest_file"
    sed -i 's/\r$//' "$dest_file"
    chmod 755 "$dest_file"

    if [[ ! -x "$dest_file" ]]; then
        error "CRITICAL: $service_name init script not executable after copy: $dest_file"
        exit 1
    fi
    info "  ✓ $service_name OpenRC service copied to /etc/init.d/"

    if [[ -n "$runlevel" ]]; then
        if ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/rc-update add "$service_name" "$runlevel"; then
            error "CRITICAL: rc-update add $service_name $runlevel failed in chroot"
            exit 1
        fi

        local runlevel_link="$MOUNT_DIR/etc/runlevels/$runlevel/$service_name"
        if [[ ! -L "$runlevel_link" ]]; then
            error "CRITICAL: $service_name runlevel symlink missing after rc-update: $runlevel_link"
            error "  This is the silent-failure footgun that ships images with services that never start."
            exit 1
        fi
        info "  ✓ $service_name enabled in $runlevel runlevel (symlink verified)"
    fi
}

install_factory_service_files() {
    local source name count=0
    [[ -d "$PROJECT_ROOT/router/system/init.d" ]] || { error "Factory init.d source directory missing"; return 1; }
    for source in "$PROJECT_ROOT/router/system/init.d/"*; do
        [[ -f "$source" && "${source##*/}" != README.md ]] || continue
        name=${source##*/}
        install_initd_service "$source" "$name"
        count=$((count + 1))
    done
    [[ "$count" -gt 0 ]] || { error "Factory init.d source directory empty"; return 1; }
}

assert_no_api_env_files() {
    local project_root="$1"
    [[ ! -d "$project_root/router/api" ]] || project_root="$project_root/router"
    local stray=()
    local candidate

    for candidate in "$project_root/api/.env" "$project_root/api"/.env.*; do
        if [[ -e "$candidate" || -L "$candidate" ]]; then
            stray+=("$candidate")
        fi
    done

    if [[ ${#stray[@]} -eq 0 ]]; then
        return 0
    fi

    error "FATAL: .env artefact(s) present under api/ in the source tree"
    for candidate in "${stray[@]}"; do
        if [[ -L "$candidate" ]]; then
            local target
            target="$(readlink "$candidate" 2>/dev/null || true)"
            error "  SYMLINK ${candidate#"$project_root/"} -> ${target:-<unreadable>}"
            error "    This is a link, not a dev fixture file. A link into a live"
            error "    secrets file must never be walked by the image copy step."
            error "    Remove the link (this does NOT touch the target):"
            error "      rm '$candidate'"
            error "    For dev, point pydantic at a secrets file via"
            error "    GADNET_DEV_ENV_FILE (see api/core/config.py:_resolve_env_file"
            error "    and dev/README.md). pydantic never reads api/.env - its"
            error "    relative fallback resolves against the cwd, i.e. the repo"
            error "    root - so this link is pure dead weight."
        else
            error "  FILE    ${candidate#"$project_root/"}"
            error "    Dev test fixtures here fail production entropy validation."
            error "    Move dev secrets to dev/.env.local and delete this file."
        fi
    done
    exit 1
}

write_factory_tree_id() {
    local api_dir="$1"
    local version="${GADNET_VERSION:-unknown}"
    local id
    id="factory-$(printf '%s' "$version" | tr -c '0-9A-Za-z.-' '-')"
    if ! printf '%s\n' "$id" > "$api_dir/.gadnet-tree-id"; then
        error "CRITICAL: could not write $api_dir/.gadnet-tree-id"
        exit 1
    fi
    chmod 644 "$api_dir/.gadnet-tree-id"
    info "  ✓ Factory tree id: $id"
}

install_gadnet_application() {

    log "🚀 Installing GADNET application..."

    # shellcheck source=/dev/null
    . "$(dirname "${BASH_SOURCE[0]}")/../../scripts/lib/openrc-base.sh"
    gadnet_install_base_runlevels "$MOUNT_DIR" || {
        error "Base Alpine OpenRC services are incomplete or unsafe"
        exit 1
    }

    local GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"

    log "Creating gadnet directories..."
    mkdir -p "$MOUNT_DIR$GADNET_HOME"
    mkdir -p "$MOUNT_DIR$GADNET_HOME/data/geoip"
    mkdir -p "$MOUNT_DIR/var/log/gadnet"
    mkdir -p "$MOUNT_DIR/var/lib/gadnet"
    mkdir -p "$MOUNT_DIR/var/lib/gadnet/encrypted"
    mkdir -p "$MOUNT_DIR/var/lib/gadnet/encrypted/.tmp"

    chmod 755 "$MOUNT_DIR$GADNET_HOME"
    chmod 755 "$MOUNT_DIR$GADNET_HOME/data"
    chmod 755 "$MOUNT_DIR$GADNET_HOME/data/geoip"
    chmod 755 "$MOUNT_DIR/var/log/gadnet"
    chmod 755 "$MOUNT_DIR/var/lib/gadnet"
    chmod 700 "$MOUNT_DIR/var/lib/gadnet/encrypted"
    chmod 700 "$MOUNT_DIR/var/lib/gadnet/encrypted/.tmp"
    info "  ✓ Created gadnet directories ($GADNET_HOME, /var/log, /var/lib)"

    log "Installing verified local voice inference model..."
    if ! python3 "$PROJECT_ROOT/image/build-lib/voice-assets.py" \
        "$PROJECT_ROOT" "$MOUNT_DIR"; then
        error "Local voice inference model is missing or failed verification"
        exit 1
    fi

    local gadnet_dirs=("$GADNET_HOME:755" "/var/log/gadnet:755" "/var/lib/gadnet:755")
    for dir_spec in "${gadnet_dirs[@]}"; do
        local dir_path="${dir_spec%:*}"
        local expected_perms="${dir_spec#*:}"
        local full_path="$MOUNT_DIR$dir_path"

        if [[ ! -d "$full_path" ]]; then
            error "CRITICAL: Directory missing: $dir_path"
            exit 1
        fi

        local actual_perms=$(stat -c "%a" "$full_path" 2>/dev/null || stat -f "%OLp" "$full_path" 2>/dev/null)
        if [[ "$actual_perms" != "$expected_perms" ]]; then
            warn "Correcting permissions for $dir_path: $actual_perms → $expected_perms"
            chmod "$expected_perms" "$full_path"
        fi
    done
    log "✅ Directory structure verified"

    log "Copying application files..."

    assert_no_api_env_files "$PROJECT_ROOT"
    assert_browser_remote_sources "$PROJECT_ROOT" || exit 1

    log "  Cleaning Python cache files from source..."
    find "$PROJECT_ROOT/router/api" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
    find "$PROJECT_ROOT/router/api" -type f \( -name "*.pyc" -o -name "*.pyo" \) -delete 2>/dev/null || true
    info "  ✓ Python cache cleaned"

    local api_excludes=(
        --exclude='.env'
        --exclude='.env.*'
        --exclude='__pycache__'
        --exclude='*.pyc'
        --exclude='*.pyo'
    )
    if command -v rsync &>/dev/null; then
        mkdir -p "$MOUNT_DIR$GADNET_HOME/api"
        (cd / && rsync -a --chmod=go-w "${api_excludes[@]}" "$PROJECT_ROOT/router/api/" "$MOUNT_DIR$GADNET_HOME/api/")
    else
        cp -a "$PROJECT_ROOT/router/api" "$MOUNT_DIR$GADNET_HOME/"
        rm -f "$MOUNT_DIR$GADNET_HOME/api/.env" \
              "$MOUNT_DIR$GADNET_HOME/api"/.env.* 2>/dev/null || true
        find "$MOUNT_DIR$GADNET_HOME/api" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
        find "$MOUNT_DIR$GADNET_HOME/api" -type f \( -name "*.pyc" -o -name "*.pyo" \) -delete 2>/dev/null || true
    fi
    cp "$PROJECT_ROOT/requirements.txt" "$MOUNT_DIR$GADNET_HOME/"
    if [[ -f "$PROJECT_ROOT/requirements.lock" ]]; then
        cp "$PROJECT_ROOT/requirements.lock" "$MOUNT_DIR$GADNET_HOME/"
    fi

    if compgen -G "$MOUNT_DIR$GADNET_HOME/api/.env*" >/dev/null 2>&1; then
        error "FATAL: $MOUNT_DIR$GADNET_HOME/api contains a .env file after copy"
        error "  rsync excludes did not catch it — investigate before flashing."
        exit 1
    fi

    python3 "$PROJECT_ROOT/release/ota/build_update_bundle.py" --repo "$PROJECT_ROOT" \
        --version "$GADNET_VERSION" --release-files-only "$MOUNT_DIR$GADNET_HOME/api/static/licenses/gadnet" || return 1
    write_factory_tree_id "$MOUNT_DIR$GADNET_HOME/api"

    mkdir -p "$MOUNT_DIR$GADNET_HOME/docs" || return 1
    cp -R "$PROJECT_ROOT/docs/runbooks" "$PROJECT_ROOT/docs/faq" "$MOUNT_DIR$GADNET_HOME/docs/" || {
        error "Cannot install the operator runbooks and FAQ from $PROJECT_ROOT/docs"
        return 1
    }

    log "  Converting line endings for application files (.py, .js, .css)..."
    find "$MOUNT_DIR$GADNET_HOME/api" -type f \( -name "*.py" -o -name "*.js" -o -name "*.css" \) -exec sed -i 's/\r$//' {} +
    info "  ✓ Application file line endings converted to Unix format (LF)"

    info "  ✓ Application files copied"

    log "Copying deployment scripts..."
    if [[ -d "$PROJECT_ROOT/scripts" ]]; then
        local script_excludes=(
            --exclude='node_modules'
            --exclude='__pycache__'
            --exclude='*.pyc'
            --exclude='*.pyo'
            --exclude='development'
            --exclude='tests'
            --exclude='troubleshooting'
            --anchored
            --exclude='./deployment/build-lib'
            --exclude='./deployment/build'
            --exclude='./deployment/.cache'
            --exclude='./deployment/keys'
            --exclude='./tools'
        )

        mkdir -p "$MOUNT_DIR$GADNET_HOME/scripts"
        tar -C "$PROJECT_ROOT/scripts" "${script_excludes[@]}" -cf - . |
            tar -C "$MOUNT_DIR$GADNET_HOME/scripts" -xf -

        local system_dir="$PROJECT_ROOT/router/system"
        cp -R "$system_dir/config-templates" "$system_dir/udev" \
            "$system_dir/modules-load.d" "$system_dir/sysctl.d" "$system_dir/init.d" \
            "$system_dir/first-boot" "$system_dir/conf.d" \
            "$system_dir/lbu-hooks" "$system_dir/nftables" \
            "$MOUNT_DIR$GADNET_HOME/scripts/deployment/" || return 1

        cp -R "$PROJECT_ROOT/router/scripts/service" "$MOUNT_DIR$GADNET_HOME/scripts/" || return 1
        mkdir -p "$MOUNT_DIR$GADNET_HOME/scripts/network" || return 1
        tar -C "$PROJECT_ROOT/router/scripts/network" "${script_excludes[@]}" -cf - . | \
            tar -C "$MOUNT_DIR$GADNET_HOME/scripts/network" -xf - || return 1

        local deployment_dir="$MOUNT_DIR$GADNET_HOME/scripts/deployment"
        local maintenance_source="$PROJECT_ROOT/router/scripts/maintenance"
        mkdir -p "$deployment_dir/maintenance" || return 1
        tar -C "$maintenance_source" "${script_excludes[@]}" --exclude='./runtime' -cf - . | \
            tar -C "$deployment_dir/maintenance" -xf - || return 1
        local runtime_maintenance="$MOUNT_DIR$GADNET_HOME/scripts/maintenance"
        mkdir -p "$runtime_maintenance" || return 1
        cp "$deployment_dir/maintenance"/*.sh "$runtime_maintenance/" || return 1
        cp "$maintenance_source/runtime"/*.sh "$maintenance_source/runtime"/*.py \
            "$runtime_maintenance/" || return 1
        cp -R "$PROJECT_ROOT/router/scripts/validation" "$deployment_dir/" || return 1
        cp "$PROJECT_ROOT/image/tools/validate-line-endings.sh" "$deployment_dir/validation/" || return 1
        local recovery_source="$PROJECT_ROOT/tools/router-recovery/windows"
        mkdir -p "$deployment_dir/recovery" || return 1
        cp "$recovery_source/apply-router-owner-repair.ps1" \
            "$recovery_source/inspect-router-card.ps1" \
            "$recovery_source/inspect-router-owners.ps1" \
            "$recovery_source/repair_piper_owners.py" \
            "$recovery_source/restore-gadnet-mbr.ps1" \
            "$deployment_dir/recovery/" || return 1
        cp "$PROJECT_ROOT/image/tools/build-openssl-security-package.sh" \
            "$PROJECT_ROOT/image/tools/build-python-security-package.sh" \
            "$PROJECT_ROOT/image/tools/firmware-pin.sh" \
            "$PROJECT_ROOT/release/server/build-update-server-image.sh" \
            "$PROJECT_ROOT/release/server/prepare-update-system.sh" \
            "$PROJECT_ROOT/tools/router-recovery/sd-reflash-keep-data.sh" \
            "$deployment_dir/" || return 1

        local release_dir="$MOUNT_DIR$GADNET_HOME/scripts/deployment/release"
        mkdir -p "$release_dir" || return 1
        cp "$PROJECT_ROOT/release/publishing/sign_release.py" \
            "$PROJECT_ROOT/release/publishing/vps_install_release.sh" "$release_dir/" || return 1

        verify_priority_tag_modules "$MOUNT_DIR" "$GADNET_HOME" || return 1

        local leaked_keys
        leaked_keys=$(grep -rlE -- '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' \
            "$MOUNT_DIR$GADNET_HOME/scripts" 2>/dev/null || true)
        if [[ -n "$leaked_keys" ]]; then
            error "FATAL: private key material under $GADNET_HOME/scripts after copy:"
            while IFS= read -r f; do error "    ${f#"$MOUNT_DIR"}"; done <<< "$leaked_keys"
            error "  Add the directory to script_excludes in gadnet-install.sh."
            exit 1
        fi

        log "  Converting line endings for deployment scripts..."
        find "$MOUNT_DIR$GADNET_HOME/scripts" -name "*.sh" -type f -exec sed -i 's/\r$//' {} +
        info "  ✓ Shell script line endings converted to Unix format (LF)"

        log "  Converting line endings for OpenRC init.d service files..."
        find "$MOUNT_DIR$GADNET_HOME/scripts/deployment/init.d" -type f ! -name "*.md" -exec sed -i 's/\r$//' {} + 2>/dev/null || true
        info "  ✓ OpenRC init.d files converted to Unix format (LF)"

        find "$MOUNT_DIR$GADNET_HOME/scripts" -name "*.sh" -type f -exec chmod 755 {} +
        info "  ✓ Deployment scripts made executable (permissions: 755)"

        log "  Verifying critical configuration directories..."
        local verification_failed=0

        if [[ -d "$MOUNT_DIR$GADNET_HOME/scripts/deployment/modules-load.d" ]]; then
            info "    ✓ modules-load.d/ directory copied successfully"
        else
            error "    ✗ CRITICAL: modules-load.d/ directory missing after copy!"
            verification_failed=1
        fi

        if [[ -d "$MOUNT_DIR$GADNET_HOME/scripts/deployment/sysctl.d" ]]; then
            info "    ✓ sysctl.d/ directory copied successfully"
        else
            error "    ✗ CRITICAL: sysctl.d/ directory missing after copy!"
            verification_failed=1
        fi

        if [[ -f "$MOUNT_DIR$GADNET_HOME/scripts/deployment/maintenance/gadnet-log-sync.sh" ]]; then
            info "    ✓ gadnet-log-sync.sh copied successfully"
        else
            error "    ✗ CRITICAL: gadnet-log-sync.sh missing after copy!"
            error "    Expected at: $MOUNT_DIR$GADNET_HOME/scripts/deployment/maintenance/gadnet-log-sync.sh"
            verification_failed=1
        fi

        log "  Configuration templates copied:"
        local conf_count=0
        while IFS= read -r conf_file; do
            local rel_path="${conf_file#"$MOUNT_DIR$GADNET_HOME"/}"
            info "    ✓ $rel_path"
            conf_count=$((conf_count + 1))
        done < <(find "$MOUNT_DIR$GADNET_HOME/scripts/deployment" -name "*.conf" -type f 2>/dev/null)

        info "  ✓ Total configuration templates: $conf_count"

        if [[ $verification_failed -eq 1 ]]; then
            error "CRITICAL: Configuration directory verification failed!"
            error "br_netfilter templates will not be available for first-boot recovery"
            exit 1
        fi

        for script in gadnet-backup.sh show-wifi-credentials.sh check-active-sessions.sh; do
            if [[ -f "$MOUNT_DIR$GADNET_HOME/scripts/maintenance/$script" ]]; then
                info "  ✓ $script deployed"
            else
                warn "  ⚠ $script not found"
            fi
        done

        log "✅ Maintenance scripts deployed to $GADNET_HOME/scripts/maintenance/"
    else
        warn "  ⚠ scripts directory not found at $PROJECT_ROOT/scripts"
    fi

    log "ℹ bridge-interfaces will be installed by Stage 2 (not during image build)"

    log "Copying load-bridge-modules service (boot runlevel)..."
    install_initd_service "$PROJECT_ROOT/router/system/init.d/load-bridge-modules" "load-bridge-modules" "boot"
    info "  ⚙ Service will run: modules → load-bridge-modules → sysctl"
    log "✅ load-bridge-modules service installation completed (ensures br_netfilter before sysctl)"

    log "Enabling stock OpenRC modules service (boot runlevel)..."
    if [ ! -f "$MOUNT_DIR/etc/init.d/modules" ]; then
        error "CRITICAL: /etc/init.d/modules missing in chroot (openrc package incomplete?)"
        exit 1
    fi
    if ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/rc-update add modules boot; then
        error "CRITICAL: rc-update add modules boot failed in chroot"
        exit 1
    fi
    if [ ! -L "$MOUNT_DIR/etc/runlevels/boot/modules" ]; then
        error "CRITICAL: modules runlevel symlink missing after rc-update: $MOUNT_DIR/etc/runlevels/boot/modules"
        exit 1
    fi
    log "✅ modules service enabled in boot runlevel (/etc/modules + modules-load.d consumed at boot)"

    log "Copying gadnet-initd-sync service (boot runlevel, pre-iptables-zones)..."

    local initd_sync_src="$PROJECT_ROOT/router/system/init.d/gadnet-initd-sync"
    local sync_script_src="$SCRIPT_DIR/sync-initd-from-gadnet-tree.sh"
    if [[ ! -f "$initd_sync_src" ]]; then
        error "CRITICAL: gadnet-initd-sync init script missing at $initd_sync_src"
        exit 1
    fi
    if [[ ! -f "$sync_script_src" ]]; then
        error "CRITICAL: sync-initd-from-gadnet-tree.sh missing at $sync_script_src"
        exit 1
    fi

    install_initd_service "$initd_sync_src" "gadnet-initd-sync" "boot"

    local sync_script_dst="$MOUNT_DIR$GADNET_HOME/scripts/deployment/sync-initd-from-gadnet-tree.sh"
    if [[ ! -x "$sync_script_dst" ]]; then
        error "CRITICAL: sync-initd-from-gadnet-tree.sh not in image at $sync_script_dst"
        error "  Check PROJECT_ROOT/scripts/ rsync step earlier in this function"
        exit 1
    fi
    info "  ✓ gadnet-initd-sync + sync-initd-from-gadnet-tree.sh verified in image"

    local update_recover_src="$PROJECT_ROOT/router/system/init.d/gadnet-update-recover"
    if [[ ! -f "$update_recover_src" ]]; then
        error "CRITICAL: gadnet-update-recover init script missing at $update_recover_src"
        exit 1
    fi
    install_initd_service "$update_recover_src" "gadnet-update-recover" "boot"

    install_initd_service "$PROJECT_ROOT/router/system/init.d/gadnet-shutdown-commit" "gadnet-shutdown-commit" "default"

    log "Copying iptables firewall services (two-phase: base + zones)..."

    install_initd_service "$PROJECT_ROOT/router/system/init.d/iptables-base" "iptables-base" "default"

    install_initd_service "$PROJECT_ROOT/router/system/init.d/iptables-zones" "iptables-zones" "default"

    install_initd_service "$PROJECT_ROOT/router/system/init.d/boot-window-cleanup" "boot-window-cleanup" "default"

    install_initd_service "$PROJECT_ROOT/router/system/init.d/dnsmasq-gadnet-setup" "dnsmasq-gadnet-setup" "default"

    install_initd_service "$PROJECT_ROOT/router/system/init.d/gadnet-dnsmasq-guard" "gadnet-dnsmasq-guard" "default"

    install_initd_service "$PROJECT_ROOT/router/system/init.d/gadnet-net-recovery" "gadnet-net-recovery" "default"

    install_initd_service "$PROJECT_ROOT/router/system/init.d/unbound" "unbound" "default"
    install_initd_service "$PROJECT_ROOT/router/system/init.d/unbound-resolver" "unbound-resolver" "default"

    local confd_dir="$PROJECT_ROOT/router/system/conf.d"
    if [[ -d "$confd_dir" ]]; then
        log "Installing /etc/conf.d/* templates..."
        mkdir -p "$MOUNT_DIR/etc/conf.d"
        for confd_file in "$confd_dir"/*; do
            [[ -f "$confd_file" ]] || continue
            local confd_name="$(basename "$confd_file")"
            cp "$confd_file" "$MOUNT_DIR/etc/conf.d/$confd_name"
            sed -i 's/\r$//' "$MOUNT_DIR/etc/conf.d/$confd_name" 2>/dev/null || true
            chmod 0644 "$MOUNT_DIR/etc/conf.d/$confd_name"
            info "  ✓ /etc/conf.d/$confd_name installed"
        done
    else
        warn "  ⚠ $confd_dir not found — skipping conf.d install"
    fi

    log "Copying overlay-check service (boot runlevel)..."
    install_initd_service "$PROJECT_ROOT/router/system/init.d/overlay-check" "overlay-check" "boot"
    log "✅ overlay-check service installation completed (verifies overlay integrity on boot)"

    log "Copying mount-boot-media service (boot runlevel)..."
    install_initd_service "$PROJECT_ROOT/router/system/init.d/mount-boot-media" "mount-boot-media" "boot"
    log "✅ mount-boot-media service installation completed (ensures boot media available for overlay-check)"

    log "Copying gadnet-watchdog service (boot runlevel)..."
    install_initd_service "$PROJECT_ROOT/router/system/init.d/gadnet-watchdog" "gadnet-watchdog" "boot"

    install_initd_service "$PROJECT_ROOT/router/system/init.d/gadnet-ipv6-ce" "gadnet-ipv6-ce"
    install_initd_service "$PROJECT_ROOT/router/system/init.d/gadnet-conntrack" "gadnet-conntrack" "default"
    log "✅ gadnet-watchdog service installation completed (arms BCM2712 watchdog for freeze auto-recovery)"

    log "✅ Firewall services installation completed (two-phase configuration)"
    info "  → Phase 1: iptables-base runs AFTER bridge-interfaces, BEFORE gadnet"
    info "    • Basic security: SSH, loopback, established connections"
    info "  → Phase 2: iptables-zones runs AFTER gadnet starts"
    info "    • Zone-specific NAT rules applied after zones.py creates bridges"

    if [[ -d "$PROJECT_ROOT/config" ]]; then
        local config_excludes=(
            --exclude='ca'
            --exclude='certs'
            --exclude='ssl'
            --exclude='fleet'
            --exclude='.setup-complete'
            --exclude='__pycache__'
        )
        if command -v rsync &>/dev/null; then
            mkdir -p "$MOUNT_DIR$GADNET_HOME/config"
            (cd / && rsync -a --chmod=go-w "${config_excludes[@]}" "$PROJECT_ROOT/config/" "$MOUNT_DIR$GADNET_HOME/config/")
        else
            cp -r "$PROJECT_ROOT/config" "$MOUNT_DIR$GADNET_HOME/"
            rm -rf "$MOUNT_DIR$GADNET_HOME/config/ca"
            rm -rf "$MOUNT_DIR$GADNET_HOME/config/certs"
            rm -rf "$MOUNT_DIR$GADNET_HOME/config/ssl"
            rm -rf "$MOUNT_DIR$GADNET_HOME/config/fleet"
            rm -f "$MOUNT_DIR$GADNET_HOME/config/.setup-complete"
        fi

        assert_no_key_material "$MOUNT_DIR$GADNET_HOME/config" || exit 1

        if [[ -f "$MOUNT_DIR$GADNET_HOME/config/system.conf" ]]; then
            log "  Pre-processing system.conf to evaluate color variables..."

            {
                echo "# ANSI color codes for terminal output"
                echo "# Pre-processed during image build to contain actual escape codes"
                echo "# Using ANSI-C quoting (\$'...') for bash compatibility"

                bash -c "
                    source '$MOUNT_DIR$GADNET_HOME/config/system.conf' 2>/dev/null

                    # D3-M-05: prove the source actually took effect. Every
                    # COLOR_* is legitimately empty today, so 'did any export
                    # get written' can no longer distinguish success from a
                    # syntax error — a key that is never empty can.
                    if [ -z \"\${GADNET_HOSTNAME:-}\" ]; then
                        exit 3
                    fi

                    # Export COLOR_* variables with actual escape codes using printf %q
                    for var in COLOR_RESET COLOR_RED COLOR_GREEN COLOR_YELLOW COLOR_BLUE COLOR_PURPLE COLOR_CYAN; do
                        value=\"\${!var}\"
                        if [[ -n \"\$value\" ]]; then
                            printf 'export %s=%q\n' \"\$var\" \"\$value\"
                        fi
                    done

                    echo ''
                    echo '# Legacy color names (for backward compatibility)'

                    # Export legacy variables (NC, RED, GREEN, etc.)
                    for var in NC RED GREEN YELLOW BLUE PURPLE CYAN; do
                        value=\"\${!var}\"
                        if [[ -n \"\$value\" ]]; then
                            printf 'export %s=%q\n' \"\$var\" \"\$value\"
                        fi
                    done
                " || { error "system.conf preprocessing failed (bash subprocess error)"; exit 1; }
            } > "$MOUNT_DIR$GADNET_HOME/config/system.conf.colors.tmp"

            if [ ! -s "$MOUNT_DIR$GADNET_HOME/config/system.conf.colors.tmp" ]; then
                error "system.conf preprocessing produced empty output — likely a syntax error in system.conf"
                exit 1
            fi

            sed -i '/^# ANSI color codes for terminal output/,/^export CYAN=/d; /^# TERMINAL OUTPUT COLORS/,/^# ====/d' \
                "$MOUNT_DIR$GADNET_HOME/config/system.conf"

            {
                sed '/^# END OF CONFIGURATION/Q' "$MOUNT_DIR$GADNET_HOME/config/system.conf"

                echo ""
                echo "# ============================================================================"
                echo "# TERMINAL OUTPUT COLORS (EVALUATED DURING BUILD)"
                echo "# ============================================================================"
                cat "$MOUNT_DIR$GADNET_HOME/config/system.conf.colors.tmp"
                echo ""

                sed -n '/^# END OF CONFIGURATION/,$p' "$MOUNT_DIR$GADNET_HOME/config/system.conf"
            } > "$MOUNT_DIR$GADNET_HOME/config/system.conf.new"

            mv "$MOUNT_DIR$GADNET_HOME/config/system.conf.new" "$MOUNT_DIR$GADNET_HOME/config/system.conf"
            rm -f "$MOUNT_DIR$GADNET_HOME/config/system.conf.colors.tmp"

            info "  ✓ Color variables pre-processed and evaluated"
        fi

        log "  Converting line endings for config files..."
        find "$MOUNT_DIR$GADNET_HOME/config" -type f \( -name "*.conf" -o -name "*.yaml" -o -name "*.yml" -o -name "*.txt" -o -name "*.env" \) -exec sed -i 's/\r$//' {} +
        cp "$MOUNT_DIR$GADNET_HOME/config/system.conf" "$MOUNT_DIR$GADNET_HOME/config/system.conf.factory"
        chmod 600 "$MOUNT_DIR$GADNET_HOME/config/system.conf.factory"
        info "  ✓ Configuration templates copied and line endings converted to Unix format (LF)"
    fi

    log "Copying locale directory (translations)..."
    if [[ ! -d "$PROJECT_ROOT/router/locale" ]]; then
        error "locale directory not found at $PROJECT_ROOT/router/locale - cannot build image without translations"
        exit 1
    fi
    mkdir -p "$MOUNT_DIR$GADNET_HOME/locale"
    cp -r "$PROJECT_ROOT/router/locale"/* "$MOUNT_DIR$GADNET_HOME/locale/"
    info "  ✓ Locale directory copied with translations"

    for _lang in pl; do
        _mo="$MOUNT_DIR$GADNET_HOME/locale/$_lang/LC_MESSAGES/messages.mo"
        if [[ ! -s "$_mo" ]]; then
            error "compiled translation catalog missing or empty: $_mo (run 'pybabel compile -d router/locale' before building)"
            exit 1
        fi
    done
    info "  ✓ Compiled translation catalogs verified"

    log "Copying first-boot setup system (two-stage architecture)..."

    local first_boot_stage1="$PROJECT_ROOT/router/system/first-boot/first-boot-stage1.sh"
    local first_boot_stage2="$PROJECT_ROOT/router/system/first-boot/first-boot-stage2.sh"
    local first_boot_lib_dir="$PROJECT_ROOT/router/system/first-boot/lib"

    if [[ ! -f "$first_boot_stage1" ]]; then
        error "CRITICAL: First-boot Stage 1 script not found!"
        error "Expected: $first_boot_stage1"
        exit 1
    fi

    if [[ ! -f "$first_boot_stage2" ]]; then
        error "CRITICAL: First-boot Stage 2 script not found!"
        error "Expected: $first_boot_stage2"
        exit 1
    fi

    if [[ ! -d "$first_boot_lib_dir" ]]; then
        error "CRITICAL: First-boot lib directory not found!"
        error "Expected: $first_boot_lib_dir"
        exit 1
    fi

    local lib_count
    lib_count=$(find "$first_boot_lib_dir" -type f -name "*.sh" 2>/dev/null | wc -l)
    if [[ $lib_count -eq 0 ]]; then
        error "CRITICAL: No library modules found in $first_boot_lib_dir"
        exit 1
    fi

    info "  ✓ Source validation passed: stage1 + stage2 + $lib_count library modules in subdirectories"

    mkdir -p "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot" || {
        error "CRITICAL: Failed to create first-boot directory"
        exit 1
    }

    cp "$first_boot_stage1" "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/" || {
        error "CRITICAL: Failed to copy Stage 1 script"
        exit 1
    }

    cp "$first_boot_stage2" "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/" || {
        error "CRITICAL: Failed to copy Stage 2 script"
        exit 1
    }

    sed -i 's/\r$//' "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/first-boot-stage1.sh"
    sed -i 's/\r$//' "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/first-boot-stage2.sh"
    chmod 755 "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/first-boot-stage1.sh"
    chmod 755 "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/first-boot-stage2.sh"
    info "  ✓ Stage 1 and Stage 2 scripts copied and made executable"

    mkdir -p "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/lib"

    log "Copying first-boot library modules with subdirectory structure..."

    for subdir in "$first_boot_lib_dir"/*/ ; do
        if [[ -d "$subdir" ]]; then
            local subdir_name=$(basename "$subdir")

            cp -r "$subdir" "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/lib/" || {
                error "CRITICAL: Failed to copy library subdirectory: $subdir_name"
                exit 1
            }
        fi
    done

    find "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/lib" -type f -name "*.sh" -exec sed -i 's/\r$//' {} +
    find "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/lib" -type f -name "*.sh" -exec chmod 755 {} +

    local copied_count
    copied_count=$(find "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/lib" -type f -name "*.sh" 2>/dev/null | wc -l)

    if [[ $copied_count -ne $lib_count ]]; then
        error "CRITICAL: Module count mismatch! Expected: $lib_count, Copied: $copied_count"
        exit 1
    fi

    log "Copying font for boot-display daemon..."
    mkdir -p "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/assets"
    if [ -f "$MOUNT_DIR/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf" ]; then
        cp "$MOUNT_DIR/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf" \
           "$MOUNT_DIR/opt/gadnet/scripts/deployment/first-boot/assets/JetBrainsMono-Regular.ttf"
        info "  ✓ DejaVu font copied as JetBrainsMono fallback for boot-display"
    else
        warn "  ⚠ DejaVu font not found - boot-display will use PIL default font"
    fi

    log "✅ First-boot two-stage system copied successfully"
    info "  ✓ Stage 1 script: /opt/gadnet/scripts/deployment/first-boot/first-boot-stage1.sh"
    info "  ✓ Stage 2 script: /opt/gadnet/scripts/deployment/first-boot/first-boot-stage2.sh"
    info "  ✓ Library modules: /opt/gadnet/scripts/deployment/first-boot/lib/ ($copied_count files in subdirectories)"

    install_factory_service_files || exit 1
    log "Installing first-boot OpenRC service (runs Stage 1)..."
    install_initd_service "$PROJECT_ROOT/router/system/init.d/first-boot" "first-boot" "boot"

    log "Installing gadnet-boot-progress OpenRC service (runs on normal boot)..."
    install_initd_service "$PROJECT_ROOT/router/system/init.d/gadnet-boot-progress" "gadnet-boot-progress" "sysinit"

    chown -hR 0:0 "$MOUNT_DIR$GADNET_HOME"
    find "$MOUNT_DIR$GADNET_HOME" ! -type l \( -perm -0002 -o -perm -0020 \) \
        -exec chmod go-w {} +

    log "✓  GADNET application installed"
}

