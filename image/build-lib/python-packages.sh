#!/bin/bash

install_python_packages_in_chroot() {

    log "🐍 Installing Python packages in virtual environment..."

    local GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"
    local venv_path="$GADNET_HOME/venv"
    local requirements_file="$GADNET_HOME/requirements.txt"

    if [[ ! -f "$MOUNT_DIR$requirements_file" ]]; then
        error "requirements.txt not found at $MOUNT_DIR$requirements_file"
        exit 1
    fi

    log "Setting up pip cache for faster package installation..."
    mkdir -p -- "$PIP_CACHE_DIR"
    if [[ -L "$PIP_CACHE_DIR" ]] || [[ ! -d "$PIP_CACHE_DIR" ]]; then
        error "Refusing to chmod suspicious path (symlink or non-dir): $PIP_CACHE_DIR"
        exit 1
    fi
    chmod 755 "$PIP_CACHE_DIR"
    chown -R root:root "$PIP_CACHE_DIR" 2>/dev/null || true

    mkdir -p "$MOUNT_DIR/root/.cache"
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/chmod 700 /root
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/chmod 755 /root/.cache
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/chown -R root:root /root/.cache

    mkdir -p "$MOUNT_DIR/root/.cache/pip"

    mount --bind "$PIP_CACHE_DIR" "$MOUNT_DIR/root/.cache/pip" || {
        warn "Failed to mount pip cache, continuing without cache"
        export PIP_CACHE_MOUNTED=false
    }

    if [[ "${PIP_CACHE_MOUNTED:-true}" == "true" ]]; then
        export PIP_CACHE_MOUNTED=true
        info "  ✓ Pip cache mounted (will speed up package downloads)"
    fi

    log "Creating Python virtual environment at $venv_path..."
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 -m venv \
        --system-site-packages --without-pip "$venv_path" || {
        error "Failed to create Python virtual environment"
        exit 1
    }
    info "  ✓ Virtual environment created (with access to system packages like py3-netifaces)"

    local pip_module venv_pip_module
    pip_module=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 \
        -I -c 'import pip; print(pip.__file__)') || return 1
    venv_pip_module=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static "$venv_path/bin/python3" \
        -I -c 'import pip; print(pip.__file__)') || return 1
    if [[ -z "$pip_module" || "$pip_module" != "$venv_pip_module" ]]; then
        error "The virtual environment must use the Alpine py3-pip package"
        return 1
    fi

    cat > "$MOUNT_DIR$venv_path/bin/pip" <<'EOF'
#!/bin/sh
exec "${0%/*}/python3" -m pip "$@"
EOF
    chmod 755 "$MOUNT_DIR$venv_path/bin/pip"
    ln -sf pip "$MOUNT_DIR$venv_path/bin/pip3"

    log "Removing conflicting packages from pip cache (preserving other wheels)..."
    local _wheels_dir="$MOUNT_DIR/root/.cache/pip/wheels"
    if [ -d "$_wheels_dir" ]; then
        find "$_wheels_dir" -name "*dask*" -delete 2>/dev/null || true
        find "$_wheels_dir" -name "*distributed*" -delete 2>/dev/null || true
        info "  ✓ Removed conflicting dask/distributed wheels from cache"
    fi
    local _wheel_count=0
    if [ -d "$_wheels_dir" ]; then
        _wheel_count=$(find "$_wheels_dir" -name "*.whl" 2>/dev/null | wc -l)
    fi
    info "  ✓ Pip cache preserved: $_wheel_count cached wheels available"
    mkdir -p "$MOUNT_DIR/root/.cache/pip"

    local install_source="$requirements_file"
    local hash_args=""
    if [[ -f "$MOUNT_DIR$GADNET_HOME/requirements.lock" ]]; then
        install_source="$GADNET_HOME/requirements.lock"
        hash_args="--require-hashes"
        log "Installing Python dependencies from requirements.lock (hash-pinned)..."
    else
        warn "requirements.lock not found - falling back to unpinned transitive"
        warn "  resolution from requirements.txt. Run: sh scripts/lock_regen.sh"
        log "Installing Python dependencies from requirements.txt..."
    fi
    if [[ "${PIP_CACHE_MOUNTED:-false}" == "true" ]]; then
        log "Using pip cache - subsequent builds will be 5-10 minutes faster!"
    fi

    local wheel_args=""
    if [[ -n "$hash_args" ]]; then
        log "Hash-pinned install: self-built wheel cache bypassed (see comment)."
        log "This may take 10-20 minutes for packages without musllinux wheels..."
    elif [[ "${WHEEL_CACHE_MOUNTED:-false}" == "true" ]]; then
        wheel_args="--find-links=/opt/wheels"
        log "Using wheel cache - pre-built ARM64 wheels available (saves 10-15 min)!"
    else
        log "This may take 10-20 minutes (building wheels for ARM64)..."
    fi

    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static "$venv_path/bin/python3" -m pip install \
        -r "$install_source" \
        --ignore-installed \
        ${hash_args:+--no-deps} \
        --cache-dir /root/.cache/pip \
        $hash_args \
        $wheel_args || {
        error "Failed to install Python dependencies"
        if [[ -n "$hash_args" ]]; then
            error "  Installing under --require-hashes. A hash mismatch means the"
            error "  lock and the artefact disagree; a 'missing hashes' error means"
            error "  the lock is stale. Regenerate: sh scripts/lock_regen.sh"
        fi
        exit 1
    }
    info "  ✓ All Python dependencies installed"

    if ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static "$venv_path/bin/python3" -m pip check; then
        error "Installed Python dependencies do not satisfy package metadata"
        exit 1
    fi

    if ! install_voice_runtime; then
        error "Native llama.cpp runtime could not be installed"
        exit 1
    fi
    if ! install_piper_runtime; then
        error "Native Piper speech runtime could not be installed"
        exit 1
    fi
    if ! install_whisper_runtime; then
        error "Native Whisper speech recognition could not be installed"
        exit 1
    fi

    if [[ -z "$hash_args" ]]; then
        export_new_wheels
    else
        info "  ℹ️  Wheel export skipped - hash-pinned installs cannot consume self-built wheels"
    fi

    log "Validating critical Python packages..."
    local validation_script="
import sys
import importlib.util

# Venv packages (installed via pip)
failed_imports = []
venv_packages = [
    'fastapi', 'uvicorn', 'pydantic', 'pydantic_settings',
    'redis', 'jwt', 'passlib', 'argon2', 'cryptography',
    'aiofiles', 'psutil', 'qrcode', 'rich'
]
# NOTE: sklearn and numpy are SYSTEM packages (installed via apk) - validated separately

for package in venv_packages:
    try:
        if importlib.util.find_spec(package) is None:
            failed_imports.append(package)
    except (ImportError, ModuleNotFoundError):
        failed_imports.append(package)

if failed_imports:
    print(f'FAILED: {\", \".join(failed_imports)}')
    sys.exit(1)
else:
    print('SUCCESS: All venv packages validated')
    sys.exit(0)
"

    if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static "$venv_path/bin/python3" -c "$validation_script" 2>&1 | grep -q "SUCCESS"; then
        log "✅ Python venv package validation passed"
    else
        error "CRITICAL: Python venv package validation failed"
        exit 1
    fi

    log "Validating system ML packages (py3-scikit-learn, py3-numpy)..."
    system_validation_script="
import sys
import importlib.util

failed_imports = []
system_packages = ['sklearn', 'numpy', 'scipy', 'joblib']

for package in system_packages:
    try:
        if importlib.util.find_spec(package) is None:
            failed_imports.append(package)
    except (ImportError, ModuleNotFoundError):
        failed_imports.append(package)

if failed_imports:
    print(f'FAILED: {\", \".join(failed_imports)}')
    sys.exit(1)
else:
    print('SUCCESS: All system ML packages validated')
    sys.exit(0)
"

    if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 -c "$system_validation_script" 2>&1 | grep -q "SUCCESS"; then
        log "✅ System ML package validation passed"
    else
        error "CRITICAL: System ML package validation failed"
        error "Please verify py3-scikit-learn, py3-numpy, py3-scipy, py3-joblib are installed"
        exit 1
    fi

    log "Setting permissions on virtual environment..."
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/chown -R root:root "$venv_path"
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/chmod -R 755 "$venv_path"
    info "  ✓ Permissions set (will be updated to gadnet:gadnet on first boot)"

    local pycache_prefix
    pycache_prefix=$(grep -E '^export PYTHON_PYCACHE_PREFIX=' "$PROJECT_ROOT/config/system.conf" 2>/dev/null \
        | head -n1 | sed -E 's/^export PYTHON_PYCACHE_PREFIX="?([^"]*)"?.*$/\1/')
    pycache_prefix="${pycache_prefix:-/var/cache/gadnet/pycache}"
    log "Precompiling Python bytecode into $pycache_prefix (PYTHONPYCACHEPREFIX)..."
    mkdir -p "$MOUNT_DIR$pycache_prefix"
    local py_dirs
    py_dirs=$(chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static "$venv_path/bin/python3" -c \
        'import site, sysconfig; print(" ".join(sorted(set(site.getsitepackages() + [sysconfig.get_paths()["stdlib"]]))))' 2>/dev/null || true)
    local compile_targets="$GADNET_HOME/api $GADNET_HOME/scripts"
    [ -n "$py_dirs" ] && compile_targets="$compile_targets $py_dirs"
    log "  compileall targets: $compile_targets"
    # shellcheck disable=SC2086
    if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/env \
        PYTHONPYCACHEPREFIX="$pycache_prefix" \
        "$venv_path/bin/python3" -m compileall -q \
        -x '/(test|tests|idlelib|tkinter|turtledemo|lib2to3)(/|$)' \
        $compile_targets >/dev/null 2>&1; then
        local pyc_count
        pyc_count=$(find "$MOUNT_DIR$pycache_prefix" -name '*.pyc' 2>/dev/null | wc -l | tr -d ' ')
        if [ "${pyc_count:-0}" -gt 0 ]; then
            log "✅ Bytecode precompiled: $pyc_count .pyc files under $pycache_prefix"
        else
            error "compileall reported success but $pycache_prefix is empty - PYTHONPYCACHEPREFIX not honoured?"
            exit 1
        fi
    else
        local pyc_count
        pyc_count=$(find "$MOUNT_DIR$pycache_prefix" -name '*.pyc' 2>/dev/null | wc -l | tr -d ' ')
        if [ "${pyc_count:-0}" -gt 0 ]; then
            warn "compileall finished with errors (some files skipped); $pyc_count .pyc files under $pycache_prefix"
        else
            error "CRITICAL: bytecode precompilation produced nothing under $pycache_prefix"
            exit 1
        fi
    fi
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/chmod -R a+rX "$pycache_prefix"

    log "✅ Python packages installed and validated in chroot"
}

