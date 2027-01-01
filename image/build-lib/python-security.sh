#!/bin/bash
install_python_security_packages() {
    # shellcheck source=../config/python-security.conf
    source "$PROJECT_ROOT/image/config/python-security.conf" || return 1
    if OPENSSL_CONF=/dev/null chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 - \
        < "$PROJECT_ROOT/image/build-lib/verify-python-hashlib.py" >/dev/null 2>&1 && \
        ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk list --installed python3 2>/dev/null | \
            grep -Fq "python3-$PYTHON_SECURITY_VERSION "; then
        log "System Python already passes the FIPS security regression"
        return 0
    fi
    local package_dir="$CACHE_DIR/python-security/$PYTHON_SECURITY_VERSION/aarch64"
    local public_key="$PROJECT_ROOT/image/config/security-patches/gadnet-python-security.rsa.pub"
    printf '%s  %s\n' "$PYTHON_SECURITY_KEY_SHA256" "$public_key" | sha256sum -c - || return 1
    local stage=/tmp/gadnet-python-security package file
    local packages=() installed_packages=() constraints=()
    mkdir -p "$MOUNT_DIR$stage" "$MOUNT_DIR/etc/apk/keys"
    install -m644 "$public_key" "$MOUNT_DIR/etc/apk/keys/"
    for package in python3 python3-dev python3-pyc python3-pycache-pyc0 python3-pycache-pyc1 python3-pycache-pyc2 python3-gdbm; do
        if chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk info -e "$package" >/dev/null 2>&1; then
            file="$package-$PYTHON_SECURITY_VERSION.apk"
            if [[ ! -f "$package_dir/$file" ]]; then
                error "Missing security package: $package_dir/$file"
                error "Build it with image/tools/build-python-security-package.sh in Alpine 3.24/aarch64"
                return 1
            fi
            install -m644 "$package_dir/$file" "$MOUNT_DIR$stage/$file"
            packages+=("$stage/$file")
            installed_packages+=("$package")
            constraints+=("$package>=$PYTHON_SECURITY_VERSION")
        fi
    done
    ((${#packages[@]})) || return 1
    log "Installing signed CPython security backport $PYTHON_SECURITY_VERSION..."
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk add --no-network --upgrade "${packages[@]}" || return 1
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk add --no-network "${constraints[@]}" || return 1
    OPENSSL_CONF=/dev/null chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /usr/bin/python3 - < "$PROJECT_ROOT/image/build-lib/verify-python-hashlib.py" || return 1
    local rollback="$MOUNT_DIR/var/lib/gadnet-update/apk/rollback"
    install -d -m700 "$MOUNT_DIR/var/lib/gadnet-update"
    mkdir -p "$rollback"
    for package in "${installed_packages[@]}"; do
        file="$package-$PYTHON_SECURITY_VERSION.apk"
        find "$rollback" -maxdepth 1 -type f -name "$package-[0-9]*.apk" ! -name "$file" -delete
        install -m644 "$package_dir/$file" "$rollback/$file"
    done
    install -D -m644 "$PROJECT_ROOT/image/config/python-security.conf" "$MOUNT_DIR/usr/local/share/gadnet/python-security.conf"
    rm -rf "${MOUNT_DIR:?}$stage"
}
