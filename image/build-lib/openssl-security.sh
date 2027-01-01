#!/bin/bash
install_openssl_security_packages() {
    # shellcheck source=../config/openssl-security.conf
    source "$PROJECT_ROOT/image/config/openssl-security.conf" || return 1
    local package_dir="$CACHE_DIR/openssl-security/$OPENSSL_SECURITY_VERSION/aarch64"
    local public_key="$PROJECT_ROOT/image/config/security-patches/gadnet-openssl-security.rsa.pub"
    printf '%s  %s\n' "$OPENSSL_SECURITY_KEY_SHA256" "$public_key" | sha256sum -c - || return 1
    (cd "$package_dir" && sha256sum --quiet -c SHA256SUMS) || return 1
    local recipe_digest
    recipe_digest=$(cd "$PROJECT_ROOT/image/build-lib/openssl-security" && \
        find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1) || return 1
    [[ "$recipe_digest" == "$(cat "$package_dir/RECIPE_SHA256")" ]] || return 1
    local stage
    stage=$(mktemp -d "$MOUNT_DIR/tmp/gadnet-openssl-security.XXXXXX") || return 1
    install -m755 "$package_dir/security-regression" "$stage/security-regression" || return 1
    local regression="${stage#"$MOUNT_DIR"}/security-regression"
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk info -e \
        'openssl>=3.5.10-r0' || return 1
    timeout 20 chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static "$regression" || return 1
    rm -rf -- "$stage"
}
