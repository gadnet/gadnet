#!/bin/bash
openssl_regression_probe() {
    local source_file="$PROJECT_ROOT/image/build-lib/openssl-security/security-regression.c"
    local digest
    digest=$(sha256sum "$source_file" | cut -d' ' -f1) || return 1
    printf '%s/openssl-security/probe-%s/security-regression' "$CACHE_DIR" "${digest:0:16}"
}

prepare_openssl_regression_probe() {
    local probe out
    probe=$(openssl_regression_probe) || return 1
    [[ -s "$probe" ]] && return 0
    out=$(dirname "$probe")
    mkdir -p "$out" || return 1
    docker run --rm --platform linux/arm64 \
        -v "$PROJECT_ROOT/image/build-lib/openssl-security:/recipe:ro" -v "$out:/out" \
        alpine:3.24 sh -ec 'apk add --no-cache gcc musl-dev openssl-dev >/dev/null
            cc -Wno-deprecated-declarations /recipe/security-regression.c -lcrypto -o /out/probe.tmp
            mv /out/probe.tmp /out/security-regression' || return 1
    [[ -s "$probe" ]]
}

install_openssl_security_packages() {
    local probe stage
    prepare_openssl_regression_probe || return 1
    probe=$(openssl_regression_probe) || return 1
    stage=$(mktemp -d "$MOUNT_DIR/tmp/gadnet-openssl-security.XXXXXX") || return 1
    install -m755 "$probe" "$stage/security-regression" || return 1
    local regression="${stage#"$MOUNT_DIR"}/security-regression"
    chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /sbin/apk info -e \
        'openssl>=3.5.10-r0' || return 1
    timeout 20 chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static "$regression" || return 1
    rm -rf -- "$stage"
}
