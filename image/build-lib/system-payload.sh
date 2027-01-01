#!/bin/bash

collect_system_payload() {
    : "${MOUNT_DIR:?MOUNT_DIR must be set}"
    local tool="$PROJECT_ROOT/release/ota/build_system_payload.py"
    local out="${OUTPUT_DIR:-$PROJECT_ROOT/scripts/deployment/build}"
    local seeded="$MOUNT_DIR/var/lib/gadnet-update/apk/rollback"
    local version="${GADNET_VERSION:?GADNET_VERSION must be set}"
    local requires=(
        --requires "$PROJECT_ROOT/scripts/lib/release-apk-requires.conf"
        --requires "$PROJECT_ROOT/scripts/lib/release-apk-security.conf"
    )
    rm -f -- "$out/gadnet-system-$version.tar.gz" "$out/gadnet-system-$version.json"

    local plan spec archive
    plan="$(python3 "$tool" plan --rootfs "$MOUNT_DIR" "${requires[@]}")" || return 1
    local stage
    stage="$(mktemp -d "$MOUNT_DIR/tmp/gadnet-system-payload.XXXXXX")" || return 1
    for spec in $plan; do
        archive="${spec%%=*}-${spec#*=}.apk"
        if ! cp "$seeded/$archive" "$stage/"; then
            error "System payload: $archive is not in the seeded apk rollback material"
            rm -rf -- "$stage"
            return 1
        fi
    done
    if ! chroot "$MOUNT_DIR" /usr/bin/qemu-aarch64-static /bin/sh -c \
        'cd "$1" && apk index --rewrite-arch aarch64 -o APKINDEX.tar.gz ./*.apk' \
        sh "${stage#"$MOUNT_DIR"}" >/dev/null 2>&1; then
        error "System payload: apk index failed"
        rm -rf -- "$stage"
        return 1
    fi
    local rc=0
    python3 "$tool" pack --rootfs "$MOUNT_DIR" "${requires[@]}" \
        --version "$version" --lock "$PROJECT_ROOT/requirements.lock" \
        --apk-dir "$stage" --output "$out" \
        --mtime "$(git -C "$PROJECT_ROOT" log -1 --format=%ct 2>/dev/null || echo 0)" || rc=1
    rm -rf -- "$stage"
    return "$rc"
}
