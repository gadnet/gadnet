#!/bin/bash
security_backports_cache() {
    local recipes="$PROJECT_ROOT/image/build-lib/security-backports" digest
    digest=$(cd "$recipes" && find . -type f ! -name README.md -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)
    printf '%s/scripts/deployment/.cache/security-backports/%s' "$PROJECT_ROOT" "$digest"
}

prepare_security_backports() {
    local cache recipes
    cache=$(security_backports_cache)
    recipes="$PROJECT_ROOT/image/build-lib/security-backports"
    mkdir -p "$cache"
    if [[ -s "$cache/SHA256SUMS" ]] && (cd "$cache" && sha256sum --quiet -c SHA256SUMS); then
        return 0
    fi
    docker run --rm --platform linux/arm64 \
        -v "$recipes:/recipes:ro" -v "$cache:/out" \
        alpine:3.24 sh /recipes/build.sh py3-urllib3 || return 1
    (cd "$cache" && sha256sum --quiet -c SHA256SUMS)
}

install_security_backports() {
    local root="$1" cache runtime archive
    local bundle="$PROJECT_ROOT/scripts/lib/security-apk"
    local -a bundled_apks=()
    prepare_security_backports || return 1
    cache=$(security_backports_cache)
    runtime=$(mktemp -d "$root/tmp/gadnet-security-backports.XXXXXX") || return 1
    cp -R "$cache/aarch64" "$runtime/" || return 1
    mkdir -p "$runtime/noarch" || return 1
    cp "$cache"/aarch64/py3-urllib3*.apk "$runtime/noarch/" || return 1
    install -m 0644 "$cache"/keys/*.pub "$root/etc/apk/keys/" || return 1
    (cd "$bundle" && sha256sum --quiet -c SHA256SUMS) || return 1
    install -m 0644 "$bundle"/keys/*.pub "$root/etc/apk/keys/" || return 1
    mkdir -p "$runtime/bundled" || return 1
    for archive in "$bundle"/*.apk; do
        cp "$archive" "$runtime/bundled/" || return 1
        bundled_apks+=("${runtime#"$root"}/bundled/${archive##*/}")
    done
    chroot "$root" /usr/bin/qemu-aarch64-static /sbin/apk add --no-cache \
        --repository "${runtime#"$root"}" "${bundled_apks[@]}" \
        'apk-tools>=3.0.11-r0' 'libapk>=3.0.11-r0' 'cups-client>=2.4.20-r1' 'cups-libs>=2.4.20-r1' \
        'curl>=8.24.0-r0' 'libcurl>=8.24.0-r0' 'py3-certifi>=2026.10.19' \
        'py3-pip>=26.2.1-r1' 'py3-filelock>=4.3.3' 'py3-urllib3>=2.8.0' 'alsa-lib>=1.2.16.1-r1' \
        'hostapd>=2.12.2-r0' 'hostapd-openrc>=2.12.2-r0' \
        'wpa_supplicant>=2.12.2-r0' 'wpa_supplicant-openrc>=2.12.2-r0' \
        'glib>=2.90.2-r0' 'glib-bash-completion>=2.90.2-r0' \
        'sqlite-libs>=3.55.0-r1' 'rclone>=1.76.0-r2' 'nmap>=7.99-r1' 'nmap-nselibs>=7.99-r1' 'nmap-scripts>=7.99-r1' || return 1
    mkdir -p "$root/var/lib/gadnet-update/apk/rollback" || return 1
    chmod 0700 "$root/var/lib/gadnet-update" || return 1
    cp "$cache"/aarch64/*.apk "$root/var/lib/gadnet-update/apk/rollback/" || return 1
    cp "$bundle"/*.apk "$root/var/lib/gadnet-update/apk/rollback/" || return 1
    rm -rf -- "$runtime"
    chroot "$root" /usr/bin/qemu-aarch64-static /usr/bin/curl --version | grep -Eq '^curl 8\.(2[4-9]|[3-9][0-9])\.' || return 1
    chroot "$root" /usr/bin/qemu-aarch64-static /usr/bin/python3 -I -c \
        'import certifi, filelock, urllib3; assert tuple(map(int, certifi.__version__.split("."))) >= (2026, 10, 19); assert filelock.__version__ == "4.3.3"; assert urllib3.__version__ == "2.8.0"' || return 1
    [[ ! -e "$root/usr/bin/sqlite3" && ! -e "$root/usr/bin/sqlite3_analyzer" ]] || return 1
    chroot "$root" /usr/bin/qemu-aarch64-static /usr/bin/python3 -I -c \
        'import ctypes, sqlite3; assert sqlite3.sqlite_version_info >= (3, 55, 0); assert not hasattr(ctypes.CDLL("libsqlite3.so.0"), "sqlite3_recover_init")' || return 1
    chroot "$root" /usr/bin/qemu-aarch64-static /usr/bin/rclone version | grep -F 'rclone v1.76.0-gadnet.2' || return 1
    # shellcheck source=/dev/null
    source "$PROJECT_ROOT/scripts/lib/system-ca-distrust.sh"
    refresh_system_ca_distrust "$root" || return 1
}
