#!/bin/bash
repair_image_ownership() {
    local image_root rel target actual component cursor
    local -a components
    : "${MOUNT_DIR:?MOUNT_DIR must be set}"
    image_root=$(realpath -e -- "$MOUNT_DIR") || return 1
    if [[ "$image_root" == / || -L "$MOUNT_DIR" || ! -f "$image_root/etc/alpine-release" || ! -d "$image_root/etc/apk" ]]; then
        error "Ownership repair requires an Alpine image root, never the host root"
        return 1
    fi
    local dirs=(/ /etc /etc/ssh /etc/ssh/gadnet /etc/ssh/gadnet/authorized_keys
        /usr /usr/local /usr/local/bin /usr/local/lib /usr/local/share
        /usr/local/share/licenses /usr/local/share/licenses/piper /usr/local/share/gadnet
        /opt /data /data/models /data/models/piper /data/models/whisper /var /var/lib)
    for rel in "${dirs[@]}" /opt/gadnet; do
        cursor="$image_root"
        IFS=/ read -r -a components <<< "${rel#/}"
        for component in "${components[@]}"; do
            [[ -n "$component" ]] || continue
            cursor="$cursor/$component"
            if [[ -L "$cursor" ]]; then
                error "Refusing ownership repair through symlink: $cursor"
                return 1
            fi
        done
    done
    log "Repairing factory-image owners and directory permissions..."
    for rel in "${dirs[@]}"; do
        target="$image_root${rel%/}"
        [[ -d "$target" ]] || continue
        actual=$(stat -c '%u:%g:%a' -- "$target") || return 1
        if [[ "$actual" != 0:0:755 ]]; then
            info "  Repair $rel: $actual -> 0:0:755"
            chown -h 0:0 -- "$target" && chmod 0755 -- "$target" || return 1
        fi
    done
    for rel in /opt/gadnet /data/models; do
        target="$image_root$rel"
        [[ -d "$target" ]] || continue
        if [[ -n "$(find "$target" -xdev \( ! -uid 0 -o ! -gid 0 \) -print -quit)" ]]; then
            chown -hR -P 0:0 -- "$target" || return 1
        fi
    done
    if [[ -d "$image_root/opt/gadnet" ]]; then
        find "$image_root/opt/gadnet" -xdev ! -type l \( -perm -0020 -o -perm -0002 \) -exec chmod go-w {} + || return 1
    fi
    if [[ -d "$image_root/data/models" ]]; then
        find "$image_root/data/models" -xdev -type d -exec chmod 0755 {} + || return 1
        find "$image_root/data/models" -xdev -type f -exec chmod 0644 {} + || return 1
    fi
    for rel in /usr/local/bin/piper /usr/local/bin/whisper-cli /usr/local/lib/libpiper.so \
        /usr/local/share/gadnet/piper-runtime.conf /usr/local/share/gadnet/piper-voices.json \
        /usr/local/share/licenses/piper/COPYING; do
        target="$image_root$rel"
        [[ -e "$target" && ! -L "$target" ]] || continue
        chown 0:0 -- "$target" || return 1
        case "$rel" in */bin/*|*/lib/*) chmod 0755 -- "$target";; *) chmod 0644 -- "$target";; esac || return 1
    done
    for rel in "${dirs[@]}"; do
        target="$image_root${rel%/}"
        [[ -d "$target" ]] || continue
        [[ "$(stat -c '%u:%g:%a' -- "$target")" == 0:0:755 ]] || { error "Ownership repair did not persist: $rel"; return 1; }
    done
    info "  Factory-image ownership repaired and verified"
}
