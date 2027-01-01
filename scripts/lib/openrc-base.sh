#!/bin/sh
gadnet_base_runlevels() {
    printf '%s\n' \
        sysinit:devfs sysinit:procfs sysinit:dmesg sysinit:sysfs \
        boot:root boot:localmount boot:bootmisc boot:seedrng \
        shutdown:killprocs shutdown:savecache shutdown:mount-ro
}

gadnet_check_base_script() {
    _gbs_file="$1/etc/init.d/$2"
    if [ ! -f "$_gbs_file" ] || [ -L "$_gbs_file" ] || [ ! -x "$_gbs_file" ] \
        || [ "$(stat -c %u "$_gbs_file" 2>/dev/null)" != 0 ] \
        || [ -n "$(find "$_gbs_file" -prune \( -perm -0020 -o -perm -0002 \) -print)" ]; then
        printf 'Invalid base OpenRC script: %s\n' "$_gbs_file" >&2
        return 1
    fi
}

gadnet_install_base_runlevels() {
    _gbr_root="${1%/}"
    for _gbr_entry in $(gadnet_base_runlevels); do
        _gbr_level="${_gbr_entry%%:*}"
        _gbr_service="${_gbr_entry#*:}"
        gadnet_check_base_script "$_gbr_root" "$_gbr_service" || return 1
        mkdir -p "$_gbr_root/etc/runlevels/$_gbr_level" || return 1
        _gbr_link="$_gbr_root/etc/runlevels/$_gbr_level/$_gbr_service"
        if [ -L "$_gbr_link" ]; then
            [ "$(readlink "$_gbr_link")" = "/etc/init.d/$_gbr_service" ] || return 1
        else
            ln -s "/etc/init.d/$_gbr_service" "$_gbr_link" || return 1
        fi
    done
}

gadnet_verify_base_runlevels() {
    _gbv_root="${1%/}"
    for _gbv_entry in $(gadnet_base_runlevels); do
        _gbv_level="${_gbv_entry%%:*}"
        _gbv_service="${_gbv_entry#*:}"
        gadnet_check_base_script "$_gbv_root" "$_gbv_service" || return 1
        _gbv_link="$_gbv_root/etc/runlevels/$_gbv_level/$_gbv_service"
        if [ ! -L "$_gbv_link" ] \
            || [ "$(readlink "$_gbv_link")" != "/etc/init.d/$_gbv_service" ]; then
            printf 'Missing or invalid base OpenRC registration: %s\n' "$_gbv_link" >&2
            return 1
        fi
    done
}
