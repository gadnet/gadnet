#!/bin/sh
# shellcheck shell=sh

BOOT_MEDIA_VFAT_PERM_OPTS="uid=0,gid=0,fmask=0177,dmask=0077"

boot_media_fstab_harden() {
    _bmf="${1:-/etc/fstab}"
    [ -f "$_bmf" ] || return 0
    awk '$1 !~ /^#/ && $2 == "/boot" && $3 == "vfat" && $4 !~ /fmask=/ { f = 1 }
        END { exit !f }' "$_bmf" || return 0
    _bmf_tmp="${_bmf}.tmp.$$"
    awk -v o="$BOOT_MEDIA_VFAT_PERM_OPTS" '
        $1 !~ /^#/ && $2 == "/boot" && $3 == "vfat" && $4 !~ /fmask=/ {
            $4 = $4 "," o
            line = $1
            for (i = 2; i <= NF; i++) line = line "  " $i
            print line
            next
        }
        { print }' "$_bmf" > "$_bmf_tmp" || { rm -f "$_bmf_tmp"; return 1; }
    cat "$_bmf_tmp" > "$_bmf" || { rm -f "$_bmf_tmp"; return 1; }
    rm -f "$_bmf_tmp"
    return 0
}

boot_media_mounts_open() {
    awk '$3 == "vfat" && ($2 == "/boot" || $2 ~ /^\/media\//) && $4 !~ /fmask=0177/ {
        print $1 " " $2 }' "${_BM_PROC_MOUNTS:-/proc/mounts}" 2>/dev/null
}

boot_media_remount_private() {
    _bmr_open=$(boot_media_mounts_open)
    [ -n "$_bmr_open" ] || return 0
    _bmr_lib="${GADNET_HOME:-/opt/gadnet}/scripts/lib/fat-rw-window.sh"
    [ -f "$_bmr_lib" ] || return 2
    # shellcheck source=fat-rw-window.sh
    . "$_bmr_lib"
    _frw_lock || return 2
    _bmr_count=$(cat "$_FRW_COUNT" 2>/dev/null || echo 0)
    case "$_bmr_count" in ''|*[!0-9]*) _bmr_count=0 ;; esac
    if [ "$_bmr_count" -ne 0 ] || pgrep -x lbu >/dev/null 2>&1 \
        || awk '$3 == "vfat" && ($2 == "/boot" || $2 ~ /^\/media\//) && $4 ~ /^rw/ { f = 1 }
            END { exit !f }' "${_BM_PROC_MOUNTS:-/proc/mounts}"; then
        _frw_unlock
        return 2
    fi
    _bmr_opts="ro,noatime"
    _bmr_down=""
    while read -r _bmr_dev _bmr_mp; do
        [ -n "$_bmr_mp" ] || continue
        if umount "$_bmr_mp" 2>/dev/null; then
            _bmr_down="${_bmr_down}${_bmr_dev} ${_bmr_mp}
"
        else
            _bmr_opts=""
            break
        fi
    done <<EOF
$_bmr_open
EOF
    [ -n "$_bmr_opts" ] && _bmr_opts="ro,noatime,${BOOT_MEDIA_VFAT_PERM_OPTS}"
    while read -r _bmr_dev _bmr_mp; do
        [ -n "$_bmr_mp" ] || continue
        if [ -z "$_bmr_opts" ] \
            || ! mount -t vfat -o "$_bmr_opts" "$_bmr_dev" "$_bmr_mp" 2>/dev/null; then
            mount -t vfat -o ro,noatime "$_bmr_dev" "$_bmr_mp" 2>/dev/null || :
        fi
    done <<EOF
$_bmr_down
EOF
    _frw_unlock
    [ -z "$(boot_media_mounts_open)" ] || return 2
    return 0
}
