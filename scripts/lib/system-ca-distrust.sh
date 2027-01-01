#!/bin/sh
distrust_emsign_config() {
    _dec_root="${1%/}"
    _dec_conf="$_dec_root/etc/ca-certificates.conf"
    [ ! -L "$_dec_conf" ] || return 1
    mkdir -p "$_dec_root/etc" || return 1
    [ -f "$_dec_conf" ] || : > "$_dec_conf" || return 1
    for _dec_cert in "$_dec_root"/usr/share/ca-certificates/mozilla/emSign*.crt; do
        [ -f "$_dec_cert" ] || continue
        _dec_name="mozilla/${_dec_cert##*/}"
        _dec_tmp=$(mktemp "$_dec_conf.XXXXXX") || return 1
        if ! awk -v name="$_dec_name" '$0 != name && $0 != "!" name {print} END {print "!" name}' \
            "$_dec_conf" > "$_dec_tmp" || ! chmod 0644 "$_dec_tmp" \
            || ! mv -f "$_dec_tmp" "$_dec_conf"; then
            rm -f "$_dec_tmp"
            return 1
        fi
    done
}

refresh_system_ca_distrust() {
    _rcd_root="${1:-/}"
    distrust_emsign_config "$_rcd_root" || return 1
    if [ "$_rcd_root" = / ]; then
        update-ca-certificates --fresh
    else
        chroot "$_rcd_root" /usr/sbin/update-ca-certificates --fresh
    fi
}
