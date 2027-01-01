#!/bin/sh
lbu_store_lock_prepare() {
    _lsl_path=/run/gadnet-lbu-store.lock
    [ ! -L "$_lsl_path" ] || return 1
    if [ ! -e "$_lsl_path" ]; then
        (umask 027; set -C; : > "$_lsl_path") || return 1
    fi
    [ -f "$_lsl_path" ] || return 1
    [ "$(stat -c '%u:%h' "$_lsl_path")" = '0:1' ] || return 1
    chown root:gadnet "$_lsl_path" || return 1
    chmod 0640 "$_lsl_path" || return 1
}

lbu_store_lock_acquire() {
    lbu_store_lock_prepare || return 1
    exec 6</run/gadnet-lbu-store.lock || return 1
    _lsl_wait=0
    until flock -n -x 6; do
        _lsl_wait=$((_lsl_wait + 1))
        [ "$_lsl_wait" -le 450 ] || return 1
        sleep 0.2
    done
}
