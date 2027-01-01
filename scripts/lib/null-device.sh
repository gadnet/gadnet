#!/bin/sh
ensure_null_device() (
    _nd_path="${1:-/dev/null}"
    if [ -L "$_nd_path" ] || [ -d "$_nd_path" ]; then
        echo "Cannot repair $_nd_path: unexpected symlink or directory" >&2
        return 1
    fi
    if [ -c "$_nd_path" ]; then
        if [ "$(stat -c '%t:%T' "$_nd_path")" != "1:3" ]; then
            echo "Cannot repair $_nd_path: unexpected device number" >&2
            return 1
        fi
    else
        if [ -e "$_nd_path" ] && [ ! -f "$_nd_path" ]; then
            echo "Cannot repair $_nd_path: unexpected file type" >&2
            return 1
        fi
        echo "Recreating null device: $_nd_path" >&2
        rm -f "$_nd_path" && mknod -m 666 "$_nd_path" c 1 3 || return 1
    fi
    if [ "$(stat -c '%a:%u:%g' "$_nd_path")" != "666:0:0" ]; then
        echo "Restoring null device ownership and permissions: $_nd_path" >&2
        chown 0:0 "$_nd_path" && chmod 666 "$_nd_path" || return 1
    fi
    [ -c "$_nd_path" ] && [ "$(stat -c '%t:%T:%a:%u:%g' "$_nd_path")" = "1:3:666:0:0" ]
)

ensure_runtime_devices() (
    _rd_dir=${1:-/dev}
    ensure_null_device "$_rd_dir/null" || return 1
    for _rd_spec in zero:1:5 full:1:7 random:1:8 urandom:1:9 tty:5:0; do
        _rd_name=${_rd_spec%%:*}
        _rd_numbers=${_rd_spec#*:}
        _rd_major=${_rd_numbers%:*}
        _rd_minor=${_rd_numbers#*:}
        _rd_path=$_rd_dir/$_rd_name
        if [ -L "$_rd_path" ] || [ -d "$_rd_path" ]; then
            echo "Cannot repair $_rd_path: unexpected symlink or directory" >&2
            return 1
        fi
        if [ -c "$_rd_path" ]; then
            [ "$(stat -c '%t:%T' "$_rd_path")" = "$_rd_numbers" ] || return 1
        else
            [ ! -e "$_rd_path" ] || [ -f "$_rd_path" ] || return 1
            rm -f "$_rd_path" || return 1
            mknod -m 666 "$_rd_path" c "$_rd_major" "$_rd_minor" || return 1
        fi
        if [ "$(stat -c '%a:%u:%g' "$_rd_path")" != 666:0:0 ]; then
            chown 0:0 "$_rd_path" && chmod 666 "$_rd_path" || return 1
        fi
    done
)
