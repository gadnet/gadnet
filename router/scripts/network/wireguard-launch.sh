#!/bin/sh
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH

home=/opt/gadnet
. "$home/scripts/lib/update-state.sh"

python="$home/venv/bin/python3"
helper="$home/scripts/network/wireguard-helper.py"
cache=/run/gadnet-wireguard-pycache
resolved_python=$(readlink -f "$python") || exit 1
for path in "$home/api" "$home/api/__init__.py" "$home/venv" \
    "$home/venv/bin" "$home/venv/lib" "$home/venv/pyvenv.cfg" \
    "$resolved_python" "$helper"; do
    if ! ust_trusted_path "$path"; then
        echo "WireGuard refused an untrusted runtime path" >&2
        exit 1
    fi
done

umask 077
if [ ! -d "$cache" ]; then
    mkdir -m 0700 "$cache" 2>/dev/null || [ -d "$cache" ] || exit 1
fi
if ! ust_trusted_path "$cache" || [ "$(stat -c '%a' "$cache")" != 700 ]; then
    echo "WireGuard refused an untrusted bytecode cache" >&2
    exit 1
fi
exec "$python" -I -X "pycache_prefix=$cache" "$helper" "$@"
