#!/usr/bin/env bash

set -eu

fail=0
for f in "$@"; do
    [ -f "$f" ] || continue
    if LC_ALL=C grep -q "$(printf '\015')" "$f"; then
        echo "CRLF line endings detected in: $f" >&2
        echo "  Convert to LF before committing, e.g.:" >&2
        echo "    sed -i 's/\\r\$//' \"$f\"" >&2
        fail=1
    fi
done
exit "$fail"
