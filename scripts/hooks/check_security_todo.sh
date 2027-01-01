#!/usr/bin/env bash

set -eu

SCAN_DIR="${SCAN_DIR:-api}"

if [ ! -d "$SCAN_DIR" ]; then
    exit 0
fi

matches="$(grep -REn 'TODO.*SECURITY|FIXME.*SECURITY|XXX.*SECURITY' "$SCAN_DIR" || true)"

if [ -n "$matches" ]; then
    echo "Security TODOs found - please address before commit:" >&2
    echo "$matches" >&2
    exit 1
fi

exit 0
