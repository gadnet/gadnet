#!/bin/sh
set -eu

unset CDPATH
REPO_ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO_ROOT"

PY_VERSION="${GADNET_LOCK_PY_VERSION:-3.14}"
PLATFORM="${GADNET_LOCK_PLATFORM:-aarch64-unknown-linux-musl}"
REQUIREMENTS="requirements.txt"
LOCKFILE="requirements.lock"
RELAY_INPUT="services/browser-relay/requirements.in"
RELAY_LOCK="services/browser-relay/requirements.lock"

if command -v uv >/dev/null 2>&1; then
    UV="uv"
elif python -m uv --version >/dev/null 2>&1; then
    UV="python -m uv"
elif python3 -m uv --version >/dev/null 2>&1; then
    UV="python3 -m uv"
else
    echo "ERROR: uv not found. Install it with: pip install uv" >&2
    exit 1
fi

compile_to() {
    # shellcheck disable=SC2086
    $UV pip compile "$REQUIREMENTS" \
        --generate-hashes \
        --python-version "$PY_VERSION" \
        --python-platform "$PLATFORM" \
        --quiet \
        --output-file "$1"
}

compile_relay_to() {
    # shellcheck disable=SC2086
    $UV pip compile "$RELAY_INPUT" --constraint "$LOCKFILE" \
        --generate-hashes --python-version "$PY_VERSION" \
        --python-platform "$PLATFORM" --quiet --output-file "$1"
}

if [ "${1:-}" = "--check" ]; then
    TMP=$(mktemp)
    trap 'rm -f "$TMP" "$TMP.committed" "$TMP.fresh"' EXIT
    cp "$LOCKFILE" "$TMP"
    compile_to "$TMP"
    if diff -u \
        "$(grep -v '^#' "$LOCKFILE" > "$TMP.committed" && echo "$TMP.committed")" \
        "$(grep -v '^#' "$TMP" > "$TMP.fresh" && echo "$TMP.fresh")" >/dev/null; then
        echo "OK: $LOCKFILE is up to date with $REQUIREMENTS"
    else
        echo "STALE: $LOCKFILE does not match $REQUIREMENTS." >&2
        echo "       Run: sh scripts/lock_regen.sh" >&2
        exit 1
    fi
    if [ ! -d services ]; then
        echo "SKIP: no services/ in this tree, relay lock not checked"
        exit 0
    fi
    cp "$RELAY_LOCK" "$TMP"
    compile_relay_to "$TMP"
    grep -v '^#' "$RELAY_LOCK" > "$TMP.committed"
    grep -v '^#' "$TMP" > "$TMP.fresh"
    if ! diff -u "$TMP.committed" "$TMP.fresh" >/dev/null; then
        echo "STALE: $RELAY_LOCK differs from the main lock constraints" >&2
        exit 1
    fi
    echo "OK: $RELAY_LOCK is synchronized with $LOCKFILE"
    exit 0
fi

echo "Resolving $REQUIREMENTS for $PLATFORM / Python $PY_VERSION ..."
compile_to "$LOCKFILE"
if [ -d services ]; then
    compile_relay_to "$RELAY_LOCK"
else
    echo "SKIP: no services/ in this tree, relay lock not generated"
fi

PKGS=$(grep -cE '^[a-zA-Z0-9]' "$LOCKFILE" || true)
DIRECT=$(grep -cE '^[a-zA-Z]' "$REQUIREMENTS" || true)
echo "OK: $LOCKFILE written - $PKGS packages pinned with hashes (from $DIRECT direct)."
echo "Next: sh scripts/sbom_regen_local.sh   # the SBOM is generated from the lock"
