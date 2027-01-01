#!/bin/bash
set -euo pipefail

ROOT="${GADNET_RELEASES_ROOT:-/srv/gadnet-updates/releases}"

if [[ "${1:-}" == "--sums" ]]; then
    [[ "${2:-}" =~ ^[a-z][a-z0-9-]{0,31}$ ]] || { echo "bad channel" >&2; exit 1; }
    [[ -d "$ROOT/$2" ]] || { echo "no channel $ROOT/$2" >&2; exit 1; }
    cd "$ROOT/$2"
    find . -type f ! -path './lists/*' ! -name '.*' -print0 | LC_ALL=C sort -z |
        xargs -0 -r sha256sum -t | sed 's|  \./|  |'
    exit 0
fi

if [[ "${1:-}" == "--prune" ]]; then
    CHANNEL="${2:?channel}"
    LIST="${3:?list of paths}"
    RELOAD_CMD="${GADNET_RELOAD_CMD:-systemctl reload gadnet-update-server}"
    CHECK_CMD="${GADNET_CHECK_CMD:-docker exec gadnet-update-server python -m gadnet_update_server check}"
    [[ "$CHANNEL" =~ ^[a-z][a-z0-9-]{0,31}$ ]] || { echo "bad channel" >&2; exit 1; }
    TARGET="$ROOT/$CHANNEL"
    [[ -f "$TARGET/manifest.json" && -f "$LIST" ]] || { echo "no manifest or list" >&2; exit 1; }
    mapfile -t PATHS < <(tr -d '\r' <"$LIST" | sed '/^$/d')
    ((${#PATHS[@]} > 0)) || { echo "empty list" >&2; exit 1; }
    for rel in "${PATHS[@]}"; do
        [[ "$rel" =~ ^(bundles|images|system|apps/(android|windows))/[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] ||
            { echo "refusing path '$rel'" >&2; exit 1; }
    done
    named="$(python3 -c 'import json, sys
m = json.load(open(sys.argv[1]))
for r in m.get("releases", []):
    print(r["artifact"]["path"])
    for k in ("image", "system"):
        if r.get(k): print(r[k]["path"])
    if (r.get("image") or {}).get("bmap_path"): print(r["image"]["bmap_path"])
for a in m.get("client_apps", []): print(a["path"])' "$TARGET/manifest.json")"
    for rel in "${PATHS[@]}"; do
        stem="$rel"
        for s in .sha256 .slhdsa.sig .sig.json; do stem="${stem%"$s"}"; done
        if grep -qxF -e "$rel" -e "$stem" <<<"$named"; then
            echo "refusing: the live manifest still names $stem" >&2
            exit 1
        fi
    done
    ASIDE="$(mktemp -d "$ROOT/.pruned-XXXXXX")"
    for rel in "${PATHS[@]}"; do
        [[ -f "$TARGET/$rel" ]] || { echo "VPS: already gone: $rel"; continue; }
        mkdir -p "$ASIDE/$(dirname "$rel")"
        mv "$TARGET/$rel" "$ASIDE/$rel"
    done
    restore() { (cd "$ASIDE" && find . -type f -print) | while IFS= read -r r; do mv "$ASIDE/${r#./}" "$TARGET/${r#./}"; done; }
    $RELOAD_CMD || { restore; $RELOAD_CMD || true; echo "reload failed; files restored" >&2; exit 3; }
    sleep "${GADNET_SETTLE_SECONDS:-3}"
    if ! check_out="$($CHECK_CMD 2>&1)"; then
        printf '%s\n' "$check_out" >&2
        restore
        $RELOAD_CMD || true
        echo "update server check FAILED after prune; files restored" >&2
        exit 3
    fi
    printf '%s\n' "$check_out"
    rm -rf "$ASIDE" "$LIST"
    printf 'VPS: PRUNED %s file(s) from channel %s\n' "${#PATHS[@]}" "$CHANNEL"
    exit 0
fi

PAYLOAD="${1:?payload tarball}"
EXPECTED_SHA="${2:?payload sha256}"
CHANNEL="${3:?channel}"

OWNER="${GADNET_RELEASES_OWNER:-gadnet-updates}"
RELOAD_CMD="${GADNET_RELOAD_CMD:-systemctl reload gadnet-update-server}"
CHECK_CMD="${GADNET_CHECK_CMD:-docker exec gadnet-update-server python -m gadnet_update_server check}"
BACKUP_BASE="${GADNET_BACKUP_BASE:-/root}"
SETTLE_SECONDS="${GADNET_SETTLE_SECONDS:-3}"

say() { printf 'VPS: %s\n' "$*"; }
die() { printf 'VPS ERROR: %s\n' "$1" >&2; exit "${2:-1}"; }

[[ "$CHANNEL" =~ ^[a-z][a-z0-9-]{0,31}$ ]] || die "bad channel name '$CHANNEL'"
[[ "$EXPECTED_SHA" =~ ^[0-9a-f]{64}$ ]] || die "bad sha256 '$EXPECTED_SHA'"
[[ -f "$PAYLOAD" ]] || die "payload $PAYLOAD not found"
[[ -d "$ROOT/$CHANNEL" ]] || die "channel directory $ROOT/$CHANNEL does not exist"

actual_sha="$(sha256sum "$PAYLOAD" | cut -d' ' -f1)"
[[ "$actual_sha" == "$EXPECTED_SHA" ]] || die "payload digest $actual_sha, expected $EXPECTED_SHA"

if tar -tzf "$PAYLOAD" | grep -Eq '^/|(^|/)\.\.(/|$)|[^A-Za-z0-9._+@/-]'; then
    die "payload carries an unsafe member name"
fi

STAGE="$(mktemp -d "$ROOT/.incoming-XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
tar -xzf "$PAYLOAD" --no-same-owner --no-same-permissions -C "$STAGE"
[[ -f "$STAGE/SHA256SUMS" ]] || die "payload has no SHA256SUMS"
(cd "$STAGE" && sha256sum --quiet -c SHA256SUMS) || die "payload content does not match its SHA256SUMS"

mapfile -t FILES < <(sed -E 's/^[0-9a-f]{64} [ *]//' "$STAGE/SHA256SUMS")
((${#FILES[@]} > 0)) || die "payload lists no files"
for rel in "${FILES[@]}"; do
    [[ -f "$STAGE/$rel" ]] || die "SHA256SUMS names $rel, which the payload lacks"
done

ordered=()
for rel in "${FILES[@]}"; do
    case "$rel" in manifest.json | manifest.json.slhdsa.sig) ;; *) ordered+=("$rel") ;; esac
done
for rel in manifest.json.slhdsa.sig manifest.json; do
    for f in "${FILES[@]}"; do [[ "$f" == "$rel" ]] && ordered+=("$rel"); done
done

TARGET="$ROOT/$CHANNEL"
BACKUP="$BACKUP_BASE/release-backup-$(date -u +%Y%m%dT%H%M%SZ)-$CHANNEL"
mkdir -p "$BACKUP"
: >"$BACKUP/NEW_FILES"
for rel in "${ordered[@]}"; do
    if [[ -e "$TARGET/$rel" ]]; then
        mkdir -p "$BACKUP/$(dirname "$rel")"
        cp -p "$TARGET/$rel" "$BACKUP/$rel"
    else
        printf '%s\n' "$rel" >>"$BACKUP/NEW_FILES"
    fi
done
say "backup of replaced files: $BACKUP"

install_file() {
    local src="$1" dst="$2" dir
    dir="$(dirname "$dst")"
    if [[ ! -d "$dir" ]]; then
        mkdir -p "$dir"
        chmod 750 "$dir"
        chown "$OWNER:" "$dir" 2>/dev/null || chown "$OWNER" "$dir"
    fi
    local tmp
    tmp="$(mktemp "$dir/.install-XXXXXX")"
    cat "$src" >"$tmp"
    chmod 640 "$tmp"
    chown "$OWNER:" "$tmp" 2>/dev/null || chown "$OWNER" "$tmp"
    mv -f "$tmp" "$dst"
}

rollback() {
    say "rolling back from $BACKUP"
    while IFS= read -r rel; do
        [[ -n "$rel" ]] && rm -f "$TARGET/$rel"
    done <"$BACKUP/NEW_FILES"
    (cd "$BACKUP" && find . -type f ! -name NEW_FILES -print) | while IFS= read -r rel; do
        rel="${rel#./}"
        install_file "$BACKUP/$rel" "$TARGET/$rel"
    done
    $RELOAD_CMD || true
}

for rel in "${ordered[@]}"; do
    install_file "$STAGE/$rel" "$TARGET/$rel"
done
say "installed ${#ordered[@]} file(s) into $TARGET"

$RELOAD_CMD || {
    rollback
    die "service reload failed; previous files restored" 3
}
sleep "$SETTLE_SECONDS"

if ! check_out="$($CHECK_CMD 2>&1)"; then
    printf '%s\n' "$check_out" >&2
    rollback
    die "update server check FAILED after install; previous files restored" 3
fi
printf '%s\n' "$check_out"

(cd "$TARGET" && sha256sum --quiet -c "$STAGE/SHA256SUMS") ||
    die "files on disk do not match the payload after install" 4

rm -f "$PAYLOAD"
say "PUBLISHED ${#ordered[@]} file(s) to channel $CHANNEL"
