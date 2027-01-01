#!/bin/sh

_fa_warn() {
    if command -v log_warn >/dev/null 2>&1; then
        log_warn "$*"
    else
        echo "[fat-atomic] WARN: $*" >&2
        logger -t fat-atomic -p daemon.warning -- "$*" 2>/dev/null || true
    fi
}

fat_sync() {
    [ "$#" -le 1 ] || return 1
    if [ "$#" -eq 1 ]; then
        [ -e "$1" ] || return 1
        if [ -z "${_FA_SYNCFS_SUPPORTED:-}" ]; then
            _FA_SYNCFS_SUPPORTED=0
            if LC_ALL=C sync --help 2>/dev/null | grep -q -- '--file-system'; then
                _FA_SYNCFS_SUPPORTED=1
            fi
        fi
        if [ "$_FA_SYNCFS_SUPPORTED" = 1 ]; then
            sync -f -- "$1" 2>/dev/null
            return $?
        fi
    fi
    sync 2>/dev/null
}

fat_sha256() {
    [ -f "$1" ] || return 1
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" 2>/dev/null | awk '{print $1}'
    else
        return 1
    fi
}

fat_verify_targz() {
    _fa_f="$1"
    [ -f "$_fa_f" ] || { _fa_warn "verify_targz: missing $_fa_f"; return 1; }
    if ! gzip -t "$_fa_f" 2>/dev/null; then
        _fa_warn "verify_targz: gzip integrity FAILED for $_fa_f"
        return 1
    fi
    if ! tar -tzf "$_fa_f" >/dev/null 2>&1; then
        _fa_warn "verify_targz: tar listing FAILED for $_fa_f"
        return 1
    fi
    return 0
}

fat_atomic_install() {
    _fa_src="$1"
    _fa_dst="$2"

    if [ -z "$_fa_src" ] || [ -z "$_fa_dst" ]; then
        _fa_warn "atomic_install: usage: fat_atomic_install <src> <dest>"
        return 1
    fi
    if [ ! -f "$_fa_src" ]; then
        _fa_warn "atomic_install: source missing: $_fa_src"
        return 1
    fi

    _fa_tmp="${_fa_dst}.tmp.$$"

    if ! cp "$_fa_src" "$_fa_tmp" 2>/dev/null; then
        _fa_warn "atomic_install: copy failed: $_fa_src -> $_fa_tmp"
        rm -f "$_fa_tmp" 2>/dev/null || true
        return 1
    fi

    if ! fat_sync "$_fa_tmp"; then
        _fa_warn "atomic_install: staged flush failed for $_fa_dst"
        rm -f "$_fa_tmp" 2>/dev/null || true
        return 1
    fi

    _fa_ssz=$(stat -c%s "$_fa_src" 2>/dev/null || echo "0")
    _fa_tsz=$(stat -c%s "$_fa_tmp" 2>/dev/null || echo "0")
    if [ "$_fa_ssz" = "0" ] || [ "$_fa_ssz" != "$_fa_tsz" ]; then
        _fa_warn "atomic_install: size mismatch (src=$_fa_ssz tmp=$_fa_tsz) for $_fa_dst"
        rm -f "$_fa_tmp" 2>/dev/null || true
        return 1
    fi

    _fa_shsrc=$(fat_sha256 "$_fa_src" 2>/dev/null || echo "")
    if [ -n "$_fa_shsrc" ]; then
        _fa_shtmp=$(fat_sha256 "$_fa_tmp" 2>/dev/null || echo "")
        if [ "$_fa_shsrc" != "$_fa_shtmp" ]; then
            _fa_warn "atomic_install: sha256 mismatch for $_fa_dst"
            rm -f "$_fa_tmp" 2>/dev/null || true
            return 1
        fi
    fi

    if ! mv -f "$_fa_tmp" "$_fa_dst" 2>/dev/null; then
        _fa_warn "atomic_install: rename failed: $_fa_tmp -> $_fa_dst"
        rm -f "$_fa_tmp" 2>/dev/null || true
        return 1
    fi

    if ! fat_sync "$_fa_dst"; then
        _fa_warn "atomic_install: renamed destination flush failed for $_fa_dst"
        return 1
    fi
    return 0
}

fat_atomic_write() {
    _fa_dst="$1"
    if [ -z "$_fa_dst" ]; then
        _fa_warn "atomic_write: usage: fat_atomic_write <dest>  (content on stdin)"
        return 1
    fi
    _fa_tmp="${_fa_dst}.tmp.$$"
    if ! cat > "$_fa_tmp" 2>/dev/null; then
        _fa_warn "atomic_write: failed staging $_fa_dst"
        rm -f "$_fa_tmp" 2>/dev/null || true
        return 1
    fi
    if ! fat_sync "$_fa_tmp"; then
        _fa_warn "atomic_write: staged flush failed for $_fa_dst"
        rm -f "$_fa_tmp" 2>/dev/null || true
        return 1
    fi
    if ! mv -f "$_fa_tmp" "$_fa_dst" 2>/dev/null; then
        _fa_warn "atomic_write: rename failed for $_fa_dst"
        rm -f "$_fa_tmp" 2>/dev/null || true
        return 1
    fi
    if ! fat_sync "$_fa_dst"; then
        _fa_warn "atomic_write: renamed destination flush failed for $_fa_dst"
        return 1
    fi
    return 0
}
