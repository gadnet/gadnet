#!/bin/sh
LBU_RAM_MAX_PREVIOUS_KIB=196608
LBU_RAM_SINGLE_COPY_MAX_PREVIOUS_KIB=393216
LBU_RAM_MIN_AVAILABLE_KIB=3145728
LBU_STAGING_DISK_RESERVE_KIB=65536

lbu_vendor_links_supported() (
    _lw_lbu=$(command -v lbu) || exit 1
    _lw_hash=$(sha256sum "$_lw_lbu" 2>/dev/null) || exit 1
    case "${_lw_hash%% *}" in
        ff439a358de43be229ee6773d1ee3fcab916cf17247b4cc066d48df9482ec84e) exit 0 ;;
        *) exit 1 ;;
    esac
)

lbu_stage_copies() (
    _lw_type=$(stat -f -c %T "$1" 2>/dev/null) || { echo 2; exit; }
    case "$1:$_lw_type" in
        *:ext2/ext3|/run/gadnet-priv/lbu-stage:tmpfs)
            if lbu_vendor_links_supported; then echo 1; exit; fi ;;
    esac
    echo 2
)

lbu_with_workspace() (
    [ "$(id -u)" = 0 ] || return 1
    _lw_root=/var/lib/gadnet-lbu-staging
    if [ "$#" -eq 3 ] && [ "$1" = lbu ] && [ "$2" = package ]; then
        case "$3" in
            /run/gadnet-priv/lbu-stage/apkovl.*)
                _lw_root=/run/gadnet-priv/lbu-stage
                ;;
        esac
    fi
    [ ! -L "$_lw_root" ] || return 1
    if [ ! -e "$_lw_root" ]; then
        (umask 077; mkdir "$_lw_root") || return 1
    fi
    [ -d "$_lw_root" ] && [ "$(stat -c %u "$_lw_root")" = 0 ] || return 1
    case "$(stat -c %a "$_lw_root")" in 700) ;; *) return 1 ;; esac
    _lw_publish=''
    if [ "${GADNET_LBU_SINGLE_COPY:-0}" = 1 ]; then
        [ "$#" -eq 3 ] && [ "$1" = lbu ] && [ "$2" = package ] || return 1
        [ "${3%/*}" = "$_lw_root" ] && [ ! -L "$3" ] && [ -f "$3" ] || return 1
        [ "$(lbu_stage_copies "$_lw_root")" = 1 ] || return 1
        _lw_publish=$3
    fi
    _lw_work=$(umask 077; mktemp -d "$_lw_root/work.XXXXXXXXXX") || return 1
    trap 'rc=$?; rm -rf -- "$_lw_work"; exit "$rc"' 0
    trap 'exit 1' HUP INT TERM
    mkdir -m 700 "$_lw_work/lib" "$_lw_work/tmp" || return 1
    cat > "$_lw_work/lib/libalpine.sh" <<'LBU_WORKSPACE_LIBRARY'
. /usr/lib/libalpine.sh
# lbu creates its list using a literal /tmp path, independently of init_tmpdir.
mktemp() {
    if [ "$#" -eq 1 ]; then
        case "$1" in
            /tmp/lbu-filelist-*) command mktemp "$GADNET_LBU_WORK_ROOT/${1##*/}"; return $? ;;
        esac
    fi
    command mktemp "$@"
}
init_tmpdir() {
    local __tmpd
    __tmpd=$(command mktemp -d "$GADNET_LBU_WORK_ROOT/lbu.XXXXXXXXXX") || die "Cannot create private lbu workspace"
    trap "rc=\$?; rm -rf -- \"$__tmpd\"; exit \"\$rc\"" 0
    eval "$1=\"$__tmpd\""
}
cp() {
    if [ "$#" -ne 2 ] || [ -z "$GADNET_LBU_PUBLISH" ] || [ "$2" != "$GADNET_LBU_PUBLISH.new" ]; then
        command cp "$@"
        return $?
    fi
    local source_dir
    source_dir=${1%/*}
    case "${source_dir##*/}" in lbu.*) ;; *) return 1 ;; esac
    [ "${source_dir%/*}" = "$GADNET_LBU_WORK_ROOT" ] && [ ! -L "$source_dir" ] || return 1
    [ "${1##*/}" = "${GADNET_LBU_PUBLISH##*/}" ] && [ ! -L "$1" ] && [ -f "$1" ] || return 1
    # Keep both vendor pathnames on one inode until the private source is removed.
    ln -T -- "$1" "$2" || return 1
    stat -c '%d:%i' "$2" > "$GADNET_LBU_WORK_ROOT/published-inode"
}
LBU_WORKSPACE_LIBRARY
    LIBDIR="$_lw_work/lib" GADNET_LBU_WORK_ROOT="$_lw_work/tmp" \
        GADNET_LBU_PUBLISH="$_lw_publish" "$@" || return $?
    if [ -n "$_lw_publish" ]; then
        [ -f "$_lw_work/tmp/published-inode" ] && [ ! -L "$_lw_publish" ] \
            && [ -s "$_lw_publish" ] \
            && [ "$(stat -c '%d:%i' "$_lw_publish")" = "$(cat "$_lw_work/tmp/published-inode")" ]
    fi
)
