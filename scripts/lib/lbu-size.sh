#!/bin/sh
lbu_du_kb() (
    _ldk_out=$(LC_ALL=C du -sk "$1" 2>&1)
    _ldk_rc=$?
    _ldk_last=$(printf '%s\n' "$_ldk_out" | tail -n 1)
    if [ "$_ldk_rc" -ne 0 ]; then
        [ -e "$1" ] || return 1
        if printf '%s\n' "$_ldk_out" | sed '$d' \
            | grep -qv ': No such file or directory$'; then
            printf '%s\n' "$_ldk_out" | sed '$d' >&2
            return 1
        fi
    fi
    _ldk_last=${_ldk_last%%[[:space:]]*}
    case $_ldk_last in ''|*[!0-9]*) return 1 ;; esac
    printf '%s\n' "$_ldk_last"
)

lbu_estimate_kb() (
    _lbu_list=$1
    shift
    _lbu_total=0
    for _lbu_root; do
        [ -e "$_lbu_root" ] || [ -L "$_lbu_root" ] || continue
        _lbu_size=$(lbu_du_kb "$_lbu_root") || return 1
        _lbu_total=$((_lbu_total + _lbu_size))
    done
    [ -r "$_lbu_list" ] || { printf '%s\n' "$_lbu_total"; return; }
    _lbu_excluded=$(sed -n 's/^-//p' "$_lbu_list" | LC_ALL=C sort -u | (
        _lbu_sum=0
        _lbu_seen=''
        while IFS= read -r _lbu_relative; do
            case $_lbu_relative in ''|/*|*'*'*|*'?'*|*'['*|*'/../'*|../*|*/..|*'/./'*) continue ;; esac
            _lbu_path=/${_lbu_relative%/}
            _lbu_covered=false
            for _lbu_root; do
                case $_lbu_path in "${_lbu_root%/}"|"${_lbu_root%/}"/*) _lbu_covered=true; break ;; esac
            done
            [ "$_lbu_covered" = true ] || continue
            [ -e "$_lbu_path" ] || [ -L "$_lbu_path" ] || continue
            _lbu_duplicate=false
            _lbu_old_ifs=$IFS
            IFS='
'
            for _lbu_parent in $_lbu_seen; do
                case $_lbu_path in "$_lbu_parent"|"$_lbu_parent"/*) _lbu_duplicate=true; break ;; esac
            done
            IFS=$_lbu_old_ifs
            [ "$_lbu_duplicate" = false ] || continue
            _lbu_size=$(lbu_du_kb "$_lbu_path") || exit 1
            _lbu_sum=$((_lbu_sum + _lbu_size))
            _lbu_seen="${_lbu_seen}
${_lbu_path}"
        done
        printf '%s\n' "$_lbu_sum"
    )) || return 1
    _lbu_total=$((_lbu_total - _lbu_excluded))
    [ "$_lbu_total" -ge 0 ] || return 1
    printf '%s\n' "$_lbu_total"
)

lbu_check_package_space() (
    _lbu_package=$1
    _lbu_media=$2
    _lbu_min_free=$3
    case ${4:-true} in
        false) _lbu_copies=2 ;;
        true) _lbu_copies=3 ;;
        *) echo 'lbu-hook: ERROR: Invalid previous-copy policy' >&2; return 1 ;;
    esac
    case $_lbu_min_free in ''|*[!0-9]*) _lbu_min_free=512 ;; esac
    _lbu_bytes=$(stat -c %s "$_lbu_package") || return 1
    case $_lbu_bytes in ''|*[!0-9]*) return 1 ;; esac
    [ "$_lbu_bytes" -gt 0 ] || return 1
    _lbu_free=$(df -Pk "$_lbu_media" | awk 'NR == 2 { print $4 }') || return 1
    case $_lbu_free in ''|*[!0-9]*)
        echo 'lbu-hook: ERROR: Cannot measure boot media free space' >&2
        return 1 ;;
    esac
    _lbu_new_kb=$((($_lbu_bytes + 1023) / 1024 + 64))
    _lbu_replaced_kb() {
        _lbu_old=$1
        [ -n "$_lbu_old" ] && [ -f "$_lbu_old" ] && [ ! -L "$_lbu_old" ] || { echo 0; return; }
        [ "$(dirname "$_lbu_old")" = "$_lbu_media" ] \
            && [ "$(stat -c %h "$_lbu_old")" = 1 ] \
            && [ "$(stat -c %d "$_lbu_old")" = "$(stat -c %d "$_lbu_media")" ] || { echo 0; return; }
        du -k "$_lbu_old" | awk '{print $1}'
    }
    _lbu_live_kb=$(_lbu_replaced_kb "${5:-}") || return 1
    case $_lbu_live_kb in ''|*[!0-9]*) return 1 ;; esac
    _lbu_peak=$((_lbu_copies * _lbu_new_kb - _lbu_live_kb))
    if [ "$_lbu_copies" -eq 3 ] && [ -n "${5:-}" ]; then
        _lbu_prev_kb=$(_lbu_replaced_kb "${5}.prev") || return 1
        case $_lbu_prev_kb in ''|*[!0-9]*) return 1 ;; esac
        _lbu_peak=$((_lbu_peak - _lbu_prev_kb))
        _lbu_prev_stage=$((2 * _lbu_new_kb - _lbu_live_kb))
        [ "$_lbu_peak" -ge "$_lbu_prev_stage" ] || _lbu_peak=$_lbu_prev_stage
    fi
    [ "$_lbu_peak" -ge "$_lbu_new_kb" ] || _lbu_peak=$_lbu_new_kb
    _lbu_needed=$((_lbu_peak + _lbu_min_free * 1024))
    if [ "$_lbu_free" -lt "$_lbu_needed" ]; then
        echo "lbu-hook: ERROR: Boot media needs ${_lbu_needed}KB for compressed package, recovery copies and reserve; ${_lbu_free}KB available" >&2
        return 1
    fi
)
