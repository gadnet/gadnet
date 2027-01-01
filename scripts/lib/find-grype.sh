#!/bin/sh

_fg_sudo_home() {
    [ -n "${SUDO_USER:-}" ] || return 1
    if command -v getent >/dev/null 2>&1; then
        _fg_home=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
        [ -n "$_fg_home" ] && { printf '%s' "$_fg_home"; return 0; }
    fi
    [ -d "/home/$SUDO_USER" ] && { printf '%s' "/home/$SUDO_USER"; return 0; }
    return 1
}

gadnet_find_grype_dir() {
    _fg_found=""
    if _fg_found=$(command -v grype 2>/dev/null) && [ -n "$_fg_found" ]; then
        dirname "$_fg_found"
        return 0
    fi

    if [ -n "${HOME:-}" ] && [ -x "$HOME/.local/bin/grype" ]; then
        printf '%s' "$HOME/.local/bin"
        return 0
    fi

    if _fg_sudo_home_dir=$(_fg_sudo_home) &&
        [ -x "$_fg_sudo_home_dir/.local/bin/grype" ]; then
        printf '%s' "$_fg_sudo_home_dir/.local/bin"
        return 0
    fi

    for _fg_dir in /usr/local/bin /usr/bin /opt/grype/bin; do
        if [ -x "$_fg_dir/grype" ]; then
            printf '%s' "$_fg_dir"
            return 0
        fi
    done

    return 1
}

gadnet_put_grype_on_path() {
    _fg_dir_found=$(gadnet_find_grype_dir) || return 1
    case ":$PATH:" in
        *":$_fg_dir_found:"*) ;;
        *) PATH="$_fg_dir_found:$PATH"; export PATH ;;
    esac
    return 0
}
