#!/bin/sh

boot_console_line() {
    printf '[GADNET] %s\n' "$*" >> "${BOOT_CONSOLE_TTY:-/dev/tty1}" 2>/dev/null || true
}

boot_console_init() {
    _bc_seen='|'
    _bc_ticks=0
    if [ "${BOOT_CONSOLE_TTY:-/dev/tty1}" = /dev/tty1 ]; then
        chvt 1 2>/dev/null || true
    fi
    printf '\033[?25h\n' >> "${BOOT_CONSOLE_TTY:-/dev/tty1}" 2>/dev/null || true
    boot_console_line 'Starting router services...'
}

boot_console_poll() {
    for _bc_state in starting started failed; do
        for _bc_entry in "${BOOT_CONSOLE_OPENRC:-/run/openrc}/$_bc_state"/*; do
            [ -e "$_bc_entry" ] || [ -L "$_bc_entry" ] || continue
            _bc_name=${_bc_entry##*/}
            case "$_bc_name" in ''|*[!a-zA-Z0-9_.-]*) continue ;; esac
            case "$_bc_seen" in *"|$_bc_state/$_bc_name|"*) continue ;; esac
            _bc_seen="$_bc_seen$_bc_state/$_bc_name|"
            case "$_bc_state" in
                starting) boot_console_line "[STARTING] $_bc_name" ;;
                started) boot_console_line "[OK] $_bc_name" ;;
                failed) boot_console_line "[FAILED] $_bc_name" ;;
            esac
        done
    done
}

boot_console_waiting() {
    _bc_ticks=$((_bc_ticks + 1))
    [ "$_bc_ticks" -ge 20 ] || return 0
    _bc_ticks=0
    _bc_wait=''
    for _bc_entry in "${BOOT_CONSOLE_OPENRC:-/run/openrc}/starting"/*; do
        [ -e "$_bc_entry" ] || [ -L "$_bc_entry" ] || continue
        _bc_name=${_bc_entry##*/}
        case "$_bc_name" in ''|*[!a-zA-Z0-9_.-]*) continue ;; esac
        _bc_wait="$_bc_wait $_bc_name"
    done
    if [ -n "$_bc_wait" ]; then
        boot_console_line "Waiting for services:$_bc_wait"
    else
        boot_console_line 'Waiting for the default runlevel to finish...'
    fi
}
