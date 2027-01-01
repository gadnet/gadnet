# shellcheck shell=sh

_dr_log() {
    if command -v log >/dev/null 2>&1; then
        log "DOAS-RETIRE: $*"
    else
        echo "DOAS-RETIRE: $*" >&2
    fi
}

doas_retired_phase_ok() {
    case "$1" in
        applying*|restarting|probing|awaiting_commit|rolling_back|failed_unrecoverable) return 1 ;;
    esac
    return 0
}

_dr_install() {
    chmod 0600 "$1" && "$3" -C "$1" >/dev/null 2>&1 && mv -f "$1" "$2"
}

doas_retired_apply() {
    _dr_conf="$1"
    _dr_shipped="$2"
    _dr_list="$3"
    _dr_saved="$4"
    _dr_bin="$5"
    for _dr_f in "$_dr_conf" "$_dr_shipped" "$_dr_list"; do
        [ -f "$_dr_f" ] && [ ! -L "$_dr_f" ] || return 0
    done
    grep -E '^permit ' "$_dr_list" | grep -qxFf - "$_dr_conf" || return 0

    if grep -Eq '^[[:space:]]*deny([[:space:]].*)?[[:space:]]gadnet([[:space:]]|$)' "$_dr_conf"; then
        _dr_log "$_dr_conf has an operator deny rule for gadnet; old permits left in place"
        return 1
    fi
    if [ ! -x "$_dr_bin" ]; then
        _dr_log "$_dr_bin not found; old permits left in place"
        return 1
    fi
    _dr_new=$(mktemp "${_dr_conf}.gadnet-retire.XXXXXX") || return 1
    _dr_out=$(mktemp "${_dr_saved}.XXXXXX") || { rm -f "$_dr_new"; return 1; }

    if awk -v removed="$_dr_out" '
        function command_of(line,   n, f, i) {
            n = split(line, f, /[[:space:]]+/)
            for (i = 1; i < n; i++) if (f[i] == "cmd") {
                sub(/^.*\//, "", f[i + 1])
                return f[i + 1]
            }
            return ""
        }
        FNR == 1 { file++ }
        file == 1 { if ($0 ~ /^permit /) retired[$0] = 1; next }
        file == 2 {
            if ($0 in retired) { print > removed; lost[command_of($0)] = 1; next }
            have[$0] = 1; print; next
        }
        /^permit .* gadnet as root cmd / && !($0 in have) && (command_of($0) in lost) { print }
    ' "$_dr_list" "$_dr_conf" "$_dr_shipped" > "$_dr_new" && [ -s "$_dr_out" ] &&
        chmod 0600 "$_dr_out" && "$_dr_bin" -C "$_dr_new" >/dev/null 2>&1; then
        if [ -f "$_dr_saved" ] && [ ! -L "$_dr_saved" ]; then
            grep -vxFf "$_dr_out" "$_dr_saved" >> "$_dr_out" || :
        fi
        _dr_n=$(($(wc -l < "$_dr_out")))
        if mv -f "$_dr_out" "$_dr_saved" && _dr_install "$_dr_new" "$_dr_conf" "$_dr_bin"; then
            _dr_log "removed old permits from $_dr_conf (${_dr_n} kept in $_dr_saved for a rollback)"
            return 0
        fi
    fi
    rm -f "$_dr_new" "$_dr_out"
    _dr_log "could not retire the old permits; $_dr_conf left unchanged"
    return 1
}

doas_retired_restore() {
    _dr_conf="$1"
    _dr_list="$2"
    _dr_saved="$3"
    _dr_bin="$4"
    [ -f "$_dr_saved" ] && [ ! -L "$_dr_saved" ] || return 0
    [ -f "$_dr_conf" ] && [ ! -L "$_dr_conf" ] && [ -f "$_dr_list" ] && [ -x "$_dr_bin" ] || return 1
    _dr_new=$(mktemp "${_dr_conf}.gadnet-retire.XXXXXX") || return 1
    if awk '
        FNR == 1 { file++ }
        file == 1 { if ($0 ~ /^permit /) retired[$0] = 1; next }
        file == 2 { have[$0] = 1; print; next }
        ($0 in retired) && !($0 in have) { print }
    ' "$_dr_list" "$_dr_conf" "$_dr_saved" > "$_dr_new" &&
        _dr_install "$_dr_new" "$_dr_conf" "$_dr_bin"; then
        _dr_log "old permits restored for the previous release"
        return 0
    fi
    rm -f "$_dr_new"
    _dr_log "could not restore the old permits"
    return 1
}
