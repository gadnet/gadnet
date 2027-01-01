#!/bin/sh
# shellcheck shell=sh

harden_privileged_script_tree() {
    _hpt_home="${1:-/opt/gadnet}"
    _hpt_root="${2:-/var/lib/gadnet-update}"

    [ -d "${_hpt_home}/scripts" ] || return 1
    chown -R 0:0 "${_hpt_home}/scripts" || return 1
    chmod -R go-w "${_hpt_home}/scripts" || return 1

    chown 0:gadnet "$_hpt_home" 2>/dev/null || chown 0:0 "$_hpt_home" || return 1
    chmod 0755 "$_hpt_home" || return 1

    mkdir -p "$_hpt_root" || return 1
    chown 0:0 "$_hpt_root" || return 1
    chmod 0700 "$_hpt_root" || return 1
    return 0
}

harden_app_tree() {
    _hat_home="${1:-/opt/gadnet}"
    _hat_rc=0
    for _hat_code in api venv; do
        _hat_path="$_hat_home/$_hat_code"
        if [ -L "$_hat_path" ]; then
            _hat_rc=1
            continue
        fi
        [ -d "$_hat_path" ] || continue
        find "$_hat_path" ! -user 0 -exec chown -h 0:0 {} + || _hat_rc=1
    done
    for _hat_dir in api config venv locale docs; do
        [ ! -L "${_hat_home}/${_hat_dir}" ] || continue
        [ -d "${_hat_home}/${_hat_dir}" ] || continue
        find "${_hat_home}/${_hat_dir}" ! -type l \( -perm -0002 -o -perm -0020 \) \
            -exec chmod go-w {} + || _hat_rc=1
    done
    if [ -d "${_hat_home}/data" ]; then
        find "${_hat_home}/data" ! -type l -perm -0002 -exec chmod o-w {} + || _hat_rc=1
    fi
    find "$_hat_home" -maxdepth 1 -type f \( -perm -0002 -o -perm -0020 \) \
        -exec chmod go-w {} + || _hat_rc=1
    if [ -d "${_hat_home}/config/logrotate.d" ]; then
        find "${_hat_home}/config/logrotate.d" ! -user 0 -exec chown 0:0 {} + || _hat_rc=1
    fi
    return "$_hat_rc"
}

install_session_checker_cron() {
    _isc_home="${1:-/opt/gadnet}"
    _isc_root="${GADNET_CRONTAB:-/etc/crontabs/root}"
    _isc_user="${GADNET_USER_CRONTAB:-$(dirname "$_isc_root")/gadnet}"
    _isc_update="${GADNET_CRON_UPDATE:-$(dirname "$_isc_user")/cron.update}"
    _isc_log="${GADNET_SESSION_CHECKER_LOG:-/var/log/gadnet/session-checker.log}"
    _isc_job="* * * * * /bin/sh ${_isc_home}/scripts/maintenance/check-active-sessions.sh"
    _isc_changed=""

    if [ -f "$_isc_root" ] && grep -q 'check-active-sessions\.sh' "$_isc_root"; then
        _isc_tmp="${_isc_root}.tmp.$$"
        grep -v -e 'check-active-sessions\.sh' -e '^HOME=/var/lib/gadnet$' \
            -e '^XDG_CACHE_HOME=/var/lib/gadnet/\.cache$' "$_isc_root" > "$_isc_tmp" || :
        if [ -f "$_isc_tmp" ] && cat "$_isc_tmp" > "$_isc_root"; then
            _isc_changed="root"
        else
            rm -f "$_isc_tmp"
            return 1
        fi
        rm -f "$_isc_tmp"
    fi

    if ! grep -q 'check-active-sessions\.sh' "$_isc_user" 2>/dev/null; then
        mkdir -p "$(dirname "$_isc_user")" || return 1
        {
            echo "HOME=/var/lib/gadnet"
            echo "XDG_CACHE_HOME=/var/lib/gadnet/.cache"
            echo "$_isc_job"
        } >> "$_isc_user" || return 1
        chmod 0600 "$_isc_user" 2>/dev/null || :
        _isc_changed="${_isc_changed} gadnet"
    fi

    if [ -f "$_isc_log" ] && [ "$(stat -c %U "$_isc_log" 2>/dev/null)" = root ]; then
        chown gadnet:gadnet "$_isc_log" 2>/dev/null || :
    fi

    for _isc_u in $_isc_changed; do
        echo "$_isc_u" >> "$_isc_update" 2>/dev/null || :
    done
    return 0
}

ensure_lbu_excludes() {
    _ele_list="${1:-${GADNET_LBU_LIST:-/etc/apk/protected_paths.d/lbu.list}}"
    [ -f "$_ele_list" ] || return 0
    for _ele_line in "-var/lib/gadnet/backups" "-var/lib/gadnet/history"; do
        grep -qxF -- "$_ele_line" "$_ele_list" && continue
        printf '%s\n' "$_ele_line" >> "$_ele_list" || return 1
    done
    return 0
}

refresh_root_copies() {
    _rrc_home="${1:-/opt/gadnet}"
    _rrc_pre="${GADNET_ROOT_COPY_PREFIX:-}"
    _rrc_rc=0
    for _rrc_pair in \
        "scripts/deployment/lbu-hooks/99-verify-critical-files.sh:/etc/lbu/pre-package.d/99-verify-critical-files.sh" \
        "scripts/deployment/validation/post-reboot-health-check.sh:/usr/local/bin/gadnet-health-check"; do
        _rrc_src="${_rrc_home}/${_rrc_pair%%:*}"
        _rrc_dst="${_rrc_pre}${_rrc_pair#*:}"
        [ -f "$_rrc_src" ] && [ -f "$_rrc_dst" ] || continue
        cmp -s "$_rrc_src" "$_rrc_dst" && continue
        _rrc_tmp="$(dirname "$_rrc_dst")/.gadnet-new.$$"
        if cp "$_rrc_src" "$_rrc_tmp" && sed -i 's/\r$//' "$_rrc_tmp" \
            && chmod 0755 "$_rrc_tmp" && mv -f "$_rrc_tmp" "$_rrc_dst"; then
            :
        else
            rm -f "$_rrc_tmp"
            _rrc_rc=1
        fi
    done
    return "$_rrc_rc"
}
