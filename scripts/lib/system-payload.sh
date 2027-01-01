#!/bin/sh
# shellcheck shell=sh

SP_HOME="${GADNET_HOME:-/opt/gadnet}"
SP_ROOT_DIR="${UPDATE_ROOT_STAGING_DIR:-/var/lib/gadnet-update}"
SP_ROLLBACK_DIR="${SP_ROLLBACK_DIR:-${SP_ROOT_DIR}/rollback}"
SP_STAGE="${SP_ROOT_DIR}/system.new"
SP_PYCACHE_NEW="${SP_ROOT_DIR}/pycache.new"
SP_CONF="${SP_ROOT_DIR}/release-system.conf"
SP_CHANGED_MARKER="${SP_ROOT_DIR}/system-packages-changed"
# shellcheck disable=SC2034
SP_CONF_IN_BUNDLE="api/.gadnet-system"
SP_PYCACHE="${PYTHON_PYCACHE_PREFIX:-/var/cache/gadnet/pycache}"
SP_WORLD="${APK_WORLD_FILE:-/etc/apk/world}"
SP_PYTHON="${UPDATE_ROOT_PYTHON:-/usr/bin/python3}"
SP_APK_TIMEOUT="${UPDATE_APK_TIMEOUT_SEC:-900}"
SP_UNBOUND_CONF="${SP_UNBOUND_CONF:-/etc/unbound/unbound.conf}"
SP_MIN_FREE_MB="${UPDATE_MIN_FREE_MB:-256}"
SP_NEVER="${APK_REBOOT_REQUIRED_PACKAGES:-musl musl-utils busybox busybox-binsh linux-rpi linux-firmware raspberrypi-bootloader}"
SP_MARKER=".gadnet-lock-sha256"
# shellcheck disable=SC2034
SP_ERROR=""

_sp_log() {
    if command -v log >/dev/null 2>&1; then
        log "system payload: $*"
    else
        logger -t gadnet-update "system payload: $*" 2>/dev/null || :
    fi
}

_sp_fail() {
    # shellcheck disable=SC2034
    SP_ERROR="$*"
    _sp_log "$*"
    return 1
}

_sp_sha256() {
    sha256sum "$1" 2>/dev/null | cut -d' ' -f1
}

sp_conf_value() {
    sed -n "s/^$2=\([A-Za-z0-9._-]*\)\$/\1/p" "$1" 2>/dev/null | head -n 1
}

_sp_packages() {
    sed -n 's/^package=//p' "$1" 2>/dev/null \
        | grep -E '^[a-z0-9][a-z0-9+._-]*>=[0-9][A-Za-z0-9+._~-]*$' || :
}

_sp_upgrades() {
    sed -n 's/^package=~//p' "$1" 2>/dev/null \
        | grep -E '^[a-z0-9][a-z0-9+._-]*>=[0-9][A-Za-z0-9+._~-]*$' || :
}

_sp_dir() {
    case "$1" in ''|*[!0-9A-Za-z.-]*) return 1 ;; esac
    printf '%s/deps-%s\n' "$SP_ROLLBACK_DIR" "$1"
}

sp_venv_lock() {
    _svl=$(head -n 1 "$1/$SP_MARKER" 2>/dev/null)
    case "$_svl" in
        *[!0-9a-f]*|'') _svl="" ;;
    esac
    if [ -z "$_svl" ] && [ "$1" = "${SP_HOME}/venv" ]; then
        _svl=$(_sp_sha256 "${SP_HOME}/requirements.lock")
    fi
    printf '%s\n' "$_svl"
}

sp_unsatisfied() {
    _su=""
    for _su_spec in $(_sp_packages "$1"); do
        case " $SP_NEVER " in *" ${_su_spec%%>=*} "*) continue ;; esac
        apk info -e "$_su_spec" >/dev/null 2>&1 || _su="$_su $_su_spec"
    done
    printf '%s\n' "${_su# }"
}

sp_outdated() {
    _so_specs=$(_sp_upgrades "$1")
    [ -n "$_so_specs" ] || return 0
    # shellcheck disable=SC2086
    # shellcheck disable=SC2046
    _so_have=$(apk info -e $(printf '%s\n' "$_so_specs" | sed 's/>=.*//') 2>/dev/null)
    # shellcheck disable=SC2086
    _so_met=$(apk info -e $_so_specs 2>/dev/null)
    _so=""
    for _so_spec in $_so_specs; do
        _so_name="${_so_spec%%>=*}"
        case " $SP_NEVER " in *" $_so_name "*) continue ;; esac
        _sp_has_line "$_so_have" "$_so_name" || continue
        _sp_has_line "$_so_met" "$_so_name" || _so="$_so $_so_spec"
    done
    printf '%s\n' "${_so# }"
}

_sp_has_line() {
    case "
$1
" in
        *"
$2
"*) return 0 ;;
    esac
    return 1
}

sp_needed() {
    SP_VENV_NEEDED=""
    SP_SPECS=""
    SP_UPGRADES=""
    [ -f "$1" ] || return 1
    _sn_lock=$(sp_conf_value "$1" requirements_sha256)
    _sn_sha=$(sp_conf_value "$1" system_sha256)
    [ -n "$_sn_lock" ] || return 1
    [ "$(sp_venv_lock "${SP_HOME}/venv")" = "$_sn_lock" ] || SP_VENV_NEEDED=1
    if [ -z "$_sn_sha" ]; then
        [ -n "$SP_VENV_NEEDED" ] || return 1
        _sp_fail "the release needs other Python libraries and ships none" || return 2
    fi
    SP_SPECS=$(sp_unsatisfied "$1")
    SP_UPGRADES=$(sp_outdated "$1")
    [ -n "$SP_VENV_NEEDED" ] || [ -n "${SP_SPECS}${SP_UPGRADES}" ] || return 1
    return 0
}

sp_stage() {
    rm -rf "$SP_STAGE" "${SP_STAGE}.tar.gz"
    _ss_want=$(sp_conf_value "$2" system_sha256)
    _ss_lock=$(sp_conf_value "$2" requirements_sha256)
    _ss_python=$(sp_conf_value "$2" python)
    _ss_arch=$(sp_conf_value "$2" arch)
    _ss_kb=$(sp_conf_value "$2" unpacked_kb)
    case "$_ss_kb" in ''|*[!0-9]*) _sp_fail "the release does not state the payload size"; return 1 ;; esac
    [ "$(sp_conf_value "$2" schema)" = 1 ] \
        || { _sp_fail "this router cannot read the release's library package"; return 1; }
    [ "$_ss_arch" = "$(uname -m)" ] \
        || { _sp_fail "the library package is for ${_ss_arch:-another CPU}"; return 1; }
    [ "$_ss_python" = "$("$SP_PYTHON" -I -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null)" ] \
        || { _sp_fail "the library package needs Python ${_ss_python}; use the SD-card update"; return 1; }
    [ -f "$1" ] || { _sp_fail "the library package is not downloaded"; return 1; }

    case "$SP_MIN_FREE_MB" in ''|*[!0-9]*) SP_MIN_FREE_MB=256 ;; esac
    _ss_free=$(df -Pk "$SP_ROOT_DIR" 2>/dev/null | awk 'NR==2 {print $4}')
    _ss_need=$((3 * _ss_kb + SP_MIN_FREE_MB * 1024))
    case "$_ss_free" in
        ''|*[!0-9]*) ;;
        *)
            [ "$_ss_free" -ge "$_ss_need" ] || {
                _sp_fail "not enough free space for the new libraries: needs $((_ss_need / 1024)) MB, $((_ss_free / 1024)) MB free"
                return 1
            }
            ;;
    esac

    cp "$1" "${SP_STAGE}.tar.gz" || { _sp_fail "could not copy the library package"; return 1; }
    if [ -z "$_ss_want" ] || [ "$(_sp_sha256 "${SP_STAGE}.tar.gz")" != "$_ss_want" ]; then
        rm -f "${SP_STAGE}.tar.gz"
        _sp_fail "the library package does not match the signed release"
        return 1
    fi
    if ! ust_tar_members_ok "${SP_STAGE}.tar.gz" system relaxed \
            || ! mkdir -m 0700 "$SP_STAGE" \
            || ! tar -xzmof "${SP_STAGE}.tar.gz" -C "$SP_STAGE" 2>/dev/null \
            || [ -n "$(find "$SP_STAGE" ! -type f ! -type d 2>/dev/null | head -n 1)" ] \
            || [ "$(_sp_sha256 "${SP_STAGE}/system/requirements.lock")" != "$_ss_lock" ]; then
        rm -rf "$SP_STAGE" "${SP_STAGE}.tar.gz"
        _sp_fail "the library package could not be unpacked"
        return 1
    fi
    rm -f "${SP_STAGE}.tar.gz"
    chmod -R u=rwX,go=rX "${SP_STAGE}/system" || { _sp_fail "could not set library modes"; return 1; }

    _ss_venv="${SP_STAGE}/system/venv"
    [ -d "${_ss_venv}/lib/python${_ss_python}/site-packages" ] \
        || { _sp_fail "the library package holds no Python ${_ss_python} libraries"; return 1; }
    mkdir -p "${_ss_venv}/bin" \
        && ln -s "$SP_PYTHON" "${_ss_venv}/bin/python3" \
        && ln -s python3 "${_ss_venv}/bin/python" \
        && ln -s python3 "${_ss_venv}/bin/python${_ss_python}" \
        && ln -s lib "${_ss_venv}/lib64" \
        && printf 'home = %s\ninclude-system-site-packages = true\nversion = %s\n' \
            "$(dirname "$SP_PYTHON")" "$_ss_python" > "${_ss_venv}/pyvenv.cfg" \
        && printf '%s\n' "$_ss_lock" > "${_ss_venv}/$SP_MARKER" \
        || { _sp_fail "could not complete the new Python environment"; return 1; }
    return 0
}

_sp_journal() {
    mkdir -p "$1" && chmod 0700 "$1" && printf '%s\n' "$2" >> "$1/journal" && sync
}

_sp_apk() {
    _sa_repo="$1/APKINDEX.tar.gz"
    shift
    timeout "$SP_APK_TIMEOUT" apk add --repositories-file /dev/null --repository "$_sa_repo" \
        --allow-untrusted --no-network --no-interactive "$@" 2>&1
}

_sp_write_world() {
    _sww_tmp="${SP_WORLD}.gadnet.$$"
    if cat "$@" | grep . | while IFS= read -r _sww_line; do
        case "$_sww_line" in
            *'><'*) apk info -e "$_sww_line" >/dev/null 2>&1 || _sww_line="${_sww_line%%><*}" ;;
        esac
        printf '%s\n' "$_sww_line"
    done | sort -u > "$_sww_tmp" && chmod 0644 "$_sww_tmp" \
            && mv -f "$_sww_tmp" "$SP_WORLD"; then
        return 0
    fi
    rm -f "$_sww_tmp"
    return 1
}

_sp_sync_initd() {
    _ssi="${SP_HOME}/scripts/deployment/sync-initd-from-gadnet-tree.sh"
    ust_trusted_path "$_ssi" || return 0
    GADNET_HOME="$SP_HOME" /bin/sh "$_ssi" >/dev/null 2>&1 || _sp_log "init.d sync reported an error"
}

_sp_plan() {
    SP_PLAN_OLD=""
    SP_PLAN_ERROR=""
    _spp=$(_sp_apk "$1" --simulate $2) || {
        SP_PLAN_ERROR="the system packages do not fit this router: $(printf '%s' "$_spp" | tail -n 3 | tr '\n' ' ')"
        return 1
    }
    SP_PLAN_OLD=$(printf '%s\n' "$_spp" | sed -n \
        -e 's/^([^)]*) \(Upgrading\|Downgrading\|Replacing\|Reinstalling\) \([^ ]*\) (\([^ )]*\).*/\2=\3/p' \
        -e 's/^([^)]*) Purging \([^ ]*\) (\([^ )]*\)).*/\1=\2/p')
    for _spp_name in $(printf '%s\n' "$_spp" | sed -n 's/^([^)]*) [A-Z][a-z]* \([^ ]*\) (.*/\1/p'); do
        case " $SP_NEVER " in
            *" $_spp_name "*)
                SP_PLAN_ERROR="the release replaces ${_spp_name}; use the SD-card update"
                return 1
                ;;
        esac
    done
    return 0
}

_sp_keep_archive() {
    _ska="$2/${1##*/}"
    [ ! -f "$_ska" ] || return 0
    cp "$1" "${_ska}.new" 2>/dev/null && mv -f "${_ska}.new" "$_ska" && return 0
    rm -f "${_ska}.new"
    return 1
}

_sp_old_archive() {
    _soa_store="${SP_ROOT_DIR}/apk/rollback"
    _soa="${1%%=*}-${1#*=}.apk"
    if [ ! -f "${_soa_store}/${_soa}" ]; then
        _soa_own="${SP_HOME}/scripts/lib/security-apk/${_soa}"
        if [ -f "$_soa_own" ] && ust_trusted_path "$_soa_own"; then
            _sp_keep_archive "$_soa_own" "$_soa_store" || :
        else
            timeout "$SP_APK_TIMEOUT" apk fetch --recursive --output "$_soa_store" \
                "$1" >/dev/null 2>&1 || :
        fi
    fi
    cp "${_soa_store}/${_soa}" "$2/" 2>/dev/null
}

_sp_refused_configs() {
    if command -v unbound-checkconf >/dev/null 2>&1 && [ -f "$SP_UNBOUND_CONF" ]; then
        timeout 60 unbound-checkconf "$SP_UNBOUND_CONF" >/dev/null 2>&1 || printf 'unbound '
    fi
    if [ -x /usr/sbin/sshd ] && [ -f /etc/ssh/sshd_config ]; then
        timeout 60 /usr/sbin/sshd -t >/dev/null 2>&1 || printf 'sshd '
    fi
}

sp_install_packages() {
    _sip_specs="${SP_SPECS:-}"
    _sip_wanted="${SP_UPGRADES:-}"
    [ -n "${_sip_specs}${_sip_wanted}" ] || return 0
    _sip_dir=$(_sp_dir "$1") || return 1
    _sip_repo="${SP_STAGE}/system/apk"
    [ -f "${_sip_repo}/APKINDEX.tar.gz" ] \
        || { _sp_fail "the library package carries no system packages"; return 1; }
    mkdir -p "${_sip_dir}/apk" "${SP_ROOT_DIR}/apk/rollback" || return 1
    chmod 0700 "$_sip_dir" || return 1

    while :; do
        if [ -z "${_sip_specs}${_sip_wanted}" ]; then
            rm -rf "$_sip_dir"
            return 0
        fi
        if ! _sp_plan "$_sip_repo" "$_sip_specs $_sip_wanted"; then
            [ -n "$_sip_wanted" ] || { _sp_fail "$SP_PLAN_ERROR"; return 1; }
            _sp_log "WARNING: only the required packages are upgraded: $SP_PLAN_ERROR"
            _sip_wanted=""
            continue
        fi
        _sip_missing=""
        for _sip_spec in $SP_PLAN_OLD; do
            _sp_old_archive "$_sip_spec" "${_sip_dir}/apk" || _sip_missing="$_sip_missing $_sip_spec"
        done
        [ -n "$_sip_missing" ] || break
        [ -n "$_sip_wanted" ] \
            || { _sp_fail "no copy of the installed packages to go back to:${_sip_missing}"; return 1; }
        _sip_kept=""
        for _sip_spec in $_sip_wanted; do
            case "$_sip_missing " in
                *" ${_sip_spec%%>=*}="*) ;;
                *) _sip_kept="$_sip_kept $_sip_spec" ;;
            esac
        done
        _sip_kept="${_sip_kept# }"
        [ "$_sip_kept" != "$_sip_wanted" ] || _sip_kept=""
        _sp_log "WARNING: not upgraded, no copy to go back to:${_sip_missing}"
        _sip_wanted="$_sip_kept"
    done

    _sip_old="$SP_PLAN_OLD"
    if [ -n "$_sip_old" ]; then
        for _sip_apk in "${_sip_dir}/apk/"*.apk; do
            _sip_nv="${_sip_apk##*/}"
            _sip_nv="${_sip_nv%.apk}"
            _sip_keep=""
            for _sip_spec in $_sip_old; do
                [ "${_sip_spec%%=*}-${_sip_spec#*=}" != "$_sip_nv" ] || { _sip_keep=1; break; }
            done
            [ -n "$_sip_keep" ] || rm -f "$_sip_apk"
        done
        apk index --allow-untrusted --rewrite-arch "$(apk --print-arch)" \
            -o "${_sip_dir}/apk/APKINDEX.tar.gz" "${_sip_dir}/apk/"*.apk >/dev/null 2>&1 \
            || { _sp_fail "could not index the packages to go back to"; return 1; }
    fi
    printf '%s\n' "$_sip_old" > "${_sip_dir}/apk.before" || return 1
    cp -p "$SP_WORLD" "${_sip_dir}/world" || return 1
    : > "${_sip_dir}/world.added"
    for _sip_spec in $_sip_specs; do
        apk info -e "${_sip_spec%%>=*}" >/dev/null 2>&1 \
            || printf '%s\n' "${_sip_spec%%>=*}" >> "${_sip_dir}/world.added"
    done
    _sip_refused=$(_sp_refused_configs)

    _sp_journal "$_sip_dir" apk || return 1
    _sp_log "installing packages:" "$_sip_specs" "$_sip_wanted"
    # shellcheck disable=SC2086
    if ! _sip_out=$(_sp_apk "$_sip_repo" $_sip_specs $_sip_wanted); then
        _sp_fail "installing the system packages failed: $(printf '%s' "$_sip_out" | tail -n 3 | tr '\n' ' ')"
        return 1
    fi
    _sp_write_world "${_sip_dir}/world" "${_sip_dir}/world.added" || return 1
    for _sip_spec in $_sip_specs $_sip_wanted; do
        apk info -e "$_sip_spec" >/dev/null 2>&1 \
            || { _sp_fail "package version not reached: ${_sip_spec}"; return 1; }
    done
    _sp_sync_initd
    for _sip_name in $(_sp_refused_configs); do
        case " $_sip_refused" in
            *" $_sip_name "*) ;;
            *) _sp_fail "the new ${_sip_name} refuses this router's configuration"; return 1 ;;
        esac
    done
    for _sip_apk in "$_sip_repo"/*.apk; do
        _sip_nv="${_sip_apk##*/}"
        _sip_nv="${_sip_nv%.apk}"
        _sip_name="${_sip_nv%-*}"
        _sip_name="${_sip_name%-*}"
        apk info -e "${_sip_name}=${_sip_nv#"${_sip_name}-"}" >/dev/null 2>&1 || continue
        _sp_keep_archive "$_sip_apk" "${SP_ROOT_DIR}/apk/rollback" \
            || _sp_log "WARNING: no copy kept of ${_sip_nv}"
    done
    printf '%s\n' "$_sip_specs $_sip_wanted" | tr ' ' '\n' | sed 's/>=.*//' | grep . \
        > "$SP_CHANGED_MARKER" || return 1
    return 0
}

_sp_venv_run() {
    _svr_py="$1/bin/python3"
    shift
    (cd / && env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/nonexistent \
        PYTHONSAFEPATH=1 PYTHONPYCACHEPREFIX="$SP_PYCACHE_NEW" \
        timeout 300 "$_svr_py" "$@")
}

sp_check_venv() {
    [ -n "$SP_VENV_NEEDED" ] || return 0
    _scv="${SP_STAGE}/system/venv"
    rm -rf "$SP_PYCACHE_NEW"
    mkdir -m 0755 "$SP_PYCACHE_NEW" || return 1
    _scv_mods=$(grep -E '^[A-Za-z_][A-Za-z0-9_.]*$' "${SP_STAGE}/system/imports" 2>/dev/null)
    # shellcheck disable=SC2086
    if ! _scv_out=$(_sp_venv_run "$_scv" -c '
import importlib, sys
assert sys.prefix != sys.base_prefix, "not a virtual environment"
for name in sys.argv[1:]:
    importlib.import_module(name)
' $_scv_mods 2>&1); then
        _sp_fail "the new Python libraries do not load: $(printf '%s' "$_scv_out" | tail -n 1)"
        return 1
    fi
    if ! _scv_out=$(_sp_venv_run "$_scv" -m pip check 2>&1) \
            && _sp_venv_run "${SP_HOME}/venv" -m pip check >/dev/null 2>&1; then
        _sp_fail "the new Python libraries conflict: $(printf '%s' "$_scv_out" | tail -n 1)"
        return 1
    fi
    _sp_venv_run "$_scv" -m compileall -q -j 2 -s "$_scv" -p "${SP_HOME}/venv" \
        -x '/(test|tests|idlelib|tkinter)(/|$)' "${_scv}/lib" >/dev/null 2>&1 || :
    return 0
}

_sp_live_pycache() {
    printf '%s%s/venv\n' "$SP_PYCACHE" "$SP_HOME"
}

sp_swap_venv() {
    [ -n "$SP_VENV_NEEDED" ] || return 0
    _ssv_dir=$(_sp_dir "$1") || return 1
    _ssv_live="${SP_HOME}/venv"
    mkdir -p "$_ssv_dir" && chmod 0700 "$_ssv_dir" || return 1
    _ssv_lock=$(sp_venv_lock "$_ssv_live")
    [ -n "$_ssv_lock" ] || { _sp_fail "the installed Python libraries cannot be identified"; return 1; }
    printf '%s\n' "$_ssv_lock" > "${_ssv_live}/$SP_MARKER" || return 1
    printf '%s\n' "$_ssv_lock" > "${_ssv_dir}/venv.lock" || return 1
    cp -p "${SP_HOME}/requirements.lock" "${_ssv_dir}/requirements.lock" || return 1

    _sp_journal "$_ssv_dir" venv || return 1
    mv "$_ssv_live" "${_ssv_dir}/venv" || return 1
    mv "${SP_STAGE}/system/venv" "$_ssv_live" || return 1
    _ssv_pyc=$(_sp_live_pycache)
    [ ! -d "$_ssv_pyc" ] || mv "$_ssv_pyc" "${_ssv_dir}/pycache" || return 1
    if [ -d "${SP_PYCACHE_NEW}${SP_STAGE}/system/venv" ]; then
        mkdir -p "$(dirname "$_ssv_pyc")" \
            && mv "${SP_PYCACHE_NEW}${SP_STAGE}/system/venv" "$_ssv_pyc" \
            || _sp_log "bytecode cache not installed; the first start compiles it"
    fi
    _sp_put_lock "${SP_STAGE}/system/requirements.lock" || return 1
    sync
    _sp_log "Python libraries replaced"
    return 0
}

_sp_put_lock() {
    _spl_tmp="${SP_HOME}/.requirements.lock.$$"
    cp "$1" "$_spl_tmp" && chmod 0644 "$_spl_tmp" && mv -f "$_spl_tmp" "${SP_HOME}/requirements.lock" \
        || { rm -f "$_spl_tmp"; return 1; }
}

sp_touches_venv() {
    _stv=$(_sp_dir "$1") || return 1
    grep -qx venv "${_stv}/journal" 2>/dev/null
}

sp_rollback_ready() {
    _srr=$(_sp_dir "$1") || return 1
    sp_touches_venv "$1" || return 0
    _srr_want=$(head -n 1 "${_srr}/venv.lock" 2>/dev/null)
    [ -n "$_srr_want" ] && [ -f "${_srr}/requirements.lock" ] || return 1
    [ "$(sp_venv_lock "${_srr}/venv")" = "$_srr_want" ]
}

_sp_undo_venv() {
    _suv_live="${SP_HOME}/venv"
    _suv_want=$(head -n 1 "$1/venv.lock" 2>/dev/null)
    [ -n "$_suv_want" ] || return 1
    if [ -d "$1/venv" ]; then
        [ "$(sp_venv_lock "$1/venv")" = "$_suv_want" ] || return 1
        rm -rf "${SP_ROOT_DIR}/venv.failed"
        [ ! -e "$_suv_live" ] || mv "$_suv_live" "${SP_ROOT_DIR}/venv.failed" || return 1
        if ! mv "$1/venv" "$_suv_live"; then
            mv "${SP_ROOT_DIR}/venv.failed" "$_suv_live" 2>/dev/null || :
            return 1
        fi
        rm -rf "${SP_ROOT_DIR}/venv.failed"
    elif [ "$(head -n 1 "${_suv_live}/$SP_MARKER" 2>/dev/null)" != "$_suv_want" ]; then
        return 1
    fi
    _suv_pyc=$(_sp_live_pycache)
    if [ -d "$1/pycache" ]; then
        rm -rf "$_suv_pyc"
        mv "$1/pycache" "$_suv_pyc" || _sp_log "previous bytecode cache not restored"
    fi
    _sp_put_lock "$1/requirements.lock" || return 1
    sync
    _sp_log "previous Python libraries restored"
    return 0
}

_sp_undo_packages() {
    rm -f "$SP_CHANGED_MARKER"
    _sup_specs=$(tr '\n' ' ' < "$1/apk.before" 2>/dev/null)
    _sp_write_world "$1/world" || return 1
    if [ -n "${_sup_specs# }" ]; then
        # shellcheck disable=SC2086
        _sup_out=$(_sp_apk "$1/apk" $_sup_specs)
    else
        _sup_out=$(timeout "$SP_APK_TIMEOUT" apk add --repositories-file /dev/null \
            --no-network --no-interactive 2>&1)
    fi
    _sup_rc=$?
    _sp_write_world "$1/world" || return 1
    if [ "$_sup_rc" -ne 0 ]; then
        _sp_log "apk: $(printf '%s' "$_sup_out" | tail -n 3 | tr '\n' ' ')"
        return 1
    fi
    _sp_sync_initd
    _sp_log "previous system packages restored"
    return 0
}

sp_rollback() {
    _srb=$(_sp_dir "$1") || return 0
    [ -f "${_srb}/journal" ] || return 0
    if grep -qx venv "${_srb}/journal" && ! _sp_undo_venv "$_srb"; then
        _sp_fail "the previous Python libraries could not be restored"
        return 1
    fi
    if grep -qx apk "${_srb}/journal" && ! _sp_undo_packages "$_srb"; then
        _sp_log "WARNING: the previous system packages could not be restored"
    fi
    rm -f "${_srb}/journal"
    return 0
}

sp_match_venv() {
    _smv_want=$(_sp_sha256 "${SP_HOME}/requirements.lock")
    [ -n "$_smv_want" ] || return 0
    [ "$(sp_venv_lock "${SP_HOME}/venv")" != "$_smv_want" ] || return 0
    for _smv_dir in "$SP_ROLLBACK_DIR"/deps-*; do
        [ "$(head -n 1 "${_smv_dir}/venv.lock" 2>/dev/null)" = "$_smv_want" ] || continue
        sp_rollback_ready "${_smv_dir##*/deps-}" || continue
        sp_rollback "${_smv_dir##*/deps-}" && return 0
    done
    _sp_fail "the installed Python libraries do not belong to this release"
}

sp_drop_material() {
    _sdm=$(_sp_dir "$1") && rm -rf "$_sdm"
    return 0
}

sp_clean_stage() {
    rm -rf "$SP_STAGE" "${SP_STAGE}.tar.gz" "$SP_PYCACHE_NEW" "$SP_CONF" "${SP_ROOT_DIR}/venv.failed"
    return 0
}
