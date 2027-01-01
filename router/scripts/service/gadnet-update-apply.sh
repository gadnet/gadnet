#!/bin/sh

set -u

TRACK="${1:-app}"

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"
SYSTEM_CONF="/etc/gadnet/system.conf"

_apply_path_trusted() {
    _apt="$1"
    [ -e "$_apt" ] || return 1
    [ ! -L "$_apt" ] || return 1
    _apt_me=$(id -u)
    for _apt_p in "$_apt" "$(dirname "$_apt")"; do
        [ ! -L "$_apt_p" ] || return 1
        _apt_st=$(stat -c '%u %a' "$_apt_p" 2>/dev/null) || return 1
        [ "${_apt_st%% *}" = "$_apt_me" ] || return 1
        _apt_mode=${_apt_st##* }
        _apt_go=${_apt_mode#"${_apt_mode%??}"}
        case "${_apt_go%?}" in 2|3|6|7) return 1 ;; esac
        case "${_apt_go#?}" in 2|3|6|7) return 1 ;; esac
    done
    return 0
}

CONF_LIB="${GADNET_HOME}/scripts/lib/load-system-conf.sh"
if _apply_path_trusted "$CONF_LIB"; then
    # shellcheck source=scripts/lib/load-system-conf.sh
    . "$CONF_LIB"
    load_system_conf_file "$SYSTEM_CONF" 2>/dev/null || true
fi

STAGING_DIR="${UPDATE_STAGING_DIR:-/var/lib/gadnet/updates}"
ROOT_DIR="${UPDATE_ROOT_STAGING_DIR:-/var/lib/gadnet-update}"
PROBE_ATTEMPTS="${UPDATE_PROBE_ATTEMPTS:-12}"
PROBE_INTERVAL="${UPDATE_PROBE_INTERVAL_SEC:-5}"
COMMIT_WAIT="${UPDATE_COMMIT_WAIT_SEC:-180}"
_commit_budget="${LBU_COMMIT_TIMEOUT:-300}"
case "$_commit_budget" in ''|*[!0-9]*|0) _commit_budget=300 ;; esac
case "$COMMIT_WAIT" in ''|*[!0-9]*|0) COMMIT_WAIT=180 ;; esac
_commit_floor=$((_commit_budget + 60))
[ "$COMMIT_WAIT" -ge "$_commit_floor" ] || COMMIT_WAIT=$_commit_floor
BOOT_SAVE_WAIT=$_commit_budget
RETAIN_ROLLBACKS="${UPDATE_RETAIN_ROLLBACKS:-1}"
LOG_RETAIN_DAYS="${UPDATE_LOG_RETAIN_DAYS:-30}"
MIN_FREE_MB="${UPDATE_MIN_FREE_MB:-256}"
GADNET_HTTPS_PORT="${GADNET_PORT:-8443}"
UPDATE_ENABLED="${UPDATE_ENABLED:-true}"
RELEASE_PUBKEY="${UPDATE_PUBKEY_PATH:-/etc/gadnet-release-keys/release-public-key-slhdsa.pem}"
KEYSET_ENABLED="${UPDATE_KEYSET_ENABLED:-true}"
KEYSET_DIR="${UPDATE_KEYSET_DIR:-/etc/gadnet-release-keys/keys}"
KEYSET_MAX_KEYS="${UPDATE_KEYSET_MAX_KEYS:-4}"
ROOT_PYTHON="${UPDATE_ROOT_PYTHON:-/usr/bin/python3}"
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"

STATE_FILE="${STAGING_DIR}/state.json"
BUNDLE_DIR="${STAGING_DIR}/bundle"

VERIFIED_DIR="${ROOT_DIR}/bundle"
ROLLBACK_DIR="${ROOT_DIR}/rollback"
LOG_DIR="${ROOT_DIR}/log"
API_NEW="${ROOT_DIR}/api.new"
API_PREV="${ROOT_DIR}/api.prev"

API_DIR="${GADNET_HOME}/api"
TREE_ID_FILE="api/.gadnet-tree-id"
STATE_LIB="${GADNET_HOME}/scripts/lib/update-state.sh"
RESTART_HELPER="${GADNET_HOME}/scripts/service/gadnet-restart.sh"
SELF_PATH="${GADNET_UPDATE_APPLY_SELF:-${GADNET_HOME}/scripts/service/gadnet-update-apply.sh}"

LOCK_FILE="/var/run/gadnet/update.lock"
COMMIT_REQUEST="/run/gadnet/update-commit-request"
COMMIT_RESULT="/run/gadnet/update-commit-result"

CORR="${GADNET_CORRELATION_ID:-none}"
TS_LOG="${LOG_DIR}/apply-$(date -u +%Y%m%dT%H%M%SZ).log"

log() {
    _msg="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] [corr=${CORR}] $*"
    echo "$_msg" >> "$TS_LOG" 2>/dev/null || true
    logger -t gadnet-update "$*" 2>/dev/null || true
}

refuse_untrusted() {
    log "REFUSED: $1 is not owned by uid $(id -u) or is writable by others; not executing"
    echo "GADNET UPDATE REFUSED: $1 failed the ownership check" > /dev/kmsg 2>/dev/null || true
    exit 3
}

_apply_path_trusted "$STATE_LIB" || refuse_untrusted "$STATE_LIB"
_apply_path_trusted "$CONF_LIB" || refuse_untrusted "$CONF_LIB"
_apply_path_trusted "${GADNET_HOME}/scripts" || refuse_untrusted "${GADNET_HOME}/scripts"
if [ -e "$SELF_PATH" ]; then
    _apply_path_trusted "$SELF_PATH" || refuse_untrusted "$SELF_PATH"
fi

# shellcheck source=scripts/lib/update-state.sh
. "$STATE_LIB"

HOSTNAME_LIB="${GADNET_HOME}/scripts/lib/hostname-migrate.sh"
if [ -f "$HOSTNAME_LIB" ]; then
    # shellcheck source=scripts/lib/hostname-migrate.sh
    . "$HOSTNAME_LIB"
fi
DNSMASQ_CONF="${DNSMASQ_CONF:-/etc/dnsmasq.conf}"

DOAS_CONF="${GADNET_DOAS_CONF:-/etc/doas.conf}"
DOAS_RETIRED_LIB="${GADNET_HOME}/scripts/lib/doas-retired.sh"
if [ -f "$DOAS_RETIRED_LIB" ]; then
    _apply_path_trusted "$DOAS_RETIRED_LIB" || refuse_untrusted "$DOAS_RETIRED_LIB"
    # shellcheck source=scripts/lib/doas-retired.sh
    . "$DOAS_RETIRED_LIB"
fi

SYSTEM_LIB="${GADNET_HOME}/scripts/lib/system-payload.sh"
if [ -f "$SYSTEM_LIB" ]; then
    _apply_path_trusted "$SYSTEM_LIB" || refuse_untrusted "$SYSTEM_LIB"
    # shellcheck source=scripts/lib/system-payload.sh
    . "$SYSTEM_LIB"
else
    SP_CONF_IN_BUNDLE="api/.gadnet-system"
    SP_CONF="${ROOT_DIR}/release-system.conf"
    SP_ERROR="this router cannot install new system libraries over the network"
    sp_needed() { [ ! -f "$1" ] || return 2; return 1; }
    sp_touches_venv() { return 1; }
    sp_rollback() { return 0; }
    sp_rollback_ready() { [ ! -e "${ROLLBACK_DIR}/deps-$1" ]; }
    sp_drop_material() { return 0; }
    sp_clean_stage() { return 0; }
    sp_swap_venv() { return 0; }
fi

die_unrecoverable() {
    log "UNRECOVERABLE: $*"
    ust_set "$STATE_FILE" last_error "$*" 2>/dev/null || true
    ust_set_phase "$STATE_FILE" failed_unrecoverable 2>/dev/null || true

    echo "GADNET UPDATE FAILED (unrecoverable): $*" > /dev/tty1 2>/dev/null || true
    echo "GADNET UPDATE FAILED (unrecoverable): $*" > /dev/kmsg 2>/dev/null || true

    exit 3
}

ensure_root_dir() {
    mkdir -p "$ROOT_DIR" 2>/dev/null || return 1
    chmod 0700 "$ROOT_DIR" 2>/dev/null || return 1
    _erd_st=$(stat -c '%u %a' "$ROOT_DIR" 2>/dev/null) || return 1
    [ "${_erd_st%% *}" = "$(id -u)" ] || return 1
    [ "${_erd_st##* }" = "700" ] || return 1
    mkdir -p "$VERIFIED_DIR" "$ROLLBACK_DIR" "$LOG_DIR" 2>/dev/null || return 1
    return 0
}

open_apply_lock() {
    exec 8>>"$LOCK_FILE" || return 1
    "$ROOT_PYTHON" -c '
import os, stat, sys
opened = os.fstat(8)
named = os.stat(sys.argv[1], follow_symlinks=False)
if (not stat.S_ISREG(named.st_mode) or opened.st_uid != os.geteuid()
        or opened.st_nlink != 1
        or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)):
    sys.exit("Refusing an untrusted update lock")
os.fchmod(8, 0o644)
' "$LOCK_FILE" || return 1
}

run_restart_helper() {
    _rrh_delay="$1"
    if ! ust_trusted_path "$RESTART_HELPER"; then
        die_unrecoverable "restart helper ${RESTART_HELPER} failed the ownership check"
    fi
    "$RESTART_HELPER" "$_rrh_delay" >/dev/null 2>&1 8>&- || true
}

fetch_health() {
    "$ROOT_PYTHON" -I -c '
import ssl, sys, urllib.error, urllib.request
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
)
try:
    with opener.open(sys.argv[1], timeout=10) as response:
        body = response.read(1 << 20)
except urllib.error.HTTPError as error:
    body = error.read(1 << 20)
except Exception:
    sys.exit(1)
sys.stdout.buffer.write(body)
' "https://127.0.0.1:${GADNET_HTTPS_PORT}/health" 2>/dev/null
}

probe_network_health() {
    _network_health=$(fetch_health) || return 1
    printf '%s' "$_network_health" | "$ROOT_PYTHON" -I -c '
import json, sys
def fine(entry, allow_disabled=False):
    if entry.get("init_error"):
        return False
    if entry["status"] == "healthy":
        return True
    return allow_disabled and entry["status"] == "disabled" and entry.get("enabled") is False
try:
    services = json.load(sys.stdin)["services"]
    ok = fine(services["firewall"], allow_disabled=True) and fine(services["zone_manager"])
except (ValueError, KeyError, TypeError, AttributeError):
    ok = False
sys.exit(0 if ok else 1)
'
}

probe_ready() {
    _want_version="$1"
    _need_network="${2:-}"
    _attempt=0

    while [ "$_attempt" -lt "$PROBE_ATTEMPTS" ]; do
        _attempt=$((_attempt + 1))

        if wget -q -O /dev/null --no-check-certificate --timeout=5 \
                "https://127.0.0.1:${GADNET_HTTPS_PORT}/readyz" 2>/dev/null; then
            _live=$(wget -q -O - --no-check-certificate --timeout=5 \
                    "https://127.0.0.1:${GADNET_HTTPS_PORT}/livez" 2>/dev/null)
            _got=$(printf '%s' "$_live" \
                   | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')

            if [ "$_got" = "$_want_version" ]; then
                if probe_network_health; then
                    log "probe: ready on version ${_got}, firewall and zones healthy (attempt ${_attempt})"
                    return 0
                fi
                if [ "$_need_network" != "network" ]; then
                    log "probe: ready on version ${_got}; WARNING firewall/zone health failed (attempt ${_attempt})"
                    return 0
                fi
                log "probe: version ${_got} ready but firewall/zone health failed"
            else
                log "probe: ready but version is '${_got}', expected '${_want_version}'"
            fi
        fi

        sleep "$PROBE_INTERVAL"
    done

    log "probe: gave up after ${_attempt} attempts waiting for ${_want_version}"
    return 1
}

set_version_keys() {
    _new_version="$1"
    [ -f "$SYSTEM_CONF" ] || return 1
    if ! ust_valid_version "$_new_version"; then
        log "refusing to write version '${_new_version}': not a release version"
        return 1
    fi

    _tmp="${SYSTEM_CONF}.upd.$$"
    _NEWV="$_new_version" awk '
        BEGIN { v = ENVIRON["_NEWV"] }
        /^(export[ \t]+)?GADNET_VERSION=/          { printf "export GADNET_VERSION=\"%s\"\n", v; seen = 1; next }
        /^(export[ \t]+)?GADNET_FRONTEND_VERSION=/ { printf "export GADNET_FRONTEND_VERSION=\"%s\"\n", v; next }
        { print }
        END { exit seen ? 0 : 3 }
    ' "$SYSTEM_CONF" > "$_tmp" || {
        log "system.conf has no GADNET_VERSION line; version keys not written"
        rm -f "$_tmp"
        return 1
    }

    if [ "$(wc -l < "$_tmp")" -lt "$(( $(wc -l < "$SYSTEM_CONF") - 2 ))" ]; then
        rm -f "$_tmp"
        return 1
    fi

    chmod --reference="$SYSTEM_CONF" "$_tmp" 2>/dev/null || chmod 0644 "$_tmp"
    _owner=$(stat -c '%u:%g' "$SYSTEM_CONF" 2>/dev/null) \
        && chown "$_owner" "$_tmp" 2>/dev/null || true
    mv -f "$_tmp" "$SYSTEM_CONF" || { rm -f "$_tmp"; return 1; }
    sync 2>/dev/null || true
    return 0
}

current_version() {
    sed -n 's/^\(export[[:space:]]\{1,\}\)\{0,1\}GADNET_VERSION="\([^"]*\)".*/\2/p' \
        "$SYSTEM_CONF" | head -n 1
}

trusted_release_keys() {
    if ! _apply_path_trusted "$RELEASE_PUBKEY"; then
        log "image anchor ${RELEASE_PUBKEY} missing or untrusted - refusing every update"
        return 0
    fi
    _trk_helper="${GADNET_HOME}/scripts/security/release-keyset-verify.py"
    if [ "$KEYSET_ENABLED" = "true" ] && [ -x "$ROOT_PYTHON" ] && [ -d "$KEYSET_DIR" ] && _apply_path_trusted "$_trk_helper"; then
        _trk_out=$("$ROOT_PYTHON" -I "$_trk_helper" list "$KEYSET_DIR" "$RELEASE_PUBKEY" "$KEYSET_MAX_KEYS" "$OPENSSL_BIN")
        _trk_rc=$?
        if [ "$_trk_rc" -eq 0 ]; then
            [ -n "$_trk_out" ] && printf '%s\n' "$_trk_out"
            return 0
        fi
        log "key store ${KEYSET_DIR} failed verification (rc=${_trk_rc}) - verifying against the image anchor only"
    fi
    printf '%s\n' "$RELEASE_PUBKEY"
}

verify_and_stage_bundle() {
    _vsb_src="$1"
    _vsb_sig="${_vsb_src}.slhdsa.sig"
    _vsb_name=$(basename "$_vsb_src")

    [ -f "$_vsb_src" ] || { log "bundle ${_vsb_src} missing"; return 1; }
    [ -f "$_vsb_sig" ] || { log "no detached signature next to ${_vsb_name}"; return 1; }
    _vsb_keys=$(trusted_release_keys)
    _vsb_any=""
    _vsb_ifs=$IFS
    IFS='
'
    for _vsb_key in $_vsb_keys; do
        [ -f "$_vsb_key" ] && _vsb_any=1
    done
    IFS=$_vsb_ifs
    if [ -z "$_vsb_any" ]; then
        log "no trusted release key (image anchor ${RELEASE_PUBKEY}, store ${KEYSET_DIR}) - refusing every update"
        return 1
    fi

    rm -rf "$VERIFIED_DIR" 2>/dev/null
    mkdir -p "$VERIFIED_DIR" || return 1
    chmod 0700 "$VERIFIED_DIR" 2>/dev/null || return 1
    _vsb_copy="${VERIFIED_DIR}/${_vsb_name}"
    cp "$_vsb_src" "$_vsb_copy" || return 1
    cp "$_vsb_sig" "${_vsb_copy}.slhdsa.sig" || return 1

    _vsb_by=""
    IFS='
'
    for _vsb_key in $_vsb_keys; do
        [ -f "$_vsb_key" ] || continue
        if "$OPENSSL_BIN" pkeyutl -verify -pubin -inkey "$_vsb_key" \
                -rawin -in "$_vsb_copy" -sigfile "${_vsb_copy}.slhdsa.sig" \
                >/dev/null 2>&1; then
            _vsb_by=$_vsb_key
            break
        fi
    done
    IFS=$_vsb_ifs
    if [ -z "$_vsb_by" ]; then
        log "SLH-DSA signature over ${_vsb_name} did NOT verify against any trusted key - refusing"
        rm -rf "$VERIFIED_DIR" 2>/dev/null
        return 1
    fi
    log "SLH-DSA signature over ${_vsb_name} verified with ${_vsb_by}"
    printf '%s\n' "$_vsb_copy"
    return 0
}

snapshot_current_tree() {
    _tree_id="$1"
    mkdir -p "$ROLLBACK_DIR" || return 1

    tar -czf "${ROLLBACK_DIR}/api-${_tree_id}.tar.gz" -C "$GADNET_HOME" api || return 1
    printf 'GADNET_VERSION=%s\n' "$(current_version)" \
        > "${ROLLBACK_DIR}/system-conf-${_tree_id}.env"
    _snap_has=$(cat "${API_DIR}/.gadnet-tree-id" 2>/dev/null)
    case "$_snap_has" in
        *[!0-9A-Za-z.-]*) _snap_has="" ;;
    esac
    printf '%s\n' "$_snap_has" > "${ROLLBACK_DIR}/api-${_tree_id}.contains" || return 1
    if [ -d "${GADNET_HOME}/scripts" ]; then
        tar -czf "${ROLLBACK_DIR}/scripts-${_tree_id}.tar.gz" -C "$GADNET_HOME" scripts \
            || return 1
    fi
    return 0
}

SCRIPTS_NEW="${ROOT_DIR}/scripts.new"
OVERLAY_IN_BUNDLE="api/.gadnet-scripts"

take_scripts_overlay() {
    rm -rf "$SCRIPTS_NEW"
    [ -d "${API_NEW}/${OVERLAY_IN_BUNDLE}" ] || return 0
    mv "${API_NEW}/${OVERLAY_IN_BUNDLE}" "$SCRIPTS_NEW" || return 1
    return 0
}

propagate_scripts_tree() {
    _pst_refreshed=$(ust_refresh_sbin_copies "$GADNET_HOME")
    [ -n "$_pst_refreshed" ] && log "refreshed /usr/local/sbin: ${_pst_refreshed}"
    _pst_sync="${GADNET_HOME}/scripts/deployment/sync-initd-from-gadnet-tree.sh"
    if ust_trusted_path "$_pst_sync"; then
        GADNET_HOME="$GADNET_HOME" /bin/sh "$_pst_sync" >/dev/null 2>&1 \
            || log "warning: init.d sync reported an error"
    else
        log "warning: init.d sync skipped (${_pst_sync} not trusted)"
    fi
    return 0
}

apply_scripts_overlay() {
    _aso_tree_id="$1"
    [ -d "$SCRIPTS_NEW" ] || return 0
    : > "${ROLLBACK_DIR}/scripts-${_aso_tree_id}.applied" || return 1
    _aso_n=$(ust_install_scripts_overlay "$SCRIPTS_NEW" "${GADNET_HOME}/scripts") || return 1
    rm -rf "$SCRIPTS_NEW"
    log "scripts overlay: ${_aso_n} file(s) installed"
    propagate_scripts_tree
    return 0
}

restore_scripts_tree() {
    _rst_tree_id="$1"
    _rst_tar="${ROLLBACK_DIR}/scripts-${_rst_tree_id}.tar.gz"
    [ -f "${ROLLBACK_DIR}/scripts-${_rst_tree_id}.applied" ] || return 0
    if [ ! -f "$_rst_tar" ]; then
        log "scripts overlay was applied but ${_rst_tar} is missing"
        return 1
    fi
    ust_restore_scripts_archive "$_rst_tar" "$GADNET_HOME" "${ROOT_DIR}/scripts.restore" \
        || return 1
    rm -f "${ROLLBACK_DIR}/scripts-${_rst_tree_id}.applied"
    log "scripts tree restored from ${_rst_tar}"
    propagate_scripts_tree
    return 0
}

SYSCONF_NEW="${ROOT_DIR}/system.conf.shipped"

take_shipped_system_conf() {
    rm -f "$SYSCONF_NEW"
    case "${UST_SYSCONF_IN_BUNDLE:-}" in
        api/?*) ;;
        *) return 0 ;;
    esac
    _tss_dir="${API_NEW}/${UST_SYSCONF_IN_BUNDLE}"
    [ -d "$_tss_dir" ] || return 0
    if [ -f "${_tss_dir}/system.conf" ]; then
        mv "${_tss_dir}/system.conf" "$SYSCONF_NEW" || return 1
    fi
    rm -rf "$_tss_dir"
    return 0
}

merge_shipped_system_conf() {
    _msc_tree_id="$1"
    [ -f "$SYSCONF_NEW" ] || return 0
    _msc_rec="${ROLLBACK_DIR}/system-conf-${_msc_tree_id}.added"
    _msc_err="${ROOT_DIR}/system.conf.merge.err"
    _msc_n=$(ust_sysconf_merge_new_keys "$SYSCONF_NEW" "$SYSTEM_CONF" "$_msc_tree_id" \
        "$_msc_rec" 2>"$_msc_err") || {
        rm -f "$_msc_err"
        return 1
    }
    if [ -s "$_msc_err" ]; then
        log "system.conf: left out keys whose value is not safe to source: $(tr '\n' ' ' < "$_msc_err")"
    fi
    rm -f "$_msc_err" "$SYSCONF_NEW"
    if [ "${_msc_n:-0}" != "0" ]; then
        log "system.conf: appended ${_msc_n} key(s) new in this release: $(tr '\n' ' ' < "$_msc_rec")"
    fi
    return 0
}

migrate_router_hostname() {
    _mrh_tree_id="$1"
    if ! command -v hostname_migrate >/dev/null 2>&1 && [ -f "$HOSTNAME_LIB" ]; then
        _apply_path_trusted "$HOSTNAME_LIB" || return 0
        # shellcheck source=scripts/lib/hostname-migrate.sh
        . "$HOSTNAME_LIB"
    fi
    command -v hostname_migrate >/dev/null 2>&1 || return 0
    _mrh_out=$(hostname_migrate "$SYSTEM_CONF" "$DNSMASQ_CONF" "${ROLLBACK_DIR}/hostname-${_mrh_tree_id}") || return 1
    if [ "$_mrh_out" = "renamed" ]; then
        rc-service dnsmasq restart >/dev/null 2>&1 8>&- || true
    fi
    return 0
}

restore_router_hostname() {
    _rrh_tree_id="$1"
    command -v hostname_migrate_undo >/dev/null 2>&1 || return 0
    [ -d "${ROLLBACK_DIR}/hostname-${_rrh_tree_id}" ] || return 0
    hostname_migrate_undo "$SYSTEM_CONF" "$DNSMASQ_CONF" "${ROLLBACK_DIR}/hostname-${_rrh_tree_id}" || return 1
    rc-service dnsmasq restart >/dev/null 2>&1 8>&- || true
    return 0
}

restore_system_conf_keys() {
    _rsk_tree_id="$1"
    _rsk_rec="${ROLLBACK_DIR}/system-conf-${_rsk_tree_id}.added"
    [ -f "$_rsk_rec" ] || return 0
    ust_sysconf_remove_added "$SYSTEM_CONF" "$_rsk_tree_id" "$_rsk_rec" || return 1
    log "system.conf: removed the keys this update had appended"
    return 0
}

take_system_requirements() {
    rm -f "$SP_CONF"
    _tsr_dir="${API_NEW}/${SP_CONF_IN_BUNDLE}"
    [ -d "$_tsr_dir" ] || return 0
    if [ -f "${_tsr_dir}/release.conf" ]; then
        mv "${_tsr_dir}/release.conf" "$SP_CONF" || return 1
    fi
    rm -rf "$_tsr_dir"
    return 0
}

prepare_system_payload() {
    _psp_tree_id="$1"
    sp_needed "$SP_CONF"
    case "$?" in
        0) ;;
        1) return 0 ;;
        *) return 1 ;;
    esac
    log "this release brings its own system libraries"
    sp_stage "${BUNDLE_DIR}/system-${2}.tar.gz" "$SP_CONF" \
        && sp_install_packages "$_psp_tree_id" \
        && sp_check_venv
}

stop_venv_services() {
    for _svs in gadnet-worker gadnet-enforcer gadnet-browser-gateway gadnet; do
        [ ! -x "/etc/init.d/$_svs" ] || rc-service "$_svs" stop >/dev/null 2>&1 8>&- || true
    done
}

extract_bundle() {
    _bundle="$1"

    rm -rf "$API_NEW"
    mkdir -p "$API_NEW" || return 1
    chmod 0700 "$API_NEW" 2>/dev/null || return 1

    if ! ust_extract_api_tar "$_bundle" "$API_NEW" api; then
        log "bundle failed member validation or extraction"
        rm -rf "$API_NEW"
        return 1
    fi
    if [ ! -f "${API_NEW}/api/main.py" ]; then
        log "bundle has no api/main.py - init.d/gadnet would refuse to start"
        rm -rf "$API_NEW"
        return 1
    fi
    return 0
}

swap_in_new_tree() {
    _tree_id="$1"

    printf '%s\n' "$_tree_id" > "${API_NEW}/${TREE_ID_FILE}" || return 1

    rm -rf "$API_PREV"
    mv "$API_DIR" "$API_PREV" || return 1
    if ! mv "${API_NEW}/api" "$API_DIR"; then
        mv "$API_PREV" "$API_DIR" 2>/dev/null || true
        return 1
    fi
    rm -rf "$API_NEW"
    sync 2>/dev/null || true
    return 0
}

swap_back_previous_tree() {
    _sb_tree_id="${1:-}"

    if [ -d "$API_PREV" ]; then
        rm -rf "${API_DIR}.failed"
        mv "$API_DIR" "${API_DIR}.failed" 2>/dev/null || true
        if mv "$API_PREV" "$API_DIR"; then
            rm -rf "${API_DIR}.failed"
            sync 2>/dev/null || true
            return 0
        fi
        mv "${API_DIR}.failed" "$API_DIR" 2>/dev/null || true
    fi

    if [ -z "$_sb_tree_id" ]; then
        _sb_tree_id=$(ust_get "$STATE_FILE" applied_tree_id 2>/dev/null)
    fi
    case "$_sb_tree_id" in
        ''|*[!0-9A-Za-z.-]*) _sb_tree_id="" ;;
    esac
    _tar="${ROLLBACK_DIR}/api-${_sb_tree_id}.tar.gz"
    if [ -n "$_sb_tree_id" ] && [ -f "$_tar" ]; then
        log "restoring api tree from ${_tar}"
        rm -rf "$API_NEW"
        mkdir -p "$API_NEW" && chmod 0700 "$API_NEW" || return 1
        if ust_extract_api_tar "$_tar" "$API_NEW" api; then
            rm -rf "${API_DIR}.failed"
            mv "$API_DIR" "${API_DIR}.failed" 2>/dev/null || true
            if mv "${API_NEW}/api" "$API_DIR"; then
                rm -rf "${API_DIR}.failed"
                rm -rf "$API_NEW"
                sync 2>/dev/null || true
                return 0
            fi
            [ -e "$API_DIR" ] || mv "${API_DIR}.failed" "$API_DIR" 2>/dev/null || true
        fi
        rm -rf "$API_NEW"
    fi
    return 1
}

prune_rollbacks() {
    [ -d "$ROLLBACK_DIR" ] || return 0

    _keep="$RETAIN_ROLLBACKS"
    case "$_keep" in
        ''|*[!0-9]*) _keep=1 ;;
    esac
    [ "$_keep" -ge 1 ] || _keep=1
    [ "$_keep" -le 1 ] || _keep=1

    _pr_live=$(cat "${API_DIR}/.gadnet-tree-id" 2>/dev/null)
    case "$_pr_live" in ''|*[!0-9A-Za-z.-]*) _pr_live="" ;; esac
    if [ -n "$_pr_live" ] && [ -f "${ROLLBACK_DIR}/api-${_pr_live}.tar.gz" ]; then
        _pr_keep="${ROLLBACK_DIR}/api-${_pr_live}.tar.gz"
    else
        _pr_keep=""
    fi

    _total=0
    for _tar in "$ROLLBACK_DIR"/api-*.tar.gz; do
        [ -f "$_tar" ] || continue
        _total=$((_total + 1))
    done

    _drop=$((_total - _keep))
    if [ "$_drop" -gt 0 ]; then
        _i=0
        for _tar in "$ROLLBACK_DIR"/api-*.tar.gz; do
            [ -f "$_tar" ] || continue
            _i=$((_i + 1))
            if [ -n "$_pr_keep" ]; then
                [ "$_tar" != "$_pr_keep" ] || continue
            else
                [ "$_i" -le "$_drop" ] || break
            fi
            _id=$(basename "$_tar" .tar.gz)
            _id="${_id#api-}"
            drop_rollback_material "$_id"
            log "pruned rollback tree ${_id}"
        done
    fi

    prune_apply_logs
    rm -rf "$VERIFIED_DIR" 2>/dev/null || true
    return 0
}

drop_rollback_material() {
    _drm_id="$1"
    case "$_drm_id" in ''|*[!0-9A-Za-z.-]*) return 0 ;; esac
    rm -f "${ROLLBACK_DIR}/api-${_drm_id}.tar.gz" "${ROLLBACK_DIR}/api-${_drm_id}.contains" \
        "${ROLLBACK_DIR}/system-conf-${_drm_id}.env" "${ROLLBACK_DIR}/system-conf-${_drm_id}.added" \
        "${ROLLBACK_DIR}/scripts-${_drm_id}.tar.gz" "${ROLLBACK_DIR}/scripts-${_drm_id}.applied"
    rm -rf "${ROLLBACK_DIR}/hostname-${_drm_id}"
    sp_drop_material "$_drm_id"
}

prune_apply_logs() {
    case "$LOG_RETAIN_DAYS" in ''|*[!0-9]*) return 0 ;; esac
    if [ -d "$LOG_DIR" ]; then
        find "$LOG_DIR" -name 'apply-*.log' -type f \
            -mtime "+${LOG_RETAIN_DAYS}" -exec rm -f {} \; 2>/dev/null || true
    fi
    return 0
}

rollback_entry_id() {
    _rei=$(basename "$1")
    case "$_rei" in
        api-*.tar.gz) _rei="${_rei#api-}"; _rei="${_rei%.tar.gz}" ;;
        api-*.contains) _rei="${_rei#api-}"; _rei="${_rei%.contains}" ;;
        scripts-*.tar.gz) _rei="${_rei#scripts-}"; _rei="${_rei%.tar.gz}" ;;
        scripts-*.applied) _rei="${_rei#scripts-}"; _rei="${_rei%.applied}" ;;
        system-conf-*.env) _rei="${_rei#system-conf-}"; _rei="${_rei%.env}" ;;
        system-conf-*.added) _rei="${_rei#system-conf-}"; _rei="${_rei%.added}" ;;
        hostname-*) _rei="${_rei#hostname-}" ;;
        deps-*) _rei="${_rei#deps-}" ;;
        *) _rei="" ;;
    esac
    case "$_rei" in *[!0-9A-Za-z.-]*) _rei="" ;; esac
    printf '%s\n' "$_rei"
}

reap_stale_apply_material() {
    rm -rf "$API_NEW" "$SCRIPTS_NEW" "$VERIFIED_DIR" 2>/dev/null || true
    sp_clean_stage
    [ -d "$ROLLBACK_DIR" ] || return 0
    _rsm_live=$(cat "${API_DIR}/.gadnet-tree-id" 2>/dev/null)
    _rsm_applied=$(ust_get "$STATE_FILE" applied_tree_id 2>/dev/null)
    for _rsm_entry in "$ROLLBACK_DIR"/*; do
        [ -e "$_rsm_entry" ] || continue
        _rsm_id=$(rollback_entry_id "$_rsm_entry")
        [ -n "$_rsm_id" ] || continue
        [ "$_rsm_id" != "$_rsm_live" ] || continue
        [ "$_rsm_id" != "$_rsm_applied" ] || continue
        [ -e "$_rsm_entry" ] || continue
        drop_rollback_material "$_rsm_id"
        log "removed leftover rollback material ${_rsm_id}"
    done
    return 0
}

free_kb() {
    df -Pk "$1" 2>/dev/null | awk 'NR==2 {print $4}'
}

used_kb() {
    _uk=$(du -sk "$1" 2>/dev/null | awk '{print $1}')
    case "$_uk" in ''|*[!0-9]*) _uk=0 ;; esac
    printf '%s\n' "$_uk"
}

ensure_apply_space() {
    _eas_bundle="$1"
    case "$MIN_FREE_MB" in ''|*[!0-9]*) MIN_FREE_MB=256 ;; esac
    _eas_bundle_kb=$(used_kb "$_eas_bundle")
    _eas_tree_kb=$(used_kb "$API_DIR")
    _eas_scripts_kb=$(used_kb "${GADNET_HOME}/scripts")
    _eas_need=$((2 * _eas_bundle_kb + 2 * _eas_tree_kb + _eas_scripts_kb + MIN_FREE_MB * 1024))
    _eas_free=$(free_kb "$ROOT_DIR")
    case "$_eas_free" in
        ''|*[!0-9]*)
            log "free space on ${ROOT_DIR} could not be measured; continuing"
            return 0
            ;;
    esac
    if [ "$_eas_free" -lt "$_eas_need" ]; then
        _eas_msg="not enough free space for the update: needs $(( (_eas_need + 1023) / 1024 )) MB including a ${MIN_FREE_MB} MB reserve, $(( _eas_free / 1024 )) MB free"
        log "$_eas_msg"
        ust_set "$STATE_FILE" last_error "$_eas_msg"
        return 1
    fi
    return 0
}

apply_request_current() {
    [ "$(ust_get "$STATE_FILE" phase)" = scheduled ] &&
        [ "$(ust_get "$STATE_FILE" target_version)" = "$1" ]
}

begin_scheduled_apply() (
    flock -x 7 || return 1
    apply_request_current "$1" || return 2
    _asa_now=$(date -u +%Y-%m-%dT%H:%M:%S+00:00) || return 1
    ust_set "$STATE_FILE" previous_version "$2" &&
        ust_set "$STATE_FILE" last_apply_at "$_asa_now" &&
        ust_set "$STATE_FILE" updated_at "$_asa_now" &&
        ust_set "$STATE_FILE" phase applying_swap || return 1
) 7< "$STAGING_DIR"

boot_save_clock() {
    IFS=' ' read -r _uptime _idle < /proc/uptime || return 1
    printf '%s\n' "${_uptime%%.*}"
}

ensure_boot_commit_space() {
    _ebs_target="${1:-}"
    _ebs_helper="${GADNET_HOME}/scripts/security/gadnet-priv.sh"
    _ebs_waited=0
    _ebs_saw_busy=0
    [ -x "$_ebs_helper" ] && ust_trusted_path "$_ebs_helper" || return 0
    if [ -z "${_boot_save_deadline:-}" ] && _ebs_now=$(boot_save_clock); then
        _boot_save_deadline=$((_ebs_now + BOOT_SAVE_WAIT))
    fi
    while :; do
        if [ -n "$_ebs_target" ] && ! apply_request_current "$_ebs_target"; then
            return 2
        fi
        _ebs_metadata=$("$_ebs_helper" verify_boot_config --space 8>&-) || _ebs_metadata=""
        if [ -n "$_ebs_target" ] && ! apply_request_current "$_ebs_target"; then
            return 2
        fi
        if [ "$_ebs_metadata" = busy ]; then
            _ebs_saw_busy=1
        else
            _ebs_numbers=$(printf '%s\n' "$_ebs_metadata" | awk '
                NR == 1 && /^archive_bytes=[1-9][0-9]* free_kib=[0-9]+ required_kib=[1-9][0-9]*$/ {
                    sub(/^free_kib=/, "", $2)
                    sub(/^required_kib=/, "", $3)
                    if (length($2) <= 16 && length($3) <= 16) numbers = $2 " " $3
                }
                END { if (NR == 1) print numbers }
            ')
            [ -z "$_ebs_numbers" ] || break
            [ "$_ebs_saw_busy" -ne 0 ] || return 0
        fi
        _ebs_remaining=$((BOOT_SAVE_WAIT - ${_boot_save_waited:-0}))
        if [ -n "${_boot_save_deadline:-}" ] && _ebs_now=$(boot_save_clock); then
            _ebs_wall_remaining=$((_boot_save_deadline - _ebs_now))
            [ "$_ebs_remaining" -le "$_ebs_wall_remaining" ] ||
                _ebs_remaining=$_ebs_wall_remaining
        fi
        if [ "$_ebs_remaining" -le 0 ]; then
            _ebs_error="a signed boot archive save is already in progress"
            if [ "$_ebs_metadata" != busy ]; then
                _ebs_error="could not confirm free space after a signed boot archive save"
            fi
            log "$_ebs_error after waiting ${_boot_save_waited:-0}s across boot-space checks"
            ust_set "$STATE_FILE" last_error "$_ebs_error"
            return 1
        fi
        [ "$_ebs_waited" -ne 0 ] || log "waiting for the signed boot archive save to finish"
        _ebs_delay=3
        [ "$_ebs_remaining" -ge "$_ebs_delay" ] || _ebs_delay=$_ebs_remaining
        sleep "$_ebs_delay"
        _ebs_waited=$((_ebs_waited + _ebs_delay))
        _boot_save_waited=$((${_boot_save_waited:-0} + _ebs_delay))
    done
    _ebs_free=${_ebs_numbers%% *}
    _ebs_required=${_ebs_numbers##* }
    if [ "$_ebs_free" -lt "$_ebs_required" ]; then
        _ebs_error="not enough free space to save the boot archive: needs ${_ebs_required} KiB, ${_ebs_free} KiB free"
        log "$_ebs_error"
        ust_set "$STATE_FILE" last_error "$_ebs_error"
        return 1
    fi
    return 0
}

abandon_attempt() {
    _aa_id="$1"
    log "$2"
    sp_rollback "$_aa_id" || true
    drop_rollback_material "$_aa_id"
    rm -rf "$API_NEW" "$SCRIPTS_NEW" "$VERIFIED_DIR" 2>/dev/null || true
    sp_clean_stage
    _aa_live=$(cat "${API_DIR}/.gadnet-tree-id" 2>/dev/null)
    case "$_aa_live" in *[!0-9A-Za-z.-]*) _aa_live="" ;; esac
    ust_set "$STATE_FILE" applied_tree_id "$_aa_live" 2>/dev/null || true
    ust_set_phase "$STATE_FILE" idle
    return 1
}

request_apkovl_commit() {
    mkdir -p /run/gadnet 2>/dev/null || true
    rm -f "$COMMIT_RESULT"
    : > "$COMMIT_REQUEST"

    _waited=0
    while [ "$_waited" -lt "$COMMIT_WAIT" ]; do
        if [ -f "$COMMIT_RESULT" ]; then
            _result=$(cat "$COMMIT_RESULT" 2>/dev/null)
            [ "$_result" = "ok" ] && return 0
            log "apkovl commit reported: ${_result}"
            return 1
        fi
        sleep 3
        _waited=$((_waited + 3))
    done

    log "apkovl commit did not complete within ${COMMIT_WAIT}s"
    return 1
}

rollback_app() {
    _reason="$1"
    _rb_tree_id="${2:-}"
    log "rolling back: ${_reason}"
    ust_set "$STATE_FILE" last_error "$_reason" 2>/dev/null || true
    ust_set_phase "$STATE_FILE" rolling_back

    if ! swap_back_previous_tree "$_rb_tree_id"; then
        die_unrecoverable "could not restore the previous api tree: ${_reason}"
    fi

    if [ -n "$_rb_tree_id" ]; then
        if sp_touches_venv "$_rb_tree_id"; then
            stop_venv_services
        fi
        sp_rollback "$_rb_tree_id" \
            || die_unrecoverable "could not restore the previous Python libraries: ${_reason}"
    fi

    if [ -n "$_rb_tree_id" ] && ! restore_scripts_tree "$_rb_tree_id"; then
        [ -z "${3:-}" ] || die_unrecoverable "previous API restored but its scripts could not be restored"
        log "warning: scripts tree could not be restored; it carries this release's overlay"
        _reason="${_reason}; scripts tree not restored"
        ust_set "$STATE_FILE" last_error "$_reason" 2>/dev/null || true
    fi

    if [ -n "$_rb_tree_id" ] && ! restore_router_hostname "$_rb_tree_id"; then
        log "warning: the router hostname rename could not be undone"
    fi

    if [ -n "$_rb_tree_id" ] && ! restore_system_conf_keys "$_rb_tree_id"; then
        log "warning: keys appended to system.conf by this update could not be removed"
    fi

    _rb_on_disk=$(cat "${API_DIR}/.gadnet-tree-id" 2>/dev/null)

    _prev=${3:-$(ust_get "$STATE_FILE" previous_version 2>/dev/null)}
    if [ -n "$_prev" ] && ust_valid_version "$_prev"; then
        set_version_keys "$_prev" || log "warning: could not restore version keys"
    else
        log "warning: previous_version '${_prev}' is not a release version; keys not restored"
        _prev=""
    fi

    if [ -n "${3:-}" ]; then
        pause_automatic_updates \
            || die_unrecoverable "could not pause automatic updates after manual rollback"
    fi
    run_restart_helper 2

    if [ -n "$_prev" ] && ! probe_ready "$_prev"; then
        die_unrecoverable "rolled back to ${_prev} but the service did not come up"
    fi

    ust_set "$STATE_FILE" applied_tree_id "$_rb_on_disk" || die_unrecoverable "could not record restored tree"
    if [ -n "${3:-}" ]; then
        ust_set "$STATE_FILE" last_error ""
        ust_set_phase "$STATE_FILE" idle
    else
        ust_set_phase "$STATE_FILE" rolled_back
    fi

    if ! request_apkovl_commit; then
        die_unrecoverable "previous release restored, but saving it to the boot overlay failed"
    fi
    log "rollback complete"
    reap_stale_apply_material
    return 0
}

manual_rollback_candidate() {
    _mr_id=$(cat "${API_DIR}/.gadnet-tree-id" 2>/dev/null) || return 1
    case "$_mr_id" in ''|*[!0-9A-Za-z.-]*) return 1 ;; esac
    for _mr_path in "$ROOT_DIR" "$ROLLBACK_DIR" \
        "${ROLLBACK_DIR}/api-${_mr_id}.tar.gz" \
        "${ROLLBACK_DIR}/scripts-${_mr_id}.tar.gz" \
        "${ROLLBACK_DIR}/system-conf-${_mr_id}.env"; do
        _apply_path_trusted "$_mr_path" || return 1
    done
    _mr_version=$(sed -n 's/^GADNET_VERSION=//p' "${ROLLBACK_DIR}/system-conf-${_mr_id}.env")
    ust_valid_version "$_mr_version" || return 1
    ust_version_gt "$(current_version)" "$_mr_version" || return 1
    sp_rollback_ready "$_mr_id" || return 1
    return 0
}

rollback_status() {
    if manual_rollback_candidate; then
        printf '{"available":true,"version":"%s"}\n' "$_mr_version"
    else
        printf '{"available":false,"version":null}\n'
    fi
}

pause_automatic_updates() {
    sed -i -e 's/^export UPDATE_AUTO_SECURITY=.*/export UPDATE_AUTO_SECURITY="false"/' \
        -e 's/^export UPDATE_AUTO_FEATURE=.*/export UPDATE_AUTO_FEATURE="false"/' "$SYSTEM_CONF" \
        || return 1
    for _pause_key in UPDATE_AUTO_SECURITY UPDATE_AUTO_FEATURE; do
        grep -q "^export ${_pause_key}=" "$SYSTEM_CONF" \
            || printf 'export %s="false"\n' "$_pause_key" >> "$SYSTEM_CONF" \
            || return 1
    done
}

_mr_refuse() {
    log "manual rollback refused: $1"
    ust_set "$STATE_FILE" last_error "$1" 2>/dev/null || true
    ust_set_phase "$STATE_FILE" idle 2>/dev/null || true
    return 1
}

manual_rollback() {
    if ! manual_rollback_candidate; then
        _mr_refuse "No local rollback copy is available for this release."
        return 1
    fi
    ust_tar_members_ok "${ROLLBACK_DIR}/api-${_mr_id}.tar.gz" api \
        || { _mr_refuse "The local rollback copy of the application is damaged."; return 1; }
    ust_tar_members_ok "${ROLLBACK_DIR}/scripts-${_mr_id}.tar.gz" scripts relaxed \
        || { _mr_refuse "The local rollback copy of the scripts is damaged."; return 1; }
    if [ -e "$API_PREV" ]; then
        _mr_refuse "A temporary previous tree still exists; rollback refused."
        return 1
    fi
    if ! { ust_set "$STATE_FILE" previous_version "$_mr_version" \
            && ust_set "$STATE_FILE" target_version "$_mr_version" \
            && ust_set "$STATE_FILE" applied_tree_id "$_mr_id" \
            && ust_set "$STATE_FILE" available_version ""; }; then
        _mr_refuse "Could not record the rollback request."
        return 1
    fi

    _mr_conf_copy=$(mktemp "${ROOT_DIR}/system.conf.XXXXXX") \
        || { _mr_refuse "Could not stage the configuration for rollback."; return 1; }
    cp -p "$SYSTEM_CONF" "$_mr_conf_copy" \
        || { rm -f "$_mr_conf_copy"; _mr_refuse "Could not stage the configuration for rollback."; return 1; }
    if ! pause_automatic_updates; then
        cp -p "$_mr_conf_copy" "$SYSTEM_CONF" 2>/dev/null || true
        rm -f "$_mr_conf_copy"
        _mr_refuse "Could not pause automatic updates; rollback refused."
        return 1
    fi
    ust_set_phase "$STATE_FILE" rolling_back
    if command -v doas_retired_restore >/dev/null 2>&1; then
        doas_retired_restore "$DOAS_CONF" "${GADNET_HOME}/scripts/deployment/doas-retired.conf" \
            "${DOAS_CONF}.gadnet-retired" "${GADNET_DOAS_BIN:-/usr/bin/doas}" \
            || log "warning: old doas permits not restored; the previous release may lack DNS and power control"
    fi
    if ! request_apkovl_commit; then
        cp -p "$_mr_conf_copy" "$SYSTEM_CONF" 2>/dev/null || true
        rm -f "$_mr_conf_copy"
        _mr_refuse "Could not save the rollback intent to the boot overlay; nothing was changed."
        return 1
    fi
    rm -f "$_mr_conf_copy"
    rollback_app "Manual rollback requested by administrator" "$_mr_id" "$_mr_version"
}

apply_app_track() {
    _boot_save_waited=0
    _boot_save_deadline=""
    _target=$(ust_get "$STATE_FILE" target_version 2>/dev/null)
    if [ -z "$_target" ]; then
        log "no target_version recorded; nothing to apply"
        return 0
    fi

    _phase=$(ust_get "$STATE_FILE" phase 2>/dev/null)
    if [ "$_phase" != "scheduled" ]; then
        log "phase is '${_phase}', not 'scheduled'; leaving ${_target} unapplied"
        return 0
    fi

    if ! ust_valid_version "$_target"; then
        log "target_version '${_target}' is not a release version; refusing"
        ust_set "$STATE_FILE" last_error "target_version is not a valid release version"
        ust_set_phase "$STATE_FILE" idle
        return 1
    fi

    _bundle="${BUNDLE_DIR}/api-${_target}.tar.gz"
    if [ ! -f "$_bundle" ]; then
        log "no staged bundle for ${_target}"
        ust_set "$STATE_FILE" last_error "staged bundle missing for ${_target}"
        ust_set_phase "$STATE_FILE" pending_approval
        return 1
    fi

    _from=$(current_version)
    if ust_valid_version "$_from" && ! ust_version_gt "$_target" "$_from"; then
        log "target ${_target} is not newer than the installed ${_from}; refusing"
        ust_set "$STATE_FILE" last_error "target ${_target} is not newer than installed ${_from}"
        ust_set_phase "$STATE_FILE" idle
        return 1
    fi

    ensure_root_dir || die_unrecoverable "root staging ${ROOT_DIR} is not a 0700 directory owned by uid $(id -u)"

    reap_stale_apply_material
    if ! ensure_apply_space "$_bundle"; then
        ust_set_phase "$STATE_FILE" pending_approval
        return 1
    fi
    if ensure_boot_commit_space "$_target"; then
        :
    else
        case "$?" in
            2) log "scheduled update changed while waiting for the boot archive"; return 0 ;;
            *) ust_set_phase "$STATE_FILE" pending_approval; return 1 ;;
        esac
    fi

    _verified=$(verify_and_stage_bundle "$_bundle") || {
        apply_request_current "$_target" || return 0
        ust_set "$STATE_FILE" last_error "bundle signature did not verify"
        ust_set_phase "$STATE_FILE" pending_approval
        return 1
    }
    if begin_scheduled_apply "$_target" "$_from"; then
        :
    else
        _apply_started=$?
        rm -rf "$VERIFIED_DIR"
        if [ "$_apply_started" -eq 2 ]; then
            log "scheduled update changed while verifying the bundle"
            return 0
        fi
        log "could not record the start of the scheduled update"
        return 1
    fi

    _tree_id="$(date -u +%Y%m%dT%H%M%SZ)-${_target}"

    log "applying ${_from} -> ${_target} (tree ${_tree_id})"

    snapshot_current_tree "$_tree_id" \
        || { abandon_attempt "$_tree_id" "snapshot failed; nothing changed"; return 1; }

    ust_set "$STATE_FILE" applied_tree_id "$_tree_id"

    extract_bundle "$_verified" \
        || { abandon_attempt "$_tree_id" "extract failed; nothing changed"; return 1; }
    take_scripts_overlay \
        || { abandon_attempt "$_tree_id" "could not stage the scripts overlay; nothing changed"; return 1; }
    take_shipped_system_conf \
        || { abandon_attempt "$_tree_id" "could not stage the release system.conf; nothing changed"; return 1; }
    take_system_requirements \
        || { abandon_attempt "$_tree_id" "could not stage the release requirements; nothing changed"; return 1; }
    if ! prepare_system_payload "$_tree_id" "$_target"; then
        abandon_attempt "$_tree_id" "libraries refused: ${SP_ERROR:-see the log}" || true
        ust_set "$STATE_FILE" last_error "${SP_ERROR:-the new system libraries could not be prepared}"
        ust_set_phase "$STATE_FILE" pending_approval
        return 1
    fi

    if ! ensure_boot_commit_space; then
        abandon_attempt "$_tree_id" "startup persistence preflight refused; nothing changed" || true
        ust_set_phase "$STATE_FILE" pending_approval
        return 1
    fi

    if [ -n "${SP_VENV_NEEDED:-}" ]; then
        stop_venv_services
    else
        rc-service gadnet stop >/dev/null 2>&1 8>&- || true
    fi

    if ! swap_in_new_tree "$_tree_id"; then
        rollback_app "tree swap failed" "$_tree_id"
        return 1
    fi
    if ! sp_swap_venv "$_tree_id"; then
        rollback_app "the new Python libraries could not be installed" "$_tree_id"
        return 1
    fi
    if ! apply_scripts_overlay "$_tree_id"; then
        rollback_app "scripts overlay could not be installed" "$_tree_id"
        return 1
    fi
    if ! merge_shipped_system_conf "$_tree_id"; then
        rollback_app "could not add this release's new keys to system.conf" "$_tree_id"
        return 1
    fi
    if ! migrate_router_hostname "$_tree_id"; then
        rollback_app "could not rename the router hostname" "$_tree_id"
        return 1
    fi
    if ! set_version_keys "$_target"; then
        rollback_app "could not update version keys in system.conf" "$_tree_id"
        return 1
    fi
    ust_set_phase "$STATE_FILE" restarting
    run_restart_helper 2

    ust_set_phase "$STATE_FILE" probing
    if ! probe_ready "$_target" network; then
        rollback_app "service did not become ready on ${_target}" "$_tree_id"
        return 1
    fi

    ust_set_phase "$STATE_FILE" awaiting_commit
    if ! request_apkovl_commit; then
        rollback_app "apkovl commit failed; an uncommitted tree would mix on the next boot" "$_tree_id"
        return 1
    fi

    ust_set "$STATE_FILE" last_error ""
    ust_set_phase "$STATE_FILE" committed
    log "update to ${_target} committed"

    rm -rf "$API_PREV"
    prune_rollbacks
    sp_clean_stage
    rm -f "${BUNDLE_DIR}/system-${_target}.tar.gz" \
        "${BUNDLE_DIR}/system-${_target}.tar.gz.verified" \
        "${BUNDLE_DIR}/api-${_target}.tar.gz" \
        "${BUNDLE_DIR}/api-${_target}.tar.gz.slhdsa.sig" \
        "${BUNDLE_DIR}/api-${_target}.tar.gz.verified" 2>/dev/null || true
    ust_set_phase "$STATE_FILE" idle
    return 0
}

if [ "${GADNET_UPDATE_APPLY_LIB_ONLY:-0}" != "1" ]; then

if [ "$TRACK" = "rollback-status" ]; then
    rollback_status
    exit 0
fi

ensure_root_dir || refuse_untrusted "$ROOT_DIR"
ust_ensure_service_dir "$STAGING_DIR" || true
ust_ensure_service_dir "$BUNDLE_DIR" || true
mkdir -p /var/run/gadnet 2>/dev/null || true
ust_init "$STATE_FILE" || exit 1

if [ "$UPDATE_ENABLED" != "true" ] && [ "$TRACK" != "rollback" ]; then
    log "UPDATE_ENABLED is not true; exiting without changes"
    exit 0
fi

open_apply_lock || exit 1
if ! flock -n 8; then
    log "another update run holds the lock; exiting"
    exit 0
fi
prune_apply_logs

case "$TRACK" in
    rollback)
        manual_rollback
        RC=$?
        if [ "$RC" -ne 0 ] && [ "$(ust_get "$STATE_FILE" phase)" != "failed_unrecoverable" ]; then
            ust_set "$STATE_FILE" last_error "Local rollback was refused; check the update log."
            ust_set_phase "$STATE_FILE" idle
        fi
        ;;
    app)
        apply_app_track
        RC=$?
        ;;
    window)
        apply_app_track
        RC=$?
        if [ -x /usr/local/sbin/gadnet-apk-update.sh ]; then
            /usr/local/sbin/gadnet-apk-update.sh 8>&- || RC=$?
        fi
        ;;
    *)
        echo "usage: $0 [app|window|rollback|rollback-status]" >&2
        exit 2
        ;;
esac

exit "$RC"

fi
