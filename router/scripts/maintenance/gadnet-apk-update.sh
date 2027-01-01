#!/bin/sh

set -u

GADNET_HOME="${GADNET_HOME:-/opt/gadnet}"
SYSTEM_CONF="/etc/gadnet/system.conf"

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file "$SYSTEM_CONF" || true
fi

STAGING_DIR="${UPDATE_STAGING_DIR:-/var/lib/gadnet/updates}"
STATE_FILE="${STAGING_DIR}/state.json"
ROOT_DIR="${UPDATE_ROOT_STAGING_DIR:-/var/lib/gadnet-update}"
APK_DIR="${ROOT_DIR}/apk"
ROLLBACK_REPO="${APK_DIR}/rollback"
LOG="${ROOT_DIR}/log/security-updates.log"

AUTO_REBOOT="${UPDATE_AUTO_REBOOT:-true}"
BACKGROUND_UPGRADE="${APK_BACKGROUND_UPGRADE:-false}"
RELEASE_APKS="${GADNET_HOME}/scripts/lib/security-apk"
NEVER_AUTO="${APK_REBOOT_REQUIRED_PACKAGES:-musl musl-utils busybox busybox-binsh linux-rpi linux-firmware raspberrypi-bootloader}"
RESTART_MAP="${APK_RESTART_MAP:-}"

APK_WORLD="${APK_WORLD_FILE:-/etc/apk/world}"
PROC_ROOT="${APK_PROC_ROOT:-/proc}"
INITD_DIR="${APK_INITD_DIR:-/etc/init.d}"
MODULES_ROOT="${APK_MODULES_ROOT:-/lib/modules}"

REDIS_CREDENTIALS_FILE="${APK_HEALTH_REDIS_CREDENTIALS:-/etc/gadnet/config.env}"

IGNORE_ARGS="--ignore redis --ignore redis-openrc"
HELD_IGNORE_ARGS="$IGNORE_ARGS"
for _p in $NEVER_AUTO; do
    IGNORE_ARGS="$IGNORE_ARGS --ignore $_p"
done
CHECK_IGNORE_ARGS="$IGNORE_ARGS"

_apk_lib_trusted() {
    _alt="$1"
    [ -f "$_alt" ] || return 1
    [ ! -L "$_alt" ] || return 1
    _alt_me=$(id -u)
    for _alt_p in "$_alt" "$(dirname "$_alt")"; do
        [ ! -L "$_alt_p" ] || return 1
        _alt_st=$(stat -c '%u %a' "$_alt_p" 2>/dev/null) || return 1
        [ "${_alt_st%% *}" = "$_alt_me" ] || return 1
        _alt_mode=${_alt_st##* }
        _alt_go=${_alt_mode#"${_alt_mode%??}"}
        case "${_alt_go%?}" in 2|3|6|7) return 1 ;; esac
        case "${_alt_go#?}" in 2|3|6|7) return 1 ;; esac
    done
    return 0
}

# shellcheck source=scripts/lib/update-state.sh
if _apk_lib_trusted "${GADNET_HOME}/scripts/lib/update-state.sh"; then
    . "${GADNET_HOME}/scripts/lib/update-state.sh"
else
    ust_set()        { :; }
    ust_set_bool()   { :; }
    ust_set_phase()  { :; }
    ust_init()       { :; }
    ust_ensure_service_dir() { :; }
    ust_ensure_key() { :; }
fi

log() {
    printf '[%s] %s\n' "$(date -u '+%Y-%m-%d %H:%M:%S %Z')" "$*" >> "$LOG" 2>/dev/null || true
    logger -t gadnet-apk-update "$*" 2>/dev/null || true
}

apk_state_init() {
    ust_ensure_service_dir "$STAGING_DIR" 2>/dev/null || true
    ust_init "$STATE_FILE" 2>/dev/null || true
    for _asi_key in apk_available apk_changed apk_held_back apk_last_error apk_last_result apk_last_run_at apk_stale_processes; do
        ust_ensure_key "$STATE_FILE" "$_asi_key" '""' 2>/dev/null || true
    done
    ust_ensure_key "$STATE_FILE" apk_reboot_required false 2>/dev/null || true
}

apk_record() {
    ust_set "$STATE_FILE" apk_last_run_at "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" 2>/dev/null || true
    ust_set "$STATE_FILE" apk_last_result "$1" 2>/dev/null || true
    ust_set "$STATE_FILE" apk_last_error "${2:-}" 2>/dev/null || true
    if [ $# -ge 3 ]; then
        ust_set "$STATE_FILE" apk_changed "$3" 2>/dev/null || true
    fi
}

mkdir -p "$ROOT_DIR" 2>/dev/null && chmod 0700 "$ROOT_DIR" 2>/dev/null || true
mkdir -p "$(dirname "$LOG")" "$APK_DIR" "$ROLLBACK_REPO" 2>/dev/null || true
if [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt 1048576 ]; then
    mv -f "$LOG" "${LOG}.1" 2>/dev/null || true
fi

_enabled="${SECURITY_UPDATES_ENABLED:-true}"
if [ "$_enabled" != "true" ]; then
    log "Security updates disabled (SECURITY_UPDATES_ENABLED=false) - skipping"
    apk_state_init
    apk_record disabled
    exit 0
fi

STALE_MAP_RE=' /(usr/)?(lib|bin|sbin)[^ ]* \(deleted\)$'

deleted_maps_holders() {
    for _maps in "$PROC_ROOT"/[0-9]*/maps; do
        [ -r "$_maps" ] || continue
        if grep -Eq "$STALE_MAP_RE" "$_maps" 2>/dev/null; then
            cat "${_maps%/maps}/comm" 2>/dev/null
        fi
    done | sort -u
}

restart_mapped_services() {
    for _rms_svc in $1; do
        [ "$_rms_svc" = "gadnet" ] && continue
        if [ ! -x "${INITD_DIR}/${_rms_svc}" ]; then
            log "  ${_rms_svc} is not installed - no restart needed"
            continue
        fi
        case " ${2:-} " in
            *" ${_rms_svc} "*) ;;
            *)
                if ! rc-service "$_rms_svc" status >/dev/null 2>&1; then
                    log "  ${_rms_svc} is not running - left stopped"
                    continue
                fi
                ;;
        esac
        log "Restarting ${_rms_svc}"
        rc-service "$_rms_svc" restart >> "$LOG" 2>&1 || log "  ${_rms_svc} restart failed"
    done
    case " $1 " in
        *" gadnet "*)
            log "Restarting gadnet last"
            "${GADNET_HOME}/scripts/service/gadnet-restart.sh" 2 >/dev/null 2>&1 || true
            ;;
    esac
}

kernel_modules_missing() {
    [ -d "${MODULES_ROOT}/$(uname -r)" ] || return 0
    return 1
}

HEALTH_WATCHED_SERVICES="${APK_HEALTH_SERVICES:-unbound redis dnsmasq gadnet}"

running_services_snapshot() {
    _rs_out=""
    for _rs_svc in ${1-$HEALTH_WATCHED_SERVICES}; do
        if rc-service "$_rs_svc" status >/dev/null 2>&1; then
            _rs_out="$_rs_out $_rs_svc"
        fi
    done
    printf '%s' "$_rs_out"
}

services_for_packages() {
    _pkgs="$1"
    _out=""
    for _pkg in $_pkgs; do
        for _entry in $RESTART_MAP; do
            _key=${_entry%%:*}
            _svcs=${_entry#*:}
            if [ "$_key" = "$_pkg" ]; then
                _out="$_out $(echo "$_svcs" | tr ',' ' ')"
            fi
        done
    done
    echo "$_out" | tr ' ' '\n' | grep -v '^$' | sort -u | tr '\n' ' '
}

parse_upgrade_candidates() {
    sed -n \
        -e 's/^([0-9]*\/[0-9]*)[[:space:]]*Upgrading[[:space:]][[:space:]]*\([^[:space:]][^[:space:]]*\).*/\1/p' \
        -e 's/^Upgrading[[:space:]][[:space:]]*\([^[:space:]][^[:space:]]*\).*/\1/p' \
        | sort -u | tr '\n' ' '
}

have_local_apkindex() {
    _hla_dirs="${APK_INDEX_DIRS:-}"
    if [ -z "$_hla_dirs" ]; then
        _hla_cache=$(readlink -f /etc/apk/cache 2>/dev/null || true)
        _hla_dirs="${_hla_cache:+$_hla_cache }/var/cache/apk"
    fi
    for _hla_d in $_hla_dirs; do
        # shellcheck disable=SC2086
        for _hla_f in "$_hla_d"/APKINDEX.*.tar.gz; do
            [ -f "$_hla_f" ] && return 0
        done
    done
    return 1
}

missing_rollback_specs() {
    _mrs=""
    for _mrs_nv in $1; do
        [ -f "${ROLLBACK_REPO}/${_mrs_nv}.apk" ] && continue
        _mrs_name="${_mrs_nv%-*}"
        _mrs_name="${_mrs_name%-*}"
        _mrs="$_mrs ${_mrs_name}=${_mrs_nv#"${_mrs_name}-"}"
    done
    printf '%s\n' "$_mrs"
}

local_apkindex_listing() {
    _lal_dirs="${APK_INDEX_DIRS:-}"
    if [ -z "$_lal_dirs" ]; then
        _lal_cache=$(readlink -f /etc/apk/cache 2>/dev/null || true)
        _lal_dirs="${_lal_cache:+$_lal_cache }/var/cache/apk"
    fi
    _lal=""
    for _lal_d in $_lal_dirs; do
        for _lal_f in "$_lal_d"/APKINDEX.*.tar.gz; do
            [ -f "$_lal_f" ] || continue
            _lal="$_lal $(basename "$_lal_f") ($(wc -c < "$_lal_f" | tr -d ' ') B, $(date -r "$_lal_f" '+%Y-%m-%d' 2>/dev/null || echo '?'))"
        done
    done
    printf '%s\n' "${_lal:- none}"
}

fetch_rollback_specs() {
    _pf_fetched=0
    _pf_rc=0
    # shellcheck disable=SC2086
    apk fetch --recursive --output "$ROLLBACK_REPO" $1 >"$_pf_err" 2>&1 || _pf_rc=$?
    _pf_requested=0
    for _pf_spec in $1; do
        _pf_requested=$((_pf_requested + 1))
        _pf_nv="${_pf_spec%%=*}-${_pf_spec#*=}"
        [ ! -f "${ROLLBACK_REPO}/${_pf_nv}.apk" ] || _pf_fetched=$((_pf_fetched + 1))
    done
    if [ "$_pf_rc" -eq 0 ] && [ "$_pf_fetched" -eq "$_pf_requested" ]; then
        return 0
    fi
    log "apk fetch (batch) failed verification (rc=${_pf_rc}, files=${_pf_fetched}/${_pf_requested}); apk $(apk --version 2>/dev/null | head -n 1); last lines:"
    if [ -s "$_pf_err" ]; then
        tail -n 10 "$_pf_err" 2>/dev/null | while IFS= read -r _pf_line; do
            log "  $_pf_line"
        done
    else
        log "  (apk printed nothing)"
    fi
    log "  index: $(have_local_apkindex && echo present || echo absent); repositories: $(tr '\n' ' ' < /etc/apk/repositories 2>/dev/null)"
    _pf_bad=""
    _pf_first_err=""
    for _spec in $1; do
        _nv="${_spec%%=*}-${_spec#*=}"
        [ -f "${ROLLBACK_REPO}/${_nv}.apk" ] && continue
        if apk fetch --recursive --output "$ROLLBACK_REPO" "$_spec" >"$_pf_err" 2>&1 \
            && [ -f "${ROLLBACK_REPO}/${_nv}.apk" ]; then
            _pf_fetched=$((_pf_fetched + 1))
        else
            _pf_bad="$_pf_bad $_spec"
            if [ -z "$_pf_first_err" ]; then
                _pf_first_err=$(tail -n 3 "$_pf_err" 2>/dev/null | tr '\n' ' ')
                _pf_first_err="${_spec}: ${_pf_first_err:-(apk printed nothing)}"
            fi
        fi
    done
    log "apk fetch (per package): ${_pf_fetched} fetched; unresolvable:${_pf_bad:- none}"
    [ -z "$_pf_first_err" ] || log "apk fetch (per package) first refusal: ${_pf_first_err}"
    [ "$_pf_fetched" -eq "$_pf_requested" ]
}

prefetch_rollback_apks() {
    mkdir -p "$ROLLBACK_REPO" || return 1

    _installed=$(apk info -v 2>/dev/null | sort)
    [ -n "$_installed" ] || return 1

    for _apk in "$ROLLBACK_REPO"/*.apk; do
        [ -f "$_apk" ] || continue
        _nv=$(basename "$_apk" .apk)
        printf '%s\n' "$_installed" | grep -qx "$_nv" || rm -f "$_apk"
    done

    for _apk in "$RELEASE_APKS"/*.apk; do
        [ -f "$_apk" ] || continue
        _nv=$(basename "$_apk" .apk)
        [ ! -f "${ROLLBACK_REPO}/${_nv}.apk" ] || continue
        printf '%s\n' "$_installed" | grep -qxF "$_nv" || continue
        _apk_lib_trusted "$_apk" || continue
        if cp "$_apk" "${ROLLBACK_REPO}/${_nv}.apk.new" 2>/dev/null \
            && mv -f "${ROLLBACK_REPO}/${_nv}.apk.new" "${ROLLBACK_REPO}/${_nv}.apk"; then
            log "Kept the release's own copy of ${_nv}"
        fi
    done

    _specs=$(missing_rollback_specs "$_installed")

    if [ -n "$_specs" ]; then
        _pf_err=$(mktemp "${ROOT_DIR}/fetch-err.XXXXXX" 2>/dev/null || echo "${ROOT_DIR}/fetch-err.$$")
        fetch_rollback_specs "$_specs"
        if [ "$_pf_fetched" -eq 0 ]; then
            log "apk fetch resolved nothing from the local index; index files: $(local_apkindex_listing)"
            _pf_probe="${_specs# }"
            _pf_probe="${_pf_probe%%=*}"
            log "  apk policy ${_pf_probe}: $(apk policy "$_pf_probe" 2>&1 | tr '\n' ' ')"
            if apk update >> "$LOG" 2>&1; then
                _specs=$(missing_rollback_specs "$_installed")
                log "Index refreshed - retrying the fetch for $(printf '%s\n' "$_specs" | wc -w | tr -d ' ') package(s)"
                [ -z "$_specs" ] || fetch_rollback_specs "$_specs"
            else
                log "apk update failed - no retry"
            fi
        fi
        rm -f "$_pf_err" 2>/dev/null || true
    fi

    _missing=""
    for _nv in $_installed; do
        [ -f "${ROLLBACK_REPO}/${_nv}.apk" ] && continue
        _name="${_nv%-*}"
        _name="${_name%-*}"
        _missing="$_missing $_name"
        IGNORE_ARGS="$IGNORE_ARGS --ignore $_name"
        HELD_IGNORE_ARGS="$HELD_IGNORE_ARGS --ignore $_name"
    done
    if [ -n "$_missing" ]; then
        log "No rollback material for:${_missing} - excluded from this upgrade"
        _n_installed=$(printf '%s\n' "$_installed" | grep -c .)
        _n_missing=$(printf '%s\n' "$_missing" | tr ' ' '\n' | grep -c .)
        if [ "$_n_missing" -ge "$_n_installed" ]; then
            log "ERROR: no rollback material for ANY of the ${_n_installed} installed packages - every upgrade is excluded this run"
            apk_record no_rollback_material \
                "no rollback material could be fetched; all ${_n_installed} packages excluded from upgrade"
            APK_RESULT_RECORDED=1
            return 1
        fi
    fi

    apk index -o "${ROLLBACK_REPO}/APKINDEX.tar.gz" "$ROLLBACK_REPO"/*.apk >/dev/null 2>&1 || return 1
    return 0
}

previous_version_of() {
    _pv_pkg="$1"
    sed -n "s/^${_pv_pkg}-\([0-9][^ ]*\)$/\1/p" "${APK_DIR}/before.list" | head -n 1
}

rollback_packages() {
    _pkgs="$1"
    log "Rolling back:${_pkgs}"

    _specs=""
    for _pkg in $_pkgs; do
        _ver=$(previous_version_of "$_pkg")
        if [ -z "$_ver" ]; then
            log "  no recorded previous version for ${_pkg} - cannot pin it"
            continue
        fi
        _specs="$_specs ${_pkg}=${_ver}"
    done
    [ -n "$_specs" ] || return 1

    # shellcheck disable=SC2086
    apk add --repository "$ROLLBACK_REPO" --allow-untrusted $_specs >> "$LOG" 2>&1
}

WORLD_SNAPSHOT="${APK_DIR}/world.before"

snapshot_apk_world() {
    rm -f "$WORLD_SNAPSHOT" 2>/dev/null || true
    if ! cp -p "$APK_WORLD" "$WORLD_SNAPSHOT" 2>/dev/null; then
        log "WARNING: could not snapshot ${APK_WORLD} - a rollback would leave its version pins behind"
        return 1
    fi
    return 0
}

restore_apk_world() {
    if [ ! -f "$WORLD_SNAPSHOT" ]; then
        log "WARNING: no world snapshot - ${APK_WORLD} may still pin rolled-back versions"
        return 1
    fi
    if cmp -s "$WORLD_SNAPSHOT" "$APK_WORLD"; then
        log "${APK_WORLD} unchanged by the rollback"
        return 0
    fi
    _raw_tmp="${APK_WORLD}.gadnet-restore.$$"
    if cp -p "$WORLD_SNAPSHOT" "$_raw_tmp" 2>/dev/null && mv -f "$_raw_tmp" "$APK_WORLD" 2>/dev/null; then
        log "Restored ${APK_WORLD} from the pre-upgrade snapshot (rollback version pins removed)"
        return 0
    fi
    rm -f "$_raw_tmp" 2>/dev/null || true
    log "ERROR: could not restore ${APK_WORLD} - rolled-back packages stay pinned until it is fixed by hand"
    return 1
}

SYNC_INITD="${GADNET_HOME}/scripts/deployment/sync-initd-from-gadnet-tree.sh"

restore_gadnet_initd() {
    if ! _apk_lib_trusted "$SYNC_INITD"; then
        log "init.d sync skipped: ${SYNC_INITD} missing or not root-owned"
        return 1
    fi
    /bin/sh "$SYNC_INITD" >> "$LOG" 2>&1 || {
        log "init.d sync reported an error"
        return 1
    }
    return 0
}

report_apk_new_files() {
    _ran_marker="$1"
    [ -f "$_ran_marker" ] || return 0
    _new=$(find /etc -name '*.apk-new' -newer "$_ran_marker" 2>/dev/null | sort | tr '\n' ' ')
    if [ -n "$_new" ]; then
        log "Configuration kept; package defaults saved beside it: ${_new}"
    fi
    return 0
}

redis_password() {
    [ -r "$REDIS_CREDENTIALS_FILE" ] || return 0
    _rp_pw=$(sed -n 's/^ZT_DB_REDIS_PASSWORD=//p' "$REDIS_CREDENTIALS_FILE" 2>/dev/null | head -n 1)
    [ -n "$_rp_pw" ] || _rp_pw=$(sed -n 's/^REDIS_PASSWORD=//p' "$REDIS_CREDENTIALS_FILE" 2>/dev/null | head -n 1)
    _rp_pw=$(printf '%s' "$_rp_pw" | tr -d '\r')
    case "$_rp_pw" in
        \"*\") _rp_pw=${_rp_pw#\"}; _rp_pw=${_rp_pw%\"} ;;
        \'*\') _rp_pw=${_rp_pw#\'}; _rp_pw=${_rp_pw%\'} ;;
    esac
    printf '%s' "$_rp_pw"
}

redis_answers() {
    _ra_pw=$(redis_password)
    if [ -n "$_ra_pw" ]; then
        _ra_reply=$(REDISCLI_AUTH="$_ra_pw" timeout 10 redis-cli \
            -h "${REDIS_HOST:-127.0.0.1}" -p "${REDIS_PORT:-6379}" ping 2>/dev/null | tr -d '\r[:space:]')
        unset _ra_pw
        [ "$_ra_reply" = "PONG" ] && return 0
        log "health: redis did not answer PONG to an authenticated ping (got: ${_ra_reply:-nothing})"
        return 1
    fi
    _ra_reply=$(timeout 10 redis-cli \
        -h "${REDIS_HOST:-127.0.0.1}" -p "${REDIS_PORT:-6379}" ping 2>&1)
    case "$_ra_reply" in
        *PONG*|*NOAUTH*|*"Authentication required"*)
            return 0 ;;
    esac
    log "health: redis is not answering (no credential readable in ${REDIS_CREDENTIALS_FILE}; liveness only)"
    return 1
}

unbound_answers() {
    if command -v dig >/dev/null 2>&1; then
        _ua_out=$(dig @"${UNBOUND_HOST:-127.0.0.1}" -p "${UNBOUND_PORT:-5353}" \
            localhost A +time=3 +tries=2 2>/dev/null)
        case "$_ua_out" in
            *"status: NOERROR"*) return 0 ;;
        esac
        return 1
    fi
    nslookup "${GADNET_HOSTNAME:-gadnet}" 127.0.0.1 >/dev/null 2>&1 \
        || nslookup example.com 127.0.0.1 >/dev/null 2>&1
}

composite_health_ok() {
    _was_running="${1:-}"

    for _hs_svc in $_was_running; do
        if ! rc-service "$_hs_svc" status >/dev/null 2>&1; then
            log "health: ${_hs_svc} was running before the upgrade and is not now"
            return 1
        fi
    done

    if rc-service unbound status >/dev/null 2>&1; then
        unbound_answers || { log "health: unbound is not resolving"; return 1; }
    fi
    if rc-service redis status >/dev/null 2>&1; then
        redis_answers || return 1
    fi
    wget -q -O /dev/null --no-check-certificate --timeout=5 \
        "https://127.0.0.1:${GADNET_PORT:-8443}/readyz" 2>/dev/null \
        || { log "health: /readyz did not answer"; return 1; }
    return 0
}

if [ "${GADNET_APK_UPDATE_LIB_ONLY:-0}" != "1" ]; then

log "Starting package update check"
apk_state_init

apk info -v 2>/dev/null | sort > "${APK_DIR}/before.list"
snapshot_apk_world || true
SERVICES_BEFORE=$(running_services_snapshot)
log "Running before the upgrade:${SERVICES_BEFORE:- (none)}"

if ! have_local_apkindex; then
    log "No local APKINDEX - refreshing the index before staging rollback material"
    if ! apk update >> "$LOG" 2>&1; then
        log "ERROR: apk update failed - cannot stage rollback material without an index"
        apk_record offline "the package index could not be downloaded"
        exit 0
    fi
fi

if ! prefetch_rollback_apks && { [ "$BACKGROUND_UPGRADE" = "true" ] || [ "${APK_RESULT_RECORDED:-0}" != "1" ]; }; then
    if [ "${APK_RESULT_RECORDED:-0}" = "1" ]; then
        log "Could not stage rollback packages (no rollback material; see the apk fetch lines above) - skipping this run"
    else
        log "Could not stage rollback packages (offline or no package list) - skipping this run"
    fi
    [ "${APK_RESULT_RECORDED:-0}" = "1" ] \
        || apk_record offline "rollback packages could not be staged"
    exit 0
fi

if ! apk update >> "$LOG" 2>&1; then
    log "ERROR: apk update failed - refusing to upgrade without a fresh index"
    apk_record offline "the package index could not be refreshed"
    exit 0
fi

# shellcheck disable=SC2086
_simulate=$(apk upgrade --simulate $IGNORE_ARGS 2>/dev/null)
_candidates=$(printf '%s\n' "$_simulate" | parse_upgrade_candidates)

# shellcheck disable=SC2086
_held_all=$(apk upgrade --simulate $HELD_IGNORE_ARGS 2>/dev/null | parse_upgrade_candidates)
_held_back=""
if [ -n "$_held_all" ]; then
    # shellcheck disable=SC2086
    printf '%s\n' $_held_all | grep -v '^$' | sort -u > "${APK_DIR}/held.all" 2>/dev/null
    # shellcheck disable=SC2086
    printf '%s\n' $_candidates | grep -v '^$' | sort -u > "${APK_DIR}/held.now" 2>/dev/null
    _held_back=$(comm -23 "${APK_DIR}/held.all" "${APK_DIR}/held.now" 2>/dev/null | tr '\n' ' ')
    rm -f "${APK_DIR}/held.all" "${APK_DIR}/held.now" 2>/dev/null || true
fi
if [ -n "$_held_back" ]; then
    log "Held back, needs a new image:${_held_back}"
fi
ust_set "$STATE_FILE" apk_held_back "$_held_back" 2>/dev/null || true

if [ "$BACKGROUND_UPGRADE" != "true" ]; then
    # shellcheck disable=SC2086
    _simulate=$(apk upgrade --simulate $CHECK_IGNORE_ARGS 2>/dev/null)
    _candidates=$(printf '%s\n' "$_simulate" | parse_upgrade_candidates)
    _candidates="${_candidates% }"
    if [ -z "$_candidates" ] && printf '%s\n' "$_simulate" | grep -qi 'upgrading'; then
        log "ERROR: apk reported upgrades but none could be parsed"
        apk_record parse_error "could not parse apk upgrade output"
        exit 4
    fi
    ust_set "$STATE_FILE" apk_available "$_candidates" 2>/dev/null || true
    apk cache clean >> "$LOG" 2>&1 || log "apk cache clean failed; the cache was left as it is"
    if [ -n "$_candidates" ]; then
        log "Waiting for the next GADNET release: ${_candidates}"
        apk_record available "" ""
    else
        log "No package upgrades available"
        apk_record no_updates "" ""
    fi
    exit 0
fi
ust_set "$STATE_FILE" apk_available "" 2>/dev/null || true

if [ -z "$_candidates" ]; then
    if printf '%s\n' "$_simulate" | grep -qi 'upgrading'; then
        log "ERROR: apk reported upgrades but none could be parsed - refusing to continue"
        printf '%s\n' "$_simulate" >> "$LOG" 2>/dev/null || true
        apk_record parse_error "could not parse apk upgrade output; no packages were upgraded"
        exit 4
    fi
    log "No package upgrades available"
    apk_record no_updates "" ""
    exit 0
fi
log "Candidates:${_candidates}"

_run_marker="${APK_DIR}/run.marker"
: > "$_run_marker" 2>/dev/null || true

_mapped_before=$(running_services_snapshot "$(services_for_packages "$_candidates")")

_upgrade_rc=0
# shellcheck disable=SC2086
apk upgrade $IGNORE_ARGS >> "$LOG" 2>&1 || _upgrade_rc=$?
if [ "$_upgrade_rc" -ne 0 ]; then
    log "ERROR: apk upgrade returned ${_upgrade_rc}"
fi

restore_gadnet_initd || true
report_apk_new_files "$_run_marker"

apk info -v 2>/dev/null | sort > "${APK_DIR}/after.list"
_changed=$(comm -13 "${APK_DIR}/before.list" "${APK_DIR}/after.list" \
           | sed 's/-[0-9].*$//' | sort -u | tr '\n' ' ')

if [ -z "$_changed" ]; then
    if [ "$_upgrade_rc" -ne 0 ]; then
        log "apk upgrade failed and installed nothing - pending:${_candidates}"
        apk_record upgrade_failed \
            "apk upgrade exited ${_upgrade_rc}; nothing was installed (pending: ${_candidates% })" ""
        exit 5
    fi
    log "Nothing actually changed"
    apk_record no_updates "" ""
    exit 0
fi
log "Changed:${_changed}"
_upgrade_note=""
if [ "$_upgrade_rc" -ne 0 ]; then
    _upgrade_note="apk upgrade exited ${_upgrade_rc}; only part of the upgrade was installed"
fi

_services=$(services_for_packages "$_changed")
restart_mapped_services "$_services" "$_mapped_before"

if ! composite_health_ok "$SERVICES_BEFORE"; then
    log "Health gate failed after upgrade"
    _rollback_applied=0
    rollback_packages "$_changed" && _rollback_applied=1
    restore_apk_world || true
    if [ "$_rollback_applied" = "1" ]; then
        restore_gadnet_initd || true
        restart_mapped_services "$_services" "$_mapped_before"
        if composite_health_ok "$SERVICES_BEFORE"; then
            log "Rolled back successfully"
            apk_record rolled_back "upgrade of ${_changed% } failed the health gate and was rolled back" "$_changed"
            exit 1
        fi
    fi
    log "ROLLBACK FAILED - the package set may be inconsistent; recover from the SD card"
    apk_record rollback_failed "apk rollback failed; package set may be inconsistent" "$_changed"
    echo "GADNET: apk rollback failed - package set may be inconsistent" > /dev/kmsg 2>/dev/null || true
    exit 3
fi

_stale=$(deleted_maps_holders | tr '\n' ' ')
_stale="${_stale% }"
ust_set "$STATE_FILE" apk_stale_processes "$_stale" 2>/dev/null || true

apk cache clean >> "$LOG" 2>&1 || log "apk cache clean failed; the cache was left as it is"

_reboot_reason=""
if kernel_modules_missing; then
    _reboot_reason="running kernel's module tree is gone"
elif [ -n "$_stale" ]; then
    _reboot_reason="still running on a replaced library: ${_stale}"
fi

if [ -n "$_reboot_reason" ]; then
    log "Reboot required: ${_reboot_reason}"
    ust_set_bool "$STATE_FILE" apk_reboot_required true 2>/dev/null || true
    apk_record ok "$_upgrade_note" "$_changed"

    if [ "$AUTO_REBOOT" = "true" ]; then
        if [ -f /etc/lbu/lbu.conf ]; then
            log "Pre-reboot LBU commit before power transition"
            "${GADNET_HOME}/scripts/security/gadnet-priv.sh" lbu_commit >> "$LOG" 2>&1 \
                || log "  pre-reboot lbu_commit failed; continuing with reboot"
        fi
        log "UPDATE_AUTO_REBOOT=true - rebooting via the privileged helper"
        "${GADNET_HOME}/scripts/security/gadnet-priv.sh" reboot >> "$LOG" 2>&1 \
            || log "  privileged reboot helper failed; leaving the flag set"
    else
        log "UPDATE_AUTO_REBOOT=false - leaving the reboot to the operator"
    fi
else
    ust_set_bool "$STATE_FILE" apk_reboot_required false 2>/dev/null || true
    apk_record ok "$_upgrade_note" "$_changed"
fi

log "Package update completed"
exit 0

fi
