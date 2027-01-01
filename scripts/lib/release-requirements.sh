#!/bin/sh
# shellcheck shell=sh

RR_REQUIRES_FILE="${RR_REQUIRES_FILE:-${GADNET_HOME:-/opt/gadnet}/scripts/lib/release-apk-requires.conf}"
RR_SECURITY_FILE="${RR_SECURITY_FILE:-${GADNET_HOME:-/opt/gadnet}/scripts/lib/release-apk-security.conf}"
RR_REBOOT_FLAG="${RR_REBOOT_FLAG:-${UPDATE_REBOOT_FLAG_PATH:-/run/gadnet/update-reboot-required}}"
RR_STATE_FILE="${RR_STATE_FILE:-${UPDATE_STAGING_DIR:-/var/lib/gadnet/updates}/state.json}"
RR_SYSTEM_CONF="${RR_SYSTEM_CONF:-/etc/gadnet/system.conf}"
RR_FACTORY_CONF="${RR_FACTORY_CONF:-${GADNET_HOME:-/opt/gadnet}/config/system.conf.factory}"
RR_APK_TIMEOUT="${RR_APK_TIMEOUT:-300}"
RR_DEFAULTS_FILE="${RR_DEFAULTS_FILE:-${GADNET_HOME:-/opt/gadnet}/scripts/lib/release-default-migrations.conf}"
RR_UNBOUND_DIR="${RR_UNBOUND_DIR:-/etc/unbound}"
RR_UNBOUND_CHECKCONF="${RR_UNBOUND_CHECKCONF-unbound-checkconf}"
RR_UNBOUND_RESOLVER_TEMPLATE="${RR_UNBOUND_RESOLVER_TEMPLATE:-${GADNET_HOME:-/opt/gadnet}/scripts/deployment/config-templates/unbound-resolver.conf}"
RR_DNSMASQ_CONF="${RR_DNSMASQ_CONF:-/etc/dnsmasq.conf}"
RR_DNSMASQ_LEGACY="${RR_DNSMASQ_LEGACY:-/etc/dnsmasq.d/fallback-dns.conf}"
RR_DNSMASQ_BIN="${RR_DNSMASQ_BIN:-dnsmasq}"
RR_DNSMASQ_TOOL="${RR_DNSMASQ_TOOL:-/opt/gadnet/scripts/security/dnsmasq-config.sh}"
RR_DNSMASQ_WATCHDOG_LOCK_DIR="${RR_DNSMASQ_WATCHDOG_LOCK_DIR:-/run/gadnet-dns-watchdog}"
RR_BUNDLED_SECURITY_DIR="${RR_BUNDLED_SECURITY_DIR:-${GADNET_HOME:-/opt/gadnet}/scripts/lib/security-apk}"
RR_APK_KEYS_DIR="${RR_APK_KEYS_DIR:-/etc/apk/keys}"
RR_APK_ROLLBACK_DIR="${RR_APK_ROLLBACK_DIR:-${UPDATE_ROOT_STAGING_DIR:-/var/lib/gadnet-update}/apk/rollback}"
RR_PAYLOAD_CHANGED="${RR_PAYLOAD_CHANGED:-${UPDATE_ROOT_STAGING_DIR:-/var/lib/gadnet-update}/system-packages-changed}"

_rr_log() {
    if command -v log_msg >/dev/null 2>&1; then
        log_msg "release-requirements: $*"
    else
        echo "release-requirements: $*" >&2
    fi
}

_rr_phase() {
    [ -f "$RR_STATE_FILE" ] || return 0
    sed -n 's/^  "phase": "\{0,1\}\([a-z_]*\).*/\1/p' "$RR_STATE_FILE" | head -n 1
}

_rr_required_packages() {
    [ -r "$RR_REQUIRES_FILE" ] || return 0
    sed -e 's/#.*//' -e 's/[[:space:]]//g' -e 's/^~//' "$RR_REQUIRES_FILE" \
        | grep -E '^[a-z0-9][a-z0-9+._-]*$' || true
}

_rr_install_only_packages() {
    [ -r "$RR_REQUIRES_FILE" ] || return 0
    sed -e 's/#.*//' -e 's/[[:space:]]//g' "$RR_REQUIRES_FILE" \
        | sed -n 's/^~//p' | grep -E '^[a-z0-9][a-z0-9+._-]*$' || true
}

release_security_requirements() {
    RR_SECURITY_CHANGED=0
    [ -f "$RR_SECURITY_FILE" ] || return 0
    _rr_security_specs=$(sed -e 's/#.*//' -e 's/[[:space:]]//g' -e '/^$/d' "$RR_SECURITY_FILE")
    [ -n "$_rr_security_specs" ] || return 0
    if printf '%s\n' "$_rr_security_specs" | grep -Ev '^[a-z0-9][a-z0-9+._-]*>=[a-zA-Z0-9][a-zA-Z0-9+._~-]*$' >/dev/null; then
        _rr_log "ERROR: invalid mandatory security package requirement"
        return 1
    fi
    _rr_security_missing=""
    for _rr_security_spec in $_rr_security_specs; do
        apk info -e "$_rr_security_spec" >/dev/null 2>&1 ||
            _rr_security_missing="$_rr_security_missing $_rr_security_spec"
    done
    [ -n "$_rr_security_missing" ] || return 0
    _rr_log "installing mandatory security upgrades:$_rr_security_missing"
    # shellcheck disable=SC2086
    _rr_bundled_missing=""
    _rr_online_missing=""
    for _rr_security_spec in $_rr_security_missing; do
        if [ -f "$RR_BUNDLED_SECURITY_DIR/requirements.conf" ] \
            && grep -Fxq -- "$_rr_security_spec" "$RR_BUNDLED_SECURITY_DIR/requirements.conf"; then
            _rr_bundled_missing="$_rr_bundled_missing $_rr_security_spec"
        else
            _rr_online_missing="$_rr_online_missing $_rr_security_spec"
        fi
    done
    if [ -n "$_rr_bundled_missing" ]; then
        # shellcheck disable=SC2086
        _rr_install_bundled_security $_rr_bundled_missing || return 1
    fi
    if [ -n "$_rr_online_missing" ]; then
        # shellcheck disable=SC2086
        _rr_install $_rr_online_missing || return 1
    fi
    for _rr_security_spec in $_rr_security_specs; do
        if ! apk info -e "$_rr_security_spec" >/dev/null 2>&1; then
            _rr_log "ERROR: security package version not satisfied: $_rr_security_spec"
            return 1
        fi
    done
    RR_SECURITY_CHANGED=1
}

_rr_install_bundled_security() (
    _rr_dir=$RR_BUNDLED_SECURITY_DIR
    _rr_requested=" $* "
    [ ! -L "$_rr_dir" ] && [ -f "$_rr_dir/SHA256SUMS" ] || return 1
    [ -d "$_rr_dir/keys" ] && [ ! -L "$_rr_dir/keys" ] || return 1
    _rr_unsafe=$(find "$_rr_dir" \( ! -type f ! -type d \) -o ! -user root -o -perm -020 -o -perm -002 | head -n 1)
    [ -z "$_rr_unsafe" ] || { _rr_log "ERROR: unsafe bundled security package tree"; return 1; }
    if ! _rr_error=$(cd "$_rr_dir" && sha256sum -c SHA256SUMS 2>&1); then
        _rr_log "ERROR: bundled security package checksum validation failed: $_rr_error"
        return 1
    fi
    _rr_count=0
    for _rr_apk in "$_rr_dir"/*.apk; do
        [ -f "$_rr_apk" ] || return 1
        if ! _rr_error=$(timeout "$RR_APK_TIMEOUT" apk --keys-dir "$_rr_dir/keys" verify "$_rr_apk" 2>&1); then
            _rr_log "ERROR: could not verify ${_rr_apk##*/}: $_rr_error"
            return 1
        fi
        _rr_count=$((_rr_count + 1))
    done
    [ "$_rr_count" -gt 0 ] || return 1
    set --
    for _rr_apk in "$_rr_dir"/*.apk; do
        _rr_name=${_rr_apk##*/}
        _rr_name=${_rr_name%.apk}
        _rr_name=${_rr_name%-*}
        _rr_name=${_rr_name%-*}
        case $_rr_requested in
            *" ${_rr_name}>="*) set -- "$@" "$_rr_apk" ;;
        esac
    done
    [ "$#" -gt 0 ] || return 1
    for _rr_destination in "$RR_APK_KEYS_DIR" "$RR_APK_ROLLBACK_DIR"; do
        [ ! -L "$_rr_destination" ] || return 1
        mkdir -p "$_rr_destination" || return 1
        [ "$(stat -c %u "$_rr_destination")" = 0 ] || return 1
        [ -z "$(find "$_rr_destination" -maxdepth 0 \( -perm -020 -o -perm -002 \) -print)" ] || return 1
    done
    for _rr_source in "$@" "$_rr_dir"/keys/*.pub; do
        [ -f "$_rr_source" ] && [ ! -L "$_rr_source" ] || return 1
        case $_rr_source in
            */keys/*) _rr_destination="$RR_APK_KEYS_DIR/${_rr_source##*/}" ;;
            *) _rr_destination="$RR_APK_ROLLBACK_DIR/${_rr_source##*/}" ;;
        esac
        [ ! -L "$_rr_destination" ] || return 1
        if [ -e "$_rr_destination" ]; then
            if ! cmp -s "$_rr_source" "$_rr_destination"; then
                _rr_log "ERROR: existing file differs from the signed bundle: $_rr_destination"
                return 1
            fi
            continue
        fi
        _rr_tmp="${_rr_destination}.new.$$"
        if ! _rr_error=$(cp "$_rr_source" "$_rr_tmp" 2>&1); then
            rm -f "$_rr_tmp"
            _rr_log "ERROR: could not stage $_rr_destination: $_rr_error"
            return 1
        fi
        chmod 0644 "$_rr_tmp" && chown 0:0 "$_rr_tmp" && mv -f "$_rr_tmp" "$_rr_destination" || { rm -f "$_rr_tmp"; return 1; }
    done
    _rr_log "installing verified bundled security packages without a network repository"
    if ! _rr_error=$(timeout "$RR_APK_TIMEOUT" apk --keys-dir "$RR_APK_KEYS_DIR" --repositories-file /dev/null \
        add --no-network --no-interactive "$@" 2>&1); then
        _rr_log "ERROR: bundled security package installation failed: $_rr_error"
        return 1
    fi
)

_rr_install() {
    if _rr_install_output=$(timeout "$RR_APK_TIMEOUT" apk add --update-cache --no-interactive "$@" 2>&1); then
        return 0
    fi
    case " $* " in
        *" dnsmasq-dnssec-nftset "*) ;;
        *)
            _rr_log "ERROR: apk installation failed for $*: $_rr_install_output"
            return 1
            ;;
    esac
    apk info -e dnsmasq >/dev/null 2>&1 || return 1
    _rr_log "apk refused the dnsmasq swap - replacing the stock dnsmasq"
    if timeout "$RR_APK_TIMEOUT" apk del --no-interactive dnsmasq >/dev/null 2>&1 \
        && timeout "$RR_APK_TIMEOUT" apk add --no-interactive "$@" >/dev/null 2>&1; then
        return 0
    fi
    _rr_log "dnsmasq swap failed - restoring the stock dnsmasq"
    timeout "$RR_APK_TIMEOUT" apk add --no-interactive dnsmasq >/dev/null 2>&1 || :
    return 1
}

_rr_wants_nftables() {
    _rr_lib="${GADNET_HOME:-/opt/gadnet}/scripts/lib/nft-common.sh"
    [ -r "$_rr_lib" ] && [ -r "$RR_SYSTEM_CONF" ] || return 1
    case "$(_rr_conf_value "$RR_SYSTEM_CONF" FIREWALL_BACKEND | tr 'A-Z' 'a-z')" in
        iptables) ;;
        *) return 1 ;;
    esac
    (
        # shellcheck source=nft-common.sh
        . "$_rr_lib" && nft_capable
    )
}

_rr_write_flag() {
    _rr_dir=$(dirname "$RR_REBOOT_FLAG")
    [ -d "$_rr_dir" ] && [ ! -L "$_rr_dir" ] || return 1
    [ ! -d "$RR_REBOOT_FLAG" ] || return 1
    _rr_tmp=$(mktemp "$_rr_dir/.update-reboot.XXXXXX") || return 1
    {
        printf 'reason=%s\n' "$1"
        [ -n "$2" ] && printf 'firewall_backend=%s\n' "$2"
    } > "$_rr_tmp" && chmod 0644 "$_rr_tmp" && mv -f "$_rr_tmp" "$RR_REBOOT_FLAG" && return 0
    rm -f "$_rr_tmp"
    return 1
}

_rr_conf_value() {
    sed -n "s/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}$2=//p" "$1" | tail -n 1 \
        | sed -e 's/[[:space:]]\{1,\}#.*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

release_defaults_migrate() {
    [ -r "$RR_DEFAULTS_FILE" ] && [ -f "$RR_SYSTEM_CONF" ] || return 0
    sed -e 's/#.*//' "$RR_DEFAULTS_FILE" | while read -r _rd_key _rd_old _rd_new _rd_extra; do
        [ -n "$_rd_new" ] && [ -z "$_rd_extra" ] || continue
        printf '%s' "$_rd_key" | grep -Eq '^[A-Z][A-Z0-9_]*$' || continue
        case "$_rd_old$_rd_new" in *[!A-Za-z0-9_.:,-]*) continue ;; esac
        [ "$(_rr_conf_value "$RR_SYSTEM_CONF" "$_rd_key")" = "$_rd_old" ] || continue
        _rd_tmp=$(mktemp "${RR_SYSTEM_CONF}.migrate.XXXXXX") || continue
        sed "s/^\([[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}${_rd_key}=\).*/\1\"${_rd_new}\"/" \
            "$RR_SYSTEM_CONF" > "$_rd_tmp"
        if [ "$(wc -l < "$_rd_tmp")" -ne "$(wc -l < "$RR_SYSTEM_CONF")" ] \
            || [ "$(_rr_conf_value "$_rd_tmp" "$_rd_key")" != "$_rd_new" ]; then
            rm -f "$_rd_tmp"
            _rr_log "WARNING: could not migrate $_rd_key - left as it was"
            continue
        fi
        _rd_mode=$(stat -c '%a' "$RR_SYSTEM_CONF" 2>/dev/null) || _rd_mode=644
        chmod "$_rd_mode" "$_rd_tmp" 2>/dev/null || chmod 0644 "$_rd_tmp"
        _rd_owner=$(stat -c '%u:%g' "$RR_SYSTEM_CONF" 2>/dev/null) \
            && chown "$_rd_owner" "$_rd_tmp" 2>/dev/null
        if mv -f "$_rd_tmp" "$RR_SYSTEM_CONF"; then
            _rr_log "system.conf: $_rd_key $_rd_old -> $_rd_new (default changed in this release)"
        else
            rm -f "$_rd_tmp"
        fi
    done
    sync 2>/dev/null || :
    return 0
}

_rr_unbound_edit() {
    _ue_min_ttl=$(_rr_conf_value "$RR_SYSTEM_CONF" DNS_CACHE_MIN_TTL 2>/dev/null)
    case "$_ue_min_ttl" in '' | *[!0-9]*) _ue_min_ttl=0 ;; esac
    _ue_soa=1
    grep -q '^[[:space:]]*local-data:[[:space:]]*"local\.[[:space:]].*[[:space:]]SOA[[:space:]]' "$2" && _ue_soa=0
    _ue_ede=1
    grep -q '^[[:space:]]*ede:' "$2" && _ue_ede=0
    sed -e '/^[[:space:]]*# Limit message buffer size (prevents oversized DNS responses)[[:space:]]*$/d' \
        -e '/^[[:space:]]*msg-buffer-size:[[:space:]]*8192[[:space:]]*$/d' "$2" \
        | if [ "$1" = unbound-resolver ]; then
            sed "s/^    cache-min-ttl: .*/    cache-min-ttl: ${_ue_min_ttl}/"
        else
            awk -v soa="$_ue_soa" -v ede="$_ue_ede" '
                { print }
                !done && /^[ \t]*local-zone:[ \t]*"local\."[ \t]+static/ {
                    done = 1
                    if (soa) print "    local-data: \"local. 300 IN SOA localhost. nobody.invalid. 1 3600 600 86400 300\""
                    if (ede) print "    ede: yes"
                }'
        fi > "$3" || return 1
    if [ "$1" = unbound-resolver ] && [ -r "$RR_UNBOUND_RESOLVER_TEMPLATE" ] \
        && ! grep -q '^[[:space:]]*dnstap[[:space:]]*:' "$2" "$RR_UNBOUND_DIR"/resolver.d/*.conf 2>/dev/null; then
        awk '/^dnstap:/ { copying = 1; print ""; print; next }
             copying && /^[[:alnum:]-]+:/ { exit }
             copying && /^[[:space:]]+dnstap-/ { print }' "$RR_UNBOUND_RESOLVER_TEMPLATE" >> "$3" || return 1
    fi
    return 0
}

release_unbound_migrate() {
    RR_UNBOUND_CHANGED=""
    for _um_name in unbound-resolver unbound; do
        _um_conf="$RR_UNBOUND_DIR/$_um_name.conf"
        [ -f "$_um_conf" ] && [ ! -L "$_um_conf" ] || continue
        _um_tmp=$(mktemp "${_um_conf}.migrate.XXXXXX") || continue
        if ! _rr_unbound_edit "$_um_name" "$_um_conf" "$_um_tmp" || [ ! -s "$_um_tmp" ]; then
            rm -f "$_um_tmp"
            _rr_log "WARNING: could not update $_um_conf - left as it was"
            continue
        fi
        if cmp -s "$_um_tmp" "$_um_conf"; then
            rm -f "$_um_tmp"
            continue
        fi
        if [ -n "$RR_UNBOUND_CHECKCONF" ] && command -v "$RR_UNBOUND_CHECKCONF" >/dev/null 2>&1 \
            && ! "$RR_UNBOUND_CHECKCONF" "$_um_tmp" >/dev/null 2>&1; then
            rm -f "$_um_tmp"
            _rr_log "WARNING: updated $_um_conf fails unbound-checkconf - left as it was"
            continue
        fi
        _um_mode=$(stat -c '%a' "$_um_conf" 2>/dev/null) || _um_mode=644
        chmod "$_um_mode" "$_um_tmp" 2>/dev/null || chmod 0644 "$_um_tmp"
        _um_owner=$(stat -c '%u:%g' "$_um_conf" 2>/dev/null) \
            && chown "$_um_owner" "$_um_tmp" 2>/dev/null
        if mv -f "$_um_tmp" "$_um_conf"; then
            RR_UNBOUND_CHANGED="${RR_UNBOUND_CHANGED:+$RR_UNBOUND_CHANGED }$_um_name"
            _rr_log "$_um_conf: brought up to this release's template"
        else
            rm -f "$_um_tmp"
        fi
    done
    sync 2>/dev/null || :
    return 0
}

release_dnsmasq_fallback_migrate() (
    directive='servers-file=/run/gadnet-dnsmasq-fallback.servers'
    conf="$RR_DNSMASQ_CONF"
    legacy="$RR_DNSMASQ_LEGACY"
    saved_legacy=""
    [ -f "$conf" ] && [ ! -L "$conf" ] || exit 0
    if [ "${1:-}" = live ]; then
        lock_dir="$RR_DNSMASQ_WATCHDOG_LOCK_DIR"
        [ ! -L "$lock_dir" ] || exit 1
        if [ ! -d "$lock_dir" ]; then
            (umask 077; mkdir -- "$lock_dir") 2>/dev/null || [ -d "$lock_dir" ] || exit 1
        fi
        [ "$(stat -c '%u:%a' "$lock_dir")" = "0:700" ] || exit 1
        [ ! -L "$lock_dir/run.lock" ] && { [ ! -e "$lock_dir/run.lock" ] || [ -f "$lock_dir/run.lock" ]; } || exit 1
        exec 6>>"$lock_dir/run.lock"
        flock -w 20 6 || exit 1
    fi
    if grep -Fxq "$directive" "$conf"; then
        [ -e "$legacy" ] || exit 0
    elif grep -Eq '^[[:space:]]*servers-file[[:space:]]*=' "$conf" "${legacy%/*}"/*.conf 2>/dev/null; then
        _rr_log "Keeping the operator's dnsmasq servers-file configuration"
        exit 0
    fi
    work=$(mktemp -d "${conf}.migrate.XXXXXX") || exit 1
    trap 'rm -f -- "$work/original" "$work/candidate"; rmdir -- "$work"' EXIT
    cp -p "$conf" "$work/original" && cp -p "$conf" "$work/candidate" || exit 1
    if ! grep -Fxq "$directive" "$conf"; then
        printf '\n%s\n' "$directive" >> "$work/candidate" || exit 1
    fi
    if ! DC_RUN_DIR="$work" DC_MAIN="$work/candidate" DC_DROPIN_DIR="${legacy%/*}" \
        DC_BIN="$RR_DNSMASQ_BIN" sh "$RR_DNSMASQ_TOOL" check >/dev/null 2>&1; then
        _rr_log "WARNING: rejected the dnsmasq fallback migration"
        exit 1
    fi
    if [ -e "$legacy" ]; then
        [ -f "$legacy" ] && [ ! -L "$legacy" ] || exit 1
        saved_legacy=$(mktemp "${legacy}.disabled.XXXXXX") || exit 1
        if ! mv -f -- "$legacy" "$saved_legacy"; then
            rm -f -- "$saved_legacy"
            exit 1
        fi
    fi
    if ! mv -f -- "$work/candidate" "$conf"; then
        [ -z "$saved_legacy" ] || mv -f -- "$saved_legacy" "$legacy"
        exit 1
    fi
    if [ "${1:-}" = live ] && rc-service dnsmasq status >/dev/null 2>&1 6>&- &&
        ! rc-service --nodeps dnsmasq restart >/dev/null 2>&1 6>&-; then
        if ! mv -f -- "$work/original" "$conf" ||
            { [ -n "$saved_legacy" ] && ! mv -f -- "$saved_legacy" "$legacy"; }; then
            _rr_log "ERROR: could not restore dnsmasq files after restart failed"
            exit 1
        fi
        rc-service --nodeps dnsmasq start >/dev/null 2>&1 6>&- || :
        _rr_log "WARNING: restored the previous dnsmasq configuration after restart failed"
        exit 1
    fi
)

release_dnsmasq_hook() {
    _rrd_tool="$RR_DNSMASQ_TOOL"
    _rrd_conf="${RR_DNSMASQ_CONFD:-/etc/conf.d/dnsmasq}"
    [ -r "$_rrd_tool" ] && [ -f "$_rrd_conf" ] || return 0
    ! grep -q '^# GADNET dnsmasq-config hook v1$' "$_rrd_conf" || return 0
    if ! sh "$_rrd_tool" check >/dev/null 2>&1; then
        _rr_log "WARNING: dnsmasq refused the filtered config - the service still reads the old files"
        return 0
    fi
    cp -p "$_rrd_conf" "${_rrd_conf}.pre-hook" || return 0
    if ! sh "$_rrd_tool" install-hook; then
        rm -f "${_rrd_conf}.pre-hook"
        _rr_log "WARNING: could not point dnsmasq at the filtered config"
        return 0
    fi
    if rc-service dnsmasq status >/dev/null 2>&1 &&
        ! rc-service --nodeps dnsmasq restart >/dev/null 2>&1; then
        mv -f "${_rrd_conf}.pre-hook" "$_rrd_conf"
        rc-service --nodeps dnsmasq start >/dev/null 2>&1 || :
        _rr_log "WARNING: dnsmasq did not start on the filtered config - put the old service config back"
        return 0
    fi
    rm -f "${_rrd_conf}.pre-hook"
    _rr_log "dnsmasq reads the filtered copy of its configuration"
}

migrate_release_key_store() {
    _mrk_root="${RELEASE_KEY_TRUST_ROOT:-/etc/gadnet-release-keys}"
    _mrk_keys="${_mrk_root}/keys"
    _mrk_anchor="${_mrk_root}/release-public-key-slhdsa.pem"
    _mrk_seed="${RELEASE_KEY_SEED_DIR:-${GADNET_HOME:-/opt/gadnet}/scripts/lib/release-keys}"
    _mrk_lbu="${RELEASE_KEY_LBU_LIST:-/etc/apk/protected_paths.d/lbu.list}"
    _mrk_openssl="${OPENSSL_BIN:-openssl}"

    [ -L "$_mrk_root" ] && {
        _rr_log "ERROR: refusing symlinked release key store $_mrk_root"
        return 1
    }
    [ -d "$_mrk_seed" ] && [ -f "$_mrk_seed/release-public-key-slhdsa.pem" ] || return 0

    mkdir -p "$_mrk_root" "$_mrk_keys" || return 1
    chown 0:0 "$_mrk_root" "$_mrk_keys" 2>/dev/null || :
    chmod 0755 "$_mrk_root" "$_mrk_keys" || return 1

    if [ ! -f "$_mrk_anchor" ] || [ -L "$_mrk_anchor" ]; then
        _mrk_tmp=$(mktemp "$_mrk_root/.anchor.XXXXXX") || return 1
        cp "$_mrk_seed/release-public-key-slhdsa.pem" "$_mrk_tmp" \
            && chmod 0644 "$_mrk_tmp" \
            && chown 0:0 "$_mrk_tmp" 2>/dev/null || :
        mv -f "$_mrk_tmp" "$_mrk_anchor" || { rm -f "$_mrk_tmp"; return 1; }
        _rr_log "initialized root-only release anchor $_mrk_anchor from release tree"
    fi

    if [ ! -f "$_mrk_keys/keyset.json" ] \
        && [ -f "$_mrk_seed/keyset.json" ] \
        && [ -f "$_mrk_seed/keyset.json.slhdsa.sig" ]; then
        if "$_mrk_openssl" pkeyutl -verify -pubin -inkey "$_mrk_anchor" \
            -rawin -in "$_mrk_seed/keyset.json" \
            -sigfile "$_mrk_seed/keyset.json.slhdsa.sig" >/dev/null 2>&1; then
            for _mrk_f in "$_mrk_seed"/keyset.json "$_mrk_seed"/keyset.json.slhdsa.sig "$_mrk_seed"/*.pem; do
                [ -f "$_mrk_f" ] || continue
                _mrk_name=$(basename "$_mrk_f")
                [ "$_mrk_name" = "release-public-key-slhdsa.pem" ] && continue
                _mrk_tmp=$(mktemp "$_mrk_keys/.seed.XXXXXX") || return 1
                cp "$_mrk_f" "$_mrk_tmp" \
                    && chmod 0644 "$_mrk_tmp" \
                    && chown 0:0 "$_mrk_tmp" 2>/dev/null || :
                mv -f "$_mrk_tmp" "$_mrk_keys/$_mrk_name" || { rm -f "$_mrk_tmp"; return 1; }
            done
            _rr_log "seeded root-only release key store $_mrk_keys"
        else
            _rr_log "WARNING: seeded keyset signature did not verify against $_mrk_anchor"
        fi
    fi

    if [ -f "$_mrk_lbu" ] && ! grep -qxF '+etc/gadnet-release-keys' "$_mrk_lbu" 2>/dev/null; then
        printf '\n+etc/gadnet-release-keys\n' >> "$_mrk_lbu" 2>/dev/null || :
    fi

    if [ -f "$RR_SYSTEM_CONF" ]; then
        for _mrk_pair in \
            "UPDATE_PUBKEY_PATH|/etc/gadnet/release-public-key-slhdsa.pem|${_mrk_anchor}" \
            "UPDATE_KEYSET_DIR|/etc/gadnet/release-keys|${_mrk_keys}"; do
            _mrk_k="${_mrk_pair%%|*}"
            _mrk_rest="${_mrk_pair#*|}"
            _mrk_old="${_mrk_rest%%|*}"
            _mrk_new="${_mrk_rest#*|}"
            [ "$(_rr_conf_value "$RR_SYSTEM_CONF" "$_mrk_k")" = "$_mrk_old" ] || continue
            _mrk_tmp=$(mktemp "${RR_SYSTEM_CONF}.rk.XXXXXX") || continue
            awk -v k="$_mrk_k" -v n="$_mrk_new" '
                $0 ~ "^[[:space:]]*(export[[:space:]]+)?" k "=" {
                    match($0, /^[[:space:]]*(export[[:space:]]+)?/)
                    print substr($0, 1, RLENGTH) k "=\"" n "\""
                    next
                }
                { print }
            ' "$RR_SYSTEM_CONF" > "$_mrk_tmp"
            if [ "$(wc -l < "$_mrk_tmp")" -eq "$(wc -l < "$RR_SYSTEM_CONF")" ] \
                && [ "$(_rr_conf_value "$_mrk_tmp" "$_mrk_k")" = "$_mrk_new" ]; then
                _mrk_mode=$(stat -c '%a' "$RR_SYSTEM_CONF" 2>/dev/null) || _mrk_mode=644
                chmod "$_mrk_mode" "$_mrk_tmp" 2>/dev/null || chmod 0644 "$_mrk_tmp"
                _mrk_owner=$(stat -c '%u:%g' "$RR_SYSTEM_CONF" 2>/dev/null) \
                    && chown "$_mrk_owner" "$_mrk_tmp" 2>/dev/null || :
                if mv -f "$_mrk_tmp" "$RR_SYSTEM_CONF"; then
                    _rr_log "system.conf: $_mrk_k $_mrk_old -> $_mrk_new (SG-01)"
                else
                    rm -f "$_mrk_tmp"
                fi
            else
                rm -f "$_mrk_tmp"
            fi
        done
    fi
    return 0
}

release_requirements_run() {
    [ "$(id -u)" = 0 ] || return 0
    [ "$(_rr_phase)" = restarting ] || return 0

    release_security_requirements || return 1
    release_defaults_migrate
    release_unbound_migrate
    for _rr_svc in $RR_UNBOUND_CHANGED; do
        if /sbin/rc-service --nodeps "$_rr_svc" restart >/dev/null 2>&1; then
            _rr_log "$_rr_svc restarted on its updated config"
        else
            _rr_log "WARNING: $_rr_svc did not restart - the new config is used at the next boot"
        fi
    done
    release_dnsmasq_hook
    release_dnsmasq_fallback_migrate live || _rr_log "WARNING: dnsmasq fallback migration did not complete"
    migrate_release_key_store || _rr_log "WARNING: release key store migration did not complete"

    _rr_reason=""
    [ "$RR_SECURITY_CHANGED" = 0 ] || _rr_reason="security_packages"
    if [ -f "$RR_PAYLOAD_CHANGED" ]; then
        _rr_quiet=" $(_rr_install_only_packages | tr '\n' ' ') "
        while read -r _rr_pkg; do
            case "$_rr_quiet" in *" $_rr_pkg "*) ;; *) _rr_reason="packages" ;; esac
        done < "$RR_PAYLOAD_CHANGED"
        rm -f "$RR_PAYLOAD_CHANGED"
    fi
    _rr_missing=""
    for _rr_pkg in $(_rr_required_packages); do
        apk info -e "$_rr_pkg" >/dev/null 2>&1 || _rr_missing="$_rr_missing $_rr_pkg"
    done
    if [ -n "$_rr_missing" ]; then
        _rr_log "installing packages this release needs:$_rr_missing"
        # shellcheck disable=SC2086
        if _rr_install $_rr_missing; then
            _rr_log "installed:$_rr_missing"
            _rr_quiet=$(_rr_install_only_packages)
            for _rr_pkg in $_rr_missing; do
                case " $(printf '%s' "$_rr_quiet" | tr '\n' ' ') " in
                    *" $_rr_pkg "*) ;;
                    *) _rr_reason="packages" ;;
                esac
            done
            timeout "$RR_APK_TIMEOUT" apk cache clean >/dev/null 2>&1 || :
        else
            _rr_log "WARNING: could not install$_rr_missing - the release keeps running without them"
        fi
    fi

    _rr_engine=""
    if _rr_wants_nftables; then
        _rr_engine="nftables"
        _rr_reason="${_rr_reason:+$_rr_reason,}firewall_engine"
        _rr_log "firewall engine moves to nftables at the reboot that finishes this update"
    fi

    [ -n "$_rr_reason" ] || return 0
    if _rr_write_flag "$_rr_reason" "$_rr_engine"; then
        _rr_log "reboot requested once the update is committed ($_rr_reason)"
    else
        _rr_log "WARNING: could not record the reboot request ($_rr_reason)"
    fi
    return 0
}
