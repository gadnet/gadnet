#!/bin/sh

set -eu

SRC_DIR="${GADNET_HOME:-/opt/gadnet}/scripts/deployment/init.d"
DST_DIR="${GADNET_INITD_DST:-/etc/init.d}"
LOG_TAG="gadnet-initd-sync"

log() {
    if command -v logger >/dev/null 2>&1; then
        logger -t "$LOG_TAG" -p daemon.info "$*" 2>/dev/null || :
    fi
    echo "[$LOG_TAG] $*" >&2
}

if [ ! -d "$SRC_DIR" ]; then
    log "Source tree not found: $SRC_DIR — skipping refresh"
    exit 1
fi

SCRIPTS="mount-boot-media overlay-check gadnet-initd-sync gadnet-boot-progress gadnet-net-recovery gadnet gadnet-worker gadnet-enforcer gadnet-browser-gateway bridge-interfaces iptables-base boot-window-cleanup iptables-zones load-bridge-modules redis unbound unbound-resolver avahi-daemon dnsmasq-gadnet-setup first-boot-stage2 gadnet-update-recover gadnet-shutdown-commit gadnet-ipv6-ce gadnet-conntrack"

updated=0
matched=0
missing=0
for script in $SCRIPTS; do
    src="$SRC_DIR/$script"
    dst="$DST_DIR/$script"
    if [ ! -f "$src" ]; then
        missing=$((missing + 1))
        continue
    fi
    if [ ! -f "$dst" ] || ! cmp -s "$src" "$dst"; then
        _staging="$(mktemp "${dst}.gadnet-sync.XXXXXX" 2>/dev/null || echo "${dst}.gadnet-sync.$$")"
        if cp -f "$src" "$_staging" 2>/dev/null \
                && sed -i 's/\r$//' "$_staging" 2>/dev/null \
                && install -m 0755 -T -- "$_staging" "$dst" 2>/dev/null; then
            log "Refreshed $dst from $src (atomic install)"
            updated=$((updated + 1))
        else
            log "WARN: Failed to atomically refresh $dst from $src"
        fi
        rm -f "$_staging" 2>/dev/null || true
    else
        matched=$((matched + 1))
    fi
done

if [ -x "$DST_DIR/gadnet-conntrack" ] && [ ! -e /etc/runlevels/default/gadnet-conntrack ]; then
    rc-update add gadnet-conntrack default >/dev/null 2>&1 || log "WARN: could not enable gadnet-conntrack"
fi

if [ -x "$DST_DIR/gadnet-shutdown-commit" ] && [ ! -e /etc/runlevels/default/gadnet-shutdown-commit ]; then
    if rc-update add gadnet-shutdown-commit default >/dev/null 2>&1; then
        log "Enabled gadnet-shutdown-commit in the default runlevel"
        rc-service gadnet-shutdown-commit start >/dev/null 2>&1 || true
    else
        log "WARN: could not enable gadnet-shutdown-commit"
    fi
fi

CRONTAB="${GADNET_CRONTAB:-/etc/crontabs/root}"
LOCAL_PREFIX="${GADNET_LOCAL_PREFIX:-/usr/local}"

sync_runtime_helper() {
    _rh_src="$1" _rh_dst="$2"
    [ -f "$_rh_src" ] || return 0
    cmp -s "$_rh_src" "$_rh_dst" 2>/dev/null && return 0
    mkdir -p "$(dirname "$_rh_dst")" || return 1
    _rh_tmp=$(mktemp "${_rh_dst}.gadnet-sync.XXXXXX") || return 1
    if cp "$_rh_src" "$_rh_tmp" \
            && sed -i 's/\r$//' "$_rh_tmp" \
            && chmod 0755 "$_rh_tmp" \
            && mv -fT -- "$_rh_tmp" "$_rh_dst"; then
        log "Refreshed runtime helper $_rh_dst"
    else
        rm -f "$_rh_tmp"
        log "ERROR: could not refresh runtime helper $_rh_dst"
        return 1
    fi
}
sync_runtime_helper "${GADNET_HOME:-/opt/gadnet}/scripts/lib/lbu-commit-wrapper.sh" \
    "$LOCAL_PREFIX/sbin/lbu-commit-wrapper.sh"
sync_runtime_helper "${GADNET_HOME:-/opt/gadnet}/scripts/deployment/maintenance/gadnet-backup.sh" \
    "${GADNET_HOME:-/opt/gadnet}/scripts/maintenance/gadnet-backup.sh"

if [ -f "$CRONTAB" ] \
        && grep -q '[[:space:]]/usr/local/sbin/gadnet-backup --all' "$CRONTAB" \
        && [ ! -x "$LOCAL_PREFIX/sbin/gadnet-backup" ]; then
    if sed -i 's#\([[:space:]]\)/usr/local/sbin/gadnet-backup --all#\1/usr/local/bin/gadnet-backup --all#' "$CRONTAB"; then
        log "Repaired crontab: nightly gadnet-backup now calls /usr/local/bin/gadnet-backup"
    else
        log "WARN: could not repair the gadnet-backup path in $CRONTAB"
    fi
fi

GUARD_SRC="${GADNET_HOME:-/opt/gadnet}/scripts/deployment/maintenance/gadnet-service-guard.sh"
GUARD_DEST="$LOCAL_PREFIX/sbin/gadnet-service-guard.sh"
if [ -f "$GUARD_SRC" ] && ! cmp -s "$GUARD_SRC" "$GUARD_DEST" 2>/dev/null; then
    cp "$GUARD_SRC" "$GUARD_DEST" 2>/dev/null && chmod 0755 "$GUARD_DEST" \
        && log "Installed $GUARD_DEST"
fi
if [ -f "$CRONTAB" ] && [ -x "$GUARD_DEST" ] && ! grep -q 'gadnet-service-guard.sh' "$CRONTAB"; then
    echo "* * * * * $GUARD_DEST >/dev/null 2>&1" >> "$CRONTAB" && log "Added service guard to $CRONTAB"
fi
if [ -f "$CRONTAB" ] && ! grep -q 'gadnet-dns-watchdog.sh' "$CRONTAB"; then
    echo "*/2 * * * * /bin/bash ${GADNET_HOME:-/opt/gadnet}/scripts/network/gadnet-dns-watchdog.sh >/dev/null 2>&1" >> "$CRONTAB" \
        && log "Added DNS watchdog to $CRONTAB"
fi
if [ -f "$CRONTAB" ]; then
    _wg_old='* * * * * /opt/gadnet/venv/bin/python3 -I /opt/gadnet/scripts/network/wireguard-helper.py --server-maintain >/dev/null 2>&1'
    if grep -Fxq "$_wg_old" "$CRONTAB"; then
        _wg_tmp=$(mktemp "${CRONTAB}.wg.XXXXXX")
        if awk -v old="$_wg_old" '$0 != old' "$CRONTAB" > "$_wg_tmp" && mv -f "$_wg_tmp" "$CRONTAB"; then
            log "Moved the VPN recovery monitor to the checked launcher"
        else
            rm -f "$_wg_tmp"
            log "WARN: could not migrate the VPN recovery monitor"
        fi
    fi
    _wg_job='* * * * * /bin/sh /opt/gadnet/scripts/network/wireguard-launch.sh --server-maintain >/dev/null 2>&1'
    if ! grep -Fxq "$_wg_job" "$CRONTAB"; then
        echo "$_wg_job" >> "$CRONTAB" && log "Added direct VPN recovery monitor to $CRONTAB"
    fi
    unset _wg_old _wg_tmp _wg_job
fi
if [ -f "$CRONTAB" ] && ! grep -q 'gadnet-wan-failover.sh' "$CRONTAB"; then
    echo "* * * * * /bin/sh ${GADNET_HOME:-/opt/gadnet}/scripts/network/gadnet-wan-failover.sh >/dev/null 2>&1" >> "$CRONTAB" \
        && log "Added WAN failover monitor to $CRONTAB"
fi

_pt_lib="${GADNET_HOME:-/opt/gadnet}/scripts/lib/privileged-tree.sh"
if [ -r "$_pt_lib" ]; then
    # shellcheck source=lib/privileged-tree.sh
    . "$_pt_lib"
    harden_app_tree "${GADNET_HOME:-/opt/gadnet}" \
        || log "WARN: could not secure app tree ownership and permissions"
    install_session_checker_cron "${GADNET_HOME:-/opt/gadnet}" \
        || log "WARN: could not move the session checker to the gadnet crontab"
fi
unset _pt_lib

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/render-logrotate.sh" ] && [ -d /etc/logrotate.d ]; then
    if ! ( set +eu
           # shellcheck source=/dev/null
           . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/render-logrotate.sh"
           render_logrotate ); then
        log "WARN: could not refresh /etc/logrotate.d/gadnet"
    fi
fi

if getent group gadnet >/dev/null 2>&1; then
    for _split_user in gadnet-worker gadnet-enforcer gadnet-browser-gateway; do
        if ! getent passwd "$_split_user" >/dev/null 2>&1; then
            adduser -S -D -H -G gadnet -h "${GADNET_HOME:-/opt/gadnet}" -s /sbin/nologin "$_split_user" >/dev/null 2>&1 \
                && log "Created split service user $_split_user (group: gadnet)" \
                || log "WARN: could not create split service user $_split_user"
        fi
    done
    unset _split_user
fi

_xg="${GADNET_HOME:-/opt/gadnet}/scripts/security/rc-service-guard.sh"
if [ -f "$_xg" ] && [ ! -L "$_xg" ]; then
    chmod 0755 "$_xg" 2>/dev/null || log "WARN: could not make $_xg executable"
fi
DOAS_CONF="${GADNET_DOAS_CONF:-/etc/doas.conf}"
DOAS_SOURCE="${GADNET_DOAS_SOURCE:-${GADNET_HOME:-/opt/gadnet}/scripts/deployment/doas.conf}"
DOAS_BIN="${GADNET_DOAS_BIN:-/usr/bin/doas}"
if [ -f "$DOAS_CONF" ] && [ ! -L "$DOAS_CONF" ]; then
    _doas_missing=0
    for _permit in \
        'permit nopass setenv { GADNET_CORRELATION_ID } gadnet as root cmd /usr/bin/setsid args -f /opt/gadnet/scripts/service/gadnet-update-apply.sh rollback' \
        'permit nopass gadnet as root cmd /opt/gadnet/scripts/service/gadnet-update-apply.sh args rollback-status' \
        'permit nopass gadnet as root cmd /bin/sh args /opt/gadnet/scripts/security/gadnet-ssh-apply.sh' \
        'permit nopass gadnet as root cmd /opt/gadnet/scripts/security/rc-service-guard.sh'; do
        grep -qxF "$_permit" "$DOAS_CONF" || _doas_missing=1
    done
    _split_permits=""
    if [ -f "$DOAS_SOURCE" ] && [ ! -L "$DOAS_SOURCE" ]; then
        _split_permits=$(mktemp "${DOAS_CONF}.gadnet-split.XXXXXX" 2>/dev/null || true)
        if [ -n "$_split_permits" ]; then
            grep -E '^permit[[:space:]].*[[:space:]]gadnet-(worker|enforcer)[[:space:]]+as[[:space:]]+root[[:space:]]' "$DOAS_SOURCE" > "$_split_permits" || true
            while IFS= read -r _spermit; do
                [ -n "$_spermit" ] || continue
                grep -qxF "$_spermit" "$DOAS_CONF" || _doas_missing=1
            done < "$_split_permits"
        fi
    fi
    _doas_capture_rule='^[[:space:]]*permit[[:space:]].*[[:space:]]gadnet[[:space:]]+as[[:space:]]+root[[:space:]]+cmd[[:space:]]+/usr/(s?bin)/tcpdump([[:space:]]|$)'
    grep -Eq "$_doas_capture_rule" "$DOAS_CONF" && _doas_missing=1
    if [ "$_doas_missing" -eq 0 ]; then
        :
    elif grep -Eq '^[[:space:]]*deny([[:space:]].*)?[[:space:]]gadnet(-(worker|enforcer))?([[:space:]]|$)' "$DOAS_CONF"; then
        log "WARN: $DOAS_CONF has an operator deny rule for gadnet/split account; missing permits not added"
    elif [ ! -x "$DOAS_BIN" ]; then
        log "WARN: $DOAS_BIN not found; missing permits not added without validation"
    elif ! _doas_tmp=$(mktemp "${DOAS_CONF}.gadnet-sync.XXXXXX"); then
        log "WARN: could not stage $DOAS_CONF; missing permits not added"
    else
        if awk -v unsafe="$_doas_capture_rule" '$0 !~ unsafe { print }' "$DOAS_CONF" > "$_doas_tmp"; then
            for _permit in \
                'permit nopass setenv { GADNET_CORRELATION_ID } gadnet as root cmd /usr/bin/setsid args -f /opt/gadnet/scripts/service/gadnet-update-apply.sh rollback' \
                'permit nopass gadnet as root cmd /opt/gadnet/scripts/service/gadnet-update-apply.sh args rollback-status' \
                'permit nopass gadnet as root cmd /bin/sh args /opt/gadnet/scripts/security/gadnet-ssh-apply.sh' \
                'permit nopass gadnet as root cmd /opt/gadnet/scripts/security/rc-service-guard.sh'; do
                grep -qxF "$_permit" "$_doas_tmp" || printf '%s\n' "$_permit" >> "$_doas_tmp"
            done
            if [ -n "$_split_permits" ] && [ -s "$_split_permits" ]; then
                while IFS= read -r _spermit; do
                    [ -n "$_spermit" ] || continue
                    grep -qxF "$_spermit" "$_doas_tmp" || printf '%s\n' "$_spermit" >> "$_doas_tmp"
                done < "$_split_permits"
            fi
            if chmod 0600 "$_doas_tmp" && "$DOAS_BIN" -C "$_doas_tmp" >/dev/null 2>&1; then
                if mv -f "$_doas_tmp" "$DOAS_CONF"; then
                    log "Installed GADNET doas policy updates (split-account permits synced, legacy tcpdump permits removed)"
                else
                    log "WARN: could not install the updated doas policy"
                fi
            else
                log "WARN: updated doas policy did not validate; $DOAS_CONF left unchanged"
            fi
        fi
        rm -f "$_doas_tmp"
    fi
    [ -n "$_split_permits" ] && rm -f "$_split_permits"
    unset _split_permits _spermit
fi

_dr_home="${GADNET_HOME:-/opt/gadnet}"
if [ -r "${_dr_home}/scripts/lib/doas-retired.sh" ] && [ -r "${_dr_home}/scripts/lib/update-state.sh" ]; then
    _dr_state="${UPDATE_STAGING_DIR:-/var/lib/gadnet/updates}/state.json"
    _dr_phase=$(. "${_dr_home}/scripts/lib/update-state.sh" && ust_get "$_dr_state" phase 2>/dev/null) || _dr_phase=""
    . "${_dr_home}/scripts/lib/doas-retired.sh"
    if doas_retired_phase_ok "$_dr_phase"; then
        doas_retired_apply "$DOAS_CONF" "$DOAS_SOURCE" \
            "${_dr_home}/scripts/deployment/doas-retired.conf" \
            "${DOAS_CONF}.gadnet-retired" "$DOAS_BIN" || :
    fi
fi

if [ -r "${_dr_home}/scripts/lib/release-requirements.sh" ]; then
    (
        . "${_dr_home}/scripts/lib/release-requirements.sh"
        migrate_release_key_store
    ) || log "WARN: release key store migration did not complete"
fi

# Always log the summary — silent "matched" cases are indistinguishable from
log "Sync summary: refreshed=$updated, matched=$matched, missing_src=$missing"

if [ "$updated" -gt 0 ]; then
    rc-update -u >/dev/null 2>&1 || true
    log "rc-update -u executed after refresh"
fi

exit 0
