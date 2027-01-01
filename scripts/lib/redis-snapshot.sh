#!/bin/sh

: "${REDIS_DATA_DIR:=/var/lib/redis}"
: "${REDIS_DBFILENAME:=gadnet.rdb}"
: "${REDIS_APPENDFILENAME:=gadnet.aof}"
: "${REDIS_PORT:=6379}"
: "${REDIS_CONF:=/etc/redis.conf}"
: "${REDIS_BACKUP_USER:=gadnet-app}"
: "${REDIS_BACKUP_BGSAVE_TIMEOUT_SEC:=120}"
: "${BACKUP_MANIFEST_TOOL:=/opt/gadnet/scripts/lib/backup_manifest.py}"
: "${BACKUP_PYTHON:=python3}"

_rs_user_password() {
    awk -v u="$REDIS_BACKUP_USER" '
        $1 == "user" && $2 == u {
            for (i = 3; i <= NF; i++) {
                if (substr($i, 1, 1) == ">") { print substr($i, 2); exit }
            }
        }' "$REDIS_CONF" 2>/dev/null
}

_rs_cli() {
    REDISCLI_AUTH="$_RS_PASS" redis-cli --user "$REDIS_BACKUP_USER" \
        -p "$REDIS_PORT" "$@" 2>/dev/null
}

_rs_info() {
    _rs_cli INFO persistence | tr -d '\r' | awk -F: -v k="$1" '$1 == k { print $2; exit }'
}

_rs_bgsave() {
    _rs_before=$(_rs_info rdb_last_save_time)
    case "$_rs_before" in
        ''|*[!0-9]*)
            fail "error: INFO persistence denied or Redis down (user ${REDIS_BACKUP_USER})"
            return 1
            ;;
    esac
    _rs_reply=$(_rs_cli BGSAVE SCHEDULE)
    case "$_rs_reply" in
        *started*|*scheduled*|*"already in progress"*) : ;;
        *)
            fail "error: BGSAVE refused: ${_rs_reply:-no reply}"
            return 1
            ;;
    esac
    _rs_i=0
    while [ "$_rs_i" -lt "$REDIS_BACKUP_BGSAVE_TIMEOUT_SEC" ]; do
        _rs_now=$(_rs_info rdb_last_save_time)
        _rs_busy=$(_rs_info rdb_bgsave_in_progress)
        if [ "$_rs_busy" = "0" ] && [ -n "$_rs_now" ] && [ "$_rs_now" != "$_rs_before" ]; then
            if [ "$(_rs_info rdb_last_bgsave_status)" = "ok" ]; then
                log "BGSAVE completed (rdb_last_save_time: $_rs_before -> $_rs_now)"
                return 0
            fi
            fail "error: BGSAVE finished with status $(_rs_info rdb_last_bgsave_status)"
            return 1
        fi
        _rs_i=$((_rs_i + 1))
        sleep 1
    done
    fail "error: BGSAVE did not complete within ${REDIS_BACKUP_BGSAVE_TIMEOUT_SEC}s"
    return 1
}

_rs_copy_aof() {
    _rs_src="${REDIS_DATA_DIR}/appendonlydir"
    _rs_dst="$1/appendonlydir"
    _rs_try=0
    while [ "$_rs_try" -lt 3 ]; do
        _rs_try=$((_rs_try + 1))
        _rs_w=0
        while [ "$(_rs_info aof_rewrite_in_progress)" = "1" ] && [ "$_rs_w" -lt 60 ]; do
            _rs_w=$((_rs_w + 1))
            sleep 1
        done
        _rs_m1=$(cat "$_rs_src"/*.manifest 2>/dev/null | sha256sum | awk '{print $1}')
        rm -rf "$_rs_dst"
        mkdir -p "$_rs_dst" || return 1
        for _rs_f in "$_rs_src"/*; do
            [ -f "$_rs_f" ] || continue
            case "${_rs_f##*/}" in
                MANIFEST.sha256|*.sha256|*.tmp) continue ;;
            esac
            cp -p "$_rs_f" "$_rs_dst/" || return 1
        done
        _rs_m2=$(cat "$_rs_src"/*.manifest 2>/dev/null | sha256sum | awk '{print $1}')
        _rs_m3=$(cat "$_rs_dst"/*.manifest 2>/dev/null | sha256sum | awk '{print $1}')
        if [ "$_rs_m1" = "$_rs_m2" ] && [ "$_rs_m2" = "$_rs_m3" ]; then
            return 0
        fi
        log "AOF manifest changed during copy (rewrite) - retrying ($_rs_try/3)"
    done
    fail "error: could not take a stable copy of appendonlydir after 3 attempts"
    return 1
}

redis_snapshot_stage() {
    _rs_stage="$1"
    if [ ! -r "$REDIS_CONF" ]; then
        fail "error: $REDIS_CONF not readable (run as root)"
        return 1
    fi
    _RS_PASS=$(_rs_user_password)
    if [ -z "$_RS_PASS" ]; then
        fail "error: no ACL password for Redis user '${REDIS_BACKUP_USER}' in $REDIS_CONF"
        return 1
    fi

    _rs_need_kb=$(du -sk "$REDIS_DATA_DIR" 2>/dev/null | awk '{print int($1 * 1.1) + 1024}')
    _rs_free_kb=$(df -Pk "$_rs_stage" 2>/dev/null | awk 'NR == 2 { print $4 }')
    if [ -n "$_rs_need_kb" ] && [ -n "$_rs_free_kb" ] && [ "$_rs_free_kb" -lt "$_rs_need_kb" ]; then
        fail "error: staging area $_rs_stage has ${_rs_free_kb} KiB free, needs ${_rs_need_kb} KiB"
        unset _RS_PASS
        return 1
    fi

    if ! _rs_bgsave; then
        _RS_RDB_FRESH=no
        log "warn: proceeding with the last RDB Redis wrote on its own schedule"
    else
        _RS_RDB_FRESH=yes
    fi

    _rs_rdb="${REDIS_DATA_DIR}/${REDIS_DBFILENAME}"
    if [ -f "$_rs_rdb" ]; then
        cp -p "$_rs_rdb" "${_rs_stage}/${REDIS_DBFILENAME}" || {
            fail "error: could not copy $_rs_rdb"
            unset _RS_PASS
            return 1
        }
    else
        log "warn: no RDB at $_rs_rdb (REDIS_DBFILENAME=${REDIS_DBFILENAME})"
    fi

    if [ -d "${REDIS_DATA_DIR}/appendonlydir" ]; then
        _rs_copy_aof "$_rs_stage" || { unset _RS_PASS; return 1; }
    fi
    unset _RS_PASS

    if [ ! -f "${_rs_stage}/${REDIS_DBFILENAME}" ] && [ ! -d "${_rs_stage}/appendonlydir" ]; then
        fail "error: neither ${REDIS_DBFILENAME} nor appendonlydir found in ${REDIS_DATA_DIR} - nothing to back up"
        return 1
    fi
    chmod -R go-rwx "$_rs_stage" 2>/dev/null || true
    return 0
}

redis_snapshot_seal() {
    _rs_stage="$1"
    _rs_tier="$2"
    BACKUP_SIGNED=no
    if ! "$BACKUP_PYTHON" "$BACKUP_MANIFEST_TOOL" build "$_rs_stage" --tier "$_rs_tier" \
            --meta "redis_dbfilename=${REDIS_DBFILENAME}" \
            --meta "redis_appendfilename=${REDIS_APPENDFILENAME}" \
            --meta "rdb_fresh=${_RS_RDB_FRESH:-unknown}" >/dev/null; then
        fail "error: could not build MANIFEST.json in $_rs_stage"
        return 1
    fi
    _rs_key="${BACKUP_SLHDSA_PRIV_KEY_PATH:-}"
    if [ -n "$_rs_key" ] && [ -r "$_rs_key" ]; then
        if "$BACKUP_PYTHON" "$BACKUP_MANIFEST_TOOL" sign "$_rs_stage" --key "$_rs_key" >/dev/null; then
            # shellcheck disable=SC2034
            BACKUP_SIGNED=yes
            log "MANIFEST.json signed (SLH-DSA-SHA2-128s)"
        else
            fail "MANIFEST.json SLH-DSA signing FAILED - snapshot is integrity-checked only"
        fi
    else
        fail "signing key ${_rs_key:-<unset>} not readable - snapshot is integrity-checked only"
    fi
    return 0
}
