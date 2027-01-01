# shellcheck shell=sh

HOSTNAME_MIGRATE_MARKER="${HOSTNAME_MIGRATE_MARKER:-/etc/gadnet/.hostname-migrated-v1}"

_hm_log() {
    if command -v log >/dev/null 2>&1; then
        log "HOSTNAME-MIGRATE: $*"
    else
        echo "HOSTNAME-MIGRATE: $*" >&2
    fi
}

_hm_conf_get() {
    sed -n -E "s/^[[:space:]]*(export[[:space:]]+)?$2=\"?([^\"]*)\"?[[:space:]]*$/\\2/p" "$1" \
        | tail -n 1
}

_hm_conf_set() {
    if grep -Eq "^[[:space:]]*(export[[:space:]]+)?$2=" "$1"; then
        sed -E "s|^[[:space:]]*(export[[:space:]]+)?$2=.*$|export $2=\"$3\"|" "$1"
    else
        cat "$1"
        printf 'export %s="%s"\n' "$2" "$3"
    fi
}

hostname_migrate() {
    _hm_conf="$1"
    _hm_dns="$2"
    _hm_bak="$3"

    [ -f "$HOSTNAME_MIGRATE_MARKER" ] && return 0
    [ -f "$_hm_conf" ] || return 0

    _hm_old=$(_hm_conf_get "$_hm_conf" GADNET_HOSTNAME)
    case "$_hm_old" in
        "") return 0 ;;
        *.*)
            : > "$HOSTNAME_MIGRATE_MARKER" 2>/dev/null || true
            return 0
            ;;
    esac
    case "$_hm_old" in
        *[!a-z0-9-]*)
            _hm_log "GADNET_HOSTNAME '${_hm_old}' is not a plain label - left as is"
            return 0
            ;;
    esac
    _hm_new="${_hm_old}.lan"

    _hm_kind_file=$(_hm_conf_get "$_hm_conf" ADMIN_KIND_STATE_PATH)
    _hm_kind_file="${_hm_kind_file:-/var/lib/gadnet/admin-authenticator-kind}"
    _hm_kind=$(head -n 1 "$_hm_kind_file" 2>/dev/null | tr -d '[:space:]')
    case "$_hm_kind" in
        certificate|none) ;;
        *)
            _hm_log "admin kind '${_hm_kind:-unknown}' - not renaming ${_hm_old} (passkeys would stop working)"
            return 0
            ;;
    esac

    for _hm_place in /etc/dnsmasq.d /etc/dhcp /etc/dhcp-hosts /etc/hosts; do
        if grep -rqsF "$_hm_new" "$_hm_place" 2>/dev/null; then
            _hm_log "conflict: ${_hm_place} already names ${_hm_new} - not renaming"
            return 0
        fi
    done

    mkdir -p "$_hm_bak" || return 0
    cp -p "$_hm_conf" "${_hm_bak}/system.conf.pre-hostname" || return 0
    if [ -f "$_hm_dns" ]; then
        cp -p "$_hm_dns" "${_hm_bak}/dnsmasq.conf.pre-hostname" || return 0
    fi

    _hm_pki=$(_hm_conf_get "$_hm_conf" PKI_FQDN)
    _hm_t1="${_hm_conf}.hm1.$$"
    _hm_t2="${_hm_conf}.hm2.$$"
    _hm_conf_set "$_hm_conf" GADNET_HOSTNAME "$_hm_new" > "$_hm_t1" || return 1
    _hm_conf_set "$_hm_t1" DEFAULT_HOSTNAME "$_hm_new" > "$_hm_t2" || return 1
    _hm_conf_set "$_hm_t2" LEGACY_HOSTNAME "$_hm_old" > "$_hm_t1" || return 1
    _hm_conf_set "$_hm_t1" DNSSEC_INSECURE_DOMAINS "${_hm_new},${_hm_old}" > "$_hm_t2" || return 1
    if [ -z "$_hm_pki" ]; then
        _hm_conf_set "$_hm_t2" PKI_FQDN "pki.${_hm_old}" > "$_hm_t1" || return 1
    else
        cp "$_hm_t2" "$_hm_t1" || return 1
    fi
    rm -f "$_hm_t2"
    if [ "$(wc -l < "$_hm_t1")" -lt "$(wc -l < "$_hm_conf")" ]; then
        rm -f "$_hm_t1"
        return 1
    fi
    _ust_sysconf_install "$_hm_conf" "$_hm_t1" || { rm -f "$_hm_t1"; return 1; }

    if [ -f "$_hm_dns" ] && ! grep -qE "^(address=/${_hm_new}/|host-record=${_hm_new},)" "$_hm_dns"; then
        _hm_ip=$(_hm_conf_get "$_hm_conf" ROUTER_IP)
        _hm_ip="${_hm_ip:-192.168.1.1}"
        {
            echo ""
            echo "# hostname-migrate: ${_hm_old} -> ${_hm_new} (old names above stay)"
            echo "host-record=${_hm_new},${_hm_ip}"
            for _hm_label in admin setup pki www user onboarding; do
                echo "host-record=${_hm_label}.${_hm_new},${_hm_ip}"
            done
            echo "address=/wpad.${_hm_new}/"
            echo "local=/${_hm_new}/"
        } >> "$_hm_dns" || return 1
    fi

    : > "$HOSTNAME_MIGRATE_MARKER" || return 1
    _hm_log "renamed ${_hm_old} -> ${_hm_new} (admin kind ${_hm_kind}); PKI_FQDN kept at ${_hm_pki:-pki.${_hm_old}}"
    echo renamed
    return 0
}

hostname_migrate_undo() {
    _hmu_conf="$1"
    _hmu_dns="$2"
    _hmu_bak="$3"
    [ -f "${_hmu_bak}/system.conf.pre-hostname" ] || return 0
    _hmu_tmp="${_hmu_conf}.hmu.$$"
    cp -p "${_hmu_bak}/system.conf.pre-hostname" "$_hmu_tmp" || return 1
    _ust_sysconf_install "$_hmu_conf" "$_hmu_tmp" || { rm -f "$_hmu_tmp"; return 1; }
    if [ -f "${_hmu_bak}/dnsmasq.conf.pre-hostname" ]; then
        cp -p "${_hmu_bak}/dnsmasq.conf.pre-hostname" "$_hmu_dns" || return 1
    fi
    rm -f "${_hmu_bak}/system.conf.pre-hostname" "${_hmu_bak}/dnsmasq.conf.pre-hostname" \
        "$HOSTNAME_MIGRATE_MARKER"
    _hm_log "rename undone with the update"
    return 0
}
