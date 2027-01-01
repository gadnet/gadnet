#!/bin/sh

_grp_safe_path() {
    _grp_path=$1
    while [ -n "$_grp_path" ]; do
        [ ! -L "$_grp_path" ] || {
            echo "runtime permissions: refusing symlink $_grp_path" >&2
            return 1
        }
        _grp_path=${_grp_path%/*}
    done
}

_grp_set() {
    _grp_safe_path "$3" || return 1
    _grp_current=$(stat -c '%u:%g %a' "$3") || return 1
    if [ "$_grp_no_chown" = 0 ] && [ "${_grp_current% *}" != "$1" ]; then
        chown "$1" "$3" || return 1
    fi
    if [ "${_grp_current##* }" != "${2#0}" ]; then
        chmod "$2" "$3" || return 1
    fi
    return 0
}

gadnet_repair_runtime_permissions() (
    _grp_root=${1:-/}
    _grp_root=${_grp_root%/}
    _grp_no_chown=${2:-0}
    case "$_grp_root/" in /*) ;; *) return 1 ;; esac
    case "$_grp_root/" in */../*|*/./*) return 1 ;; esac
    case "$_grp_no_chown" in 0|1) ;; *) return 1 ;; esac
    _grp_safe_path "$_grp_root/etc/passwd" || return 1
    _grp_ids=$(awk -F: '$1 == "gadnet" {print $3 ":" $4; exit}' "$_grp_root/etc/passwd") || return 1
    case "$_grp_ids" in ''|*[!0-9:]*|:*|*:) return 1 ;; esac
    _grp_uid=${_grp_ids%:*}
    _grp_gid=${_grp_ids#*:}
    case "$_grp_gid" in *:*) return 1 ;; esac

    while read -r _grp_owner _grp_mode _grp_rel; do
        _grp_dest=$_grp_root/$_grp_rel
        _grp_safe_path "$_grp_dest" || return 1
        mkdir -p "$_grp_dest" || return 1
        case "$_grp_owner" in
            service) _grp_owner=$_grp_uid:$_grp_gid ;;
            config) _grp_owner=0:$_grp_gid ;;
            root) _grp_owner=0:0 ;;
        esac
        _grp_set "$_grp_owner" "$_grp_mode" "$_grp_dest" || return 1
    done <<'DIRS'
service 0750 var/log/gadnet
service 0750 var/lib/gadnet
service 0750 var/lib/gadnet/backups
service 0750 var/lib/gadnet/hostapd-backups
service 0750 var/lib/gadnet/logs
service 2770 var/lib/gadnet/encrypted
service 2770 var/lib/gadnet/history
service 2770 var/lib/gadnet/history/ai-usage
config 0750 etc/gadnet
config 0750 etc/gadnet/certs
root 0755 etc/hostapd
service 0755 etc/dhcp/zones
service 0750 etc/zt-keys
DIRS

    _grp_staging=/var/lib/gadnet/updates
    _grp_apps=/var/lib/gadnet/updates/client-apps
    _grp_protected=/var/lib/gadnet-update
    _grp_conf=$_grp_root/etc/gadnet/system.conf
    _grp_safe_path "$_grp_conf" || return 1
    if [ -f "$_grp_conf" ]; then
        for _grp_key in UPDATE_STAGING_DIR CLIENT_APPS_DIR UPDATE_ROOT_STAGING_DIR; do
            _grp_value=$(awk -F '"' -v key="$_grp_key" \
                '$1 ~ "^[[:space:]]*(export[[:space:]]+)?" key "=" {print $2; exit}' "$_grp_conf") || return 1
            [ -n "$_grp_value" ] || continue
            case "$_grp_key" in
                UPDATE_STAGING_DIR) _grp_staging=$_grp_value ;;
                CLIENT_APPS_DIR) _grp_apps=$_grp_value ;;
                UPDATE_ROOT_STAGING_DIR) _grp_protected=$_grp_value ;;
            esac
        done
    fi
    for _grp_path in "$_grp_staging" "$_grp_apps" "$_grp_protected"; do
        case "$_grp_path" in
            /*) ;;
            *) return 1 ;;
        esac
        case "$_grp_path/" in /|*//*|*/../*|*/./*) return 1 ;; esac
    done
    for _grp_path in "$_grp_staging" "$_grp_apps"; do
        case "$_grp_path/" in "$_grp_protected/"*) return 1 ;; esac
        case "$_grp_protected/" in "$_grp_path/"*) return 1 ;; esac
    done
    _grp_dest=$_grp_root$_grp_staging
    _grp_safe_path "$_grp_dest" || return 1
    mkdir -p "$_grp_dest" || return 1
    _grp_set "$_grp_ids" 0750 "$_grp_dest" || return 1
    _grp_dest=$_grp_root$_grp_apps
    _grp_safe_path "$_grp_dest" || return 1
    if [ -d "$_grp_dest" ]; then
        [ -z "$(find "$_grp_dest" -type l -print)" ] || return 1
        [ -z "$(find "$_grp_dest" -type f -links +1 -print)" ] || return 1
        if [ "$_grp_no_chown" = 0 ]; then
            find "$_grp_dest" -type d -exec chown "$_grp_ids" {} + || return 1
            find "$_grp_dest" -type f -exec chown "$_grp_ids" {} + || return 1
        fi
        find "$_grp_dest" -type d -exec chmod 0750 {} + || return 1
        find "$_grp_dest" -type f -exec chmod 0640 {} + || return 1
    fi

    for _grp_rel in var/log/gadnet var/lib/gadnet/logs; do
        _grp_dest=$_grp_root/$_grp_rel
        [ -z "$(find "$_grp_dest" -type l -print)" ] || return 1
        [ -z "$(find "$_grp_dest" -type f -links +1 -print)" ] || return 1
        if [ "$_grp_no_chown" = 0 ]; then
            find "$_grp_dest" -type d -exec chown "$_grp_ids" {} + || return 1
            find "$_grp_dest" -type f -exec chown "$_grp_ids" {} + || return 1
        fi
        find "$_grp_dest" -type d -exec chmod 0750 {} + || return 1
        find "$_grp_dest" -type f -exec chmod u+rw,go-w {} + || return 1
    done

    for _grp_rel in system.conf config.env; do
        _grp_dest=$_grp_root/etc/gadnet/$_grp_rel
        _grp_safe_path "$_grp_dest" || return 1
        [ -e "$_grp_dest" ] || continue
        [ -f "$_grp_dest" ] && [ "$(stat -c %h "$_grp_dest")" = 1 ] || return 1
        _grp_mode=0640
        [ "$_grp_rel" != system.conf ] || _grp_mode=0644
        _grp_set "0:$_grp_gid" "$_grp_mode" "$_grp_dest" || return 1
    done

    for _grp_rel in etc/gadnet/ca etc/gadnet/ca/pq; do
        _grp_dest=$_grp_root/$_grp_rel
        _grp_safe_path "$_grp_dest" || return 1
        [ -d "$_grp_dest" ] || continue
        _grp_set "0:$_grp_gid" 0750 "$_grp_dest" || return 1
    done
    for _grp_dest in "$_grp_root"/etc/hostapd/*.conf; do
        _grp_safe_path "$_grp_dest" || return 1
        [ -e "$_grp_dest" ] || continue
        [ -f "$_grp_dest" ] && [ "$(stat -c %h "$_grp_dest")" = 1 ] || return 1
        _grp_set 0:0 0600 "$_grp_dest" || return 1
    done

    while read -r _grp_mode _grp_rel; do
        _grp_dest=$_grp_root/$_grp_rel
        _grp_safe_path "$_grp_dest" || return 1
        [ -e "$_grp_dest" ] || continue
        [ -f "$_grp_dest" ] && [ "$(stat -c %h "$_grp_dest")" = 1 ] || return 1
        _grp_set "0:$_grp_gid" "$_grp_mode" "$_grp_dest" || return 1
    done <<'KEYFILES'
0640 etc/gadnet/ca/.keypass
0400 data/encrypted/backup-slhdsa-priv.pem
0444 data/encrypted/backup-slhdsa-pub.pem
KEYFILES

    _grp_dest=$_grp_root/var/lib/gadnet/history
    [ -z "$(find "$_grp_dest" -type l -print)" ] || return 1
    [ -z "$(find "$_grp_dest" -type f -links +1 -print)" ] || return 1
    if [ "$_grp_no_chown" = 0 ]; then
        find "$_grp_dest" -type d -exec chown "$_grp_ids" {} + || return 1
        find "$_grp_dest" -type f -exec chown "$_grp_ids" {} + || return 1
    fi
    find "$_grp_dest" -type d -exec chmod 2770 {} + || return 1
    find "$_grp_dest" -type f -exec chmod 0660 {} + || return 1

    _grp_dest=$_grp_root/etc/zt-keys
    [ -z "$(find "$_grp_dest" -type l -print)" ] || return 1
    [ -z "$(find "$_grp_dest" -type f -links +1 -print)" ] || return 1
    if [ "$_grp_no_chown" = 0 ]; then
        find "$_grp_dest" -type f -exec chown "$_grp_ids" {} + || return 1
    fi
    find "$_grp_dest" -type f -exec chmod 0640 {} + || return 1

    _grp_dest=$_grp_root/var/cache/gadnet/pycache
    _grp_safe_path "$_grp_dest" || return 1
    if [ -d "$_grp_dest" ] && [ "$_grp_no_chown" = 0 ]; then
        [ -z "$(find "$_grp_dest" -type l -print)" ] || return 1
        [ -z "$(find "$_grp_dest" -type f -links +1 -print)" ] || return 1
        find "$_grp_dest" \( ! -user "$_grp_uid" -o ! -group "$_grp_gid" \) \
            -exec chown "$_grp_ids" {} + || return 1
    fi
)
