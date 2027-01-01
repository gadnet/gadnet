#!/bin/sh
# shellcheck shell=sh

ust_escape() {
    printf '%s' "$1" \
        | sed -e 's/\\/\\\\/g' \
              -e 's/"/\\"/g' \
              -e 's/\r/\\r/g' \
              -e 's/\t/\\t/g' \
        | tr -d '\n'
}

ust_get() {
    _ust_file="$1"
    _ust_key="$2"
    [ -f "$_ust_file" ] || return 1
    _ust_raw=$(sed -n "s/^  \"${_ust_key}\": \"\{0,1\}\(.*\)/\1/p" "$_ust_file" \
        | head -n 1 \
        | sed -e 's/,$//' -e 's/"$//')

    [ "$_ust_raw" = "null" ] && _ust_raw=""

    [ -n "$_ust_raw" ] && printf '%s\n' "$_ust_raw"
    return 0
}

ust_set() {
    _ust_file="$1"
    _ust_key="$2"
    _ust_val="$3"

    [ -f "$_ust_file" ] || return 1
    grep -q "^  \"${_ust_key}\":" "$_ust_file" || return 2

    _ust_esc=$(ust_escape "$_ust_val")
    _ust_tmp="${_ust_file}.tmp.$$"

    _UST_KEY="  \"${_ust_key}\":" _UST_VAL="$_ust_esc" awk '
        BEGIN { key = ENVIRON["_UST_KEY"]; val = ENVIRON["_UST_VAL"] }
        index($0, key) == 1 {
            comma = (substr($0, length($0), 1) == ",") ? "," : ""
            printf "%s \"%s\"%s\n", key, val, comma
            next
        }
        { print }
    ' "$_ust_file" > "$_ust_tmp" || { rm -f "$_ust_tmp"; return 1; }

    mv -f "$_ust_tmp" "$_ust_file" || { rm -f "$_ust_tmp"; return 1; }
    sync 2>/dev/null || true
    return 0
}

ust_set_bool() {
    _ustb_file="$1"
    _ustb_key="$2"
    case "$3" in
        true|1|yes) _ustb_val="true" ;;
        *)          _ustb_val="false" ;;
    esac

    [ -f "$_ustb_file" ] || return 1
    grep -q "^  \"${_ustb_key}\":" "$_ustb_file" || return 2

    _ustb_tmp="${_ustb_file}.tmp.$$"
    awk -v key="  \"${_ustb_key}\":" -v val="$_ustb_val" '
        index($0, key) == 1 {
            comma = (substr($0, length($0), 1) == ",") ? "," : ""
            printf "%s %s%s\n", key, val, comma
            next
        }
        { print }
    ' "$_ustb_file" > "$_ustb_tmp" || { rm -f "$_ustb_tmp"; return 1; }

    mv -f "$_ustb_tmp" "$_ustb_file" || { rm -f "$_ustb_tmp"; return 1; }
    sync 2>/dev/null || true
    return 0
}

ust_ensure_key() {
    _uek_file="$1"
    _uek_key="$2"
    _uek_default="${3:-\"\"}"

    [ -f "$_uek_file" ] || return 1
    grep -q "^  \"${_uek_key}\":" "$_uek_file" && return 0
    case "$_uek_key" in
        *[!a-z0-9_]*|'') return 2 ;;
    esac
    case "$_uek_default" in
        '""'|true|false) ;;
        *) return 2 ;;
    esac

    _uek_tmp="${_uek_file}.tmp.$$"
    _UEK_LINE="  \"${_uek_key}\": ${_uek_default}," awk '
        BEGIN { line = ENVIRON["_UEK_LINE"] }
        !done && $0 == "{" { print; print line; done = 1; next }
        { print }
        END { exit done ? 0 : 1 }
    ' "$_uek_file" > "$_uek_tmp" || { rm -f "$_uek_tmp"; return 1; }

    mv -f "$_uek_tmp" "$_uek_file" || { rm -f "$_uek_tmp"; return 1; }
    sync 2>/dev/null || true
    return 0
}

ust_set_phase() {
    _ust_file="$1"
    _ust_phase="$2"
    ust_set "$_ust_file" phase "$_ust_phase" || return 1
    ust_set "$_ust_file" updated_at "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" || return 1
    return 0
}

ust_ensure_service_dir() {
    _ust_sd="$1"
    _ust_user="${GADNET_SERVICE_USER:-gadnet}"
    [ -n "$_ust_sd" ] || return 1
    if [ ! -e "$_ust_sd" ] && [ ! -L "$_ust_sd" ]; then
        mkdir -p "$_ust_sd" || return 1
        chown "$_ust_user:$_ust_user" "$_ust_sd" 2>/dev/null || true
        chmod 0750 "$_ust_sd" 2>/dev/null || true
    elif [ -d "$_ust_sd" ] && [ ! -L "$_ust_sd" ] \
            && [ "$(stat -c %u "$_ust_sd" 2>/dev/null)" = "0" ]; then
        chown -h "$_ust_user:$_ust_user" "$_ust_sd" 2>/dev/null || true
    fi
    return 0
}

ust_prepare_service_staging() {
    python3 -I - "$1" "${2:-${GADNET_SERVICE_USER:-gadnet}}" \
        "${3:-${GADNET_SERVICE_GROUP:-${2:-${GADNET_SERVICE_USER:-gadnet}}}}" \
        "${UPDATE_ROOT_STAGING_DIR:-/var/lib/gadnet-update}" <<'USTPY'
import grp
import os
import pwd
import sys

path, user, group, protected = sys.argv[1:]
try:
    parts = path.split("/")
    if not path.startswith("/") or path == "/" or any(p in (".", "..") for p in parts):
        raise ValueError("update staging must be an absolute directory without dot components")
    path = "/" + "/".join(filter(None, parts))
    protected_parts = protected.split("/")
    if path == "/" or not protected.startswith("/") or any(p in (".", "..") for p in protected_parts):
        raise ValueError("invalid update directory")
    protected = "/" + "/".join(filter(None, protected_parts))
    if protected == "/" or path == protected or path.startswith(protected + "/") or protected.startswith(path + "/"):
        raise ValueError("service staging overlaps the root-only update store")
    uid, gid = pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def directory(target):
        fd = os.open("/", flags)
        try:
            components = list(filter(None, target.split("/")))
            for index, part in enumerate(components):
                try:
                    child = os.open(part, flags, dir_fd=fd)
                except FileNotFoundError:
                    if index != len(components) - 1:
                        raise
                    try:
                        os.mkdir(part, 0o750, dir_fd=fd)
                    except FileExistsError:
                        pass
                    child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            return fd
        except BaseException:
            os.close(fd)
            raise

    for target in (path, path + "/bundle"):
        fd = directory(target)
        try:
            os.fchown(fd, uid, gid)
            os.fchmod(fd, 0o750)
        finally:
            os.close(fd)
except (OSError, KeyError, ValueError) as error:
    print(f"Cannot prepare update downloads: {error}", file=sys.stderr)
    sys.exit(1)
USTPY
}

ust_init() {
    _ust_file="$1"
    [ -f "$_ust_file" ] && return 0
    _ust_dir=$(dirname "$_ust_file")
    ust_ensure_service_dir "$_ust_dir" || return 1
    cat > "$_ust_file" <<'USTEOF'
{
  "apk_available": "",
  "apk_changed": "",
  "apk_held_back": "",
  "apk_last_error": "",
  "apk_last_result": "",
  "apk_last_run_at": "",
  "apk_reboot_required": false,
  "applied_tree_id": "",
  "available_bundle_bytes": null,
  "available_kind": "",
  "available_summary": "",
  "available_version": "",
  "correlation_id": "",
  "last_apply_at": "",
  "last_check_at": "",
  "last_check_error": "",
  "last_error": "",
  "no_rollback": [],
  "phase": "idle",
  "previous_version": "",
  "reboot_required": false,
  "requested_by": "",
  "requires_offline_update": false,
  "space_blocked_bundle_bytes": null,
  "space_blocked_version": "",
  "target_version": "",
  "updated_at": ""
}
USTEOF
    sync 2>/dev/null || true
    return 0
}

ust_valid_version() {
    _uvv="$1"
    [ -n "$_uvv" ] || return 1
    [ "${#_uvv}" -le 64 ] || return 1
    printf '%s\n' "$_uvv" \
        | grep -Eq '^[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z.]+)?$'
}

ust_version_gt() {
    _uvg_a="$1"
    _uvg_b="$2"
    ust_valid_version "$_uvg_a" || return 1
    ust_valid_version "$_uvg_b" || return 1
    printf '%s\n%s\n' "$_uvg_a" "$_uvg_b" | awk -F- '
        {
            n = split($1, p, ".")
            for (i = 1; i <= 4; i++) core[NR, i] = (i <= n) ? p[i] + 0 : 0
            pre[NR] = (NF > 1) ? 1 : 0
        }
        END {
            for (i = 1; i <= 4; i++) {
                if (core[1, i] > core[2, i]) exit 0
                if (core[1, i] < core[2, i]) exit 1
            }
            exit (pre[1] == 0 && pre[2] == 1) ? 0 : 1
        }'
}

ust_trusted_path() {
    _utp="$1"
    [ -e "$_utp" ] || return 1
    [ ! -L "$_utp" ] || return 1
    _utp_me=$(id -u)
    for _utp_p in "$_utp" "$(dirname "$_utp")"; do
        [ ! -L "$_utp_p" ] || return 1
        _utp_st=$(stat -c '%u %a' "$_utp_p" 2>/dev/null) || return 1
        _utp_uid=${_utp_st%% *}
        _utp_mode=${_utp_st##* }
        [ "$_utp_uid" = "$_utp_me" ] || return 1
        _utp_go=${_utp_mode#"${_utp_mode%??}"}
        case "${_utp_go%?}" in 2|3|6|7) return 1 ;; esac
        case "${_utp_go#?}" in 2|3|6|7) return 1 ;; esac
    done
    return 0
}

ust_tar_members_ok() {
    _utm_tar="$1"
    _utm_prefix="${2:-api}"
    _utm_relaxed="${3:-}"
    [ -f "$_utm_tar" ] || return 1

    if tar -tzvf "$_utm_tar" 2>/dev/null | awk '
            { t = substr($1, 1, 1); if (t != "-" && t != "d") { bad = 1; exit } }
            END { exit bad ? 0 : 1 }'; then
        return 1
    fi

    tar -tzf "$_utm_tar" 2>/dev/null | awk -v prefix="$_utm_prefix" -v relaxed="$_utm_relaxed" '
        {
            name = $0
            sub(/\/$/, "", name)
            if (name == "") { bad = 1; exit }
            if (name != prefix && index(name, prefix "/") != 1) { bad = 1; exit }
            n = split(name, parts, "/")
            for (i = 1; i <= n; i++) {
                if (parts[i] == "" || parts[i] == "." || parts[i] == "..") { bad = 1; exit }
                if (relaxed != "relaxed" && parts[i] !~ /^[A-Za-z0-9._+@-]+$/) { bad = 1; exit }
            }
            seen = 1
        }
        END { exit (bad || !seen) ? 1 : 0 }'
}

ust_extract_api_tar() {
    _uet_tar="$1"
    _uet_dest="$2"
    _uet_prefix="${3:-api}"

    ust_tar_members_ok "$_uet_tar" "$_uet_prefix" || return 1
    [ -d "$_uet_dest" ] || return 1
    tar -xzmof "$_uet_tar" -C "$_uet_dest" 2>/dev/null || return 1
    [ -d "${_uet_dest}/${_uet_prefix}" ] || return 1
    if [ -n "$(find "${_uet_dest}/${_uet_prefix}" ! -type f ! -type d 2>/dev/null | head -n 1)" ]; then
        return 1
    fi
    chmod -R u=rwX,go=rX "${_uet_dest}/${_uet_prefix}" 2>/dev/null || return 1
    return 0
}

UST_SBIN_DIR="${UST_SBIN_DIR:-/usr/local/sbin}"

UST_SBIN_FROM_MAINTENANCE="gadnet-log-sync.sh gadnet-lbu-commit.sh gadnet-redis-backup-remote.sh gadnet-apk-update.sh gadnet-redis-backup-s3.sh gadnet-backup-config-warn.sh gadnet-backup-restore-smoketest.sh gadnet-backup-restore.sh gadnet-lbu-drift-check.sh gadnet-fat-rw-watchdog.sh gadnet-swclock-refresh.sh gadnet-lbu-revert.sh gadnet-key-escrow.sh"

ust_script_mode() {
    _usm_rel="$1"
    _usm_file="$2"
    case "$_usm_rel" in
        *.sh|deployment/init.d/*) echo 755; return 0 ;;
    esac
    if [ "$(head -c 2 "$_usm_file" 2>/dev/null)" = "#!" ]; then
        echo 755
    else
        echo 644
    fi
}

ust_install_scripts_overlay() {
    _uio_src="$1"
    _uio_dst="$2"
    [ -d "$_uio_src" ] || { echo 0; return 0; }
    [ -d "$_uio_dst" ] || return 1
    if [ -n "$(find "$_uio_src" ! -type f ! -type d 2>/dev/null | head -n 1)" ]; then
        return 1
    fi

    _uio_owner="$(id -u):$(id -g)"
    _uio_n=0
    for _uio_rel in $(cd "$_uio_src" && find . -type f | sed 's|^\./||' | sort); do
        _uio_from="${_uio_src}/${_uio_rel}"
        _uio_to="${_uio_dst}/${_uio_rel}"
        _uio_dir=$(dirname "$_uio_to")
        if [ ! -d "$_uio_dir" ]; then
            mkdir -p "$_uio_dir" || return 1
            chmod 0755 "$_uio_dir" || return 1
        fi
        _uio_mode=$(ust_script_mode "$_uio_rel" "$_uio_from")
        _uio_tmp="${_uio_dir}/.gadnet-new.$$"
        cp "$_uio_from" "$_uio_tmp" || { rm -f "$_uio_tmp"; return 1; }
        if [ "$_uio_mode" = "755" ]; then
            sed -i 's/\r$//' "$_uio_tmp" || { rm -f "$_uio_tmp"; return 1; }
        fi
        chmod "$_uio_mode" "$_uio_tmp" || { rm -f "$_uio_tmp"; return 1; }
        chown "$_uio_owner" "$_uio_tmp" 2>/dev/null || true
        mv -f "$_uio_tmp" "$_uio_to" || { rm -f "$_uio_tmp"; return 1; }
        _uio_n=$((_uio_n + 1))
    done
    sync 2>/dev/null || true
    echo "$_uio_n"
    return 0
}

ust_restore_scripts_archive() {
    _urs_tar="$1"
    _urs_home="$2"
    _urs_scratch="$3"

    ust_tar_members_ok "$_urs_tar" scripts relaxed || return 1
    rm -rf "$_urs_scratch"
    mkdir -p "$_urs_scratch" && chmod 0700 "$_urs_scratch" || return 1
    tar -xzmf "$_urs_tar" -C "$_urs_scratch" 2>/dev/null || { rm -rf "$_urs_scratch"; return 1; }
    if [ ! -d "${_urs_scratch}/scripts" ] \
            || [ -n "$(find "${_urs_scratch}/scripts" ! -type f ! -type d 2>/dev/null | head -n 1)" ]; then
        rm -rf "$_urs_scratch"
        return 1
    fi
    chown -R "$(id -u):$(id -g)" "${_urs_scratch}/scripts" 2>/dev/null || true
    chmod -R go-w "${_urs_scratch}/scripts" 2>/dev/null || true

    _urs_old="${_urs_home}/.scripts.replaced.$$"
    rm -rf "$_urs_old"
    mv "${_urs_home}/scripts" "$_urs_old" || { rm -rf "$_urs_scratch"; return 1; }
    if ! mv "${_urs_scratch}/scripts" "${_urs_home}/scripts"; then
        mv "$_urs_old" "${_urs_home}/scripts" 2>/dev/null || true
        rm -rf "$_urs_scratch"
        return 1
    fi
    rm -rf "$_urs_old" "$_urs_scratch"
    sync 2>/dev/null || true
    return 0
}

ust_refresh_sbin_copies() {
    _urc_home="$1"
    _urc_done=""
    for _urc_name in $UST_SBIN_FROM_MAINTENANCE lbu-commit-wrapper.sh; do
        case "$_urc_name" in
            lbu-commit-wrapper.sh) _urc_src="${_urc_home}/scripts/lib/${_urc_name}" ;;
            *) _urc_src="${_urc_home}/scripts/deployment/maintenance/${_urc_name}" ;;
        esac
        _urc_dst="${UST_SBIN_DIR}/${_urc_name}"
        [ -f "$_urc_src" ] && [ -f "$_urc_dst" ] || continue
        cmp -s "$_urc_src" "$_urc_dst" && continue
        _urc_tmp="${UST_SBIN_DIR}/.gadnet-new.$$"
        if cp "$_urc_src" "$_urc_tmp" \
                && sed -i 's/\r$//' "$_urc_tmp" \
                && chmod 0755 "$_urc_tmp" \
                && mv -f "$_urc_tmp" "$_urc_dst"; then
            chown "$(id -u):$(id -g)" "$_urc_dst" 2>/dev/null || true
            _urc_done="${_urc_done} ${_urc_name}"
        else
            rm -f "$_urc_tmp"
        fi
    done
    printf '%s\n' "${_urc_done# }"
    return 0
}

# shellcheck disable=SC2034
UST_SYSCONF_IN_BUNDLE="api/.gadnet-config"

ust_sysconf_new_keys_block() {
    _usn_ship="$1"
    _usn_conf="$2"
    _usn_tag="$3"
    awk -v conf="$_usn_conf" -v tag="$_usn_tag" -v q="'" '
        function keyof(line) {
            sub(/\r$/, "", line)
            if (line ~ /^[ \t]*export[ \t]+[A-Z][A-Z0-9_]*=/) sub(/^[ \t]*export[ \t]+/, "", line)
            else if (line ~ /^[ \t]*[A-Z][A-Z0-9_]*=/) sub(/^[ \t]*/, "", line)
            else return ""
            sub(/=.*/, "", line)
            return line
        }
        BEGIN {
            while ((getline cl < conf) > 0) {
                k = keyof(cl)
                if (k != "") have[k] = 1
            }
            close(conf)
            # A trailing "  # note" is allowed: after whitespace, # starts a
            # comment whatever follows it.
            head = "^(export[ \t]+)?[A-Z][A-Z0-9_]*="
            tail = "([ \t]+#.*)?$"
            sq = head q "[^" q "]*" q tail
            bare = head "[A-Za-z0-9._:/,@+%=-]*" tail
            nc = 0
            n = 0
            added = 0
        }
        {
            line = $0
            sub(/\r$/, "", line)
            k = keyof(line)
            if (k == "") {
                if (line ~ /^#/ && line !~ /^#[ \t]*====/) cbuf[++nc] = line
                else nc = 0
                next
            }
            if (!(k in have) && !(k in done)) {
                done[k] = 1
                sub(/[ \t]+$/, "", line)
                if (line ~ /^(export[ \t]+)?[A-Z][A-Z0-9_]*="[^"$`\\]*"([ \t]+#.*)?$/ || line ~ sq || line ~ bare) {
                    for (i = 1; i <= nc; i++) out[++n] = cbuf[i]
                    out[++n] = line
                    added++
                } else {
                    print "skipped " k > "/dev/stderr"
                }
            }
            nc = 0
        }
        END {
            if (!added) exit 0
            print "# >>> gadnet-update " tag ": keys new in this release, with release defaults"
            for (i = 1; i <= n; i++) print out[i]
            print "# <<< gadnet-update " tag
        }
    ' "$_usn_ship"
}

ust_sysconf_keys() {
    awk '/^[ \t]*(export[ \t]+)?[A-Z][A-Z0-9_]*=/ {
        l = $0
        sub(/^[ \t]*(export[ \t]+)?/, "", l)
        sub(/=.*/, "", l)
        print l
    }' "$1"
}

_ust_sysconf_install() {
    _usi_conf="$1"
    _usi_tmp="$2"
    _usi_mode=$(stat -c '%a' "$_usi_conf" 2>/dev/null) || _usi_mode=644
    chmod "$_usi_mode" "$_usi_tmp" 2>/dev/null || chmod 0644 "$_usi_tmp" || return 1
    _usi_owner=$(stat -c '%u:%g' "$_usi_conf" 2>/dev/null) \
        && chown "$_usi_owner" "$_usi_tmp" 2>/dev/null
    mv -f "$_usi_tmp" "$_usi_conf" || return 1
    sync 2>/dev/null || true
    return 0
}

ust_sysconf_merge_new_keys() {
    _usm_ship="$1"
    _usm_conf="$2"
    _usm_tag="$3"
    _usm_rec="$4"
    case "$_usm_tag" in
        ''|*[!0-9A-Za-z.-]*) return 1 ;;
    esac
    [ -f "$_usm_ship" ] || { echo 0; return 0; }
    [ -f "$_usm_conf" ] || return 1

    _usm_block="${_usm_conf}.add.$$"
    _usm_tmp="${_usm_conf}.upd.$$"
    if ! ust_sysconf_new_keys_block "$_usm_ship" "$_usm_conf" "$_usm_tag" > "$_usm_block"; then
        rm -f "$_usm_block"
        return 1
    fi
    _usm_keys=$(ust_sysconf_keys "$_usm_block")
    if [ -z "$_usm_keys" ]; then
        rm -f "$_usm_block"
        echo 0
        return 0
    fi

    printf '%s\n' "$_usm_keys" >> "$_usm_rec" || { rm -f "$_usm_block"; return 1; }
    sync 2>/dev/null || true

    if ! cat "$_usm_conf" > "$_usm_tmp"; then
        rm -f "$_usm_block" "$_usm_tmp"
        return 1
    fi
    if [ -s "$_usm_tmp" ] && [ -n "$(tail -c 1 "$_usm_tmp")" ]; then
        echo >> "$_usm_tmp" || { rm -f "$_usm_block" "$_usm_tmp"; return 1; }
    fi
    if ! cat "$_usm_block" >> "$_usm_tmp"; then
        rm -f "$_usm_block" "$_usm_tmp"
        return 1
    fi

    _usm_want=$(( $(wc -l < "$_usm_conf") + $(wc -l < "$_usm_block") ))
    rm -f "$_usm_block"
    if [ "$(wc -l < "$_usm_tmp")" -lt "$_usm_want" ]; then
        rm -f "$_usm_tmp"
        return 1
    fi
    _ust_sysconf_install "$_usm_conf" "$_usm_tmp" || { rm -f "$_usm_tmp"; return 1; }
    printf '%s\n' "$_usm_keys" | wc -l | tr -d ' '
    return 0
}

ust_sysconf_remove_added() {
    _usr_conf="$1"
    _usr_tag="$2"
    _usr_rec="$3"
    [ -f "$_usr_rec" ] || return 0
    case "$_usr_tag" in
        ''|*[!0-9A-Za-z.-]*) return 1 ;;
    esac
    [ -f "$_usr_conf" ] || return 1

    _usr_tmp="${_usr_conf}.rb.$$"
    if ! awk -v rec="$_usr_rec" -v tag="$_usr_tag" '
        function keyof(line) {
            sub(/\r$/, "", line)
            if (line ~ /^[ \t]*export[ \t]+[A-Z][A-Z0-9_]*=/) sub(/^[ \t]*export[ \t]+/, "", line)
            else if (line ~ /^[ \t]*[A-Z][A-Z0-9_]*=/) sub(/^[ \t]*/, "", line)
            else return ""
            sub(/=.*/, "", line)
            return line
        }
        BEGIN {
            while ((getline k < rec) > 0) if (k ~ /^[A-Z][A-Z0-9_]*$/) drop[k] = 1
            close(rec)
            opener = "# >>> gadnet-update " tag ":"
            shut = "# <<< gadnet-update " tag
        }
        index($0, opener) == 1 { inblk = 1; next }
        $0 == shut { inblk = 0; next }
        {
            k = keyof($0)
            if (k != "" && (k in drop)) next
            if (inblk && $0 ~ /^#/) next
            print
        }
    ' "$_usr_conf" > "$_usr_tmp"; then
        rm -f "$_usr_tmp"
        return 1
    fi
    [ -s "$_usr_tmp" ] || { rm -f "$_usr_tmp"; return 1; }
    _ust_sysconf_install "$_usr_conf" "$_usr_tmp" || { rm -f "$_usr_tmp"; return 1; }
    rm -f "$_usr_rec"
    return 0
}
