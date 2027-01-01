#!/bin/bash

set -uo pipefail

if [ "${1:-}" = "--all" ]; then
    exec 9>/run/gadnet-nightly-backup.lock || exit 1
    flock -n 9 || exit 75
fi

BACKUP_ERRORS=()
BACKUP_SUCCESSES=()
BACKUP_SKIPPED=()

if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file /etc/gadnet/system.conf || true
fi

detect_stage() {
    if [ -f "/etc/gadnet/.first-boot-completed" ]; then
        echo "complete"
    elif [ -f "/etc/gadnet/.stage1-completed" ]; then
        echo "stage2"
    else
        echo "stage1"
    fi
}
CURRENT_STAGE=$(detect_stage)

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" >&2
    logger -t "gadnet-backup" "$1" 2>/dev/null || true
}

error() {
    BACKUP_ERRORS+=("$1")
    echo "[ERROR] $1" >&2
    logger -t "gadnet-backup" "ERROR: $1" 2>/dev/null || true
    exit 1
}

record_error() {
    local msg="$1"
    BACKUP_ERRORS+=("$msg")
    echo "[ERROR] $msg" >&2
    logger -t "gadnet-backup" "ERROR: $msg" 2>/dev/null || true
}

record_success() {
    BACKUP_SUCCESSES+=("$1")
}

record_skipped() {
    local msg="$1"
    BACKUP_SKIPPED+=("$msg")
    log "SKIP: $msg"
}

warn() {
    echo "[WARN] $1" >&2
    logger -t "gadnet-backup" "WARN: $1" 2>/dev/null || true
}

detect_backup_root() {
    if [ -n "${GADNET_BACKUP_ROOT:-}" ]; then
        echo "$GADNET_BACKUP_ROOT"
        return
    fi

    local persistent_root="${BACKUP_PERSISTENT_ROOT:-/var/backups/gadnet}"
    local probe="$persistent_root"
    while [ ! -d "$probe" ] && [ "$probe" != / ]; do
        probe=$(dirname "$probe")
    done
    if df -PT "$probe" 2>/dev/null | awk '
        NR == 2 && $1 ~ /^\/dev\// && $2 ~ /^(ext[234]|xfs|btrfs)$/ {ok=1}
        END {exit !ok}
    '; then
        echo "$persistent_root"
        return
    fi

    local lbu_media=""
    
    local candidates="/media/mmcblk0p1 /media/mmcblk1p1 /media/sda1 /media/sdb1 /run/media/mmcblk0p1 /mnt/d"
    
    for media in $candidates; do
        case "$media" in *\*) continue ;; esac
        [ -d "$media" ] || continue
        
        if command -v mountpoint >/dev/null 2>&1; then
            if ! mountpoint -q "$media"; then
                continue
            fi
        fi
        
        lbu_media="$media"
        break
    done

    if [ -z "$lbu_media" ]; then
        local default_sd="/media/mmcblk0p1"
        local default_dev="/dev/mmcblk0p1"
        
        if [ -b "$default_dev" ]; then
            log "No active mount found - attempting to mount $default_dev -> $default_sd"
            mkdir -p "$default_sd" 2>/dev/null || true
            if mount -t vfat -o ro,noatime,uid=0,gid=0,fmask=0177,dmask=0077 "$default_dev" "$default_sd" 2>/dev/null; then
                log "Successfully mounted $default_sd (ro; rw window opened per-write)"
                lbu_media="$default_sd"
            fi
        fi
    fi

    if [ -n "$lbu_media" ]; then
        echo "${lbu_media}/.gadnet-backup"
    else
        warn "CRITICAL: No persistent media found! Falling back to volatile internal storage."
        warn "Data WILL BE LOST on reboot unless copied off manually."
        echo "/var/lib/gadnet/backups"
    fi
}

BACKUP_ROOT=$(detect_backup_root)
TIMESTAMP=$(date '+%Y%m%d_%H%M%S')

LOG_SOURCE="/var/log/gadnet"
SERVICE_LOG_SOURCE="/var/lib/gadnet/logs"
CONFIG_SOURCE="/etc/gadnet"
KEYS_SOURCE="/etc/zt-keys"
REDIS_SOURCE="${GADNET_REDIS_SOURCE:-/var/lib/redis}"
SQLITE_SOURCE="/var/lib/gadnet"

DHCP_ZONES_SOURCE="/etc/dhcp/zones"
DHCP_HOSTS_SOURCE="/etc/dhcp/hosts"
DNSMASQ_SOURCE="/etc/dnsmasq.d"

SYSTEM_CONFIGS=(
    "/etc/redis.conf"
    "/etc/hostapd/hostapd.conf"
    "/etc/hostapd/hostapd-setup.conf"
    "/etc/dnsmasq.conf"
    "/etc/sysctl.d/99-gadnet.conf"
)

SYSTEM_FILES_HIGH=(
    "/etc/hostname"
    "/etc/hosts"
    "/etc/network/interfaces"
    "/etc/rc.conf"
    "/etc/doas.conf"
)

SYSTEM_CONFIGS_MEDIUM=(
    "/etc/sysctl.d/40-conntrack.conf"
    "/etc/udev/rules.d/70-persistent-net.rules"
    "/etc/logrotate.d/gadnet"
    "/etc/apk/repositories"
    "/etc/lbu/lbu.conf"
)

VPN_CA_DIRS=(
    "/etc/gadnet/ca"
    "/etc/gadnet/wireguard"
    "/etc/gadnet/openvpn"
)

SYSTEM_DIRS=(
    "/etc/conf.d"
    "/etc/crontabs"
    "/etc/modules-load.d"
    "/etc/local.d"
)

INIT_SCRIPTS_PATTERN="/etc/init.d/gadnet*"

UNBOUND_CONFIGS=(
    "/etc/unbound/unbound.conf"
    "/etc/unbound/unbound-resolver.conf"
    "/etc/unbound/root.hints"
)

UNBOUND_KEYS=(
    "/etc/unbound/unbound_server.key"
    "/etc/unbound/unbound_server.pem"
    "/etc/unbound/unbound_control.key"
    "/etc/unbound/unbound_control.pem"
)

UNBOUND_DATA_DIRS=(
    "/var/lib/unbound"
    "/etc/gadnet/dns"
)

show_error_summary() {
    set +u
    local error_count=${#BACKUP_ERRORS[@]}
    set -u

    if [ "$error_count" -gt 0 ]; then
        log "=========================================="
        log "BACKUP COMPLETED WITH ERRORS"
        log "Failed operations: $error_count"
        for err in "${BACKUP_ERRORS[@]}"; do
            log "  - $err"
        done
        log "=========================================="
        return 1
    fi
    return 0
}

write_backup_report() {
    set +u

    local backup_type="${1:-FULL}"
    local report_file="$BACKUP_ROOT/backup-report-$TIMESTAMP.txt"

    local total_files; total_files=$(find "$BACKUP_ROOT" -type f -not -name "backup-report-*.txt" 2>/dev/null | wc -l)
    local total_size; total_size=$(du -sh "$BACKUP_ROOT" 2>/dev/null | cut -f1)
    local hostname; hostname=$(hostname 2>/dev/null || echo "unknown")
    local success_count=${#BACKUP_SUCCESSES[@]}
    local skipped_count=${#BACKUP_SKIPPED[@]}
    local error_count=${#BACKUP_ERRORS[@]}

    if {
        echo "============================================"
        echo "GADNET Backup Report"
        echo "============================================"
        echo "Type:      $backup_type"
        echo "Date:      $(date '+%Y-%m-%d %H:%M:%S')"
        echo "Host:      $hostname"
        echo "Location:  $BACKUP_ROOT"
        echo "Files:     $total_files"
        echo "Size:      $total_size"
        echo ""

        echo "--- Successful operations ($success_count) ---"
        if [ "$success_count" -gt 0 ]; then
            for item in "${BACKUP_SUCCESSES[@]}"; do
                echo "  [OK] $item"
            done
        else
            echo "  (none)"
        fi
        echo ""

        echo "--- Skipped (source not found) ($skipped_count) ---"
        if [ "$skipped_count" -gt 0 ]; then
            for item in "${BACKUP_SKIPPED[@]}"; do
                echo "  [SKIP] $item"
            done
        else
            echo "  (none)"
        fi
        echo ""

        echo "--- Errors ($error_count) ---"
        if [ "$error_count" -gt 0 ]; then
            for item in "${BACKUP_ERRORS[@]}"; do
                echo "  [FAIL] $item"
            done
        else
            echo "  (none)"
        fi
        echo ""
        echo "============================================"

        if [ "$error_count" -gt 0 ]; then
            echo "STATUS: COMPLETED WITH ERRORS"
        else
            echo "STATUS: SUCCESS"
        fi
        echo "============================================"
    } > "$report_file"; then
        :
    else
        set -u
        record_error "Backup report write FAILED"
        return 1
    fi

    set -u

    log "Backup report saved: $report_file"
}

safe_cp() {
    local src="$1"
    local dest="$2"
    cp --preserve=timestamps "$src" "$dest" 2>/dev/null || cp "$src" "$dest"
}

redact_env_stream() {
    awk -v q="'" '
        /^[[:space:]]*#/ { print; next }
        /^[[:space:]]*$/ { print; next }
        {
            line = $0
            # split on first =
            eq = index(line, "=")
            if (eq == 0) { print line; next }
            key = substr(line, 1, eq - 1)
            # uppercase key for pattern matching
            ukey = toupper(key)
            # A secret-sounding NAME with a value no secret can have is a
            # setting, not a secret: MIN_PASSWORD_LENGTH="12",
            # BROWSER_TOKEN_TTL_SECONDS, ADMIN_ALERT_CREDENTIAL_EXPIRING="info",
            # PII_SALT_PATH="/var/lib/...". Redacting those made a restored
            # system.conf carry ***REDACTED*** as its password policy
            # (device forensics 2026-10-14 F6).
            val = substr(line, eq + 1)
            sub(/[ \t]+#.*$/, "", val)
            sub(/^"/, "", val); sub(/"$/, "", val)
            if (substr(val, 1, 1) == q) val = substr(val, 2)
            if (substr(val, length(val), 1) == q) val = substr(val, 1, length(val) - 1)
            short = length(val) <= 19
            inert = (val == "" || (short && val ~ /^[0-9]+$/) \
                || (short && val ~ /^[0-9]+\/[0-9]+$/) \
                || val ~ /^(true|false|yes|no|on|off|info|alert)$/ \
                || val ~ /^\/[A-Za-z0-9._\/-]*$/ \
                || val ~ /^[a-z][a-z0-9_]*(:[a-z0-9_]+)+$/)
            if (!inert && ukey ~ /PASSWORD|SECRET|TOKEN|PASSPHRASE|PEPPER|SALT|APIKEY|API_KEY|PRIVATE_KEY|[_-]KEY$|^KEY$|PSK|CREDENTIAL/) {
                print key "=***REDACTED***"
            } else {
                print line
            }
        }
    '
}

redact_env_secrets() {
    local file="$1"
    [ -f "$file" ] || return 0

    local tmp
    tmp="${file}.redact.$$"
    if redact_env_stream < "$file" > "$tmp"; then
        wipe_backup_file "$file"
        mv -f "$tmp" "$file"
    else
        rm -f "$tmp"
    fi
    chmod 0600 "$file" 2>/dev/null || true
}

write_redacted_env() {
    local src="$1" dest="$2"
    [ -f "$src" ] || return 0
    mkdir -p "$(dirname "$dest")"
    local tmp="${dest}.redact.$$"
    if redact_env_stream < "$src" > "$tmp" && mv -f "$tmp" "$dest"; then
        chmod 0600 "$dest" 2>/dev/null || true
        return 0
    fi
    rm -f "$tmp" 2>/dev/null || true
    record_error "FAILED to write redacted copy of $src"
    return 1
}

harden_secret_dir() {
    local dir="$1"
    [ -d "$dir" ] || return 0
    chmod 0700 "$dir" 2>/dev/null || true
    find "$dir" -type f -exec chmod 0600 {} + 2>/dev/null || true

    local fstype
    fstype=$(stat -f -c '%T' "$dir" 2>/dev/null || echo "unknown")
    case "$fstype" in
        msdos|vfat|exfat|*fat*)
            cat > "$dir/README-SECURITY.txt" <<'EOF'
WARNING: This directory is on a FAT/exFAT filesystem which does not preserve
Unix file permissions. Any file here is effectively world-readable while the
SD card is mounted on another host. Treat this directory as sensitive and
store the SD card physically secured.
EOF
            ;;
    esac
}

strip_ca_passphrase() {
    local dir="$1"
    [ -d "$dir" ] || return 0
    if [ -f "$dir/.keypass" ]; then
        rm -f "$dir/.keypass" 2>/dev/null || true
        log "Removed CA passphrase from backup tree (PKI-MED-11): $dir/.keypass"
    fi
}

BACKUP_SECRET_SCAN_MAX_KB="${BACKUP_SECRET_SCAN_MAX_KB:-256}"

_PLAIN_PEM_KEY_RE='-----BEGIN ((RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----'

_CLEARTEXT_SECRET_LINE_RE='^[[:space:]]*(requirepass[[:space:]]+[^#[:space:]]|user[[:space:]]+[^#[:space:]]+.*>[^#[:space:]]|wpa_passphrase[[:space:]]*=[[:space:]]*[^#[:space:]]|(PrivateKey|PresharedKey)[[:space:]]*=[[:space:]]*[^#[:space:]])'

_has_cleartext_config_secret() {
    local f="$1"
    grep -E -- "$_CLEARTEXT_SECRET_LINE_RE" "$f" 2>/dev/null \
        | grep -qvE '(REDACTED|<REDACTED>|__REDACTED__|\[REDACTED\])'
}

file_is_cleartext_secret() {
    local f="$1" base
    [ -f "$f" ] || return 1
    base=$(basename -- "$f")
    case "$base" in
        .keypass|pii_salt|privatekey|*.privkey|*.p12|*.pfx|backup-ssh-key|rclone.conf.key)
            return 0 ;;
    esac
    if grep -qE -- "$_PLAIN_PEM_KEY_RE" "$f" 2>/dev/null; then
        grep -q 'Proc-Type: 4,ENCRYPTED' "$f" 2>/dev/null && return 1
        return 0
    fi
    if _has_cleartext_config_secret "$f"; then
        return 0
    fi
    case "$base" in
        root.key)
            return 1 ;;
        *.key)
            [ "$(head -c 4 "$f" 2>/dev/null)" = "GSK1" ] && return 1
            grep -qE 'BEGIN ENCRYPTED PRIVATE KEY|Proc-Type: 4,ENCRYPTED' "$f" 2>/dev/null && return 1
            return 0 ;;
    esac
    return 1
}

list_cleartext_secrets() {
    local dir="$1"
    [ -d "$dir" ] || return 0
    (
        cd "$dir" || exit 0
        {
            find . -type f \( -name '.keypass' -o -name 'pii_salt' -o -name 'privatekey' \
                -o -name '*.privkey' -o -name '*.p12' -o -name '*.pfx' -o -name '*.key' \
                -o -name 'backup-ssh-key' -o -name 'rclone.conf.key' \) -print 2>/dev/null
            find . -type f -size -"${BACKUP_SECRET_SCAN_MAX_KB}"k \
                -exec grep -lE -- "${_PLAIN_PEM_KEY_RE}|${_CLEARTEXT_SECRET_LINE_RE}" {} + 2>/dev/null
        } | sort -u | while IFS= read -r rel; do
            if file_is_cleartext_secret "$rel"; then
                printf '%s\n' "${rel#./}"
            fi
        done
    )
}

wipe_backup_file() {
    local f="$1" size
    [ -f "$f" ] || return 0
    size=$(wc -c < "$f" 2>/dev/null | tr -d ' ')
    case "$size" in ''|*[!0-9]*) size=0 ;; esac
    if [ "$size" -gt 0 ]; then
        dd if=/dev/zero of="$f" bs="$size" count=1 conv=notrunc 2>/dev/null || true
        sync
    fi
    rm -f -- "$f"
}

purge_cleartext_secrets_from_backup() {
    local sub rel purged=0 list
    for sub in config keys certs data; do
        [ -d "$BACKUP_ROOT/$sub" ] || continue
        list=$(list_cleartext_secrets "$BACKUP_ROOT/$sub")
        [ -n "$list" ] || continue
        while IFS= read -r rel; do
            [ -n "$rel" ] || continue
            wipe_backup_file "$BACKUP_ROOT/$sub/$rel"
            log "  [SECURE] Purged cleartext secret from backup: $sub/$rel"
            purged=$((purged + 1))
        done <<EOF
$list
EOF
    done
    for rel in config/gadnet/config.env config/gadnet/system.conf; do
        [ -f "$BACKUP_ROOT/$rel" ] || continue
        if redact_env_stream < "$BACKUP_ROOT/$rel" | cmp -s - "$BACKUP_ROOT/$rel"; then
            continue
        fi
        redact_env_secrets "$BACKUP_ROOT/$rel"
        log "  [SECURE] Re-redacted $rel left by an earlier run"
        purged=$((purged + 1))
    done
    if [ "$purged" -gt 0 ]; then
        record_success "Purged $purged cleartext secret(s) left on the boot media by earlier runs"
    fi
    return 0
}

_sync_exclude_list() {
    local src="$1"; shift
    local list
    list=$(mktemp "${TMPDIR:-/tmp}/gadnet-backup-exclude.XXXXXX") || return 1
    {
        list_cleartext_secrets "$src"
        local extra
        for extra in "$@"; do
            case "$extra" in
                */) printf '%s\n' "$extra" ;;
                *) [ -f "$src/$extra" ] && printf '%s\n' "$extra" ;;
            esac
        done
    } | sort -u > "$list"
    printf '%s' "$list"
}

_rel_is_excluded() {
    local rel="$1" exclude="$2" dir
    [ -s "$exclude" ] || return 1
    grep -qxF -- "$rel" "$exclude" && return 0
    while IFS= read -r dir; do
        case "$dir" in
            */) case "$rel" in "$dir"*) return 0 ;; esac ;;
        esac
    done < "$exclude"
    return 1
}

_copy_tree_filtered() {
    local src="$1" dest="$2" exclude="$3" rel failed=0 files
    files=$(cd "$src" && find . -type f -print | sed 's|^\./||') || return 1
    [ -n "$files" ] || return 0
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        if _rel_is_excluded "$rel" "$exclude"; then
            continue
        fi
        mkdir -p "$dest/$(dirname -- "$rel")" || { failed=1; continue; }
        if ! safe_cp "$src/$rel" "$dest/$rel"; then
            [ -e "$src/$rel" ] || continue
            warn "  cp failed: $src/$rel"
            failed=1
        fi
    done <<EOF
$files
EOF
    return "$failed"
}

force_sync_and_verify() {
    local dest="$1"
    local name="$2"

    if ! sync; then
        record_error "$name verification FAILED - filesystem sync failed"
        return 1
    fi

    if [ -d "$dest" ]; then
        local file_count; file_count=$(find "$dest" -type f 2>/dev/null | wc -l)
        local total_size; total_size=$(du -sh "$dest" 2>/dev/null | cut -f1)
        log "  [OK] $name verified: $file_count files, $total_size"
        return 0
    elif [ -f "$dest" ]; then
        local file_size; file_size=$(du -h "$dest" 2>/dev/null | cut -f1)
        log "  [OK] $name verified: $file_size"
        return 0
    else
        record_error "$name verification FAILED - not found: $dest"
        return 1
    fi
}

emit_dir_sha256_manifest() {
    local dir="$1"
    local name="$2"

    if [ ! -d "$dir" ]; then
        warn "$name: cannot SHA - directory not found: $dir"
        return 1
    fi

    if ! command -v sha256sum >/dev/null 2>&1; then
        warn "$name: sha256sum not available, manifest skipped"
        return 1
    fi

    if (cd "$dir" \
        && find . -type f -not -name 'MANIFEST.sha256' -not -name 'MANIFEST.sha256.tmp' \
            | sort \
            | xargs -r sha256sum > MANIFEST.sha256.tmp \
        && mv -f MANIFEST.sha256.tmp MANIFEST.sha256); then
        log "  [OK] $name SHA256 manifest emitted: $dir/MANIFEST.sha256"
        return 0
    else
        warn "$name: failed to emit SHA256 manifest for $dir"
        return 1
    fi
}

emit_sha256_sidecar() {
    local artefact="$1"
    local name="$2"

    if [ ! -f "$artefact" ]; then
        warn "$name: cannot SHA — file not found: $artefact"
        return 1
    fi

    if ! command -v sha256sum >/dev/null 2>&1; then
        warn "$name: sha256sum not available, sidecar skipped"
        return 1
    fi

    local dir base
    dir=$(dirname -- "$artefact")
    base=$(basename -- "$artefact")
    if (cd "$dir" && sha256sum "$base" > "${base}.sha256.tmp" && mv -f "${base}.sha256.tmp" "${base}.sha256"); then
        log "  [OK] $name SHA256 sidecar emitted: ${artefact}.sha256"
        return 0
    else
        warn "$name: failed to emit SHA256 sidecar for $artefact"
        return 1
    fi
}

show_backup_summary() {
    local backup_type="$1"
    local dest="$2"

    sync

    local total_files; total_files=$(find "$dest" -type f 2>/dev/null | wc -l)
    local total_size; total_size=$(du -sh "$dest" 2>/dev/null | cut -f1)

    log "=========================================="
    log "$backup_type COMPLETE"
    log "Files saved: $total_files"
    log "Total size: $total_size"
    log "Location: $dest"
    log "=========================================="
}

sync_dir() {
    local src="$1"
    local dest="$2"
    local name="$3"
    shift 3

    if [ -d "$src" ]; then
        local file_count; file_count=$(find "$src" -type f 2>/dev/null | wc -l)
        if [ "$file_count" -eq 0 ]; then
            log "SKIP: $src exists but is empty (no files to copy)"
            record_skipped "$name ($src is empty)"
            return 0
        fi

        log "Syncing $name: $src -> $dest"
        if ! mkdir -p "$dest"; then
            record_error "FAILED to copy $name: cannot create destination directory"
            return 1
        fi

        local exclude
        if ! exclude=$(_sync_exclude_list "$src" "$@"); then
            record_error "FAILED to copy $name: cannot build the secret exclusion list"
            return 1
        fi
        local rel excluded_count
        excluded_count=$(grep -v '/$' "$exclude" 2>/dev/null | grep -c . || true)
        if [ "${excluded_count:-0}" -gt 0 ]; then
            log "  [SECURE] $name: ${excluded_count} cleartext secret(s) not written to backup media"
            grep -v '/$' "$exclude" | while IFS= read -r rel; do
                [ -n "$rel" ] && log "    - not copied: $rel"
            done
        fi
        grep '/$' "$exclude" | while IFS= read -r rel; do
            [ -n "$rel" ] || continue
            log "  $name: $rel not copied (excluded directory)"
            if [ -d "$dest/${rel%/}" ]; then
                rm -rf -- "${dest:?}/${rel%/}" \
                    && log "    - removed the earlier copy: $dest/${rel%/}"
            fi
        done

        local copy_ok=1 copy_detail="" copy_err="${exclude}.copy-err"
        if command -v rsync >/dev/null 2>&1; then
            local rsync_ex="${exclude}.rsync"
            sed -e 's/[][*?\\]/\\&/g' -e 's|^|/|' "$exclude" > "$rsync_ex"
            local rsync_err="${exclude}.err" rsync_rc=0
            rsync -rltD --no-owner --no-group --exclude-from="$rsync_ex" \
                "$src/" "$dest/" 2>"$rsync_err" || rsync_rc=$?
            if [ "$rsync_rc" -eq 24 ]; then
                log "  $name: some source files changed during the copy (rsync 24), kept the rest"
            elif [ "$rsync_rc" -ne 0 ]; then
                warn "rsync failed for $name (rc=$rsync_rc): $(tail -n 3 "$rsync_err" 2>/dev/null | tr '\n' ' ')"
                warn "trying cp for $name"
                if ! _copy_tree_filtered "$src" "$dest" "$exclude" 2>"$copy_err"; then
                    copy_ok=0
                    copy_detail=$(tail -n 3 "$copy_err" | tr '\n' ' ')
                fi
            fi
            rm -f "$rsync_ex" "$rsync_err"
        else
            if ! _copy_tree_filtered "$src" "$dest" "$exclude" 2>"$copy_err"; then
                copy_ok=0
                copy_detail=$(tail -n 3 "$copy_err" | tr '\n' ' ')
            fi
        fi
        rm -f "$exclude" "$copy_err"
        if [ "$copy_ok" -ne 1 ]; then
            record_error "FAILED to copy $name${copy_detail:+: $copy_detail}"
            return 1
        fi

        force_sync_and_verify "$dest" "$name" || return 1
        record_success "$name: $src -> $dest"
    else
        record_skipped "$name ($src does not exist)"
    fi
}

sync_file() {
    local src="$1"
    local dest="$2"

    if [ -f "$src" ] && file_is_cleartext_secret "$src"; then
        log "  [SECURE] not written to backup media (cleartext secret): $src"
        record_skipped "$(basename "$src") (cleartext secret - never written to the boot media)"
        return 0
    elif [ -f "$src" ]; then
        if ! mkdir -p "$(dirname "$dest")"; then
            record_error "FAILED to copy $(basename "$src"): cannot create destination directory"
            return 1
        fi
        if safe_cp "$src" "$dest"; then
            force_sync_and_verify "$dest" "$(basename "$src")" || return 1
            record_success "$(basename "$src"): $src -> $dest"
        else
            record_error "FAILED to copy: $src -> $dest"
            return 1
        fi
    else
        record_skipped "$(basename "$src") ($src not found)"
    fi
}

sync_logs() {
    log "--- Starting logs backup ---"

    sync_dir "$LOG_SOURCE" "$BACKUP_ROOT/logs" "Application logs"

    sync_dir "$SERVICE_LOG_SOURCE" "$BACKUP_ROOT/logs/service" "Service logs"

    if [ -f "/var/log/messages" ]; then
        sync_file "/var/log/messages" "$BACKUP_ROOT/logs/system/messages"
    fi

    sync_dir "/var/log/unbound" "$BACKUP_ROOT/logs/unbound" "Unbound logs"

    for dnsmasq_log in /var/log/dnsmasq.log /var/log/dnsmasq-setup.log /var/log/dnsmasq-setup-dns.log; do
        if [ -f "$dnsmasq_log" ]; then
            mkdir -p "$BACKUP_ROOT/logs/dnsmasq"
            sync_file "$dnsmasq_log" "$BACKUP_ROOT/logs/dnsmasq/$(basename "$dnsmasq_log")"
        fi
    done

    sync_dir "/var/log/redis" "$BACKUP_ROOT/logs/redis" "Redis logs"
    if [ -f "/var/log/redis-startup.log" ]; then
        mkdir -p "$BACKUP_ROOT/logs/redis"
        sync_file "/var/log/redis-startup.log" "$BACKUP_ROOT/logs/redis/redis-startup.log"
    fi

    export_audit_events

    show_backup_summary "LOG BACKUP" "$BACKUP_ROOT/logs"
}

backup_redis_password() {
    local creds="${BACKUP_REDIS_CREDENTIALS:-/etc/gadnet/config.env}" pw=""
    if [ -r "$creds" ]; then
        pw=$(sed -n 's/^ZT_DB_REDIS_PASSWORD=//p' "$creds" 2>/dev/null | head -n 1)
        [ -n "$pw" ] || pw=$(sed -n 's/^REDIS_PASSWORD=//p' "$creds" 2>/dev/null | head -n 1)
    fi
    [ -n "$pw" ] || pw="${REDIS_PASSWORD:-}"
    pw=$(printf '%s' "$pw" | tr -d '\r')
    case "$pw" in
        \"*\") pw=${pw#\"}; pw=${pw%\"} ;;
        \'*\') pw=${pw#\'}; pw=${pw%\'} ;;
    esac
    printf '%s' "$pw"
}

export_audit_events() {
    local audit_out="$BACKUP_ROOT/logs/audit/security_events.jsonl"
    local max_events="${AUDIT_EXPORT_MAX:-2000}"

    if ! command -v redis-cli >/dev/null 2>&1; then
        log "  [SKIP] redis-cli not available - audit events not exported"
        return 0
    fi

    local rcli="redis-cli -h ${REDIS_HOST:-127.0.0.1} -p ${REDIS_PORT:-6379}"
    local pw; pw=$(backup_redis_password)
    if [ -n "$pw" ]; then
        export REDISCLI_AUTH="$pw"
    fi
    unset pw

    local reply
    reply=$($rcli ping 2>&1 | tr -d '\r[:space:]')
    if [ "$reply" != "PONG" ]; then
        case "$reply" in
            *NOAUTH*|*WRONGPASS*|*Authentication*)
                record_error "Audit events not exported: Redis refused the credentials (${reply})" ;;
            *)
                log "  [SKIP] Redis not reachable - audit events not exported (${reply:-no reply})" ;;
        esac
        unset REDISCLI_AUTH
        return 0
    fi

    mkdir -p "$(dirname "$audit_out")"
    : > "$audit_out"

    local exported=0
    local keys
    keys=$($rcli --no-raw ZREVRANGE audit_index:security_event 0 "$((max_events - 1))" 2>/dev/null | tr -d '"' || true)
    local key
    for key in $keys; do
        [ -n "$key" ] || continue
        local value
        value=$($rcli --no-raw GET "$key" 2>/dev/null || true)
        [ -n "$value" ] || continue
        printf '%s\n' "$value" >> "$audit_out"
        exported=$((exported + 1))
    done

    unset REDISCLI_AUTH
    chmod 600 "$audit_out" 2>/dev/null || true
    log "  [OK] Audit events exported: $exported -> $audit_out"
}

sync_config() {
    log "--- Starting config backup ---"

    sync_dir "$CONFIG_SOURCE" "$BACKUP_ROOT/config/gadnet" "GADNET config" \
        config.env system.conf
    local env_name
    for env_name in config.env system.conf; do
        if [ -f "$CONFIG_SOURCE/$env_name" ] \
            && write_redacted_env "$CONFIG_SOURCE/$env_name" "$BACKUP_ROOT/config/gadnet/$env_name"; then
            log "  [SECURE] Wrote redacted $env_name"
        fi
    done

    mkdir -p "$BACKUP_ROOT/config/system"
    for cfg in "${SYSTEM_CONFIGS[@]}"; do
        if [ -f "$cfg" ]; then
            sync_file "$cfg" "$BACKUP_ROOT/config/system/$(basename "$cfg")"
        fi
    done

    log "Syncing additional system files..."
    for cfg in "${SYSTEM_FILES_HIGH[@]}"; do
        if [ -f "$cfg" ]; then
            sync_file "$cfg" "$BACKUP_ROOT/config/system/$(basename "$cfg")"
        fi
    done

    log "Syncing medium priority configs..."
    for cfg in "${SYSTEM_CONFIGS_MEDIUM[@]}"; do
        if [ -f "$cfg" ]; then
            local rel_path="${cfg#/etc/}"
            mkdir -p "$BACKUP_ROOT/config/system/$(dirname "$rel_path")"
            sync_file "$cfg" "$BACKUP_ROOT/config/system/$rel_path"
        fi
    done

    log "Syncing system directories..."
    for dir in "${SYSTEM_DIRS[@]}"; do
        if [ -d "$dir" ]; then
            local dir_name; dir_name=$(basename "$dir")
            sync_dir "$dir" "$BACKUP_ROOT/config/system/$dir_name" "$dir_name"
        fi
    done

    log "Syncing init.d scripts..."
    mkdir -p "$BACKUP_ROOT/config/system/init.d"
    for script in $INIT_SCRIPTS_PATTERN; do
        if [ -f "$script" ]; then
            sync_file "$script" "$BACKUP_ROOT/config/system/init.d/$(basename "$script")"
        fi
    done

    log "Syncing Unbound DNS configuration..."
    mkdir -p "$BACKUP_ROOT/config/unbound"
    for cfg in "${UNBOUND_CONFIGS[@]}"; do
        if [ -f "$cfg" ]; then
            sync_file "$cfg" "$BACKUP_ROOT/config/unbound/$(basename "$cfg")"
        fi
    done

    for data_dir in "${UNBOUND_DATA_DIRS[@]}"; do
        if [ -d "$data_dir" ]; then
            local dir_name; dir_name=$(basename "$data_dir")
            sync_dir "$data_dir" "$BACKUP_ROOT/config/unbound/$dir_name" "Unbound data: $dir_name"
        fi
    done

    sync_dir "$DHCP_ZONES_SOURCE" "$BACKUP_ROOT/config/dhcp-zones" "DHCP zone configs"

    sync_dir "$DNSMASQ_SOURCE" "$BACKUP_ROOT/config/dnsmasq.d" "DNSmasq configs"

    sync_dir "$DHCP_HOSTS_SOURCE" "$BACKUP_ROOT/config/dhcp-hosts" "DHCP host entries"

    strip_ca_passphrase "$BACKUP_ROOT/config/gadnet/ca"
    harden_secret_dir "$BACKUP_ROOT/config/gadnet/ca"
    harden_secret_dir "$BACKUP_ROOT/config/gadnet/certs"

    show_backup_summary "CONFIG BACKUP" "$BACKUP_ROOT/config"
}

sync_keys() {
    log "--- Starting keys/certs backup ---"

    if [ "$CURRENT_STAGE" = "stage1" ]; then
        log "SKIP: Keys backup not available during Stage 1 (keys not yet generated)"
        BACKUP_SKIPPED+=("Keys backup (Stage 1 - not yet generated)")
        return 0
    fi

    if [ -d "$KEYS_SOURCE" ]; then
        sync_dir "$KEYS_SOURCE" "$BACKUP_ROOT/keys/zt-keys" "Encryption keys"
    else
        log "SKIP: $KEYS_SOURCE not found"
    fi

    if [ -d "$CONFIG_SOURCE/certs" ]; then
        sync_dir "$CONFIG_SOURCE/certs" "$BACKUP_ROOT/certs" "Certificates"
    fi

    log "Syncing VPN/CA keys..."
    for vpn_dir in "${VPN_CA_DIRS[@]}"; do
        if [ -d "$vpn_dir" ]; then
            local dir_name; dir_name=$(basename "$vpn_dir")
            sync_dir "$vpn_dir" "$BACKUP_ROOT/keys/$dir_name" "VPN/CA: $dir_name"
            strip_ca_passphrase "$BACKUP_ROOT/keys/$dir_name"
        fi
    done

    log "Syncing Unbound certificates..."
    mkdir -p "$BACKUP_ROOT/keys/unbound"
    for key_file in "${UNBOUND_KEYS[@]}"; do
        if [ -f "$key_file" ]; then
            sync_file "$key_file" "$BACKUP_ROOT/keys/unbound/$(basename "$key_file")"
        fi
    done

    if [ -f "/var/lib/unbound/root.key" ]; then
        sync_file "/var/lib/unbound/root.key" "$BACKUP_ROOT/keys/unbound/root.key"
    fi

    harden_secret_dir "$BACKUP_ROOT/keys"
    if [ -d "$BACKUP_ROOT/certs" ]; then
        harden_secret_dir "$BACKUP_ROOT/certs"
    fi

    show_backup_summary "KEYS/CERTS BACKUP" "$BACKUP_ROOT/keys"
}

sync_diagnostics() {
    log "--- Starting live diagnostics capture ---"

    local diag_dir="$BACKUP_ROOT/diagnostics"
    local diag_file="$diag_dir/diag-$TIMESTAMP.txt"
    if ! mkdir -p "$diag_dir" 2>/dev/null; then
        record_error "Cannot create diagnostics directory: $diag_dir"
        return 1
    fi

    _diag_section() {
        local title="$1"; shift
        echo ""
        echo "===== $title ====="
        echo "# \$ $*"
        "$@" 2>&1 || echo "[command exited $?]"
    }

    {
        echo "GADNET Live Diagnostics Snapshot"
        echo "Timestamp: $(date '+%Y-%m-%d %H:%M:%S %Z')"
        echo "Hostname:  $(hostname 2>/dev/null || echo unknown)"
        echo "Uptime:    $(uptime 2>/dev/null)"
        echo "Stage:     $CURRENT_STAGE"

        _diag_section "ip a (interfaces)"          ip a
        _diag_section "ip route"                   ip route
        _diag_section "ip -6 route"                ip -6 route
        _diag_section "ip neigh (ARP/NDP)"         ip neigh

        for _diag_path in /sys/class/net/*; do
            [ -e "$_diag_path" ] || continue
            _diag_iface=${_diag_path##*/}
            [ "$_diag_iface" = "lo" ] && continue
            _diag_section "ip -s -s link show $_diag_iface" \
                ip -s -s link show "$_diag_iface"
        done
        unset _diag_iface _diag_path

        _diag_section "bridge link show"           bridge link show
        _diag_section "bridge -d link show"        bridge -d link show
        _diag_section "bridge fdb show"            bridge fdb show
        _diag_section "bridge vlan show"           bridge vlan show
        _diag_section "bridge mdb show"            bridge mdb show

        for _diag_path in /sys/class/net/*; do
            [ -e "$_diag_path" ] || continue
            _diag_iface=${_diag_path##*/}
            [ "$_diag_iface" = "lo" ] && continue
            [ -e "/sys/class/net/$_diag_iface/device" ] || continue
            _diag_section "ethtool $_diag_iface"     ethtool "$_diag_iface"
            _diag_section "ethtool -i $_diag_iface"  ethtool -i "$_diag_iface"
            _diag_section "ethtool -S $_diag_iface"  ethtool -S "$_diag_iface"
        done
        unset _diag_iface _diag_path

        _diag_section "carrier per iface" sh -c '
            for d in /sys/class/net/*; do
                n=${d##*/}
                c=$(cat "$d/carrier" 2>/dev/null || echo "?")
                op=$(cat "$d/operstate" 2>/dev/null || echo "?")
                sp=$(cat "$d/speed" 2>/dev/null || echo "?")
                printf "%-12s operstate=%-10s carrier=%s speed=%s\n" "$n" "$op" "$c" "$sp"
            done'

        _diag_section "iw dev"                     iw dev
        for _diag_wif in $(iw dev 2>/dev/null | awk '/Interface/ {print $2}'); do
            _diag_section "iw dev $_diag_wif info"         iw dev "$_diag_wif" info
            _diag_section "iw dev $_diag_wif link"         iw dev "$_diag_wif" link
            _diag_section "iw dev $_diag_wif station dump" iw dev "$_diag_wif" station dump
        done
        unset _diag_wif

        _diag_section "hostapd-setup status"       hostapd_cli -p /var/run/hostapd-setup status
        _diag_section "hostapd-setup all_sta"      hostapd_cli -p /var/run/hostapd-setup all_sta

        _diag_section "dhcpd.leases"               cat /var/lib/dhcp/dhcpd.leases
        _diag_section "dnsmasq.leases (alt)"       cat /var/lib/misc/dnsmasq.leases

        _diag_section "sysctl net forwarding/arp/rpf/bridge" sh -c '
            sysctl -a 2>/dev/null | grep -E "^net\.ipv4\.ip_forward|^net\.ipv6\.conf\.(all|default)\.forwarding|\.rp_filter|\.arp_ignore|\.arp_announce|\.proxy_arp|^net\.bridge\.bridge-nf" | sort'

        _diag_section "ss -tlnp (TCP listening)"   ss -tlnp
        _diag_section "ss -ulnp (UDP listening)"   ss -ulnp
        _diag_section "ss -tnp state established"  ss -tnp state established
        _diag_section "conntrack -L"               conntrack -L
        _diag_section "conntrack -S (stats)"       conntrack -S
        if command -v nft >/dev/null 2>&1; then
            _diag_section "nft -a list ruleset"    nft -a list ruleset
        fi
        _diag_section "ps -ef (gadnet+net)"        sh -c "ps -ef | grep -E 'uvicorn|python|gadnet|dnsmasq|unbound|hostapd|redis' | grep -v grep"
        _diag_section "rc-status"                  rc-status --all
        _diag_section "free -h"                    free -h
        _diag_section "df -h"                      df -h
        _diag_section "dmesg | tail -100"          sh -c "dmesg 2>/dev/null | tail -100"

        _diag_section "curl 127.0.0.1/captive-portal/portal" \
            curl -sS -o /dev/null -w "HTTP %{http_code} time %{time_total}s\n" --max-time 3 http://127.0.0.1/captive-portal/portal
        _diag_lan_gw="${ROUTER_IP:-192.168.1.1}"
        _diag_ap_gw="${SETUP_AP_IP:-192.168.100.1}"
        _diag_section "curl ${_diag_lan_gw}/captive-portal/portal" \
            curl -sS -o /dev/null -w "HTTP %{http_code} time %{time_total}s\n" --max-time 3 "http://${_diag_lan_gw}/captive-portal/portal"
        _diag_section "curl ${_diag_ap_gw}/captive-portal/portal" \
            curl -sS -o /dev/null -w "HTTP %{http_code} time %{time_total}s\n" --max-time 3 "http://${_diag_ap_gw}/captive-portal/portal"
    } > "$diag_file" 2>&1

    if command -v tcpdump >/dev/null 2>&1; then
        local pcap_filter='arp or icmp or icmp6 or (tcp[tcpflags] & tcp-syn != 0) or port 67 or port 68 or port 53 or port 80 or port 8443'
        for _diag_iface in br-lan eth0 eth1 wlan0; do
            [ -d "/sys/class/net/$_diag_iface" ] || continue
            local pcap_file="$diag_dir/diag-pcap-$TIMESTAMP-$_diag_iface.pcap"
            log "  Capturing 10s/500-pkt pcap on $_diag_iface -> $(basename "$pcap_file")"
            timeout 10 tcpdump -i "$_diag_iface" -n -U -w "$pcap_file" -c 500 \
                "$pcap_filter" </dev/null >/dev/null 2>&1 || true
            local pcap_bytes pcap_pkts
            pcap_bytes=$(stat -c%s "$pcap_file" 2>/dev/null || echo 0)
            pcap_pkts=$(tcpdump -r "$pcap_file" 2>/dev/null | wc -l | tr -d ' ')
            [ -n "$pcap_pkts" ] || pcap_pkts=0
            if [ "$pcap_pkts" -gt 0 ]; then
                record_success "Diag pcap $_diag_iface: $pcap_file (${pcap_bytes} bytes, ${pcap_pkts} packets)"
            else
                warn "Diag pcap $_diag_iface captured 0 packets in 10s (${pcap_bytes} bytes) - discarding"
                rm -f "$pcap_file" 2>/dev/null || true
                record_skipped "Diag pcap $_diag_iface (0 packets captured in 10s)"
            fi
        done
        unset _diag_iface

        for _diag_iface in br-lan eth0 eth1 wlan0; do
            ls -t "$diag_dir/diag-pcap-"*"-$_diag_iface.pcap" 2>/dev/null \
                | tail -n +6 | xargs rm -f 2>/dev/null || true
        done
        unset _diag_iface
    else
        record_skipped "Diag pcap (tcpdump not installed)"
    fi

    sync

    if [ -s "$diag_file" ]; then
        record_success "Diagnostics: $diag_file"
        log "  [OK] Diagnostics saved: $diag_file ($(du -h "$diag_file" | cut -f1))"
    else
        record_error "Diagnostics file is empty: $diag_file"
    fi

    harden_secret_dir "$diag_dir"

    show_backup_summary "DIAGNOSTICS BACKUP" "$diag_dir"
}

backup_avail_kb() {
    df -Pk "$BACKUP_ROOT" 2>/dev/null | awk 'NR==2 {print $4}'
}

prune_keep_newest() {
    local keep="$1"; shift
    [ "$keep" -ge 0 ] 2>/dev/null || keep=0
    # shellcheck disable=SC2012
    ls -dt "$@" 2>/dev/null | tail -n +"$((keep + 1))" | while IFS= read -r stale; do
        rm -rf -- "$stale" "${stale}.sha256" 2>/dev/null || true
    done
}

path_kb() {
    local kb; kb=$(du -sk "$1" 2>/dev/null | awk '{print $1}')
    printf '%s' "${kb:-0}"
}

ensure_space_for() {
    local need_kb="$1" label="$2"
    local floor_kb=$(( ${BACKUP_MIN_FREE_MB:-150} * 1024 ))
    local avail; avail=$(backup_avail_kb)
    case "$avail" in
        ''|*[!0-9]*)
            warn "$label: free space on $BACKUP_ROOT unknown - copying anyway"
            return 0 ;;
    esac
    if [ $((avail - need_kb)) -lt "$floor_kb" ]; then
        record_error "$label skipped: insufficient space on $BACKUP_ROOT (free ${avail} KiB, needs ${need_kb} KiB + ${floor_kb} KiB floor)"
        return 1
    fi
    return 0
}

sync_database() {
    log "--- Starting database backup ---"

    if [ "$CURRENT_STAGE" = "stage1" ]; then
        log "SKIP: Database backup not available during Stage 1 (Redis/SQLite not running)"
        BACKUP_SKIPPED+=("Database backup (Stage 1 - services not running)")
        return 0
    fi

    local rdb_src="$REDIS_SOURCE/${REDIS_DBFILENAME:-gadnet.rdb}"
    local rdb_keep="${BACKUP_REDIS_RDB_KEEP:-3}"
    local aof_keep="${BACKUP_REDIS_AOF_KEEP:-1}"
    if [ -f "$rdb_src" ]; then
        mkdir -p "$BACKUP_ROOT/db/redis"
        prune_keep_newest "$((rdb_keep - 1))" "$BACKUP_ROOT/db/redis/"*.rdb
        if ! ensure_space_for "$(path_kb "$rdb_src")" "Redis RDB"; then
            :
        elif safe_cp "$rdb_src" "$BACKUP_ROOT/db/redis/gadnet_$TIMESTAMP.rdb"; then
            force_sync_and_verify "$BACKUP_ROOT/db/redis/gadnet_$TIMESTAMP.rdb" "Redis RDB"
            emit_sha256_sidecar "$BACKUP_ROOT/db/redis/gadnet_$TIMESTAMP.rdb" "Redis RDB"
            record_success "Redis RDB: $rdb_src -> $BACKUP_ROOT/db/redis/gadnet_$TIMESTAMP.rdb"
        else
            record_error "FAILED to backup Redis RDB"
        fi

        prune_keep_newest "$rdb_keep" "$BACKUP_ROOT/db/redis/"*.rdb
    else
        record_skipped "Redis RDB ($rdb_src not found)"
    fi

    # Redis AOF (Redis 7+ multi-part appendonlydir/)
    local aof_src="$REDIS_SOURCE/appendonlydir"
    local aof_dest="$BACKUP_ROOT/db/redis/appendonlydir_$TIMESTAMP"
    if [ -d "$aof_src" ]; then
        mkdir -p "$BACKUP_ROOT/db/redis"
        prune_keep_newest "$((aof_keep - 1))" "$BACKUP_ROOT/db/redis/appendonlydir_"*
        if ! ensure_space_for "$(path_kb "$aof_src")" "Redis AOF"; then
            :
        elif cp -r "$aof_src" "$aof_dest" 2>/dev/null; then
            force_sync_and_verify "$aof_dest" "Redis AOF"
            emit_dir_sha256_manifest "$aof_dest" "Redis AOF"
            record_success "Redis AOF: $aof_src -> $aof_dest"
        else
            record_error "FAILED to backup Redis AOF ($aof_src -> $aof_dest)"
        fi

        prune_keep_newest "$aof_keep" "$BACKUP_ROOT/db/redis/appendonlydir_"*
    elif grep -qE '^[[:space:]]*appendonly[[:space:]]+yes' /etc/redis.conf 2>/dev/null; then
        record_error "Redis AOF: appendonly=yes in /etc/redis.conf but $aof_src is missing"
    else
        record_skipped "Redis AOF (appendonly not enabled; $aof_src absent)"
    fi

    # SQLite database
    if [ -f "$SQLITE_SOURCE/gadnet.db" ]; then
        mkdir -p "$BACKUP_ROOT/db/sqlite"
        prune_keep_newest 9 "$BACKUP_ROOT/db/sqlite/"*.db
        if ! ensure_space_for "$(path_kb "$SQLITE_SOURCE/gadnet.db")" "SQLite DB"; then
            :
        elif safe_cp "$SQLITE_SOURCE/gadnet.db" "$BACKUP_ROOT/db/sqlite/gadnet_$TIMESTAMP.db"; then
            force_sync_and_verify "$BACKUP_ROOT/db/sqlite/gadnet_$TIMESTAMP.db" "SQLite DB"
            emit_sha256_sidecar "$BACKUP_ROOT/db/sqlite/gadnet_$TIMESTAMP.db" "SQLite DB"
            record_success "SQLite DB: $SQLITE_SOURCE/gadnet.db -> $BACKUP_ROOT/db/sqlite/gadnet_$TIMESTAMP.db"
        else
            record_error "FAILED to backup SQLite"
        fi

        prune_keep_newest 10 "$BACKUP_ROOT/db/sqlite/"*.db
    else
        record_skipped "SQLite DB ($SQLITE_SOURCE/gadnet.db not found)"
    fi

    local data_excludes="" data_skip_kb=0 sub
    for sub in ${BACKUP_DATA_EXCLUDE_DIRS-updates logs} backups; do
        case " $data_excludes " in *" $sub/ "*) continue ;; esac
        data_excludes="$data_excludes $sub/"
        data_skip_kb=$(( data_skip_kb + $(path_kb "$SQLITE_SOURCE/$sub") ))
    done
    local data_need=$(( $(path_kb "$SQLITE_SOURCE") - data_skip_kb - $(path_kb "$BACKUP_ROOT/data") ))
    [ "$data_need" -gt 0 ] || data_need=0
    if ensure_space_for "$data_need" "JSON data files"; then
        # shellcheck disable=SC2086
        sync_dir "$SQLITE_SOURCE" "$BACKUP_ROOT/data" "JSON data files" $data_excludes
    fi

    local geoip_dir="/var/lib/gadnet/geoip"
    if [ ! -d "$geoip_dir" ]; then
        geoip_dir="/opt/gadnet/data/geoip"
    fi
    sync_dir "$geoip_dir" "$BACKUP_ROOT/data/geoip" "GeoIP database"

    show_backup_summary "DATABASE BACKUP" "$BACKUP_ROOT/db"
}

seal_backup_root() {
    local backup_type="$1"
    local py="${BACKUP_PYTHON:-python3}"
    local tool="${BACKUP_MANIFEST_TOOL:-/opt/gadnet/scripts/lib/backup_manifest.py}"
    local key="${BACKUP_SLHDSA_PRIV_KEY_PATH:-/data/encrypted/backup-slhdsa-priv.pem}"

    if ! command -v "$py" >/dev/null 2>&1 || [ ! -r "$tool" ]; then
        record_error "Backup manifest NOT written: $py or $tool unavailable"
        return 1
    fi
    local newest_rdb="" newest_aof=""
    newest_rdb=$(ls -t "$BACKUP_ROOT"/db/redis/gadnet_*.rdb 2>/dev/null | head -n 1)
    newest_aof=$(ls -dt "$BACKUP_ROOT"/db/redis/appendonlydir_* 2>/dev/null | head -n 1)
    newest_rdb="${newest_rdb#"$BACKUP_ROOT"/}"
    newest_aof="${newest_aof#"$BACKUP_ROOT"/}"
    if ! "$py" "$tool" build "$BACKUP_ROOT" --tier local \
            --meta "backup_type=$backup_type" \
            --meta "redis_dbfilename=${newest_rdb}" \
            --meta "redis_aof_dir=${newest_aof}" >/dev/null; then
        record_error "Backup manifest NOT written for $BACKUP_ROOT"
        return 1
    fi
    if [ ! -r "$key" ]; then
        warn "Backup manifest written but NOT signed: $key not readable"
        force_sync_and_verify "$BACKUP_ROOT/MANIFEST.json" "Backup manifest"
        return $?
    fi
    if "$py" "$tool" sign "$BACKUP_ROOT" --key "$key" >/dev/null; then
        force_sync_and_verify "$BACKUP_ROOT/MANIFEST.json" "Backup manifest" || return 1
        force_sync_and_verify "$BACKUP_ROOT/MANIFEST.json.slhdsa.sig" "Backup signature" || return 1
        log "  [OK] Backup manifest signed (SLH-DSA-SHA2-128s): $BACKUP_ROOT/MANIFEST.json"
    else
        record_error "Backup manifest signing FAILED - snapshot is integrity-checked only"
        return 1
    fi
}

show_help() {
    cat << EOF
GADNET Backup Utility

Usage: gadnet-backup [OPTION]

Options:
  --log      Backup logs only
             - Application logs (/var/log/gadnet/)
             - Service logs (/var/lib/gadnet/logs/)
             - System messages (/var/log/messages)
             - Unbound DNS logs (/var/log/unbound/)

  --config   Backup configuration files
             - GADNET config (/etc/gadnet/)
             - System configs (redis.conf, hostapd.conf, dnsmasq.conf, sysctl)
             - Network config (hostname, hosts, interfaces)
             - Alpine system (rc.conf, doas.conf)
             - OpenRC services (/etc/conf.d/, /etc/init.d/gadnet*)
             - Cron jobs (/etc/crontabs/)
             - Kernel modules (/etc/modules-load.d/)
             - Startup scripts (/etc/local.d/)
             - Log rotation, APK repos, LBU config
             - Unbound DNS config (/etc/unbound/)
             - Unbound data (/var/lib/unbound/, /etc/gadnet/dns/)
             - DHCP zone configs (/etc/dhcp/zones/)
             - DHCP host entries (/etc/dhcp/hosts/)
             - DNSmasq configs (/etc/dnsmasq.d/)

  --keys     Backup encryption keys and certificates
             - Encryption keys (/etc/zt-keys/)
             - Certificates (/etc/gadnet/certs/)
             - CA keys (/etc/gadnet/ca/)
             - WireGuard keys (/etc/gadnet/wireguard/)
             - OpenVPN config (/etc/gadnet/openvpn/)
             - Unbound certificates (/etc/unbound/*.pem)
             - DNSSEC trust anchor (/var/lib/unbound/root.key)
             Cleartext private keys and secrets (*.key that is neither
             encrypted PEM nor GSK1-sealed, plain PEM private keys,
             .keypass, pii_salt) are NEVER written to the boot media, in
             any mode; recover them from the apkovl or the escrow bundle
             (gadnet-key-escrow.sh).

  --db       Backup databases
             - Redis snapshot (gadnet.rdb)
             - SQLite database (gadnet.db)
             - JSON data files (users, devices, policies)
             - GeoIP database

  --diag     Capture live system state snapshot
             - iptables/ip6tables (filter, nat, mangle), nft ruleset
             - sockets (ss -tlnp, ss -ulnp)
             - conntrack table
             - interfaces, routes, ARP/NDP
             - L2 link stats per iface (errors, drops, carrier)
             - bridge port state (forwarding/blocking), FDB, VLAN, MDB
             - ethtool driver/firmware/per-ring stats
             - wireless: iw dev, link, station dump
             - hostapd Setup AP status + associated stations
             - DHCP leases (dhcpd + dnsmasq)
             - sysctl: forwarding, rp_filter, ARP, bridge-nf
             - process list (gadnet/net daemons)
             - local HTTP probes to captive portal
             - bounded pcap (10s, 500 pkt) per iface — separate files
             Output: $BACKUP_ROOT/diagnostics/diag-<timestamp>.txt
                     $BACKUP_ROOT/diagnostics/diag-pcap-<ts>-<iface>.pcap

  --all      Full backup (logs + config + keys + db + diag)

  --help     Show this help message

Backup destination: $BACKUP_ROOT
Report file:  $BACKUP_ROOT/backup-report-<timestamp>.txt

Examples:
  gadnet-backup --log      # Backup logs only
  gadnet-backup --all      # Full system backup
  gadnet-backup --db       # Backup databases only

EOF
}

_FAT_BACKUP_WINDOW=0
_FULL_BACKUP_FINISHED=0
_FULL_BACKUP_ACTIVE=0
backup_exit_cleanup() {
    local rc=$?
    if [ "$_FULL_BACKUP_ACTIVE" -eq 1 ] && [ "$_FULL_BACKUP_FINISHED" -ne 1 ]; then
        if declare -F backup_status_write >/dev/null; then
            backup_status_write nightly false "Backup interrupted or stopped before completion. $(printf '%s; ' "${BACKUP_ERRORS[@]}")"
            backup_status_progress failed 0 false
        fi
        [ "$rc" -ne 0 ] || rc=1
    fi
    [ "$_FAT_BACKUP_WINDOW" -eq 1 ] && fat_rw_end 2>/dev/null || true
    return "$rc"
}
_open_fat_backup_window() {
    : "${FAT_BOOT_MOUNT:=/media/mmcblk0p1}"
    case "$BACKUP_ROOT/" in
        "$FAT_BOOT_MOUNT"/*) : ;;
        *) return 0 ;;
    esac
    [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ] || return 0
    # shellcheck source=/dev/null
    . /opt/gadnet/scripts/lib/fat-rw-window.sh
    if fat_rw_begin; then
        _FAT_BACKUP_WINDOW=1
        trap backup_exit_cleanup EXIT
    else
        warn "Could not open FAT rw window for $BACKUP_ROOT — backup writes may fail"
    fi
}

ensure_backup_destination() {
    _open_fat_backup_window

    local base_path; base_path=$(dirname "$BACKUP_ROOT")
    if [ -L "$BACKUP_ROOT" ] || [ -L "$base_path" ]; then
        error "Refusing symlinked backup destination: $BACKUP_ROOT"
    fi
    if [ "$BACKUP_ROOT" = "${BACKUP_PERSISTENT_ROOT:-/var/backups/gadnet}" ]; then
        (umask 077; mkdir -p "$BACKUP_ROOT") || error "Cannot create persistent backup directory"
        chmod 0700 "$BACKUP_ROOT" || error "Cannot protect persistent backup directory"
    fi
    if [ ! -d "$base_path" ]; then
        error "Mount point not found: $base_path - Is SD card mounted? Try: mount /dev/mmcblk0p1 /media/mmcblk0p1"
    fi

    if ! mkdir -p "$BACKUP_ROOT" 2>/dev/null; then
        error "Cannot create backup destination: $BACKUP_ROOT"
    fi

    if ! touch "$BACKUP_ROOT/.write_test" 2>/dev/null; then
        error "Backup destination not writable: $BACKUP_ROOT"
    fi
    rm -f "$BACKUP_ROOT/.write_test"

    purge_cleartext_secrets_from_backup

    local avail; avail=$(backup_avail_kb)
    case "$avail" in
        ''|*[!0-9]*) : ;;
        *)
            if [ "$avail" -lt $(( ${BACKUP_MIN_FREE_MB:-150} * 1024 )) ]; then
                warn "Only ${avail} KiB free on $BACKUP_ROOT (floor ${BACKUP_MIN_FREE_MB:-150} MB) - large copies will be refused"
            fi ;;
    esac
}

if [ "${GADNET_BACKUP_LIB_ONLY:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

case "${1:-}" in
    --log)
        ensure_backup_destination
        sync_logs
        write_backup_report "LOGS"
        seal_backup_root "LOGS"
        show_error_summary
        exit $?
        ;;
    --config)
        ensure_backup_destination
        sync_config
        write_backup_report "CONFIG"
        seal_backup_root "CONFIG"
        show_error_summary
        exit $?
        ;;
    --keys)
        ensure_backup_destination
        sync_keys
        write_backup_report "KEYS"
        seal_backup_root "KEYS"
        show_error_summary
        exit $?
        ;;
    --db)
        ensure_backup_destination
        sync_database
        write_backup_report "DATABASE"
        seal_backup_root "DATABASE"
        show_error_summary
        exit $?
        ;;
    --diag)
        ensure_backup_destination
        sync_diagnostics
        write_backup_report "DIAGNOSTICS"
        seal_backup_root "DIAGNOSTICS"
        show_error_summary
        exit $?
        ;;
    --all)
        if [ ! -r /opt/gadnet/scripts/lib/backup-status.sh ]; then
            error "backup-status.sh missing: cannot report backup progress and outcome"
        fi
        . /opt/gadnet/scripts/lib/backup-status.sh
        _FULL_BACKUP_ACTIVE=1
        trap backup_exit_cleanup EXIT
        trap 'exit 143' TERM
        trap 'exit 130' INT
        backup_status_progress prepare 0 true
        ensure_backup_destination
        log "=========================================="
        log "GADNET Full Backup Started"
        log "Destination: $BACKUP_ROOT"
        log "Timestamp: $TIMESTAMP"
        log "Boot stage: $CURRENT_STAGE"
        log "=========================================="
        if [ "$CURRENT_STAGE" = "stage1" ]; then
            log "NOTE: Running in Stage 1 - database and keys backup will be skipped"
        fi
        backup_status_progress logs 1 true
        sync_logs
        backup_status_progress config 2 true
        sync_config
        backup_status_progress keys 3 true
        sync_keys
        backup_status_progress database 4 true
        sync_database
        backup_status_progress diagnostics 5 true
        sync_diagnostics

        sync

        total_files=$(find "$BACKUP_ROOT" -type f 2>/dev/null | wc -l)
        total_size=$(du -sh "$BACKUP_ROOT" 2>/dev/null | cut -f1)

        log "=========================================="
        log "GADNET FULL BACKUP COMPLETE"
        log "Total files: $total_files"
        log "Total size: $total_size"
        log "Location: $BACKUP_ROOT"
        log "=========================================="

        backup_status_progress seal 6 true
        write_backup_report "FULL"
        seal_backup_root "FULL"
        _summary_rc=0
        show_error_summary || _summary_rc=$?
        if [ -r /opt/gadnet/scripts/lib/backup-status.sh ]; then
            # shellcheck source=/dev/null
            . /opt/gadnet/scripts/lib/backup-status.sh
            set +u
            if [ "$_summary_rc" -eq 0 ]; then
                backup_status_write nightly true "$total_files files, $total_size"
            else
                backup_status_write nightly false "$(printf '%s; ' "${BACKUP_ERRORS[@]}")"
            fi
            set -u
        fi
        _FULL_BACKUP_FINISHED=1
        if [ "$_summary_rc" -eq 0 ]; then
            backup_status_progress complete 8 false
        else
            backup_status_progress failed 7 false
        fi
        exit "$_summary_rc"
        ;;
    --help|-h)
        show_help
        ;;
    *)
        show_help
        exit 1
        ;;
esac

exit 0
