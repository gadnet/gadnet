#!/bin/sh

set -u

GADNET_ETC_DIR="${GADNET_ETC_DIR:-/etc/gadnet}"

CRITICAL_FILES="
/etc/gadnet/config.env
/etc/init.d/gadnet
/etc/init.d/overlay-check
/etc/redis.conf
/etc/runlevels/boot/overlay-check
/etc/runlevels/boot/load-bridge-modules
/etc/runlevels/default/gadnet
/etc/runlevels/default/redis
/etc/hostname
/etc/lbu/lbu.conf
"

if [ ! -f "${GADNET_ETC_DIR}/.first-boot-completed" ]; then
    CRITICAL_FILES="${CRITICAL_FILES}${GADNET_ETC_DIR}/.stage1-completed
"
fi

CRITICAL_DIRS="
/etc/gadnet
/etc/init.d
/etc/runlevels/boot
/etc/runlevels/default
/var/lib/gadnet
"

log_msg() {
    echo "lbu-hook: $1" >&2
    logger -t lbu-hook "$1"
}

if [ ! -f "${GADNET_ETC_DIR}/.stage1-completed" ] \
    && [ ! -f "${GADNET_ETC_DIR}/.first-boot-completed" ]; then
    log_msg "Stage 1 not completed yet - skipping critical file verification"
    printf '%s skipped\n' "$(date -Iseconds)" > "${GADNET_ETC_DIR}/.last-lbu-verify" 2>/dev/null || true
    exit 0
fi

log_msg "Verifying critical files before LBU commit..."
missing_files=0
checked_files=0

for file in $CRITICAL_FILES; do
    checked_files=$((checked_files + 1))
    if [ ! -e "$file" ]; then
        log_msg "ERROR: Critical file missing: $file"
        missing_files=$((missing_files + 1))
    fi
done

for dir in $CRITICAL_DIRS; do
    checked_files=$((checked_files + 1))
    if [ ! -d "$dir" ]; then
        log_msg "ERROR: Critical directory missing: $dir"
        missing_files=$((missing_files + 1))
    fi
done

if [ -f /opt/gadnet/scripts/lib/load-system-conf.sh ]; then
    # shellcheck source=../../lib/load-system-conf.sh
    . /opt/gadnet/scripts/lib/load-system-conf.sh
    load_system_conf 2>/dev/null || true
else
    log_msg "WARNING: load-system-conf.sh not found - using built-in LBU size defaults"
fi

LBU_MAX_SIZE="${LBU_MAX_OVERLAY_SIZE_MB:-0}"
LBU_WARN_SIZE="${LBU_WARN_OVERLAY_SIZE_MB:-200}"

_size_helper=/opt/gadnet/scripts/lib/lbu-size.sh
if [ ! -f "$_size_helper" ]; then
    _size_helper="$(dirname "$0")/../../lib/lbu-size.sh"
fi
if [ ! -f "$_size_helper" ]; then
    log_msg "ERROR: Overlay size helper missing; cannot verify the size limit"
    exit 1
fi
. "$_size_helper"
if ! overlay_size_estimate=$(lbu_estimate_kb /etc/apk/protected_paths.d/lbu.list \
    /etc/gadnet /etc/init.d /etc/runlevels /etc/zt-keys /etc/hostapd \
    /etc/redis.conf /etc/lbu /etc/modules-load.d /etc/sysctl.d /etc/passwd \
    /etc/group /etc/shadow /etc/unbound /var/lib/gadnet /var/lib/redis /opt/gadnet); then
    log_msg "ERROR: Cannot measure overlay data; refusing an unchecked commit"
    exit 1
fi
overlay_size_mb=$((overlay_size_estimate / 1024))

if [ "$LBU_MAX_SIZE" -gt 0 ] && [ $overlay_size_mb -gt "$LBU_MAX_SIZE" ]; then
    log_msg "ERROR: Overlay size critically large: ${overlay_size_mb}MB (max ${LBU_MAX_SIZE}MB)"
    log_msg "ERROR: Risk of boot partition full - reduce overlay content"
    log_msg "ERROR: Increase LBU_MAX_OVERLAY_SIZE_MB in system.conf or exclude files"
    exit 1
elif [ $overlay_size_mb -gt "$LBU_WARN_SIZE" ]; then
    log_msg "WARNING: Overlay size is large: ${overlay_size_mb}MB (threshold ${LBU_WARN_SIZE}MB)"
    log_msg "INFO: Current size is acceptable but monitor for unexpected growth"
fi

# The application packages on separate staging storage and checks the actual
if [ "${GADNET_LBU_STAGED_PACKAGE:-0}" != 1 ]; then
_lbu_min_free="${LBU_MEDIA_MIN_FREE_MB:-512}"
case "$_lbu_min_free" in ''|*[!0-9]*) _lbu_min_free=512 ;; esac
_lbu_media_mp="/media/${LBU_MEDIA:-mmcblk0p1}"
_lbu_free_kb=$(df -Pk "$_lbu_media_mp" 2>/dev/null | awk 'NR == 2 { print $4 }')
case "$_lbu_free_kb" in
    ''|*[!0-9]*)
        log_msg "WARNING: Cannot read free space on $_lbu_media_mp - partition check skipped"
        ;;
    *)
        _lbu_left_mb=$(( (_lbu_free_kb - 2 * overlay_size_estimate) / 1024 ))
        if [ "$_lbu_left_mb" -lt "$_lbu_min_free" ]; then
            log_msg "ERROR: Boot partition too full for this overlay: $((_lbu_free_kb / 1024))MB free, ${overlay_size_mb}MB overlay x2 leaves ${_lbu_left_mb}MB (min ${_lbu_min_free}MB)"
            log_msg "ERROR: Free space on $_lbu_media_mp or exclude files from lbu.list"
            exit 1
        fi
        ;;
esac
fi

if [ ! -f /etc/hostname ]; then
    log_msg "ERROR: /etc/hostname missing - overlay may not load on boot"
    missing_files=$((missing_files + 1))
else
    hostname_value=$(cat /etc/hostname)
    if [ -z "$hostname_value" ] || [ "$hostname_value" = "localhost" ]; then
        log_msg "WARNING: Hostname is not properly set: '$hostname_value'"
        log_msg "WARNING: Overlay may not be found on boot"
    fi
fi

if [ -f /etc/redis.conf ]; then
    if ! grep -q "^requirepass" /etc/redis.conf; then
        log_msg "WARNING: Redis password not set in /etc/redis.conf"
    fi
else
    log_msg "WARNING: Redis configuration missing"
fi

if [ -d /etc/unbound ]; then
    if [ ! -f /etc/unbound/unbound.conf ]; then
        log_msg "WARNING: Unbound configuration missing: /etc/unbound/unbound.conf"
    fi
    if [ ! -f /var/lib/unbound/root.key ]; then
        log_msg "WARNING: DNSSEC trust anchor missing: /var/lib/unbound/root.key"
        log_msg "WARNING: Will be regenerated on next boot (slower DNSSEC validation)"
    fi
fi

service_errors=0
for service in gadnet redis; do
    if [ ! -L "/etc/runlevels/default/$service" ]; then
        log_msg "ERROR: Service not enabled: $service"
        service_errors=$((service_errors + 1))
    fi
done

if [ $missing_files -gt 0 ]; then
    log_msg "════════════════════════════════════════"
    log_msg "ERROR: $missing_files critical files/directories missing!"
    log_msg "ERROR: Cannot commit overlay - system would be broken after reboot"
    log_msg "════════════════════════════════════════"
    log_msg "Fix the missing files and try again"
    exit 1
fi

if [ $service_errors -gt 0 ]; then
    log_msg "WARNING: $service_errors services not properly enabled"
    log_msg "WARNING: System may not function correctly after reboot"
fi

log_msg "✓ Pre-commit verification passed ($checked_files items verified)"
log_msg "  Overlay size: ${overlay_size_mb}MB"

if [ -f "${GADNET_ETC_DIR}/.stage1-completed" ]; then
    log_msg "Verifying .stage1-completed will be in overlay..."

    lbu_list="/etc/apk/protected_paths.d/lbu.list"
    stage1_in_list=false
    gadnet_in_list=false

    if grep -qF "etc/gadnet/.stage1-completed" "$lbu_list" 2>/dev/null; then
        stage1_in_list=true
    fi
    if grep -q "^+etc/gadnet$" "$lbu_list" 2>/dev/null; then
        gadnet_in_list=true
    fi

    if [ "$stage1_in_list" = "true" ] || [ "$gadnet_in_list" = "true" ]; then
        log_msg "  ✓ .stage1-completed will be included (via lbu.list)"
    else
        log_msg "ERROR: .stage1-completed not covered by lbu.list (neither '+etc/gadnet'"
        log_msg "ERROR: nor '+etc/gadnet/.stage1-completed' is present)."
        log_msg "ERROR: Refusing to silently rewrite lbu.list mid-commit."
        log_msg "ERROR: Run the following BEFORE the next 'lbu commit':"
        log_msg "ERROR:   echo '+etc/gadnet' >> /etc/apk/protected_paths.d/lbu.list"
        log_msg "ERROR:   lbu include /etc/gadnet"
        exit 1
    fi
fi

printf '%s verified\n' "$(date -Iseconds)" > "${GADNET_ETC_DIR}/.last-lbu-verify" 2>/dev/null || true

exit 0
