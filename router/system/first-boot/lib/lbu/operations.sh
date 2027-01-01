#!/bin/bash

if [ "${0##*/}" = "operations.sh" ]; then
    set -euo pipefail
fi

overlay_verified_this_boot() {
    local _f="$1" _sz _mt
    [ -f "$_f" ] || return 1
    [ -r /run/gadnet/overlay-verified ] || return 1
    _sz="$(stat -c %s "$_f" 2>/dev/null)" || return 1
    _mt="$(stat -c %Y "$_f" 2>/dev/null)" || return 1
    grep -qxF "$_f $_sz $_mt" /run/gadnet/overlay-verified 2>/dev/null
}

check_local_backup() {
    log "INFO" "Checking for persistent LBU backup and overlay status..."

    log "INFO" "Verifying that Stage 1 overlay was loaded..."
    local overlay_loaded=false
    local critical_files=(
        "/etc/gadnet/config.env"
        "/etc/gadnet/.stage1-completed"
        "/etc/init.d/gadnet"
    )

    local missing_files=0
    for file in "${critical_files[@]}"; do
        if [ ! -e "$file" ]; then
            log "WARN" "Critical file missing: $file"
            missing_files=$((missing_files + 1))
        fi
    done

    if [ $missing_files -eq 0 ]; then
        overlay_loaded=true
        log "INFO" "[OK] Overlay appears to be loaded (all critical files present)"
    else
        log "ERROR" "Overlay NOT loaded"
        log "ERROR" "  Missing files: $missing_files critical files"
        log "ERROR" "  Cause: Alpine did not load the overlay during boot"
        log "ERROR" "  Action: Will attempt manual overlay recovery"

        log "WARN" "════════════════════════════════════════════════════════════"
        log "WARN" "ATTEMPTING MANUAL OVERLAY RECOVERY"
        log "WARN" "════════════════════════════════════════════════════════════"

        local current_hostname=$(hostname)
        log "INFO" "Current hostname: $current_hostname"

        if ! mount_boot_partition; then
            log "ERROR" "Failed to mount boot partition for overlay recovery"
        else
            local overlay_found=false
            local overlay_file=""
            local boot_mount="${BOOT_MEDIA_PATH:-/media/mmcblk0p1}"

            if [ -f "${boot_mount}/${current_hostname}.apkovl.tar.gz" ]; then
                overlay_file="${boot_mount}/${current_hostname}.apkovl.tar.gz"
                log "INFO" "Found overlay for current hostname: $overlay_file"
                overlay_found=true
            elif [ "$current_hostname" = "alpine" ] && [ -f "${boot_mount}/gadnet.apkovl.tar.gz" ]; then
                overlay_file="${boot_mount}/gadnet.apkovl.tar.gz"
                log "WARN" "Hostname mismatch detected - using gadnet overlay"
                overlay_found=true
            else
                for media in "$boot_mount" /media/sda1; do
                    [ -d "$media" ] || continue
                    case "$media" in */usb*) continue;; esac
                    for f in "$media"/*.apkovl.tar.gz; do
                        [ -f "$f" ] || continue
                        overlay_file="$f"
                        log "WARN" "Using first available overlay: $overlay_file"
                        overlay_found=true
                        break
                    done
                    [ "$overlay_found" = true ] && break
                done
            fi

            if [ "$overlay_found" = true ] && [ -n "$overlay_file" ]; then
                log "INFO" "Attempting to extract overlay: $overlay_file"

                if ! tar -tzf "$overlay_file" >/dev/null 2>&1; then
                    log "ERROR" "Overlay file is corrupted: $overlay_file"
                else
                    if [ "$(tar -tzf "$overlay_file" 2>/dev/null | grep -cE '^\.\.\/|^\/')" != 0 ]; then
                        log "ERROR" "SECURITY: Overlay contains dangerous paths (path traversal attempt)!"
                        log "ERROR" "Overlay file rejected: $overlay_file"
                        log "ERROR" "This could indicate a compromised overlay or malicious modification"
                        overlay_found=false
                    elif tar --no-same-owner -xzf "$overlay_file" -C / 2>&1; then
                        log "INFO" "[OK] Manual overlay extraction successful"

                        if [ -f /etc/hostname ]; then
                            hostname -F /etc/hostname
                            log "INFO" "Hostname updated to: $(hostname)"
                        fi

                        missing_files=0
                        for file in "${critical_files[@]}"; do
                            if [ ! -e "$file" ]; then
                                missing_files=$((missing_files + 1))
                            fi
                        done

                        if [ $missing_files -eq 0 ]; then
                            overlay_loaded=true
                            log "INFO" "[OK] All critical files now present after manual extraction"

                            if [ "$(hostname)" != "$current_hostname" ]; then
                                (cd "$(dirname "$overlay_file")" && \
                                 ln -sf "$(basename "$overlay_file")" "${current_hostname}.apkovl.tar.gz" 2>/dev/null) || true
                                log "INFO" "Created symlink for future boots: ${current_hostname}.apkovl.tar.gz"
                            fi

                            local media_dir=$(dirname "$overlay_file")
                            local overlay_name=$(basename "$overlay_file")
                            for default_host in alpine localhost; do
                                if [ ! -e "${media_dir}/${default_host}.apkovl.tar.gz" ]; then
                                    (cd "$media_dir" && ln -sf "$overlay_name" "${default_host}.apkovl.tar.gz" 2>/dev/null) || true
                                    log "INFO" "Created fallback symlink: ${default_host}.apkovl.tar.gz -> $overlay_name"
                                fi
                            done

                            if command -v lbu >/dev/null 2>&1; then
                                log "INFO" "Committing recovered configuration to overlay..."
                                local commit_out
                                if commit_out=$(lbu commit -d 2>&1); then
                                    log "INFO" "[OK] Recovery configuration committed"
                                    [ -n "$commit_out" ] && log "DEBUG" "  LBU: $commit_out"
                                else
                                    log "WARN" "lbu commit failed: ${commit_out:-<empty>}"
                                fi
                            fi
                        else
                            log "ERROR" "Manual extraction incomplete - $missing_files files still missing"
                        fi
                    else
                        log "ERROR" "Failed to extract overlay file"
                    fi
                fi
            else
                log "ERROR" "No overlay file found on boot media"
                log "ERROR" "Stage 1 may not have completed successfully"
            fi
        fi

        if [ "$overlay_loaded" = false ]; then
            log "ERROR" "════════════════════════════════════════════════════════════"
            log "ERROR" "MANUAL OVERLAY RECOVERY FAILED"
            log "ERROR" "System configuration is missing - cannot continue safely"
            log "ERROR" "════════════════════════════════════════════════════════════"
        fi
    fi

    log "INFO" "Checking if br_netfilter module is loaded..."
    if [ ! -d /proc/sys/net/bridge ]; then
        log "ERROR" "br_netfilter module NOT loaded"
        log "ERROR" "  Symptom: /proc/sys/net/bridge NOT available"
        log "ERROR" "  Impact: Bridge firewall rules will NOT work"
        log "ERROR" "  Action: Attempting emergency module load..."

        if modprobe br_netfilter 2>&1; then
            sleep 1
            if [ -d /proc/sys/net/bridge ]; then
                log "INFO" "[OK] br_netfilter loaded via emergency procedure"
            else
                log "ERROR" "Emergency br_netfilter load FAILED"
                log "ERROR" "  Status: Module loaded but /proc/sys/net/bridge still missing"
                log "ERROR" "  Impact: Bridge networking may not work properly"
            fi
        else
            log "ERROR" "Failed to load br_netfilter module"
            log "ERROR" "  Check: Is the module available? (modinfo br_netfilter)"
        fi
    else
        log "INFO" "[OK] br_netfilter module loaded (/proc/sys/net/bridge exists)"
    fi

    if [ ! -f /etc/gadnet/network-interfaces.conf ]; then
        log "WARN" "network-interfaces.conf not found - running interface detection..."

        local _ops_ir=""
        for _ops_cand in /opt/gadnet/scripts/lib/interface-roles.sh                          "${GADNET_HOME:-/opt/gadnet}/scripts/lib/interface-roles.sh"; do
            [ -r "$_ops_cand" ] && _ops_ir="$_ops_cand" && break
        done

        if [ -n "$_ops_ir" ]; then
            # shellcheck disable=SC1090
            . "$_ops_ir"
            IFACE_DETECT_SOURCE="stage2"
            export IFACE_DETECT_SOURCE
            gadnet_iface_resolve_roles --no-probe
            gadnet_iface_report_topology
            if gadnet_iface_write_conf; then
                log "INFO" "[OK] Saved network configuration to /etc/gadnet/network-interfaces.conf"
                log "INFO" "  Topology: ${IFACE_TOPOLOGY} (detection ${IFACE_DETECT_STATUS})"
                log "INFO" "  WAN: ${WAN_IFACE:-none}  LAN: ${LAN_INTERFACES:-none}"
            else
                log "ERROR" "Failed to write /etc/gadnet/network-interfaces.conf"
            fi
        else
            log "ERROR" "interface-roles.sh not found - cannot resolve interface roles"
            log "ERROR" "  bridge-interfaces will run its own detection at service start"
        fi
    else
        log "INFO" "[OK] Network interfaces configuration exists"
    fi

    local backup_file=""
    local backup_media=""
    local hostname=$(hostname)
    local boot_mount="${BOOT_MEDIA_PATH:-/media/mmcblk0p1}"

    for media in "$boot_mount" /media/sda1 /media/sdb1 /media/*; do
        [ ! -d "$media" ] && continue
        case "$media" in */usb*) continue;; esac

        local alpine_file="${media}/${hostname}.apkovl.tar.gz"
        if [ -f "$alpine_file" ]; then
            backup_media="$media"
            log "INFO" "Found standard Alpine overlay: $alpine_file"

            if [ -f "$media/.lbu-backup/backup.apkovl.tar.gz" ]; then
                backup_file="$media/.lbu-backup/backup.apkovl.tar.gz"
                log "INFO" "Found backup copy: $backup_file"
            fi
            break
        fi
    done

    if [ -z "$backup_media" ]; then
        for media in "$boot_mount" /media/sda1 /media/sdb1 /media/*; do
            case "$media" in */usb*) continue;; esac
            if [ -f "$media/.lbu-backup/backup.apkovl.tar.gz" ]; then
                backup_file="$media/.lbu-backup/backup.apkovl.tar.gz"
                backup_media="$media"
                log "INFO" "Found backup (no standard overlay): $backup_file"
                break
            fi
        done
    fi

    if [ -z "$backup_media" ] && [ -z "$backup_file" ]; then
        if [ "$overlay_loaded" = true ]; then
            log "INFO" "No backup files found on media, but overlay is loaded"
            log "INFO" "This is normal if Alpine loaded overlay from boot media directly"
            return 0
        else
            log "ERROR" "═══════════════════════════════════════════════════════"
            log "ERROR" "CRITICAL: Configuration not persisted"
            log "ERROR" "  Problem: No overlay files found AND overlay not loaded"
            log "ERROR" "  Cause: Stage 1 lbu commit may have failed"
            log "ERROR" "  Action: Re-run Stage 1 or check /var/log/gadnet/fbs1.log"
            log "ERROR" "═══════════════════════════════════════════════════════"
            return 1
        fi
    fi

    log "INFO" "═══════════════════════════════════════════════════════"
    log "INFO" "Backup system status:"
    log "INFO" "  Media: $backup_media"
    if [ -n "$backup_file" ]; then
        log "INFO" "  Backup: $backup_file"
    fi
    log "INFO" "═══════════════════════════════════════════════════════"

    local alpine_file="${backup_media}/${hostname}.apkovl.tar.gz"
    local alpine_exists=false

    if [ -f "$alpine_file" ]; then
        alpine_exists=true
        local alpine_size=$(stat -c%s "$alpine_file" 2>/dev/null || echo "0")
        log "INFO" "Standard Alpine overlay found: $alpine_file (${alpine_size} bytes)"

        local checksum_file="${backup_media}/.lbu-backup/overlay.md5"
        if overlay_verified_this_boot "$alpine_file"; then
            log "INFO" "[OK] Overlay integrity already verified by overlay-check this boot (md5 identity check skipped)"
        elif [ -f "$checksum_file" ]; then
            local expected_md5=$(awk '{print $1}' "$checksum_file")
            local actual_md5=$(md5sum "$alpine_file" 2>/dev/null | awk '{print $1}')
            if [ "$expected_md5" = "$actual_md5" ]; then
                log "INFO" "[OK] Overlay checksum verified: $expected_md5"
            else
                log "WARN" "Checksum mismatch! Expected: $expected_md5, Got: $actual_md5"
                log "WARN" "Overlay may have been modified or corrupted"
            fi
        fi
    else
        log "WARN" "Standard Alpine overlay NOT found: $alpine_file"
    fi

    if [ "$overlay_loaded" = false ]; then
        log "WARN" "═══════════════════════════════════════════════════════"
        log "WARN" "Overlay was NOT loaded during boot!"
        log "WARN" "Attempting manual extraction to recover configuration..."
        log "WARN" "═══════════════════════════════════════════════════════"

        local extract_file=""
        if [ "$alpine_exists" = true ]; then
            extract_file="$alpine_file"
        elif [ -n "$backup_file" ]; then
            extract_file="$backup_file"
        else
            log "ERROR" "No overlay file available for extraction"
            return 1
        fi

        log "INFO" "Extracting overlay manually: $extract_file"
        if [ "$(tar -tzf "$extract_file" 2>/dev/null | grep -cE '^\.\.\/|^\/')" != 0 ]; then
            log "ERROR" "SECURITY: Overlay contains dangerous paths (path traversal attempt)!"
            log "ERROR" "Overlay file rejected: $extract_file"
            return 1
        fi
        if tar --no-same-owner -xzf "$extract_file" -C / 2>&1; then
            log "INFO" "[OK] Manual extraction successful"

            local still_missing=0
            for file in "${critical_files[@]}"; do
                if [ ! -e "$file" ]; then
                    log "ERROR" "Still missing after extraction: $file"
                    still_missing=$((still_missing + 1))
                fi
            done

            if [ $still_missing -eq 0 ]; then
                log "INFO" "[OK] All critical files restored"
                overlay_loaded=true
            else
                log "ERROR" "Manual extraction incomplete ($still_missing files still missing)"
                return 1
            fi
        else
            log "ERROR" "Manual extraction failed"
            return 1
        fi
    fi

    if [ "$alpine_exists" = true ] && [ -n "$backup_file" ]; then
        local backup_size=$(stat -c%s "$backup_file" 2>/dev/null || echo 0)
        local alpine_size=$(stat -c%s "$alpine_file" 2>/dev/null || echo 0)

        if [ "$backup_size" != "$alpine_size" ]; then
            log "WARN" "Backup and Alpine overlay sizes differ"
            log "INFO" "  Backup: ${backup_size} bytes"
            log "INFO" "  Alpine: ${alpine_size} bytes"
            log "INFO" "Syncing Alpine overlay to backup..."

            if cp "$alpine_file" "$backup_file" 2>/dev/null; then
                log "INFO" "[OK] Backup synchronized with Alpine overlay"
            else
                log "WARN" "Failed to sync backup - will retry on next commit"
            fi
        else
            log "INFO" "[OK] Backup and Alpine overlay are synchronized"
        fi
    elif [ "$alpine_exists" = false ] && [ -n "$backup_file" ]; then
        log "INFO" "Restoring standard Alpine overlay from backup..."
        if cp "$backup_file" "$alpine_file" 2>&1; then
            log "INFO" "[OK] Standard overlay restored: $alpine_file"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Overlay restored to Alpine location"
        else
            log "ERROR" "Failed to restore standard overlay"
            log "WARN" "Configuration may not persist on next reboot"
        fi
    fi

    if [ ! -f "/usr/local/sbin/lbu-commit-wrapper.sh" ]; then
        log "WARN" "LBU commit wrapper not found"
        log "INFO" "Future commits may not auto-sync to backup"
    else
        log "INFO" "[OK] LBU commit wrapper installed - auto-sync enabled"
    fi

    if [ "$overlay_loaded" = true ]; then
        log "INFO" "═══════════════════════════════════════════════════════"
        log "INFO" "[OK] Persistent backup system verified and operational"
        log "INFO" "═══════════════════════════════════════════════════════"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Persistent backup verified"
        return 0
    else
        log "ERROR" "═══════════════════════════════════════════════════════"
        log "ERROR" "[ERROR]Could not restore overlay configuration"
        log "ERROR" "═══════════════════════════════════════════════════════"
        return 1
    fi
}

create_lbu_wrapper() {
    log "INFO" "Creating LBU commit wrapper for automatic backup sync..."

    mkdir -p /usr/local/sbin /etc/profile.d

    local wrapper_source="${GADNET_HOME:-/opt/gadnet}/scripts/lib/lbu-commit-wrapper.sh"
    if [ ! -f "$wrapper_source" ]; then
        log "ERROR" "LBU wrapper source not found: $wrapper_source"
        return 1
    fi

    if ! cp "$wrapper_source" /usr/local/sbin/lbu-commit-wrapper.sh; then
        log "ERROR" "Failed to copy LBU wrapper script"
        return 1
    fi

    chmod +x /usr/local/sbin/lbu-commit-wrapper.sh
    log "INFO" "LBU wrapper created at /usr/local/sbin/lbu-commit-wrapper.sh"

    cat >> /etc/profile.d/lbu-wrapper.sh << 'PROFILE_EOF'
# LBU Commit Wrapper - Auto-sync backups
alias lbu='/usr/local/sbin/lbu-commit-wrapper.sh'
PROFILE_EOF

    chmod +x /etc/profile.d/lbu-wrapper.sh

    log "INFO" "LBU wrapper installed - 'lbu' alias will be active in new shell sessions"

    if [ ! -f /usr/local/sbin/lbu-commit-wrapper.sh ]; then
        log "ERROR" "Failed to create LBU wrapper script"
        return 1
    fi

    if [ ! -f /etc/profile.d/lbu-wrapper.sh ]; then
        log "ERROR" "Failed to create LBU wrapper profile script"
        return 1
    fi

    log "INFO" "[OK] Wrapper files created successfully"

    log "INFO" "Adding wrapper files to LBU includes..."
    local lbu_out
    if lbu_out=$(lbu include /usr/local/sbin/lbu-commit-wrapper.sh 2>&1); then
        log "INFO" "  [OK] Wrapper script added to LBU"
        [ -n "$lbu_out" ] && log "DEBUG" "    LBU: $lbu_out"
    else
        log "ERROR" "Failed to add wrapper script to LBU includes"
        log "ERROR" "LBU output: ${lbu_out:-<empty>}"
        return 1
    fi

    if lbu_out=$(lbu include /etc/profile.d/lbu-wrapper.sh 2>&1); then
        log "INFO" "  [OK] Wrapper profile added to LBU"
        [ -n "$lbu_out" ] && log "DEBUG" "    LBU: $lbu_out"
    else
        log "ERROR" "Failed to add wrapper profile to LBU includes"
        log "ERROR" "LBU output: ${lbu_out:-<empty>}"
        return 1
    fi

    log "INFO" "[OK] Wrapper files added to LBU includes"

    return 0
}

mount_boot_partition() {
    log "INFO" "Mounting boot partition for persistent storage..."

    local boot_mount="${BOOT_MEDIA_PATH:-/media/mmcblk0p1}"
    local boot_device="/dev/${boot_mount##*/}"

    if [ ! -b "$boot_device" ]; then
        log "WARN" "Boot device $boot_device not found, checking alternatives..."

        for alt_device in /dev/mmcblk1p1 /dev/sda1; do
            if [ -b "$alt_device" ]; then
                boot_device="$alt_device"
                boot_mount="/media/$(basename $alt_device)"
                log "INFO" "Found alternative boot device: $boot_device"
                break
            fi
        done

        if [ ! -b "$boot_device" ]; then
            log "ERROR" "No boot device found"
            return 1
        fi
    fi

    if [ ! -d "$boot_mount" ]; then
        log "INFO" "Creating mount point: $boot_mount"
        mkdir -p "$boot_mount" || {
            log "ERROR" "Failed to create mount point $boot_mount"
            return 1
        }
    fi

    local is_mounted=0
    if command -v mountpoint >/dev/null 2>&1; then
        if mountpoint -q "$boot_mount"; then
            is_mounted=1
        fi
    elif findmnt "$boot_mount" >/dev/null 2>&1; then
        is_mounted=1
    fi

    if [ $is_mounted -eq 1 ]; then
        log "INFO" "Boot partition already mounted at $boot_mount"

        if ! touch "$boot_mount/.mount-write-test-$$" 2>/dev/null; then
            log "WARN" "Boot partition is read-only, attempting remount as read-write..."
            if mount -o remount,rw "$boot_mount" 2>/dev/null; then
                log "INFO" "Successfully remounted $boot_mount as read-write"
            else
                log "ERROR" "Failed to remount $boot_mount as read-write"
                return 1
            fi
        fi
        rm -f "$boot_mount/.mount-write-test-$$" 2>/dev/null || true
        return 0
    else
        log "INFO" "Performing fresh mount: $boot_device -> $boot_mount"
        
        local mount_ok=0
        for fs in vfat ext4 ext3 ext2 msdos; do
            if mount -t "$fs" -o rw,noatime "$boot_device" "$boot_mount" 2>/dev/null; then
                log "INFO" "Successfully mounted $boot_device ($fs) on $boot_mount (rw)"
                mount_ok=1
                break
            fi
        done

        if [ $mount_ok -eq 0 ]; then
            log "ERROR" "Failed to mount $boot_device on $boot_mount after trying multiple filesystems"
            return 1
        fi
    fi

    local test_file="${boot_mount}/.mount-test-$$"
    if touch "$test_file" 2>/dev/null; then
        rm -f "$test_file"
        log "INFO" "Boot partition is writable"
    else
        log "WARN" "Boot partition not writable at $boot_mount - attempting recovery..."

        local actual_opts=$(grep "$boot_device" /proc/mounts 2>/dev/null | awk '{print $4}')
        log "WARN" "Actual mount options from /proc/mounts: ${actual_opts:-unknown}"

        local fs_errors=$(dmesg 2>/dev/null | grep -iE 'fat|vfat|mmcblk0p1' | tail -5)
        if [ -n "$fs_errors" ]; then
            log "WARN" "Kernel filesystem messages:"
            echo "$fs_errors" | while IFS= read -r line; do
                log "WARN" "  dmesg: $line"
            done
        fi

        log "INFO" "Recovery attempt 1: remount as read-write..."
        if mount -o remount,rw "$boot_mount" 2>/dev/null; then
            if touch "$test_file" 2>/dev/null; then
                rm -f "$test_file"
                log "INFO" "[OK] Recovery 1 successful - partition writable after remount"
                log "INFO" "Boot partition mount status:"
                findmnt "$boot_mount" 2>&1
                return 0
            fi
        fi

        log "INFO" "Recovery attempt 2: unmount + fsck.vfat + remount..."
        if command -v fsck.vfat >/dev/null 2>&1; then
            umount "$boot_mount" 2>/dev/null || true
            log "INFO" "Running fsck.vfat -a $boot_device..."
            local fsck_out
            fsck_out=$(fsck.vfat -a "$boot_device" 2>&1) || true
            log "INFO" "fsck.vfat output: $fsck_out"

            if mount -t vfat -o rw "$boot_device" "$boot_mount" 2>/dev/null; then
                if touch "$test_file" 2>/dev/null; then
                    rm -f "$test_file"
                    log "INFO" "[OK] Recovery 2 successful - partition writable after fsck"
                    log "INFO" "Boot partition mount status:"
                    findmnt "$boot_mount" 2>&1
                    return 0
                fi
            fi
        else
            log "WARN" "fsck.vfat not available - installing dosfstools..."
            command -v ensure_apk_index >/dev/null 2>&1 && ensure_apk_index || true
            apk add dosfstools 2>/dev/null || true
            if command -v fsck.vfat >/dev/null 2>&1; then
                umount "$boot_mount" 2>/dev/null || true
                log "INFO" "Running fsck.vfat -a $boot_device..."
                local fsck_out
                fsck_out=$(fsck.vfat -a "$boot_device" 2>&1) || true
                log "INFO" "fsck.vfat output: $fsck_out"

                if mount -t vfat -o rw "$boot_device" "$boot_mount" 2>/dev/null; then
                    if touch "$test_file" 2>/dev/null; then
                        rm -f "$test_file"
                        log "INFO" "[OK] Recovery 2 successful - partition writable after fsck"
                        log "INFO" "Boot partition mount status:"
                        findmnt "$boot_mount" 2>&1
                        return 0
                    fi
                fi
            fi
        fi

        log "INFO" "Recovery attempt 3: force mount with flush..."
        umount "$boot_mount" 2>/dev/null || true
        if mount -t vfat -o rw,flush "$boot_device" "$boot_mount" 2>/dev/null; then
            if touch "$test_file" 2>/dev/null; then
                rm -f "$test_file"
                log "INFO" "[OK] Recovery 3 successful - partition writable with flush option"
                log "INFO" "Boot partition mount status:"
                findmnt "$boot_mount" 2>&1
                return 0
            fi
        fi

        log "ERROR" "All recovery attempts failed - boot partition remains not writable"
        log "ERROR" "Boot partition is not writable at $boot_mount"
        log "ERROR" "Possible causes:"
        log "ERROR" "  - SD card is physically write-protected"
        log "ERROR" "  - SD card hardware failure"
        log "ERROR" "  - Filesystem is severely corrupted"
        return 1
    fi

    log "INFO" "Boot partition mount status:"
    findmnt "$boot_mount" 2>&1

    return 0
}

wait_for_boot_media() {
    local boot_media="${BOOT_MEDIA_PATH:-/media/mmcblk0p1}"

    log "INFO" "Ensuring boot media is available: $boot_media"

    log "INFO" "Current mount status:"
    findmnt | grep -E "mmcblk|TARGET" 2>&1 || true
    log "INFO" "Available /media directories:"
    ls -la /media/ 2>&1 || true

    if ! mount_boot_partition; then
        log "ERROR" "Failed to mount boot partition"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]Boot media mount failed"
        return 1
    fi

    if [ -d "$boot_media" ] && findmnt "$boot_media" >/dev/null 2>&1; then
        log "INFO" "[OK] Boot media available and mounted: $boot_media"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Boot media available"
        return 0
    else
        log "ERROR" "Boot media not properly mounted after mount attempt"
        log "ERROR" "Available media: $(find /media -mindepth 1 -maxdepth 1 2>/dev/null | tr '\n' ' ')"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]Boot media mount failed"
        return 1
    fi
}

verify_persistent_storage() {
    log "INFO" "Verifying persistent storage on boot media..."

    local dirs=(
        "${GADNET_PERSISTENT_LOGS:-}"
        "${GADNET_KEYS_BACKUP:-}"
        "${GADNET_LBU_BACKUP:-}"
    )

    for dir in "${dirs[@]}"; do
        if [ -n "$dir" ] && [ ! -d "$dir" ]; then
            log "WARN" "Creating missing directory: $dir"
            mkdir -p "$dir" 2>/dev/null || {
                log "ERROR" "Failed to create: $dir"
                console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]Failed to create persistent directory"
                return 1
            }
        fi
    done

    log "INFO" "[OK] Persistent storage verified"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Persistent storage ready"
    return 0
}

restore_encryption_keys() {
    log "INFO" "Checking for encryption key backup..."

    if [ -z "${GADNET_KEYS_BACKUP:-}" ]; then
        log "ERROR" "GADNET_KEYS_BACKUP variable not defined - cannot proceed with key restoration"
        return 1
    fi

    local backup_dir="${GADNET_KEYS_BACKUP}/master-keys"
    local keys_dir="/etc/zt-keys"

    if [ ! -d "$backup_dir" ]; then
        log "INFO" "No key backup directory found (expected on first boot)"
        return 0
    fi

    local backup_count
    backup_count=$(find "$backup_dir" -type f 2>/dev/null | wc -l) || true
    if [ "$backup_count" -eq 0 ]; then
        log "INFO" "Key backup directory exists but is empty (expected on first boot)"
        return 0
    fi

    local current_count=0
    if [ -d "$keys_dir" ]; then
        current_count=$(find "$keys_dir" -type f 2>/dev/null | wc -l) || true
    fi

    if [ "$current_count" -eq 0 ] && [ "$backup_count" -gt 0 ]; then
        log "INFO" "Restoring encryption keys from backup..."
        log "INFO" "  Found $backup_count key file(s) in backup"

        mkdir -p "$keys_dir" || {
            log "ERROR" "Failed to create $keys_dir"
            return 1
        }

        if cp -a "$backup_dir"/.master.key "$keys_dir/" 2>/dev/null; then
            log "INFO" "  [OK]Restored .master.key"
        fi
        if cp -a "$backup_dir"/.salt "$keys_dir/" 2>/dev/null; then
            log "INFO" "  [OK]Restored .salt"
        fi
        if cp -a "$backup_dir"/.integrity "$keys_dir/" 2>/dev/null; then
            log "INFO" "  [OK]Restored .integrity"
        fi

        chmod 700 "$keys_dir" 2>/dev/null
        chmod 600 "$keys_dir"/.* 2>/dev/null

        local restored_count
        restored_count=$(find "$keys_dir" -type f 2>/dev/null | wc -l) || true
        log "INFO" "[OK] Restored $restored_count encryption key(s) from backup"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Encryption keys restored"
    else
        log "INFO" "Encryption keys already present ($current_count files), skipping restore"
    fi

    return 0
}

backup_encryption_keys() {
    log "INFO" "Backing up encryption keys to boot media..."

    if [ -z "${GADNET_KEYS_BACKUP:-}" ]; then
        log "ERROR" "GADNET_KEYS_BACKUP variable not defined - cannot proceed with key backup"
        return 1
    fi

    local keys_dir="/etc/zt-keys"
    local backup_dir="${GADNET_KEYS_BACKUP}/master-keys"

    if [ ! -d "$keys_dir" ]; then
        log "WARN" "Keys directory $keys_dir does not exist, skipping backup"
        return 0
    fi

    local keys_count
    keys_count=$(find "$keys_dir" -type f 2>/dev/null | wc -l) || true
    if [ "$keys_count" -eq 0 ]; then
        log "INFO" "Keys directory is empty (keys not yet generated), skipping backup"
        log "INFO" "  Keys will be backed up on next LBU commit after GADNET generates them"
        return 0
    fi

    local _frw_win=0
    if [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ]; then
        # shellcheck source=/dev/null
        . /opt/gadnet/scripts/lib/fat-rw-window.sh 2>/dev/null || true
        if command -v fat_rw_begin >/dev/null 2>&1 && fat_rw_begin 2>/dev/null; then
            _frw_win=1
        fi
    fi

    if [ ! -d "$backup_dir" ]; then
        log "WARN" "Backup directory $backup_dir does not exist, creating..."
        mkdir -p "$backup_dir" || {
            log "ERROR" "Failed to create backup directory"
            [ "$_frw_win" -eq 1 ] && command -v fat_rw_end >/dev/null 2>&1 \
                && fat_rw_end 2>/dev/null || true
            return 1
        }
        chmod 700 "$backup_dir"
    fi

    local backed_up=0
    local failed_backups=0

    if [ -f "$keys_dir/.master.key" ]; then
        if cp "$keys_dir/.master.key" "$backup_dir/" 2>/dev/null; then
            log "INFO" "  [OK]Backed up .master.key"
            backed_up=$((backed_up + 1))
        else
            log "ERROR" "  [FAIL]Failed to backup .master.key"
            failed_backups=$((failed_backups + 1))
        fi
    fi

    if [ -f "$keys_dir/.salt" ]; then
        if cp "$keys_dir/.salt" "$backup_dir/" 2>/dev/null; then
            log "INFO" "  [OK]Backed up .salt"
            backed_up=$((backed_up + 1))
        else
            log "ERROR" "  [FAIL]Failed to backup .salt"
            failed_backups=$((failed_backups + 1))
        fi
    fi

    if [ -f "$keys_dir/.integrity" ]; then
        if cp "$keys_dir/.integrity" "$backup_dir/" 2>/dev/null; then
            log "INFO" "  [OK]Backed up .integrity"
            backed_up=$((backed_up + 1))
        else
            log "ERROR" "  [FAIL]Failed to backup .integrity"
            failed_backups=$((failed_backups + 1))
        fi
    fi

    if [ "$_frw_win" -eq 1 ] && command -v fat_rw_end >/dev/null 2>&1; then
        fat_rw_end 2>/dev/null || true
    fi

    if [ "$backed_up" -gt 0 ] && [ "$failed_backups" -eq 0 ]; then
        log "INFO" "[OK] Backed up $backed_up encryption key(s) to $backup_dir"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Encryption keys backed up"
        return 0
    elif [ "$failed_backups" -gt 0 ]; then
        log "ERROR" "Key backup failed: $backed_up succeeded, $failed_backups failed"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN]Encryption key backup failed ($failed_backups)"
        return 1
    else
        log "WARN" "No standard key files found (expected .master.key, .salt, .integrity)"
        return 0
    fi
}

write_provisioned_tombstone() {
    local fatroot tomb _win
    fatroot="$(dirname "${GADNET_KEYS_BACKUP:-/media/mmcblk0p1/.gadnet-keys-backup}")"
    tomb="${fatroot}/.gadnet-provisioned"
    if [ -f "$tomb" ]; then
        log "INFO" "[OK] Provisioned tombstone already present: $tomb"
        return 0
    fi
    _win=0
    if [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ]; then
        # shellcheck source=/dev/null
        . /opt/gadnet/scripts/lib/fat-rw-window.sh 2>/dev/null || true
        if command -v fat_rw_begin >/dev/null 2>&1 && fat_rw_begin 2>/dev/null; then
            _win=1
        fi
    fi
    if printf 'provisioned=%s\n' "$(date -Iseconds 2>/dev/null || echo unknown)" \
        > "$tomb" 2>/dev/null; then
        chmod 644 "$tomb" 2>/dev/null || true
        sync 2>/dev/null || true
        log "INFO" "[OK] Wrote provisioned tombstone: $tomb"
    else
        log "WARN" "Failed to write provisioned tombstone: $tomb (FAT not writable?)"
    fi
    if [ "$_win" -eq 1 ] && command -v fat_rw_end >/dev/null 2>&1; then
        fat_rw_end 2>/dev/null || true
    fi
    return 0
}

purge_legacy_plaintext_escrow() {
    local config_dir="$1"
    local purged=0

    if [ -f "${config_dir}/config.env" ]; then
        if rm -f "${config_dir}/config.env" 2>/dev/null; then
            purged=$((purged + 1))
        fi
    fi
    if [ -d "${config_dir}/certs" ]; then
        if rm -rf "${config_dir}/certs" 2>/dev/null; then
            purged=$((purged + 1))
        fi
    fi

    if [ "$purged" -gt 0 ]; then
        log "INFO" "  [OK] Purged $purged legacy plaintext escrow item(s) from boot media"
    fi
}

backup_essential_config() {
    log "INFO" "Backing up essential config to boot media..."

    if [ -z "${GADNET_KEYS_BACKUP:-}" ]; then
        log "ERROR" "GADNET_KEYS_BACKUP variable not defined - cannot proceed with config backup"
        return 1
    fi

    local config_dir="${GADNET_KEYS_BACKUP}/config-backup"
    local backed_up=0
    local failed_backups=0

    local _frw_win=0
    if [ -r /opt/gadnet/scripts/lib/fat-rw-window.sh ]; then
        # shellcheck source=/dev/null
        . /opt/gadnet/scripts/lib/fat-rw-window.sh 2>/dev/null || true
        if command -v fat_rw_begin >/dev/null 2>&1 && fat_rw_begin 2>/dev/null; then
            _frw_win=1
        fi
    fi

    if [ ! -d "$config_dir" ]; then
        log "WARN" "Config backup directory $config_dir does not exist, creating..."
        mkdir -p "$config_dir" || {
            log "ERROR" "Failed to create config backup directory"
            [ "$_frw_win" -eq 1 ] && command -v fat_rw_end >/dev/null 2>&1 \
                && fat_rw_end 2>/dev/null || true
            return 1
        }
        chmod 700 "$config_dir"
    fi

    purge_legacy_plaintext_escrow "$config_dir"

    if [ -f "/etc/gadnet/system.conf" ]; then
        if cp "/etc/gadnet/system.conf" "$config_dir/" 2>/dev/null; then
            log "INFO" "  [OK] Backed up system.conf"
            backed_up=$((backed_up + 1))
        else
            log "ERROR" "  [FAIL] Failed to backup system.conf"
            failed_backups=$((failed_backups + 1))
        fi
    else
        log "INFO" "  [SKIP] /etc/gadnet/system.conf not found"
    fi


    if [ -f "/etc/hostname" ]; then
        if cp "/etc/hostname" "$config_dir/" 2>/dev/null; then
            log "INFO" "  [OK] Backed up hostname"
            backed_up=$((backed_up + 1))
        else
            log "ERROR" "  [FAIL] Failed to backup hostname"
            failed_backups=$((failed_backups + 1))
        fi
    fi

    if [ -f "/etc/hosts" ]; then
        if cp "/etc/hosts" "$config_dir/" 2>/dev/null; then
            log "INFO" "  [OK] Backed up hosts"
            backed_up=$((backed_up + 1))
        else
            log "ERROR" "  [FAIL] Failed to backup hosts"
            failed_backups=$((failed_backups + 1))
        fi
    fi

    if [ "$_frw_win" -eq 1 ] && command -v fat_rw_end >/dev/null 2>&1; then
        fat_rw_end 2>/dev/null || true
    fi

    if [ "$backed_up" -gt 0 ] && [ "$failed_backups" -eq 0 ]; then
        log "INFO" "[OK] Backed up $backed_up essential config file(s) to $config_dir"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Essential config backed up"
        return 0
    elif [ "$backed_up" -gt 0 ] && [ "$failed_backups" -gt 0 ]; then
        log "WARN" "Partial config backup: $backed_up succeeded, $failed_backups failed"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Partial config backup"
        return 1
    elif [ "$backed_up" -eq 0 ] && [ "$failed_backups" -eq 0 ]; then
        log "INFO" "No config files found to backup (expected on first boot before GADNET setup)"
        return 0
    else
        log "ERROR" "Config backup failed: $failed_backups file(s) could not be backed up"
        return 1
    fi
}

restore_essential_config() {
    log "INFO" "Checking for essential config backup..."

    if [ -z "${GADNET_KEYS_BACKUP:-}" ]; then
        log "ERROR" "GADNET_KEYS_BACKUP variable not defined - cannot proceed with config restoration"
        return 1
    fi

    local config_dir="${GADNET_KEYS_BACKUP}/config-backup"

    if [ ! -d "$config_dir" ]; then
        log "INFO" "No config backup directory found (expected on first boot)"
        return 0
    fi

    local backup_count
    backup_count=$(find "$config_dir" -type f 2>/dev/null | wc -l) || true
    if [ "$backup_count" -eq 0 ]; then
        log "INFO" "Config backup directory exists but is empty"
        return 0
    fi

    local restored=0

    if [ -f "${config_dir}/config.env" ] && [ ! -f "/etc/gadnet/config.env" ]; then
        mkdir -p /etc/gadnet 2>/dev/null
        if cp "${config_dir}/config.env" /etc/gadnet/ 2>/dev/null; then
            chmod 600 /etc/gadnet/config.env 2>/dev/null
            log "INFO" "  [OK] Restored config.env"
            restored=$((restored + 1))
        fi
    fi

    if [ -f "${config_dir}/system.conf" ] && [ ! -f "/etc/gadnet/system.conf" ]; then
        mkdir -p /etc/gadnet 2>/dev/null
        if cp "${config_dir}/system.conf" /etc/gadnet/ 2>/dev/null; then
            chmod 600 /etc/gadnet/system.conf 2>/dev/null
            log "INFO" "  [OK] Restored system.conf"
            restored=$((restored + 1))
        fi
    fi

    if [ -d "${config_dir}/certs" ]; then
        local backup_certs
        backup_certs=$(find "${config_dir}/certs" -type f 2>/dev/null | wc -l) || true
        local current_certs=0
        if [ -d "/etc/gadnet/certs" ]; then
            current_certs=$(find /etc/gadnet/certs -type f 2>/dev/null | wc -l) || true
        fi

        if [ "$backup_certs" -gt 0 ] && [ "$current_certs" -eq 0 ]; then
            mkdir -p /etc/gadnet/certs 2>/dev/null
            for cert_file in "${config_dir}/certs/"*; do
                [ -f "$cert_file" ] || continue
                if cp "$cert_file" /etc/gadnet/certs/ 2>/dev/null; then
                    restored=$((restored + 1))
                fi
            done
            chmod 700 /etc/gadnet/certs 2>/dev/null
            chmod 600 /etc/gadnet/certs/* 2>/dev/null
            log "INFO" "  [OK] Restored certificates"
        fi
    fi

    if [ -f "${config_dir}/hostname" ] && [ ! -f "/etc/hostname" ]; then
        if cp "${config_dir}/hostname" /etc/ 2>/dev/null; then
            log "INFO" "  [OK] Restored hostname"
            restored=$((restored + 1))
        fi
    fi

    if [ -f "${config_dir}/hosts" ] && [ ! -f "/etc/hosts" ]; then
        if cp "${config_dir}/hosts" /etc/ 2>/dev/null; then
            log "INFO" "  [OK] Restored hosts"
            restored=$((restored + 1))
        fi
    fi

    if [ "$restored" -gt 0 ]; then
        log "INFO" "[OK] Restored $restored essential config file(s) from backup"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [OK] Essential config restored"
    else
        log "INFO" "All config files already present, skipping restore"
    fi

    return 0
}

safe_lbu_include() {
    local path="$1"
    local is_critical="${2:-false}"

    if [ -z "$path" ]; then
        log "ERROR" "safe_lbu_include called with empty path"
        return 1
    fi

    if [ ! -e "$path" ]; then
        if [ "$is_critical" = "true" ]; then
            log "ERROR" "Cannot include $path in LBU - path does not exist"
            return 1
        else
            log "WARN" "Path $path does not exist, skipping LBU include"
            return 0
        fi
    fi

    local lbu_out
    if lbu_out=$(lbu include "$path" 2>&1); then
        log "INFO" "  [OK] Included $path in LBU"
        [ -n "$lbu_out" ] && log "DEBUG" "    LBU: $lbu_out"
        return 0
    else
        if [ "$is_critical" = "true" ]; then
            log "ERROR" "Failed to include $path in LBU - critical failure"
            log "ERROR" "LBU output: ${lbu_out:-<empty>}"
            return 1
        else
            log "WARN" "Failed to include $path in LBU: ${lbu_out:-<empty>}"
            log "WARN" "Continuing anyway..."
            return 0
        fi
    fi
}

safe_lbu_add() {
    local path="$1"
    local is_critical="${2:-false}"
    local lbu_list="/etc/apk/protected_paths.d/lbu.list"

    if [ -z "$path" ]; then
        log "ERROR" "safe_lbu_add called with empty path"
        return 1
    fi

    local relative_path="${path#/}"

    if [ ! -e "$path" ]; then
        if [ "$is_critical" = "true" ]; then
            log "ERROR" "Cannot add $path to LBU - path does not exist"
            return 1
        else
            log "WARN" "Path $path does not exist, skipping LBU add"
            return 0
        fi
    fi

    log "DEBUG" "safe_lbu_add: Adding $path to overlay..."
    local errors=0

    local add_out
    if ! add_out=$(lbu add "$path" 2>&1); then
        log "WARN" "  lbu add $path failed: ${add_out:-<no output>}"
        errors=$((errors + 1))
    else
        log "DEBUG" "  lbu add $path: ${add_out:-ok}"
    fi

    local include_out
    if ! include_out=$(lbu include "$path" 2>&1); then
        log "WARN" "  lbu include $path failed: ${include_out:-<no output>}"
        errors=$((errors + 1))
    else
        log "DEBUG" "  lbu include $path: ${include_out:-ok}"
    fi

    if [ -f "$lbu_list" ]; then
        if ! grep -qF "+${relative_path}" "$lbu_list" 2>/dev/null; then
            if echo "+${relative_path}" >> "$lbu_list" 2>/dev/null; then
                log "INFO" "  [FALLBACK] Manually added +${relative_path} to lbu.list"
            else
                log "ERROR" "  [FAIL] Could not write to $lbu_list"
                errors=$((errors + 1))
            fi
        fi

        if ! grep -qF "+${relative_path}" "$lbu_list" 2>/dev/null; then
            log "ERROR" "  [FAIL] Entry +${relative_path} NOT found in lbu.list after add!"
            if [ "$is_critical" = "true" ]; then
                return 1
            fi
            errors=$((errors + 1))
        else
            log "DEBUG" "  [VERIFIED] +${relative_path} confirmed in lbu.list"
        fi
    else
        log "ERROR" "  lbu.list file does not exist: $lbu_list"
        if [ "$is_critical" = "true" ]; then
            return 1
        fi
        errors=$((errors + 1))
    fi

    if [ "$is_critical" = "true" ] && [ $errors -gt 0 ]; then
        log "ERROR" "  [FAIL] $path: $errors errors during critical LBU add"
        return 1
    elif [ $errors -gt 0 ]; then
        log "WARN" "  [WARN] $path added to LBU with $errors warnings"
        return 0
    else
        log "INFO" "  [OK] $path added to LBU (lbu add + include + lbu.list verified)"
        return 0
    fi
}

verify_lbu_overlay_contents() {
    log "INFO" "Verifying LBU overlay contents..."

    local lbu_list="/etc/apk/protected_paths.d/lbu.list"
    local verification_failed=false

    if [ ! -f "$lbu_list" ]; then
        log "ERROR" "LBU list file not found: $lbu_list"
        return 1
    fi

    local critical_paths=(
        "etc/gadnet"
        "etc/init.d"
        "etc/machine-id"
        "etc/runlevels"
        "etc/zt-keys"
        "etc/redis.conf"
    )

    for path in "${critical_paths[@]}"; do
        if grep -qF "+${path}" "$lbu_list" 2>/dev/null; then
            log "INFO" "  [OK]$path is in LBU include list"
        else
            log "ERROR" "  [FAIL]$path is NOT in LBU include list"
            verification_failed=true
        fi
    done

    local boot_media="${BOOT_MEDIA_PATH:-/media/mmcblk0p1}"
    local overlay_file="${boot_media}/gadnet.apkovl.tar.gz"

    if [ -f "$overlay_file" ]; then
        local overlay_size
        overlay_size=$(du -h "$overlay_file" 2>/dev/null | awk '{print $1}') || true
        log "INFO" "  [OK]LBU overlay file exists: $overlay_file (size: $overlay_size)"
    else
        log "ERROR" "  [FAIL]LBU overlay file not found: $overlay_file"
        verification_failed=true
    fi

    if [ "$verification_failed" = "true" ]; then
        log "ERROR" "LBU overlay verification failed"
        return 1
    fi

    log "INFO" "[OK] LBU overlay verification passed"
    return 0
}
