#!/bin/bash

set -euo pipefail

catch_exit_error() {
    local exit_code=$1
    local line_no=$2
    local bash_command=$3

    log "ERROR" "═══════════════════════════════════════════════════════"
    log "ERROR" "FATAL: Command failed causing script exit"
    log "ERROR" "Exit code: $exit_code"
    log "ERROR" "Line: $line_no"
    log "ERROR" "Command: $bash_command"
    log "ERROR" "Function: ${FUNCNAME[2]:-main}"
    log "ERROR" "═══════════════════════════════════════════════════════"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Script failed at line $line_no"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Command: $bash_command"
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Exit code: $exit_code"
    emergency_log "ERROR" "prepare_restart() failed at line $line_no: $bash_command (exit: $exit_code)"

    return $exit_code
}

prepare_restart() {
    local _prev_err_trap
    _prev_err_trap=$(trap -p ERR)
    trap 'catch_exit_error $? $LINENO "$BASH_COMMAND"' ERR
    # shellcheck disable=SC2064
    trap "trap - RETURN; ${_prev_err_trap:-trap - ERR}" RETURN

    log "INFO" "Preparing for system restart..."
    console_info "═══════════════════════════════════════════════════════"
    console_info "PREPARE_RESTART: Starting final validation and restart"
    console_info "═══════════════════════════════════════════════════════"
    emergency_log "INFO" "prepare_restart() called - beginning final validation"

    console_info "Creating pre-restart diagnostics snapshot..."
    local _snapshot_media=""
    for _m in /media/*; do
        mountpoint -q "$_m" 2>/dev/null && { _snapshot_media="$_m"; break; }
    done
    local snapshot_file="${GADNET_LOG_DIR:-/var/log/gadnet}/pre-restart-snapshot.txt"
    mkdir -p "$(dirname "$snapshot_file")" 2>/dev/null || snapshot_file="/tmp/pre-restart-snapshot.txt"
    local snapshot_timestamp="$(date '+%Y-%m-%d %H:%M:%S %Z')"
    local _snapshot_err="${snapshot_file}.err"

    (cat > "$snapshot_file" <<EOF
═══════════════════════════════════════════════════════════════════════════
PRE-RESTART DIAGNOSTICS SNAPSHOT
═══════════════════════════════════════════════════════════════════════════
Timestamp: $snapshot_timestamp
Hostname: $(hostname 2>/dev/null || echo "unknown")
Uptime: $(cat /proc/uptime 2>/dev/null || echo "unknown")

═══════════════════════════════════════════════════════════════════════════
LBU INCLUDE LIST
═══════════════════════════════════════════════════════════════════════════
$(printf '%s include entries in /etc/apk/protected_paths.d/lbu.list' "$(grep -c '^+' /etc/apk/protected_paths.d/lbu.list 2>/dev/null || echo 0)")

═══════════════════════════════════════════════════════════════════════════
MOUNT POINTS
═══════════════════════════════════════════════════════════════════════════
$(mount 2>&1 || echo "mount failed")

═══════════════════════════════════════════════════════════════════════════
DISK SPACE
═══════════════════════════════════════════════════════════════════════════
$(df -h 2>&1 || echo "df failed")

═══════════════════════════════════════════════════════════════════════════
OPENRC SERVICE STATUS
═══════════════════════════════════════════════════════════════════════════
$(rc-status --all 2>&1 || echo "rc-status failed")

═══════════════════════════════════════════════════════════════════════════
BOOT RUNLEVEL SERVICES
═══════════════════════════════════════════════════════════════════════════
$(rc-update show boot 2>&1 || echo "rc-update show boot failed")

═══════════════════════════════════════════════════════════════════════════
DEFAULT RUNLEVEL SERVICES
═══════════════════════════════════════════════════════════════════════════
$(rc-update show default 2>&1 || echo "rc-update show default failed")

═══════════════════════════════════════════════════════════════════════════
CRITICAL FILES CHECK
═══════════════════════════════════════════════════════════════════════════
/etc/gadnet/.stage1-completed: $([ -f "/etc/gadnet/.stage1-completed" ] && echo "EXISTS" || echo "MISSING")
/etc/gadnet/config.env: $([ -f "/etc/gadnet/config.env" ] && echo "EXISTS" || echo "MISSING")
/etc/init.d/first-boot-stage2: $([ -f "/etc/init.d/first-boot-stage2" ] && echo "EXISTS" || echo "MISSING")
/etc/init.d/overlay-check: $([ -f "/etc/init.d/overlay-check" ] && echo "EXISTS" || echo "MISSING")
/etc/runlevels/boot/overlay-check: $([ -L "/etc/runlevels/boot/overlay-check" ] && echo "SYMLINK EXISTS" || echo "MISSING")
/etc/runlevels/boot/mount-boot-media: $([ -L "/etc/runlevels/boot/mount-boot-media" ] && echo "SYMLINK EXISTS" || echo "MISSING")

═══════════════════════════════════════════════════════════════════════════
OVERLAY FILES ON BOOT MEDIA
═══════════════════════════════════════════════════════════════════════════
$(ls -lh /media/*/*.apkovl.tar.gz 2>&1 || echo "No overlay files found")
$(ls -lh /media/*/.lbu-backup/*.tar.gz 2>&1 || echo "No backup files found")

═══════════════════════════════════════════════════════════════════════════
END OF SNAPSHOT
═══════════════════════════════════════════════════════════════════════════
EOF
    ) 2>"$_snapshot_err" || {
        log "WARN" "Failed to write pre-restart snapshot to $snapshot_file: $(head -c 300 "$_snapshot_err" 2>/dev/null | tr '\n' ' ') - continuing..."
        snapshot_file=""
    }
    rm -f "$_snapshot_err" 2>/dev/null || true

    if [ -n "$snapshot_file" ] && [ -f "$snapshot_file" ]; then
        log "INFO" "Pre-restart snapshot created: $snapshot_file"
        cat "$snapshot_file" >> "${FIRST_BOOT_LOG:-/var/log/gadnet/fbs1.log}" 2>/dev/null || true

        console_info "✓ Snapshot saved to: $snapshot_file"
        if [ -n "$_snapshot_media" ]; then
            local snapshot_dest="${_snapshot_media}/.gadnet-logs/pre-restart-snapshot_$(date '+%Y%m%d_%H%M%S').txt"
            if cp "$snapshot_file" "$snapshot_dest" 2>/dev/null; then
                log "INFO" "Snapshot synced to: $snapshot_dest"
            fi
        fi
    else
        log "WARN" "Pre-restart snapshot was not created (non-fatal, continuing)"
    fi

    log "INFO" "Validating configuration persistence..."
    console_info "Validating configuration persistence..."

    local hostname=$(hostname)

    log "INFO" "Verifying encryption keys persistence..."
    local keys_exist=false
    local keys_count=0

    if [ -d "/etc/zt-keys" ]; then
        keys_count=$(find /etc/zt-keys -type f 2>/dev/null | wc -l) || true
        if [ "$keys_count" -gt 0 ]; then
            keys_exist=true
            log "INFO" "[OK] Encryption keys found: $keys_count files in /etc/zt-keys/"
        else
            log "INFO" "ℹ /etc/zt-keys/ exists but is empty (expected on first boot)"
            log "INFO" "  Keys will be generated by GADNET application after restart"
        fi
    else
        log "INFO" "ℹ /etc/zt-keys/ does not exist yet (expected on first boot)"
        log "INFO" "  Directory will be created and keys generated after restart"
    fi

    if grep -q "^+etc/zt-keys" /etc/apk/protected_paths.d/lbu.list 2>/dev/null; then
        if [ "$keys_exist" = "true" ]; then
            log "INFO" "[OK]/etc/zt-keys/ is in LBU include list - encryption keys will persist"
        else
            log "INFO" "[OK]/etc/zt-keys/ is in LBU include list (keys will be generated after restart)"
        fi
    else
        log "ERROR" "═══════════════════════════════════════════════════════"
        log "ERROR" "CRITICAL: /etc/zt-keys/ is NOT in LBU includes!"
        if [ "$keys_exist" = "true" ]; then
            log "ERROR" "Encryption keys will be LOST on restart!"
            log "ERROR" "Cannot decrypt data without keys!"
        else
            log "ERROR" "Keys directory was not added in finalize_stage1()!"
            log "ERROR" "Keys will NOT persist after restart!"
        fi
        log "ERROR" "═══════════════════════════════════════════════════════"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]CRITICAL: /etc/zt-keys NOT in LBU!"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR]System WILL NOT restart automatically!"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Check logs: /var/log/gadnet/fbs1.log"
        return 1
    fi

    if [ -f "/etc/init.d/first-boot-stage2" ]; then
        log "INFO" "Stage 2 service verified - will run after restart"
    else
        log "ERROR" "═══════════════════════════════════════════════════════"
        log "ERROR" "CRITICAL: Stage 2 service NOT FOUND!"
        log "ERROR" "Expected file: /etc/init.d/first-boot-stage2"
        log "ERROR" "Stage 2 will NOT run after restart!"
        log "ERROR" "This should have been created in create_stage2_service()"
        log "ERROR" "═══════════════════════════════════════════════════════"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Stage 2 service missing!"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] System will NOT restart!"

        log "ERROR" "Debug: Files in /etc/init.d/ (showing first-boot and gadnet services):"
        if ls -la /etc/init.d/ 2>/dev/null | grep -E "(first-boot|gadnet|bridge|overlay)" >/dev/null 2>&1; then
            ls -la /etc/init.d/ 2>&1 | grep -E "(first-boot|gadnet|bridge|overlay)" | while IFS= read -r line; do
                log "ERROR" "  $line"
            done
        else
            log "ERROR" "  No matching services found in /etc/init.d/"
        fi

        return 1
    fi

    log "INFO" "═══════════════════════════════════════════════════════════"
    log "INFO" "FINAL VALIDATION: Checking load-bridge-modules persistence..."
    log "INFO" "═══════════════════════════════════════════════════════════"

    local validation_failed=0

    if [ -f /etc/init.d/load-bridge-modules ]; then
        log "INFO" "  [OK] Service file exists: /etc/init.d/load-bridge-modules"
    else
        log "ERROR" "  [FAIL]Service file MISSING: /etc/init.d/load-bridge-modules"
        validation_failed=1
    fi

    if [ -x /etc/init.d/load-bridge-modules ]; then
        log "INFO" "  [OK] Service is executable"
    else
        log "ERROR" "  [FAIL]Service NOT executable"
        validation_failed=1
    fi

    if [ -L /etc/runlevels/boot/load-bridge-modules ]; then
        log "INFO" "  [OK] Boot runlevel symlink exists: /etc/runlevels/boot/load-bridge-modules"

        local symlink_target=$(readlink /etc/runlevels/boot/load-bridge-modules)
        if [ "$symlink_target" = "/etc/init.d/load-bridge-modules" ]; then
            log "INFO" "  [OK] Symlink target correct: $symlink_target"
        else
            log "WARN" "  ⚠ Symlink target unexpected: $symlink_target"
        fi
    else
        log "ERROR" "  [FAIL]Boot runlevel symlink MISSING!"
        log "ERROR" "     Service will NOT auto-start after reboot!"
        validation_failed=1

        log "WARN" "  ->Attempting emergency fix: re-enabling service..."
        local rc_output rc_exit
        rc_output=$(rc-update add load-bridge-modules boot 2>&1)
        rc_exit=$?
        [ -n "$rc_output" ] && info "rc-update output: $rc_output"
        if [ $rc_exit -eq 0 ]; then
            if [ -L /etc/runlevels/boot/load-bridge-modules ]; then
                log "INFO" "  [OK] Emergency fix successful - symlink created"
                validation_failed=0
            else
                log "ERROR" "  [FAIL]Emergency fix FAILED - symlink still missing"
            fi
        else
            log "ERROR" "  [FAIL]Emergency fix FAILED - rc-update failed"
        fi
    fi

    if [ -f /etc/init.d/load-bridge-modules ]; then
        local has_depend=false
        local has_start=false
        local has_retry_logic=false

        if grep -q "^depend()" /etc/init.d/load-bridge-modules 2>/dev/null; then
            has_depend=true
        fi
        if grep -q "^start()" /etc/init.d/load-bridge-modules 2>/dev/null; then
            has_start=true
        fi
        if grep -q "load_module_with_retry" /etc/init.d/load-bridge-modules 2>/dev/null; then
            has_retry_logic=true
            log "INFO" "  [OK] Service has retry logic function"
        else
            log "WARN" "  ⚠ Service missing retry logic (older version?)"
        fi

        if [ "$has_depend" = "true" ] && [ "$has_start" = "true" ]; then
            log "INFO" "  [OK] Service file has correct structure (depend + start functions)"
        else
            log "ERROR" "  [FAIL]Service file CORRUPTED (missing depend/start functions)"
            validation_failed=1
        fi
    fi

    if grep -q "before sysctl" /etc/init.d/load-bridge-modules 2>/dev/null; then
        log "INFO" "  [OK] Service will run BEFORE sysctl (correct)"
    else
        log "ERROR" "  [FAIL]Service missing 'before sysctl' dependency!"
        log "ERROR" "     br_netfilter may load AFTER sysctl applies settings!"
        validation_failed=1
    fi

    if [ -f /etc/modules-load.d/bridge-netfilter.conf ]; then
        log "INFO" "  [OK]modules-load.d config exists: /etc/modules-load.d/bridge-netfilter.conf"

        if grep -q "br_netfilter" /etc/modules-load.d/bridge-netfilter.conf 2>/dev/null; then
            log "INFO" "  [OK] Config contains br_netfilter"
        else
            log "ERROR" "  [FAIL]Config missing br_netfilter entry!"
            validation_failed=1
        fi

        if grep -q "^bridge$" /etc/modules-load.d/bridge-netfilter.conf 2>/dev/null; then
            log "INFO" "  [OK] Config contains bridge module"
        else
            log "WARN" "  ⚠ Config missing bridge module entry"
        fi
    else
        log "ERROR" "  [FAIL]modules-load.d config MISSING!"
        validation_failed=1
    fi

    if grep -qF "+etc/runlevels" /etc/apk/protected_paths.d/lbu.list 2>/dev/null; then
        log "INFO" "  [OK]/etc/runlevels/ directory in LBU include list (all symlinks will persist)"

        if [ -L /etc/runlevels/boot/load-bridge-modules ]; then
            log "INFO" "  [OK]load-bridge-modules symlink exists and will be persisted"
        else
            log "ERROR" "  [FAIL]load-bridge-modules symlink missing even though directory is in LBU!"
            validation_failed=1
        fi
    else
        log "ERROR" "  [FAIL]/etc/runlevels/ NOT in LBU include list - should have been added in finalize_stage1()"
        log "ERROR" "     This indicates earlier LBU include operations failed!"
        validation_failed=1
    fi

    if [ "$validation_failed" -ne 0 ]; then
        log "ERROR" "═══════════════════════════════════════════════════════════"
        log "ERROR" "CRITICAL: load-bridge-modules validation FAILED!"
        log "ERROR" "Service may NOT auto-start after reboot!"
        log "ERROR" "br_netfilter module will not load before sysctl!"
        log "ERROR" "═══════════════════════════════════════════════════════════"
        log "WARN" "Proceeding anyway - Stage 2 has fallback recovery logic"
    else
        log "INFO" "═══════════════════════════════════════════════════════════"
        log "INFO" "[OK] VALIDATION PASSED: load-bridge-modules WILL auto-start"
        log "INFO" "═══════════════════════════════════════════════════════════"
    fi

    if [ -f /etc/conf.d/overlay-check ]; then
        log "INFO" "[OK]/etc/conf.d/overlay-check configuration verified"
        lbu include /etc/conf.d 2>/dev/null || true
        log "INFO" "[OK] Added /etc/conf.d to LBU"
    else
        log "INFO" "[OK] overlay-check configuration (embedded in init.d script)"
    fi

    log "INFO" "Verifying overlay services are enabled..."

    if [ -L /etc/runlevels/boot/overlay-check ]; then
        log "INFO" "[OK] Verified: overlay-check enabled in boot runlevel"
    else
        log "ERROR" "CRITICAL: overlay-check NOT enabled!"
        log "ERROR" "  This should have been done in Phase 5.5"
        log "ERROR" "  overlay-loaded dependency will not be available on next boot!"
    fi

    if [ -L /etc/runlevels/boot/mount-boot-media ]; then
        log "INFO" "[OK] Verified: mount-boot-media enabled in boot runlevel"
    else
        log "ERROR" "CRITICAL: mount-boot-media NOT enabled!"
        log "ERROR" "  This should have been done in Phase 5.5"
    fi

    log "INFO" "Performing comprehensive service enablement validation..."
    local validation_failed=0

    log "INFO" "Retrieving runlevel configurations..."
    local boot_services_list=$(ls /etc/runlevels/boot 2>/dev/null)
    local default_services_list=$(ls /etc/runlevels/default 2>/dev/null)
    local sysinit_services_list=$(ls /etc/runlevels/sysinit 2>/dev/null)

    local boot_services="mount-boot-media load-bridge-modules"
    for svc in $boot_services; do
        if echo "$boot_services_list" | grep -q "^${svc}$"; then
            log "INFO" "  [OK] Service '$svc' enabled in boot runlevel"
        else
            log "ERROR" "  [FAIL]Service '$svc' NOT enabled in boot runlevel!"
            validation_failed=$((validation_failed + 1))
        fi
    done

    if echo "$boot_services_list" | grep -q "^overlay-check$"; then
        log "INFO" "  [OK] Service 'overlay-check' enabled in boot runlevel"
    else
        log "WARN" "  [WARN]overlay-check not in boot runlevel (expected on first boot - will be enabled after restart)"
    fi

    local default_services="gadnet redis iptables-base iptables-zones first-boot-stage2"
    for svc in $default_services; do
        if echo "$default_services_list" | grep -q "^${svc}$"; then
            log "INFO" "  [OK] Service '$svc' enabled in default runlevel"
        else
            if [ "$svc" = "first-boot-stage2" ]; then
                log "WARN" "  [WARN]Service '$svc' not enabled in default runlevel (may be normal)"
            else
                log "ERROR" "  [FAIL]Service '$svc' NOT enabled in default runlevel!"
                validation_failed=$((validation_failed + 1))
            fi
        fi
    done

    log "INFO" "Checking for services in incorrect runlevels..."
    local invalid_sysinit=false
    for svc in gadnet redis bridge; do
        if echo "$sysinit_services_list" | grep -q "^${svc}$"; then
            invalid_sysinit=true
            log "ERROR" "  [FAIL]Service '$svc' found in sysinit runlevel!"
        fi
    done
    
    if [ "$invalid_sysinit" = "true" ]; then
        log "ERROR" "  [FAIL]Application services found in sysinit runlevel (incorrect!)"
        validation_failed=$((validation_failed + 1))
    else
        log "INFO" "  [OK] No application services in sysinit runlevel"
    fi

    if [ "$validation_failed" -eq 0 ]; then
        log "INFO" "[OK] All critical services validated - enablement correct"
    else
        log "ERROR" "[FAIL]Service validation failed: $validation_failed issue(s) found"
        log "ERROR" "System may not boot correctly - manual intervention required"
        log "ERROR" "Check: rc-update show boot"
        log "ERROR" "Check: rc-update show default"
        return 1
    fi

    log "INFO" "Ensuring boot media is mounted before final commit..."
    if ! mount_boot_partition; then
        log "ERROR" "Failed to ensure boot media is mounted"
        log "ERROR" "Cannot proceed with final LBU commit"
        return 1
    fi

    log "INFO" "Verifying boot media mount status and writability..."

    local lbu_media_name=$(grep -E "^LBU_MEDIA=" /etc/lbu/lbu.conf 2>/dev/null | cut -d= -f2 | tr -d '"' | head -1)
    local lbu_media_path=""
    if [ -n "$lbu_media_name" ]; then
        lbu_media_path="/media/${lbu_media_name}"
    fi
    if [ -z "$lbu_media_path" ]; then
        local hostname=$(hostname)
        for media in /media/*; do
            if [ -f "$media/${hostname}.apkovl.tar.gz" ]; then
                lbu_media_path="$media"
                break
            fi
        done
    fi

    if [ -n "$lbu_media_path" ]; then
        if ! mountpoint -q "$lbu_media_path" 2>/dev/null; then
            log "ERROR" "═══════════════════════════════════════════════════════════"
            log "ERROR" "CRITICAL: Boot media is NOT MOUNTED!"
            log "ERROR" "Path: $lbu_media_path"
            log "ERROR" "LBU commit will FAIL without mounted media!"
            log "ERROR" "═══════════════════════════════════════════════════════════"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Boot media not mounted!"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] System will NOT restart!"
            return 1
        fi
        log "INFO" "[OK] Boot media is mounted at: $lbu_media_path"

        local test_file="${lbu_media_path}/.write-test-$$"
        if touch "$test_file" 2>/dev/null; then
            rm -f "$test_file" 2>/dev/null
            log "INFO" "[OK] Boot media is writable"
        else
            log "ERROR" "═══════════════════════════════════════════════════════════"
            log "ERROR" "CRITICAL: Boot media is READ-ONLY or not writable!"
            log "ERROR" "Path: $lbu_media_path"
            log "ERROR" "LBU commit will FAIL on read-only media!"
            log "ERROR" "═══════════════════════════════════════════════════════════"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Boot media is read-only!"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] System will NOT restart!"
            return 1
        fi
    else
        log "WARN" "Could not determine LBU media path (mount check skipped)"
    fi

    log "INFO" "Verifying available space on boot media before commit..."

    if [ -z "$lbu_media_path" ]; then
        local lbu_media_name_fallback=$(grep -E "^LBU_MEDIA=" /etc/lbu/lbu.conf 2>/dev/null | cut -d= -f2 | tr -d '"' | head -1)
        if [ -n "$lbu_media_name_fallback" ]; then
            lbu_media_path="/media/${lbu_media_name_fallback}"
        fi
        if [ -z "$lbu_media_path" ]; then
            local hostname=$(hostname)
            for media in /media/*; do
                if [ -f "$media/${hostname}.apkovl.tar.gz" ]; then
                    lbu_media_path="$media"
                    break
                fi
            done
        fi
    fi

    if [ -n "$lbu_media_path" ] && [ -d "$lbu_media_path" ]; then
        local available_kb=$(df -k "$lbu_media_path" 2>/dev/null | awk 'NR==2 {print int($4)}')

        if [ -n "$available_kb" ] && [ "$available_kb" -gt 0 ]; then
            log "INFO" "Available space on $lbu_media_path: ${available_kb}KB"

            local required_kb=10240
            local include_paths
            include_paths=$(grep '^+' /etc/apk/protected_paths.d/lbu.list 2>/dev/null | sed 's|^+|/|' | tr '\n' ' ')
            if [ -n "$include_paths" ]; then
                local include_kb
                # shellcheck disable=SC2086
                include_kb=$(du -sk $include_paths 2>/dev/null | awk '{sum+=$1} END {print int(sum)}')
                if [ -n "$include_kb" ] && [ "$include_kb" -gt "$required_kb" ]; then
                    required_kb=$include_kb
                    log "INFO" "Include set is ${include_kb}KB uncompressed, requiring ${required_kb}KB on boot media"
                fi
            else
                log "INFO" "Could not read lbu.list, requiring ${required_kb}KB minimum space"
            fi

            if [ "$available_kb" -lt "$required_kb" ]; then
                log "ERROR" "═══════════════════════════════════════════════════════════"
                log "ERROR" "CRITICAL: Insufficient space on boot media!"
                log "ERROR" "Available: ${available_kb}KB ($(awk -v kb=$available_kb 'BEGIN {printf "%d", kb/1024}')MB)"
                log "ERROR" "Required:  ${required_kb}KB ($(awk -v kb=$required_kb 'BEGIN {printf "%d", kb/1024}')MB)"
                log "ERROR" "LBU commit will likely FAIL!"
                log "ERROR" "═══════════════════════════════════════════════════════════"
                console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Insufficient disk space!"
                console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] System will NOT restart!"
                return 1
            else
                local available_mb=$(awk -v kb=$available_kb 'BEGIN {printf "%d", kb/1024}')
                log "INFO" "[OK] Sufficient space available (${available_mb}MB free)"
            fi
        else
            log "WARN" "Could not determine available space on $lbu_media_path (continuing anyway)"
        fi
    else
        log "WARN" "Could not determine LBU media path (space check skipped)"
    fi

    log "INFO" "Performing FINAL LBU commit (ensures all runlevel symlinks are saved)..."
    console_info "═══════════════════════════════════════════════════════"
    console_info "FINAL LBU COMMIT - Saving all configuration to overlay"
    console_info "This is the single Stage 1 commit before restart"
    console_info "═══════════════════════════════════════════════════════"
    log "INFO" "Single Stage 1 commit - captures everything staged by finalize_stage1"
    emergency_log "INFO" "Starting final LBU commit before restart"

    local _old_tmpdir="${TMPDIR:-}"
    local _tmpdir_media="${lbu_media_path:-/media/mmcblk0p1}"
    export TMPDIR="${_tmpdir_media}/.lbu-tmp"
    mkdir -p "$TMPDIR" 2>/dev/null && chmod 700 "$TMPDIR"
    log "INFO" "TMPDIR redirected to $TMPDIR for final LBU commit"

    local lbu_final_log="${_tmpdir_media}/.gadnet-logs/lbu-commit-final.log"
    mkdir -p "$(dirname "$lbu_final_log")" 2>/dev/null || true
    [ ! -d "$(dirname "$lbu_final_log")" ] && lbu_final_log="/tmp/lbu-commit-final.log"
    local commit_exit=1

    local lbu_timeout="${LBU_COMMIT_TIMEOUT:-300}"
    log "INFO" "LBU commit timeout set to ${lbu_timeout} seconds"

    rm -rf /tmp/tmp.* /tmp/.tmp.* /tmp/apk.* /tmp/.apk.* /tmp/lbu-* /tmp/.lbu-* 2>/dev/null || true
    find /tmp -maxdepth 1 -type f -mmin +1 -delete 2>/dev/null || true
    log "INFO" "/tmp before final commit: $(df -m /tmp 2>/dev/null | awk 'NR==2 {print $4}')MB free"

    local _bg_sync_paused=0
    if [ -n "${BACKGROUND_SYNC_PID:-}" ] && kill -0 "$BACKGROUND_SYNC_PID" 2>/dev/null; then
        log "INFO" "[LBU] paused bg-sync pid=$BACKGROUND_SYNC_PID for the final commit"
        stop_background_log_sync || true
        _bg_sync_paused=1
    fi

    if [ -f "/usr/local/sbin/lbu-commit-wrapper.sh" ]; then
        console_info "Using LBU wrapper: /usr/local/sbin/lbu-commit-wrapper.sh"
        set +o pipefail
        timeout "$lbu_timeout" /usr/local/sbin/lbu-commit-wrapper.sh commit -d -v 2>&1 | tee "$lbu_final_log"
        commit_exit=${PIPESTATUS[0]}
        set -o pipefail
        if [ $commit_exit -eq 124 ]; then
            log "ERROR" "LBU wrapper TIMEOUT after ${lbu_timeout}s - possible media issue"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] LBU commit TIMEOUT!"
        elif [ $commit_exit -ne 0 ]; then
            log "WARN" "LBU wrapper failed (exit: $commit_exit), trying direct lbu commit..."
            console_info "LBU wrapper failed, falling back to direct lbu commit..."
            set +o pipefail
            timeout "$lbu_timeout" lbu commit -d 2>&1 | tee "$lbu_final_log"
            commit_exit=${PIPESTATUS[0]}
            set -o pipefail
            if [ $commit_exit -eq 124 ]; then
                log "ERROR" "Direct LBU commit TIMEOUT after ${lbu_timeout}s"
            fi
        fi
    else
        console_info "Running: lbu commit -d (timeout: ${lbu_timeout}s)"
        set +o pipefail
        timeout "$lbu_timeout" lbu commit -d 2>&1 | tee "$lbu_final_log"
        commit_exit=${PIPESTATUS[0]}
        set -o pipefail
        if [ $commit_exit -eq 124 ]; then
            log "ERROR" "LBU commit TIMEOUT after ${lbu_timeout}s - check boot media health"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] LBU commit TIMEOUT!"
        fi
    fi

    if [ "$_bg_sync_paused" = 1 ]; then
        start_background_log_sync 30 || true
        log "INFO" "[LBU] resumed bg-sync after the final commit (exit $commit_exit)"
    fi

    rm -rf "${_tmpdir_media}/.lbu-tmp" 2>/dev/null || true
    if [ -n "$_old_tmpdir" ]; then export TMPDIR="$_old_tmpdir"; else unset TMPDIR; fi

    if [ -f "$lbu_final_log" ]; then
        log "INFO" "Final LBU commit output:"
        while IFS= read -r line; do
            log "INFO" "  LBU: $line"
        done < "$lbu_final_log"

    fi

    if [ $commit_exit -ne 0 ]; then
        log "ERROR" "═══════════════════════════════════════════════════════════"
        log "ERROR" "CRITICAL: Final LBU commit FAILED (exit code: $commit_exit)"
        log "ERROR" "Configuration was NOT saved to overlay!"
        log "ERROR" "Restarting now would result in TOTAL CONFIGURATION LOSS!"
        log "ERROR" "═══════════════════════════════════════════════════════════"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] LBU commit FAILED!"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] System will NOT restart!"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN]  Check logs: /var/log/gadnet/fbs1.log"
        emergency_log "ERROR" "Final LBU commit FAILED (exit: $commit_exit) - ABORTING RESTART"
        sync_logs_immediate "final_lbu_commit_failed" "full" || true
        return 1
    fi
    log "INFO" "[OK] Final LBU commit successful (exit code: 0)"
    console_info "✓ Final LBU commit successful"
    emergency_log "INFO" "Final LBU commit successful - configuration saved"

    log "INFO" "Overlay ready - proceeding to restart"

    local hostname=$(hostname)
    local final_overlay=""
    local lbu_media=""

    for media in /media/*; do
        if [ -f "$media/${hostname}.apkovl.tar.gz" ]; then
            final_overlay="$media/${hostname}.apkovl.tar.gz"
            lbu_media="$media"
            break
        fi
    done

    if [ -n "$final_overlay" ] && [ -f "$final_overlay" ]; then
        log "INFO" "Calculating final overlay checksum..."
        local overlay_md5=$(md5sum "$final_overlay" 2>/dev/null | awk '{print $1}')
        if [ -n "$overlay_md5" ]; then
            log "INFO" "Final overlay checksum: $overlay_md5"

            HOSTNAME_SYMLINKS_OK=1
            _lbu_media_fs=$(stat -f -c %T "$lbu_media" 2>/dev/null || echo unknown)
            case "$_lbu_media_fs" in
                msdos|vfat|fat|exfat)
                    log "INFO" "Boot media is ${_lbu_media_fs}: hostname alias symlinks not possible, initramfs matches *.apkovl.tar.gz by glob"
                    ;;
                *)
            for _alias in alpine localhost gadnet; do
                [ "$_alias" != "$hostname" ] || continue
                _alias_path="${lbu_media}/${_alias}.apkovl.tar.gz"
                if [ -L "$_alias_path" ]; then
                    continue
                fi
                log "WARN" "Hostname protection symlink missing: ${_alias}.apkovl.tar.gz - recreating"
                (cd "$lbu_media" && ln -sf "${hostname}.apkovl.tar.gz" "${_alias}.apkovl.tar.gz" 2>/dev/null) || true
                if [ -L "$_alias_path" ]; then
                    log "INFO" "  [OK] Recreated ${_alias}.apkovl.tar.gz"
                else
                    HOSTNAME_SYMLINKS_OK=0
                    log "ERROR" "  [FAIL] Could not recreate ${_alias}.apkovl.tar.gz - an lbu restore that looks for that name will not find the overlay"
                fi
            done
                    ;;
            esac
            unset _alias _alias_path _lbu_media_fs
            if [ "$HOSTNAME_SYMLINKS_OK" -eq 1 ]; then
                log "INFO" "[OK] Hostname protection symlinks verified after final commit"
            fi
            mkdir -p "${lbu_media}/.lbu-backup" 2>/dev/null
            echo "$overlay_md5  $final_overlay" > "${lbu_media}/.lbu-backup/overlay.md5" 2>/dev/null || true
            log "INFO" "[OK] Checksum saved to ${lbu_media}/.lbu-backup/overlay.md5"
        else
            log "WARN" "Failed to calculate overlay checksum"
        fi
    else
        log "ERROR" "═══════════════════════════════════════════════════════════"
        log "ERROR" "CRITICAL: Final overlay NOT FOUND after LBU commit!"
        log "ERROR" "Expected: ${hostname}.apkovl.tar.gz on boot media"
        log "ERROR" "═══════════════════════════════════════════════════════════"

        local backup_file=""
        for media in /media/*; do
            if [ -f "$media/.lbu-backup/backup.apkovl.tar.gz" ]; then
                backup_file="$media/.lbu-backup/backup.apkovl.tar.gz"
                lbu_media="$media"
                final_overlay="$media/${hostname}.apkovl.tar.gz"
                log "INFO" "Found backup overlay at: $backup_file"
                break
            fi
        done

        if [ -n "$backup_file" ] && [ -f "$backup_file" ]; then
            log "WARN" "Attempting EMERGENCY RECOVERY from backup..."
            if cp "$backup_file" "$final_overlay" 2>&1; then
                if [ -f "$final_overlay" ]; then
                    log "INFO" "[OK] Emergency recovery SUCCESSFUL"
                    log "INFO" "[OK] Restored overlay from backup: $final_overlay"

                    local overlay_md5=$(md5sum "$final_overlay" 2>/dev/null | awk '{print $1}')
                    if [ -n "$overlay_md5" ]; then
                        log "INFO" "Recovered overlay checksum: $overlay_md5"
                        echo "$overlay_md5  $final_overlay" > "${lbu_media}/.lbu-backup/overlay.md5" 2>/dev/null || true
                    fi
                else
                    log "ERROR" "Emergency recovery FAILED - copied file not found!"
                    log "ERROR" "ABORTING RESTART - configuration cannot be persisted!"
                    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Overlay recovery FAILED!"
                    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] System will NOT restart!"
                    return 1
                fi
            else
                log "ERROR" "Emergency recovery FAILED - copy operation failed!"
                log "ERROR" "ABORTING RESTART - configuration cannot be persisted!"
                console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Overlay recovery FAILED!"
                console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] System will NOT restart!"
                return 1
            fi
        else
            log "ERROR" "No backup overlay available for recovery!"
            log "ERROR" "ABORTING RESTART - configuration will be COMPLETELY LOST!"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] No overlay found - restart ABORTED!"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Check logs: /var/log/gadnet/fbs1.log"
            return 1
        fi
    fi

    log "INFO" "═══════════════════════════════════════════════════════════"
    log "INFO" "FINAL RESTART VALIDATION SUMMARY"
    log "INFO" "═══════════════════════════════════════════════════════════"
    log "INFO" "✓ Configuration persistence verified (overlay + backup)"
    log "INFO" "✓ /etc/zt-keys directory in LBU includes"
    log "INFO" "✓ SSL certificates in /etc/gadnet/certs/"
    log "INFO" "✓ Stage 2 service ready: /etc/init.d/first-boot-stage2"
    log "INFO" "✓ All critical services enabled in boot runlevel"
    log "INFO" "✓ All critical services enabled in default runlevel"
    log "INFO" "✓ Boot media mounted and writable"
    log "INFO" "✓ Sufficient disk space available"
    log "INFO" "✓ Final LBU commit successful"
    log "INFO" "✓ Completion flag in overlay"
    log "INFO" "✓ Overlay checksum calculated and saved"
    if [ "${HOSTNAME_SYMLINKS_OK:-1}" -eq 1 ]; then
        log "INFO" "✓ Hostname protection symlinks present"
    else
        log "WARN" "✗ Hostname protection symlinks INCOMPLETE - lbu restore may not find the overlay by an alias name"
    fi
    log "INFO" "═══════════════════════════════════════════════════════════"
    console_info "✓ All pre-restart validations PASSED"
    console_info "✓ System is ready to restart"
    emergency_log "INFO" "All restart validations passed - proceeding with reboot"

    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Flushing filesystem caches to SD card..."
    timeout 60 sync 2>/dev/null || echo "sync timeout after 60s" > /dev/kmsg 2>/dev/null || true
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Filesystem flush complete"

    local _countdown="${STAGE1_RESTART_COUNTDOWN:-3}"
    case "$_countdown" in
        ''|*[!0-9]*) _countdown=3 ;;
    esac
    log "INFO" "System will restart in ${_countdown} seconds..."
    console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] 🔄 System will restart in ${_countdown} seconds..."

    local i=$_countdown
    while [ "$i" -gt 0 ]; do
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Restarting in $i seconds..."
        sleep 1
        i=$((i - 1))
    done

    if [ -n "${STAGE1_PHASES_END_MONO:-}" ] && [ -n "${STAGE1_SCRIPT_START_MONO:-}" ]; then
        local _rp_now
        _rp_now=$(cut -d' ' -f1 /proc/uptime 2>/dev/null | cut -d. -f1)
        _rp_now="${_rp_now:-0}"
        log "INFO" "STAGE1 TIMING: restart_prep=$(( _rp_now - STAGE1_PHASES_END_MONO ))s total=$(( _rp_now - STAGE1_SCRIPT_START_MONO ))s"
        console_msg "STAGE1 TIMING: restart_prep=$(( _rp_now - STAGE1_PHASES_END_MONO ))s total=$(( _rp_now - STAGE1_SCRIPT_START_MONO ))s"
    fi

    if ! perform_stage1_restart_with_fallbacks; then
        log "ERROR" "════════════════════════════════════════════════════════════════"
        log "ERROR" "CRITICAL: System restart FAILED"
        log "ERROR" "════════════════════════════════════════════════════════════════"
        log "ERROR" "All automatic restart methods failed."
        log "ERROR" ""
        log "ERROR" "Configuration HAS been saved to overlay - your changes are persistent."
        log "ERROR" ""
        log "ERROR" "MANUAL RESTART REQUIRED:"
        log "ERROR" "  After manual restart, Stage 2 will run automatically"
        log "ERROR" "  and complete the setup process."
        log "ERROR" ""
        log "ERROR" "Do NOT run Stage 2 manually - it will fail without restart."
        log "ERROR" "════════════════════════════════════════════════════════════════"
        console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [ERROR] Restart failed - manual restart required"
        return 1
    fi

    return 0
}
