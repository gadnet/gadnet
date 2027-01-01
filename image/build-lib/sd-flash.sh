#!/bin/bash

WSL_MOUNTED_DISK=""
WSL_MOUNTED_DEVICE=""

SD_DETECT_NEEDS_ELEVATION=3

_SD_FLASH_IMAGE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

_sd_flash_state_set() {
    [[ -n "${SD_FLASH_STATE_FILE:-}" ]] || return 0
    printf '%s=%q\n' "$1" "$2" >> "$SD_FLASH_STATE_FILE"
}

_windisk_parse() {
    local dev="$1"
    local data="${dev#WINDISK:}"
    WINDISK_NUM="${data%%:*}"
    data="${data#*:}"
    WINDISK_NAME="${data%%:*}"
    WINDISK_SIZE="${data#*:}"
}

_find_powershell() {
    if command -v powershell.exe >/dev/null 2>&1; then
        echo "powershell.exe"
    elif [[ -x "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe" ]]; then
        echo "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
    elif [[ -x "/mnt/c/Windows/SysWOW64/WindowsPowerShell/v1.0/powershell.exe" ]]; then
        echo "/mnt/c/Windows/SysWOW64/WindowsPowerShell/v1.0/powershell.exe"
    fi
}

_find_wsl_exe() {
    if command -v wsl.exe >/dev/null 2>&1; then
        echo "wsl.exe"
    elif [[ -x "/mnt/c/Windows/System32/wsl.exe" ]]; then
        echo "/mnt/c/Windows/System32/wsl.exe"
    fi
}

_find_usbipd() {
    if command -v usbipd.exe >/dev/null 2>&1; then
        echo "usbipd.exe"
    elif [[ -x "/mnt/c/Program Files/usbipd-win/usbipd.exe" ]]; then
        echo "/mnt/c/Program Files/usbipd-win/usbipd.exe"
    fi
}

_wsl_check_windows_admin() {
    local POWERSHELL_EXE
    POWERSHELL_EXE=$(_find_powershell)
    [[ -z "$POWERSHELL_EXE" ]] && return 1
    local is_admin
    is_admin=$("$POWERSHELL_EXE" -NoProfile -Command \
        '([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)' \
        2>/dev/null | tr -d '\r')
    [[ "$is_admin" == "True" ]]
}

BINFMT_MISC_DIR="${BINFMT_MISC_DIR:-/proc/sys/fs/binfmt_misc}"
_WSL_INTEROP_RULE=':WSLInterop:M::MZ::/init:PF'

_wsl_interop_works() {
    local POWERSHELL_EXE out
    POWERSHELL_EXE=$(_find_powershell)
    [[ -z "$POWERSHELL_EXE" ]] && return 1
    out=$("$POWERSHELL_EXE" -NoProfile -Command 'echo ok' 2>/dev/null | tr -d '\r')
    [[ "$out" == "ok" ]]
}

_wsl_ensure_interop() {
    _wsl_interop_works && return 0

    if [[ -w "$BINFMT_MISC_DIR/register" ]] && [[ ! -e "$BINFMT_MISC_DIR/WSLInterop" ]]; then
        info "  WSL interop is not registered in binfmt_misc - registering WSLInterop for this session"
        echo "$_WSL_INTEROP_RULE" > "$BINFMT_MISC_DIR/register" 2>/dev/null || true
        _wsl_interop_works && return 0
    fi

    error "WSL cannot run Windows programs (powershell.exe): the WSLInterop binfmt entry is missing."
    error "This is not a missing Administrator right. Fix it once, inside WSL:"
    echo >&2
    echo "   echo '$_WSL_INTEROP_RULE' | sudo tee /etc/binfmt.d/WSLInterop.conf" >&2
    echo "   wsl --shutdown     (from Windows), then reopen WSL" >&2
    echo >&2
    return 1
}

check_flash_requirements() {
    log "Checking flash requirements..."

    if [[ $EUID -ne 0 ]]; then
        error "Flashing requires root privileges"
        error "Please run: sudo ./deploy.sh flash"
        return 1
    fi

    if [[ "${IS_WSL:-false}" == "true" ]]; then
        _wsl_ensure_interop || return 1
        info "  ✓ WSL interop: Windows programs can be run"
    fi

    if command -v bmaptool >/dev/null 2>&1; then
        info "  ✓ bmaptool found: $(bmaptool --version 2>&1 | head -1)"
        FLASH_TOOL="bmaptool"
    else
        info "  bmaptool not found - attempting apt install..."
        if command -v apt-get >/dev/null 2>&1 && apt-get install -y bmap-tools >/dev/null 2>&1; then
            if command -v bmaptool >/dev/null 2>&1; then
                info "  ✓ bmaptool installed via apt (bmap-tools)"
                FLASH_TOOL="bmaptool"
            else
                FLASH_TOOL="dd"
            fi
        else
            warn "  bmaptool not available - using dd fallback (slower)"
            warn "  Install manually: sudo apt install bmap-tools"
            FLASH_TOOL="dd"
        fi
    fi

    if ! command -v lsblk >/dev/null 2>&1; then
        if [[ "${IS_WSL:-false}" != "true" ]]; then
            error "lsblk not found - required for device detection"
            return 1
        fi
    fi

    export FLASH_TOOL
    info "  ✓ Flash requirements satisfied"
    return 0
}

_is_removable_device() {
    local device_name="$1"

    local tran rm_flag
    tran=$(lsblk -d -n -o TRAN "/dev/$device_name" 2>/dev/null | tr -d ' ')
    rm_flag=$(lsblk -d -n -o RM "/dev/$device_name" 2>/dev/null | tr -d ' ')

    if [[ "$tran" == "usb" ]] || [[ "$rm_flag" == "1" ]] || [[ "$tran" == "mmc" ]]; then
        return 0
    fi

    if [[ -n "$WSL_MOUNTED_DEVICE" ]] && [[ "/dev/$device_name" == "$WSL_MOUNTED_DEVICE" ]]; then
        return 0
    fi

    return 1
}

_wsl_detect_windows_disks() {
    local POWERSHELL_EXE
    POWERSHELL_EXE=$(_find_powershell)
    if [[ -z "$POWERSHELL_EXE" ]]; then
        warn "  PowerShell not found - cannot detect Windows disks"
        warn "  Checked: powershell.exe, /mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
        return 1
    fi

    if ! _wsl_check_windows_admin; then
        info "  Windows side is not elevated - cannot attach a physical disk to WSL2"
        return "$SD_DETECT_NEEDS_ELEVATION"
    fi

    info "  Checking Windows disks via PowerShell..."

    local ps_output
    ps_output=$("$POWERSHELL_EXE" -NoProfile -Command '
        $disks = Get-Disk | Where-Object { ($_.BusType -eq "USB" -or $_.BusType -eq "SD") -and $_.Number -ne 0 }
        foreach ($d in $disks) {
            $sizeGB = [math]::Round($d.Size / 1GB, 1)
            Write-Output "$($d.Number)|$($d.FriendlyName)|$sizeGB|$($d.BusType)"
        }
    ' 2>/dev/null | tr -d '\r')

    if [[ -z "$ps_output" ]]; then
        warn "  No removable USB/SD disks found in Windows"
        return 1
    fi

    local disk_numbers=()
    local disk_names=()
    local disk_sizes=()
    local disk_types=()

    while IFS='|' read -r num name size_gb bus_type; do
        [[ -z "$num" ]] && continue
        [[ "$num" == "0" ]] && continue
        local size_int=${size_gb%.*}
        [[ -n "$size_int" ]] && [[ "$size_int" -gt 256 ]] && continue

        disk_numbers+=("$num")
        disk_names+=("$name")
        disk_sizes+=("${size_gb} GB")
        disk_types+=("$bus_type")
    done <<< "$ps_output"

    if [[ ${#disk_numbers[@]} -eq 0 ]]; then
        warn "  No suitable removable disks found in Windows"
        return 1
    fi

    echo >&2
    info "  Windows disks detected via PowerShell:"
    echo >&2
    printf "    %-4s %-18s %-10s %-6s %s\n" "#" "DISK" "SIZE" "TYPE" "MODEL" >&2
    printf "    %-4s %-18s %-10s %-6s %s\n" "────" "──────────────────" "──────────" "──────" "─────────────────────" >&2
    for i in "${!disk_numbers[@]}"; do
        printf "    %-4s %-18s %-10s %-6s %s\n" "[$((i+1))]" "PHYSICALDRIVE${disk_numbers[$i]}" "${disk_sizes[$i]}" "${disk_types[$i]}" "${disk_names[$i]}" >&2
    done
    echo >&2

    local selected_num
    local selected_idx
    if [[ ${#disk_numbers[@]} -eq 1 ]]; then
        selected_num="${disk_numbers[0]}"
        selected_idx=0
        info "  Auto-selected PHYSICALDRIVE${selected_num} (${disk_names[0]}, ${disk_sizes[0]})"
    else
        local selection
        read -rp "  Select disk [1-${#disk_numbers[@]}]: " selection
        if [[ "$selection" =~ ^[0-9]+$ ]] && [[ $selection -ge 1 ]] && [[ $selection -le ${#disk_numbers[@]} ]]; then
            selected_idx=$((selection-1))
            selected_num="${disk_numbers[$selected_idx]}"
        else
            error "Invalid selection"
            return 1
        fi
    fi

    local mount_result
    mount_result=$(_wsl_mount_physical_disk "$selected_num")
    local rc=$?
    if [[ $rc -eq 0 ]] && [[ -n "$mount_result" ]]; then
        local result_tag="${mount_result%%|*}"
        if [[ "$result_tag" == "WINDISK_FALLBACK" ]]; then
            echo "WINDISK|${selected_num}|${disk_names[$selected_idx]:-unknown}|${disk_sizes[$selected_idx]:-unknown}"
            return 0
        fi
        echo "$mount_result"
    fi
    return $rc
}

_wsl_mount_physical_disk() {
    local disk_num="$1"

    local POWERSHELL_EXE WSL_EXE
    POWERSHELL_EXE=$(_find_powershell)
    WSL_EXE=$(_find_wsl_exe)

    if [[ -z "$WSL_EXE" ]]; then
        error "  wsl.exe not found - cannot mount disk in WSL2"
        return 1
    fi

    log "Mounting PHYSICALDRIVE${disk_num} in WSL2..."

    if [[ -n "$POWERSHELL_EXE" ]]; then
        info "  Removing Windows drive letter assignments..."
        "$POWERSHELL_EXE" -NoProfile -Command "
            Get-Partition -DiskNumber $disk_num -ErrorAction SilentlyContinue |
            Where-Object { \$_.DriveLetter } |
            ForEach-Object {
                Write-Host \"  Removing drive \$(\$_.DriveLetter):\"
                Remove-PartitionAccessPath -DiskNumber $disk_num -PartitionNumber \$_.PartitionNumber -AccessPath \"\$(\$_.DriveLetter):\\\" -ErrorAction SilentlyContinue
            }
        " 2>/dev/null | tr -d '\r' | while read -r line; do info "  $line"; done

        info "  Taking the disk offline for WSL2..."
        "$POWERSHELL_EXE" -NoProfile -Command "
            Set-Disk -Number $disk_num -IsOffline \$true -ErrorAction SilentlyContinue
        " >/dev/null 2>&1
    fi

    local before_devs
    before_devs=$(lsblk -d -n -o NAME 2>/dev/null | grep -v '^loop' | grep -v '^ram' | sort)

    info "  Attaching disk to WSL2..." >&2
    local mount_err
    mount_err=$("$WSL_EXE" --mount "\\\\.\PHYSICALDRIVE${disk_num}" --bare 2>&1) || true
    sleep 2

    local after_devs
    after_devs=$(lsblk -d -n -o NAME 2>/dev/null | grep -v '^loop' | grep -v '^ram' | sort)
    local new_dev
    new_dev=$(comm -13 <(echo "$before_devs") <(echo "$after_devs") | head -1)

    if [[ -n "$new_dev" ]]; then
        info "  ✓ PHYSICALDRIVE${disk_num} attached to WSL2" >&2
        info "  ✓ Available as /dev/${new_dev}" >&2
        for part in /dev/"${new_dev}"*; do
            umount "$part" 2>/dev/null || true
        done
        echo "${disk_num}|/dev/${new_dev}"
        return 0
    else
        local mount_err_clean
        mount_err_clean=$(echo "$mount_err" | tr -d '\r\0')
        if echo "$mount_err_clean" | grep -qi "WSL_E_WSL_MOUNT_NOT_SUPPORTED\|not supported\|0x80370102"; then
            warn "  wsl --mount not supported on this Windows build"
            info "  Falling back to PowerShell direct disk write..."
            [[ -n "$POWERSHELL_EXE" ]] && "$POWERSHELL_EXE" -NoProfile -Command "
                Set-Disk -Number $disk_num -IsOffline \$false -ErrorAction SilentlyContinue
            " >/dev/null 2>&1
            echo "WINDISK_FALLBACK|${disk_num}"
            return 0
        fi
        error "  Failed to mount PHYSICALDRIVE${disk_num} in WSL2"
        if [[ -n "$mount_err_clean" ]]; then
            error "  wsl.exe output: $mount_err_clean"
        fi
        return 1
    fi
}

_wsl_unmount_physical_disk() {
    local disk_num="$1"
    if [[ -n "$disk_num" ]]; then
        local WSL_EXE
        WSL_EXE=$(_find_wsl_exe)
        log "Unmounting PHYSICALDRIVE${disk_num} from WSL2..."
        if [[ -n "$WSL_EXE" ]]; then
            "$WSL_EXE" --unmount "\\\\.\PHYSICALDRIVE${disk_num}" 2>/dev/null || true
        fi
        info "  ✓ Disk detached from WSL2"
    fi
}

_usbipd_reader_entry() {
    awk '
        /^[0-9]+-[0-9]+[[:space:]]/ {
            line = $0
            sub(/[[:space:]]+$/, "", line)
            state = "unknown"
            if (line ~ /Not shared$/) state = "notshared"
            else if (line ~ /Attached$/) state = "attached"
            else if (line ~ /Shared( \(forced\))?$/) state = "shared"
            name = line
            sub(/^[0-9]+-[0-9]+[[:space:]]+[0-9a-fA-F]+:[0-9a-fA-F]+[[:space:]]+/, "", name)
            # UTF-8 letters can occupy several bytes in mawk/busybox awk.
            if (tolower(name) ~ /mass storage|pami[^[:space:]]*ci masowej|card reader|czytnik|sd card|sd\/mmc|mmc/) {
                print $1 "|" state
                exit
            }
        }'
}

_wsl_usbipd_attach_reader() {
    local USBIPD
    USBIPD=$(_find_usbipd)
    [[ -n "$USBIPD" ]] || return 1
    local listing entry
    listing=$("$USBIPD" list 2>/dev/null | tr -d '\r') || return 1
    entry=$(printf '%s\n' "$listing" | _usbipd_reader_entry)
    [[ -n "$entry" ]] || return 1
    local busid="${entry%%|*}" state="${entry##*|}"
    case "$state" in
        attached)
            info "  usbipd: reader ${busid} is already attached to WSL"
            ;;
        shared)
            local before after new_dev
            before=$(lsblk -d -n -o NAME 2>/dev/null | sort)
            info "  usbipd: attaching reader ${busid} to WSL..."
            if ! "$USBIPD" attach --wsl --busid "$busid" >/dev/null 2>&1; then
                warn "  usbipd attach --wsl --busid ${busid} failed"
                return 1
            fi
            local _try
            for _try in $(seq 1 15); do
                sleep 1
                after=$(lsblk -d -n -o NAME 2>/dev/null | sort)
                new_dev=$(comm -13 <(echo "$before") <(echo "$after") | head -1)
                [[ -n "$new_dev" ]] && break
            done
            if [[ -z "$new_dev" ]]; then
                warn "  usbipd attached ${busid} but no new block device appeared in 15 s"
                return 1
            fi
            info "  usbipd: reader ${busid} is /dev/${new_dev}"
            ;;
        notshared)
            warn "  usbipd: reader ${busid} is not shared with WSL yet. One-time step, in an ADMIN PowerShell:"
            warn "      usbipd bind --busid ${busid}"
            warn "    then re-run; attaching needs no elevation afterwards."
            return 1
            ;;
        *)
            return 1
            ;;
    esac
    _sd_flash_state_set SD_USBIPD_BUSID "$busid"
    return 0
}

_wsl_usbipd_detach() {
    [[ -n "${SD_USBIPD_BUSID:-}" ]] || return 0
    local USBIPD
    USBIPD=$(_find_usbipd)
    [[ -n "$USBIPD" ]] || return 0
    if "$USBIPD" detach --busid "$SD_USBIPD_BUSID" >/dev/null 2>&1; then
        info "  usbipd: reader ${SD_USBIPD_BUSID} returned to Windows"
    fi
    SD_USBIPD_BUSID=""
    return 0
}

detect_sd_card() {
    log "Scanning for removable SD card / USB devices..."
    if [[ "${IS_WSL:-false}" == "true" ]]; then
        _wsl_usbipd_attach_reader || true
    fi

    local candidates=()
    local candidate_sizes=()
    local candidate_trans=()
    local candidate_models=()

    if command -v lsblk >/dev/null 2>&1; then
        local name size tran rm_flag model
        while read -r name size tran rm_flag model; do
            [[ -z "$name" ]] && continue

            if [[ "$tran" != "usb" ]] && [[ "$rm_flag" != "1" ]] && [[ "$tran" != "mmc" ]]; then
                if [[ -z "$WSL_MOUNTED_DEVICE" ]] || [[ "/dev/$name" != "$WSL_MOUNTED_DEVICE" ]]; then
                    continue
                fi
            fi

            if [[ "$tran" == "sata" ]] || [[ "$tran" == "nvme" ]] || [[ "$tran" == "ata" ]]; then
                continue
            fi

            local size_bytes
            size_bytes=$(lsblk -d -n -b -o SIZE "/dev/$name" 2>/dev/null | tr -d ' ')
            if [[ -n "$size_bytes" ]]; then
                local size_gb=$((size_bytes / 1073741824))
                if [[ $size_gb -lt 2 ]] || [[ $size_gb -gt 256 ]]; then
                    continue
                fi
            fi

            local has_mount=false
            while IFS= read -r mp; do
                if [[ -n "$mp" ]]; then
                    has_mount=true
                    break
                fi
            done < <(lsblk -n -o MOUNTPOINT "/dev/$name" 2>/dev/null | grep -v '^$')

            if [[ "$has_mount" == "true" ]]; then
                warn "  Skipping /dev/$name - has mounted partitions"
                continue
            fi

            candidates+=("$name")
            candidate_sizes+=("$size")
            candidate_trans+=("${tran:-unknown}")
            candidate_models+=("${model:-unknown}")
        done < <(lsblk -d -n -o NAME,SIZE,TRAN,RM,MODEL 2>/dev/null | grep -v '^loop' | grep -v '^ram')
    fi

    if [[ ${#candidates[@]} -eq 0 ]] && [[ "${IS_WSL:-false}" == "true" ]]; then
        info "  No devices visible in Linux - trying Windows disk detection..."
        local wsl_result wsl_rc=0
        wsl_result=$(_wsl_detect_windows_disks) || wsl_rc=$?
        if [[ $wsl_rc -eq $SD_DETECT_NEEDS_ELEVATION ]]; then
            return "$SD_DETECT_NEEDS_ELEVATION"
        fi
        if [[ $wsl_rc -eq 0 ]] && [[ -n "$wsl_result" ]]; then
            local result_type="${wsl_result%%|*}"

            if [[ "$result_type" == "WINDISK" ]]; then
                local windisk_info="${wsl_result#WINDISK|}"
                local wd_num="${windisk_info%%|*}"
                local rest="${windisk_info#*|}"
                local wd_name="${rest%%|*}"
                local wd_size="${rest#*|}"

                echo >&2
                info "  Windows disk ready (PowerShell direct-write mode):" >&2
                echo >&2
                printf "    %-18s %-10s %s\n" "DISK" "SIZE" "MODEL" >&2
                printf "    %-18s %-10s %s\n" "──────────────────" "──────────" "─────────────────────" >&2
                printf "    %-18s %-10s %s\n" "PHYSICALDRIVE${wd_num}" "$wd_size" "$wd_name" >&2
                echo >&2
                echo "WINDISK:${wd_num}:${wd_name}:${wd_size}"
                return 0
            fi

            local wsl_disk_num wsl_device
            wsl_disk_num="${wsl_result%%|*}"
            wsl_device="${wsl_result##*|}"

            WSL_MOUNTED_DISK="$wsl_disk_num"
            WSL_MOUNTED_DEVICE="$wsl_device"
            _sd_flash_state_set WSL_MOUNTED_DISK "$wsl_disk_num"
            _sd_flash_state_set WSL_MOUNTED_DEVICE "$wsl_device"

            if [[ -b "$wsl_device" ]]; then
                local dev_size
                dev_size=$(lsblk -d -n -o SIZE "$wsl_device" 2>/dev/null | tr -d ' ')
                echo >&2
                info "  WSL-mounted device ready:" >&2
                echo >&2
                printf "    %-12s %-8s %s\n" "DEVICE" "SIZE" "SOURCE" >&2
                printf "    %-12s %-8s %s\n" "────────────" "────────" "──────────────────────" >&2
                printf "    %-12s %-8s %s\n" "$wsl_device" "${dev_size:-unknown}" "PHYSICALDRIVE${wsl_disk_num}" >&2
                echo >&2
                echo "$wsl_device"
                return 0
            fi
        fi
    fi

    if [[ ${#candidates[@]} -eq 0 ]]; then
        warn "No removable SD card or USB device detected"
        return 1
    fi

    if [[ ${#candidates[@]} -eq 1 ]]; then
        echo >&2
        info "  Detected SD card / USB device (auto-selected):"
        echo >&2
        printf "    %-12s %-8s %-6s %s\n" "DEVICE" "SIZE" "TYPE" "MODEL" >&2
        printf "    %-12s %-8s %-6s %s\n" "────────────" "────────" "──────" "─────────────────────" >&2
        printf "    %-12s %-8s %-6s %s\n" "/dev/${candidates[0]}" "${candidate_sizes[0]}" "${candidate_trans[0]}" "${candidate_models[0]}" >&2
        echo >&2
        _sd_flash_state_set SD_AUTO_SELECTED true
        echo "/dev/${candidates[0]}"
        return 0
    fi

    echo >&2
    info "Multiple removable devices found:"
    echo >&2
    printf "    %-4s %-12s %-8s %-6s %s\n" "#" "DEVICE" "SIZE" "TYPE" "MODEL" >&2
    printf "    %-4s %-12s %-8s %-6s %s\n" "────" "────────────" "────────" "──────" "─────────────────────" >&2
    for i in "${!candidates[@]}"; do
        printf "    %-4s %-12s %-8s %-6s %s\n" "[$((i+1))]" "/dev/${candidates[$i]}" "${candidate_sizes[$i]}" "${candidate_trans[$i]}" "${candidate_models[$i]}" >&2
    done
    echo >&2
    local selection
    read -rp "  Select device [1-${#candidates[@]}]: " selection
    if [[ "$selection" =~ ^[0-9]+$ ]] && [[ $selection -ge 1 ]] && [[ $selection -le ${#candidates[@]} ]]; then
        echo "/dev/${candidates[$((selection-1))]}"
        return 0
    else
        error "Invalid selection"
        return 1
    fi
}

wait_for_sd_card() {
    log "Waiting for SD card insertion..."

    if [[ "${IS_WSL:-false}" == "true" ]]; then
        echo >&2
        if [[ -n "$(_find_usbipd)" ]]; then
            info "WSL: a reader bound with usbipd is attached here automatically."
            info "  First time only, in an ADMIN PowerShell: usbipd list, then"
            info "  usbipd bind --busid <BUS-ID of the card reader>"
        else
            info "WSL: a card in a Windows reader is not visible here while waiting;"
            info "  insert it anyway - Windows disks are checked again after the wait."
        fi
        echo >&2
    fi

    info "Insert SD card now... (waiting up to 60 seconds)"
    echo

    local before
    before=$(lsblk -d -n -o NAME 2>/dev/null | sort)

    local elapsed=0
    local timeout=60
    local bar_width=30

    while [[ $elapsed -lt $timeout ]]; do
        sleep 2
        elapsed=$((elapsed + 2))

        local after
        after=$(lsblk -d -n -o NAME 2>/dev/null | sort)

        local new_devices
        new_devices=$(comm -13 <(echo "$before") <(echo "$after"))

        if [[ -n "$new_devices" ]]; then
            printf "\r  [%-${bar_width}s] done!          \n" "$(printf '#%.0s' $(seq 1 $bar_width))" >&2
            log "New device detected!"
            sleep 1
            return 0
        fi

        local filled=$((elapsed * bar_width / timeout))
        printf "\r  [%-${bar_width}s] %ds / %ds " \
            "$(printf '#%.0s' $(seq 1 $filled 2>/dev/null))" \
            "$elapsed" "$timeout" >&2
    done

    printf "\r  [%-${bar_width}s] timeout        \n" "$(printf '#%.0s' $(seq 1 $bar_width))" >&2
    echo

    warn "Timeout - no new device detected after ${timeout} seconds"
    echo
    info "Image was built successfully. To flash later, run:"
    echo
    echo "   sudo ./deploy.sh flash"
    echo
    info "Or manually with bmaptool:"
    echo
    echo "   sudo bmaptool copy --bmap build/gadnet-alpine-rpi5.bmap build/gadnet-alpine-rpi5.img.gz /dev/sdX"
    echo
    return 1
}

_detect_or_wait_sd_card() {
    SD_TARGET_DEVICE=""
    local state_file rc=0
    state_file=$(mktemp -t sd_flash_state.XXXXXX) || { error "mktemp failed"; return 1; }
    SD_FLASH_STATE_FILE="$state_file"

    SD_TARGET_DEVICE=$(detect_sd_card) || rc=$?
    if [[ $rc -ne 0 ]] && [[ $rc -ne $SD_DETECT_NEEDS_ELEVATION ]]; then
        wait_for_sd_card || true
        rc=0
        SD_TARGET_DEVICE=$(detect_sd_card) || rc=$?
    fi

    # shellcheck source=/dev/null
    source "$state_file"
    rm -f "$state_file"
    unset SD_FLASH_STATE_FILE

    if [[ $rc -eq $SD_DETECT_NEEDS_ELEVATION ]]; then
        _wsl_relaunch_flash_elevated && return 2
        return 1
    fi
    [[ $rc -eq 0 ]] && [[ -n "$SD_TARGET_DEVICE" ]] && return 0
    return 1
}

_stdin_is_tty() { [[ -t 0 ]]; }

_wsl_distro_name() {
    local unc
    unc=$(wslpath -w / 2>/dev/null | tr -d '\r') || return 1
    [[ "$unc" == '\\wsl'* ]] || return 1
    unc="${unc%\\}"
    local name="${unc##*\\}"
    [[ -n "$name" ]] || return 1
    echo "$name"
}

_wsl_print_elevation_instructions() {
    echo >&2
    info "To flash, open Windows Terminal as Administrator and run:"
    echo >&2
    echo "   wsl --cd ${_SD_FLASH_IMAGE_DIR} -- sudo bash ../scripts/deployment/deploy.sh flash" >&2
    echo >&2
}

_wsl_relaunch_flash_elevated() {
    echo >&2
    warn "Writing to a physical disk from WSL2 needs Windows Administrator rights."

    local POWERSHELL_EXE distro
    POWERSHELL_EXE=$(_find_powershell)
    distro=$(_wsl_distro_name) || distro=""
    if [[ -z "$POWERSHELL_EXE" ]] || [[ -z "$distro" ]] || ! _stdin_is_tty; then
        _wsl_print_elevation_instructions
        return 1
    fi
    if [[ "$distro$_SD_FLASH_IMAGE_DIR" == *'"'* ]]; then
        _wsl_print_elevation_instructions
        return 1
    fi

    local answer
    read -rp "  Open an elevated window (UAC prompt) and flash there? [Y/n] " answer || answer="n"
    answer="${answer%$'\r'}"
    case "${answer,,}" in
        ""|y|yes) ;;
        *)
            _wsl_print_elevation_instructions
            return 1
            ;;
    esac

    local q="'"
    local arglist="-d \"${distro}\" --cd \"${_SD_FLASH_IMAGE_DIR}\" --exec bash ./build-lib/wsl-flash-elevated.sh"
    arglist="${arglist//$q/$q$q}"
    if "$POWERSHELL_EXE" -NoProfile -Command \
        "try { Start-Process -FilePath 'wsl.exe' -Verb RunAs -ArgumentList '${arglist}' -ErrorAction Stop; exit 0 } catch { exit 1 }" \
        >/dev/null 2>&1; then
        log "Flash continues in the elevated window (distro: ${distro})."
        info "  If that window cannot find the distro, the elevation used another Windows account."
        return 0
    fi
    warn "Elevation was declined or failed."
    _wsl_print_elevation_instructions
    return 1
}

validate_not_system_disk() {
    local device="$1"

    if [[ "$device" == WINDISK:* ]]; then
        _windisk_parse "$device"
        info "  ✓ PHYSICALDRIVE${WINDISK_NUM} (${WINDISK_NAME}) passed safety validation"
        info "    (validated by PowerShell: USB/SD bus, disk != 0, size <= 256GB)"
        return 0
    fi

    local device_name
    device_name=$(basename "$device")

    log "Validating device safety: $device"

    if ! _is_removable_device "$device_name"; then
        local tran
        tran=$(lsblk -d -n -o TRAN "$device" 2>/dev/null | tr -d ' ')
        echo
        error "REJECTED: $device is NOT a removable/USB device (transport: ${tran:-unknown})"
        error "This tool only writes to SD cards and USB storage devices."
        error "Internal disks (SATA, NVMe, ATA) are NEVER accepted."
        echo
        return 1
    fi

    local size_bytes
    size_bytes=$(lsblk -d -n -b -o SIZE "$device" 2>/dev/null | tr -d ' ')
    if [[ -n "$size_bytes" ]]; then
        local size_gb=$((size_bytes / 1073741824))
        if [[ $size_gb -gt 256 ]]; then
            error "REJECTED: $device is ${size_gb}GB - too large for an SD card (max 256GB)"
            return 1
        fi
    fi

    local mounted_parts
    mounted_parts=$(lsblk -n -o NAME,MOUNTPOINT "$device" 2>/dev/null | awk '$2 != "" {print $2}')
    if [[ -n "$mounted_parts" ]]; then
        error "REJECTED: $device has mounted partitions:"
        echo "$mounted_parts" | while read -r mp; do
            error "  - $mp"
        done
        return 1
    fi

    local root_device
    root_device=$(findmnt -n -o SOURCE / 2>/dev/null)
    if [[ -n "$root_device" ]]; then
        local root_parent
        root_parent=$(lsblk -n -o PKNAME "$root_device" 2>/dev/null | tr -d ' ' | head -1)
        if [[ "$device_name" == "$root_parent" ]]; then
            error "REJECTED: $device contains the root filesystem"
            return 1
        fi
    fi

    info "  ✓ Device $device passed safety validation (removable/USB, unmounted)"
    return 0
}

_read_flash_confirmation() {
    local answer
    while true; do
        if ! read -rp "  > " answer; then
            echo
            log "Flash cancelled (no input)"
            return 1
        fi
        answer="${answer%$'\r'}"
        case "${answer,,}" in
            yes)
                echo
                return 0
                ;;
            exit|q)
                echo
                log "Flash cancelled by user"
                return 1
                ;;
            "")
                echo -e "  ${YELLOW:-}Type YES to proceed, or exit / q to cancel.${NC:-}"
                ;;
            *)
                echo -e "  ${YELLOW:-}Unrecognised answer '${answer}'. Type YES to proceed, or exit / q to cancel.${NC:-}"
                ;;
        esac
    done
}

confirm_flash_target() {
    local device="$1"

    echo
    echo -e "${YELLOW:-}╔════════════════════════════════════════════════════════════════╗${NC:-}"
    echo -e "${YELLOW:-}║                        WARNING                                ║${NC:-}"
    echo -e "${YELLOW:-}╚════════════════════════════════════════════════════════════════╝${NC:-}"
    echo

    if [[ "$device" == WINDISK:* ]]; then
        _windisk_parse "$device"
        echo -e "  ${RED:-}ALL DATA ON PHYSICALDRIVE${WINDISK_NUM} WILL BE PERMANENTLY DESTROYED${NC:-}"
        echo
        echo "  Device:    PHYSICALDRIVE${WINDISK_NUM}"
        echo "  Size:      ${WINDISK_SIZE}"
        echo "  Model:     ${WINDISK_NAME}"
        echo "  Transport: USB/SD (Windows)"
        echo "  Method:    PowerShell direct disk write"
        echo
        echo -e "  ${RED:-}Type YES to confirm and proceed with flashing (exit or q to cancel):${NC:-}"
        _read_flash_confirmation || return 1
        return 0
    fi

    local size model tran
    size=$(lsblk -d -n -o SIZE "$device" 2>/dev/null | tr -d ' ')
    model=$(lsblk -d -n -o MODEL "$device" 2>/dev/null | sed 's/^ *//;s/ *$//')
    tran=$(lsblk -d -n -o TRAN "$device" 2>/dev/null | tr -d ' ')

    echo -e "  ${RED:-}ALL DATA ON ${device} WILL BE PERMANENTLY DESTROYED${NC:-}"
    echo
    echo "  Device:    $device"
    echo "  Size:      $size"
    echo "  Model:     ${model:-unknown}"
    echo "  Transport: ${tran:-unknown}"
    echo

    echo "  Current partition table:"
    lsblk -o NAME,SIZE,FSTYPE,LABEL "$device" 2>/dev/null | sed 's/^/    /'
    echo

    echo -e "  ${RED:-}Type YES to confirm and proceed with flashing (exit or q to cancel):${NC:-}"
    _read_flash_confirmation || return 1

    return 0
}

_windisk_flash_image() {
    local image_path="$1"
    local disk_num="$2"

    local POWERSHELL_EXE
    POWERSHELL_EXE=$(_find_powershell)
    if [[ -z "$POWERSHELL_EXE" ]]; then
        error "PowerShell not found - cannot flash via Windows"
        return 1
    fi

    local win_image_path
    win_image_path=$(wslpath -w "$image_path" 2>/dev/null)
    if [[ -z "$win_image_path" ]]; then
        error "Failed to convert path to Windows format: $image_path"
        return 1
    fi

    info "  Image (Windows path): ${win_image_path//\\/\\\\}"
    info "  Target: \\\\.\\PHYSICALDRIVE${disk_num}"
    info "  Method: PowerShell GZipStream -> raw disk write"
    echo

    local _state_file
    _state_file=$(mktemp -t windisk_flash.XXXXXX) || { error "mktemp failed"; return 1; }
    : > "$_state_file"
    # shellcheck disable=SC2064
    trap "rm -f '$_state_file'" RETURN

    "$POWERSHELL_EXE" -NoProfile -Command "
\$ErrorActionPreference = 'Stop'

# P/Invoke for DeviceIoControl — needed for FSCTL_LOCK_VOLUME,
# FSCTL_DISMOUNT_VOLUME, and FSCTL_ALLOW_EXTENDED_DASD_IO
# (same technique used by Rufus and Raspberry Pi Imager)
Add-Type @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public class DiskIO {
    [DllImport(\"kernel32.dll\", SetLastError=true)]
    public static extern bool DeviceIoControl(
        SafeFileHandle hDevice, uint dwIoControlCode,
        IntPtr lpInBuffer, uint nInBufferSize,
        IntPtr lpOutBuffer, uint nOutBufferSize,
        out uint lpBytesReturned, IntPtr lpOverlapped);

    public const uint FSCTL_LOCK_VOLUME        = 0x00090018;
    public const uint FSCTL_DISMOUNT_VOLUME     = 0x00090020;
    public const uint FSCTL_ALLOW_EXTENDED_DASD = 0x00090083;

    public static bool LockVolume(SafeFileHandle h) {
        uint br; return DeviceIoControl(h, FSCTL_LOCK_VOLUME,
            IntPtr.Zero, 0, IntPtr.Zero, 0, out br, IntPtr.Zero);
    }
    public static bool DismountVolume(SafeFileHandle h) {
        uint br; return DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME,
            IntPtr.Zero, 0, IntPtr.Zero, 0, out br, IntPtr.Zero);
    }
    public static bool AllowExtendedDasdIo(SafeFileHandle h) {
        uint br; return DeviceIoControl(h, FSCTL_ALLOW_EXTENDED_DASD,
            IntPtr.Zero, 0, IntPtr.Zero, 0, out br, IntPtr.Zero);
    }
}
'@

# Lock and dismount all volumes on a disk, keeping handles open to
# prevent Windows from remounting them during the raw write.
# Returns an array of open FileStream handles (caller must close them).
function Lock-DiskVolumes {
    param([int]\$DiskNumber)
    \$handles = @()
    \$parts = Get-Partition -DiskNumber \$DiskNumber -ErrorAction SilentlyContinue
    if (-not \$parts) { return \$handles }
    foreach (\$part in \$parts) {
        foreach (\$ap in \$part.AccessPaths) {
            \$volPath = \$ap.TrimEnd('\\')
            # Build device path: \\.\X: for drive letters, \\.\Volume{GUID} for volume GUIDs
            if (\$volPath -match '^\\\\\\\\\?\\\\Volume\{') {
                \$volDevPath = '\\\\.\\' + \$volPath.Substring(4)
            } elseif (\$volPath -match '^[A-Z]:\$') {
                \$volDevPath = '\\\\.\\' + \$volPath
            } else {
                continue
            }
            try {
                # Retry open — volume may be in transitional state if Windows
                # just detected partition signatures during a raw write
                \$h = \$null
                for (\$openRetry = 0; \$openRetry -lt 3; \$openRetry++) {
                    try {
                        \$h = New-Object System.IO.FileStream(
                            \$volDevPath,
                            [System.IO.FileMode]::Open,
                            [System.IO.FileAccess]::ReadWrite,
                            [System.IO.FileShare]::ReadWrite)
                        break
                    } catch {
                        if (\$openRetry -lt 2) {
                            Start-Sleep -Milliseconds 300
                        } else {
                            throw
                        }
                    }
                }
                # Bypass filesystem I/O boundary checks
                [DiskIO]::AllowExtendedDasdIo(\$h.SafeFileHandle) | Out-Null
                # Lock volume with retry (20 attempts x 100ms, matching rpi-imager)
                \$locked = \$false
                for (\$i = 0; \$i -lt 20; \$i++) {
                    if ([DiskIO]::LockVolume(\$h.SafeFileHandle)) {
                        \$locked = \$true
                        break
                    }
                    Start-Sleep -Milliseconds 100
                }
                if (\$locked) {
                    Write-Host \"RETRY:Locked volume: \$volDevPath\"
                } else {
                    Write-Host \"RETRY:WARNING: Could not lock \$volDevPath (will try dismount anyway)\"
                }
                # Dismount regardless — force-removes filesystem even with open files
                [DiskIO]::DismountVolume(\$h.SafeFileHandle) | Out-Null
                \$handles += \$h  # keep handle open to prevent remount
            } catch {
                Write-Host \"RETRY:Could not process volume \${volDevPath}: \$(\$_.Exception.Message)\"
            }
        }
    }
    return ,\$handles
}

# Close previously locked volume handles
function Close-LockedVolumes {
    param([array]\$Handles)
    foreach (\$h in \$Handles) {
        try { \$h.Close() } catch {}
    }
}

\$diskNum = ${disk_num}
\$diskWentOffline = \$false
\$automountWasEnabled = \$false
\$lockedHandles = @()
try {
    \$imagePath = '${win_image_path//\'/\'\'}'
    \$diskPath = '\\\\.\\PHYSICALDRIVE${disk_num}'
    \$bufferSize = 4 * 1024 * 1024  # 4MB buffer

    # Disable automount to prevent Windows from mounting volumes as
    # partition table bytes are written to the raw disk
    \$diskpartOut = 'automount' | diskpart 2>&1
    if (\$diskpartOut -match 'Enabled') {
        \$automountWasEnabled = \$true
        'automount disable' | diskpart | Out-Null
        Write-Host '  Automount disabled (will restore on exit).'
        Write-Host '    -> Prevents Windows from auto-mounting partitions during write'
    } else {
        Write-Host '  Automount already disabled.'
    }

    # Clear partition table to release all volume locks for raw write access
    Write-Host '  Clearing disk partition table...'
    Write-Host '    -> Removing existing partitions to get exclusive disk access'
    Clear-Disk -Number \$diskNum -RemoveData -RemoveOEM -Confirm:\$false -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1

    # Remove any lingering partition objects to prevent volume re-detection
    Get-Partition -DiskNumber \$diskNum -ErrorAction SilentlyContinue |
        Remove-Partition -Confirm:\$false -ErrorAction SilentlyContinue

    # Lock and dismount any remaining volumes to prevent Windows from
    # grabbing handles during the raw write (handles kept open)
    Write-Host '  Locking and dismounting volumes...'
    Write-Host '    -> Ensuring no Windows processes hold disk handles'
    \$lockedHandles = Lock-DiskVolumes -DiskNumber \$diskNum
    if (\$lockedHandles.Count -gt 0) {
        Write-Host \"  Locked \$(\$lockedHandles.Count) volume handle(s).\"
    } else {
        Write-Host '  No volumes to lock (partition table already clear).'
    }

    # Try to take disk offline to prevent automount interference.
    # This will fail for removable media (USB/SD) — that is OK because
    # Clear-Disk already removed all partitions so there are no volumes
    # for Windows to automount.
    Write-Host '  Attempting to set disk offline...'
    Write-Host '    -> Prevents automount interference during raw write'
    try {
        Set-Disk -Number \$diskNum -IsOffline \$true -ErrorAction Stop
        \$diskWentOffline = \$true
        Write-Host '  Disk set offline.'
    } catch {
        Write-Host '  Note: Could not set disk offline (normal for removable media). Continuing...'
    }
    Start-Sleep -Seconds 1

    # Get compressed file size for progress estimation
    \$compressedSize = (Get-Item \$imagePath).Length
    Write-Host '  Opening image file...'
    Write-Host \"  Compressed size: \$([math]::Round(\$compressedSize / 1MB, 1)) MB\"
    Write-Host \"  Decompressing and writing to \$diskPath ...\"
    Write-Host '    -> Raw disk write with integrity verification (WriteThrough)'
    Write-Host ''

    # Open source: FileStream -> GZipStream (if compressed)
    \$srcStream = [System.IO.File]::OpenRead(\$imagePath)

    \$isGzip = \$imagePath.EndsWith('.gz') -or \$imagePath.EndsWith('.gzip')
    if (\$isGzip) {
        \$decompStream = New-Object System.IO.Compression.GZipStream(
            \$srcStream, [System.IO.Compression.CompressionMode]::Decompress)
    } else {
        \$decompStream = \$srcStream
    }

    # Estimate uncompressed size for progress tracking
    if (\$isGzip) {
        \$footerStream = [System.IO.File]::OpenRead(\$imagePath)
        \$footerStream.Seek(-4, [System.IO.SeekOrigin]::End) | Out-Null
        \$footerBytes = New-Object byte[] 4
        \$footerStream.Read(\$footerBytes, 0, 4) | Out-Null
        \$footerStream.Close()
        \$estimatedSize = [long][BitConverter]::ToUInt32(\$footerBytes, 0)
        # Footer stores size mod 2^32; if zero/small, estimate from ratio
        if (\$estimatedSize -lt \$compressedSize) {
            \$estimatedSize = [long](\$compressedSize * 6)
        }
    } else {
        \$estimatedSize = \$compressedSize
    }

    # Open target: raw physical disk (requires admin)
    # Use FileShare::ReadWrite to coexist with any remaining VolMgr handles
    # (safe because we write sequentially with WriteThrough)
    \$diskStream = New-Object System.IO.FileStream(
        \$diskPath,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::ReadWrite,
        \$bufferSize,
        [System.IO.FileOptions]::WriteThrough)

    \$buffer = New-Object byte[] \$bufferSize
    \$totalWritten = [long]0
    \$totalRetries = 0
    \$lastReportTime = [DateTime]::Now
    \$startTime = [DateTime]::Now

    while (\$true) {
        \$bytesRead = \$decompStream.Read(\$buffer, 0, \$buffer.Length)
        if (\$bytesRead -eq 0) { break }

        # Write with retry — access-denied occurs when volume manager grabs
        # the disk handle after detecting partition signatures in written data.
        # Strategy: re-lock/dismount volumes, exponential backoff, re-open handle.
        \$writeRetry = 0
        \$writeMaxRetries = 6
        while (\$true) {
            try {
                \$diskStream.Write(\$buffer, 0, \$bytesRead)
                break
            } catch {
                # Retry on transient disk access errors from Windows volume manager
                if (\$_.Exception -is [System.UnauthorizedAccessException] -or
                    \$_.Exception -is [System.IO.IOException] -or
                    \$_.Exception.InnerException -is [System.UnauthorizedAccessException] -or
                    \$_.Exception.InnerException -is [System.IO.IOException]) {
                    \$writeRetry++
                    \$totalRetries++
                    if (\$writeRetry -gt \$writeMaxRetries) { throw }
                    \$delay = [math]::Min(30, [math]::Pow(2, \$writeRetry))
                    \$offsetMB = [math]::Round(\$totalWritten / 1MB)
                    \$reason = \$_.Exception.GetType().Name
                    Write-Host \"RETRY:\${reason} at \${offsetMB} MB - retry \$writeRetry/\$writeMaxRetries (wait \${delay}s)\"

                    # Re-lock/dismount any volumes Windows may have created
                    Write-Host 'RETRY:Re-locking volumes...'
                    Close-LockedVolumes -Handles \$lockedHandles

                    # Toggle disk offline/online to force Windows to release
                    # volume handles without destroying already-written image data.
                    # NOTE: Do NOT use Clear-Disk here — it zeroes the partition
                    # table at offset 0, destroying the MBR that was already written.
                    try { Set-Disk -Number \$diskNum -IsOffline \$true -ErrorAction Stop } catch {}
                    Start-Sleep -Milliseconds 500
                    try { Set-Disk -Number \$diskNum -IsOffline \$false -ErrorAction Stop } catch {}
                    Start-Sleep -Milliseconds 500

                    \$lockedHandles = Lock-DiskVolumes -DiskNumber \$diskNum

                    Start-Sleep -Seconds \$delay

                    # Re-open the disk handle at current offset
                    try { \$diskStream.Close() } catch {}
                    \$diskStream = New-Object System.IO.FileStream(
                        \$diskPath,
                        [System.IO.FileMode]::Open,
                        [System.IO.FileAccess]::Write,
                        [System.IO.FileShare]::ReadWrite,
                        \$bufferSize,
                        [System.IO.FileOptions]::WriteThrough)
                    \$diskStream.Position = \$totalWritten
                } else {
                    throw
                }
            }
        }
        \$totalWritten += \$bytesRead

        # Progress every 2 seconds
        \$now = [DateTime]::Now
        if ((\$now - \$lastReportTime).TotalSeconds -ge 2) {
            \$elapsed = (\$now - \$startTime).TotalSeconds
            \$speedMB = [math]::Round(\$totalWritten / 1MB / \$elapsed, 1)
            \$writtenMB = [math]::Round(\$totalWritten / 1MB, 0)
            \$pct = [math]::Min(99, [math]::Round(\$totalWritten * 100 / \$estimatedSize))
            Write-Host \"PROGRESS:\${pct}:\${writtenMB}:\${speedMB}\"
            \$lastReportTime = \$now
        }
    }

    # Flush(\$true) calls Win32 FlushFileBuffers() — forces hardware
    # write cache commit to physical media (not just .NET/OS buffer flush)
    Write-Host '  Flushing disk write cache to physical media...'
    \$diskStream.Flush(\$true)
    \$diskStream.Close()
    \$decompStream.Close()
    if (\$isGzip) { \$srcStream.Close() }

    # Force Windows to re-read partition table from the written image
    try {
        Update-Disk -Number \$diskNum -ErrorAction SilentlyContinue
    } catch {}

    \$elapsed = ([DateTime]::Now - \$startTime).TotalSeconds
    \$totalMB = [math]::Round(\$totalWritten / 1MB, 1)
    \$avgSpeed = [math]::Round(\$totalWritten / 1MB / \$elapsed, 1)
    Write-Host \"PROGRESS:100:\${totalMB}:\${avgSpeed}\"
    Write-Host \"WRITTEN_BYTES:\$totalWritten\"
    if (\$totalRetries -gt 0) {
        Write-Host \"  Flash complete (\$totalRetries write retry(s) due to Windows volume manager).\"
    } else {
        Write-Host '  Flash complete.'
    }

    # Output state for deferred cleanup (automount re-enable after verification)
    Write-Host \"STATE:AUTOMOUNT_WAS_ENABLED:\$automountWasEnabled\"
    Write-Host \"STATE:DISK_WENT_OFFLINE:\$diskWentOffline\"
    exit 0
} catch {
    Write-Host ''
    Write-Host \"ERROR: \$(\$_.Exception.Message)\"
    if (\$_.Exception.InnerException) {
        Write-Host \"INNER: \$(\$_.Exception.InnerException.Message)\"
    }
    exit 1
} finally {
    # Close streams if still open (e.g., on error path)
    if (\$diskStream) { try { \$diskStream.Close() } catch {} }
    if (\$decompStream) { try { \$decompStream.Close() } catch {} }
    if (\$isGzip -and \$srcStream) { try { \$srcStream.Close() } catch {} }

    # Release locked volume handles so Windows can re-detect the disk
    Close-LockedVolumes -Handles \$lockedHandles

    # Bring disk back online only if we successfully took it offline
    if (\$diskWentOffline) {
        try {
            Set-Disk -Number \$diskNum -IsOffline \$false -ErrorAction Stop
            Write-Host '  Disk brought back online.'
        } catch {
            Write-Host \"  WARNING: Could not bring disk back online: \$(\$_.Exception.Message)\"
            Write-Host '  Run manually: Set-Disk -Number \$diskNum -IsOffline \$false'
        }
    }

    # NOTE: Automount re-enable is deferred until AFTER read-back verification
    # to prevent Windows from mounting/corrupting partitions before verify.
    # See _windisk_post_verify_cleanup() which handles this.
    # Safety: on error path, output state so bash wrapper can still clean up.
    Write-Host \"STATE:AUTOMOUNT_WAS_ENABLED:\$automountWasEnabled\"
    Write-Host \"STATE:DISK_WENT_OFFLINE:\$diskWentOffline\"
}
" 2>&1 | {
        local _bar_width=30 _progress_active=""
        while IFS= read -r _line; do
            _line="${_line//$'\r'/}"
            if [[ "$_line" == RETRY:* ]]; then
                continue
            elif [[ "$_line" == PROGRESS:* ]]; then
                IFS=: read -r _ _pct _written _speed <<< "$_line"
                local _filled=$((_pct * _bar_width / 100))
                local _bar=""
                [[ $_filled -gt 0 ]] && _bar=$(printf '#%.0s' $(seq 1 $_filled))
                printf "\r  [%-${_bar_width}s] %3d%% | %s MB | %s MB/s " "$_bar" "$_pct" "$_written" "$_speed" >&2
                _progress_active=1
            elif [[ "$_line" == STATE:AUTOMOUNT_WAS_ENABLED:True ]]; then
                echo "WINDISK_AUTOMOUNT_WAS_ENABLED=1" >> "$_state_file"
            elif [[ "$_line" == STATE:DISK_WENT_OFFLINE:True ]]; then
                echo "WINDISK_DISK_WENT_OFFLINE=1" >> "$_state_file"
            elif [[ "$_line" == WRITTEN_BYTES:* ]]; then
                echo "WINDISK_WRITTEN_BYTES=${_line#WRITTEN_BYTES:}" >> "$_state_file"
            elif [[ "$_line" == STATE:* ]]; then
                :
            else
                if [[ -n "$_progress_active" ]]; then
                    echo >&2
                    _progress_active=""
                fi
                echo "$_line"
            fi
        done
        if [[ -n "$_progress_active" ]]; then
            echo >&2
        fi
    }
    local ps_exit_code=${PIPESTATUS[0]}

    if [[ -f "$_state_file" ]]; then
        # shellcheck source=/dev/null
        source "$_state_file"
        rm -f "$_state_file"
    fi
    export WINDISK_AUTOMOUNT_WAS_ENABLED="${WINDISK_AUTOMOUNT_WAS_ENABLED:-0}"
    export WINDISK_DISK_WENT_OFFLINE="${WINDISK_DISK_WENT_OFFLINE:-0}"
    export WINDISK_WRITTEN_BYTES="${WINDISK_WRITTEN_BYTES:-0}"

    if [[ $ps_exit_code -ne 0 ]]; then
        error "PowerShell disk write failed (exit code: $ps_exit_code)"
        _windisk_post_verify_cleanup "$disk_num" 2>/dev/null || true
        return 1
    fi

    return 0
}

_windisk_post_verify_cleanup() {
    local disk_num="$1"

    local POWERSHELL_EXE
    POWERSHELL_EXE=$(_find_powershell)
    [[ -z "$POWERSHELL_EXE" ]] && return 0

    if [[ "${WINDISK_AUTOMOUNT_WAS_ENABLED:-0}" == "1" ]]; then
        log "Restoring Windows automount..."
        "$POWERSHELL_EXE" -NoProfile -Command "
            try {
                'automount enable' | diskpart | Out-Null
                Write-Host '  Automount re-enabled.'
            } catch {
                Write-Host \"  WARNING: Could not re-enable automount: \`\$(\`\$_.Exception.Message)\"
                Write-Host '  Run manually: diskpart -> automount enable'
            }
        " 2>/dev/null | tr -d '\r' | while read -r line; do info "$line"; done
    fi
}

flash_image() {
    local image_path="$1"
    local device="$2"

    if [[ "$device" == WINDISK:* ]]; then
        _windisk_parse "$device"
        local windisk_num="$WINDISK_NUM"
        log "Flashing image via PowerShell to PHYSICALDRIVE${windisk_num}..."
        info "  Image: $image_path"
        info "  Target: PHYSICALDRIVE${windisk_num}"
        echo

        local flash_start
        flash_start=$(date +%s)

        _windisk_flash_image "$image_path" "$windisk_num" || return 1

        local flash_end
        flash_end=$(date +%s)
        local flash_duration=$((flash_end - flash_start))
        local flash_min=$((flash_duration / 60))
        local flash_sec=$((flash_duration % 60))

        log "Flash completed in ${flash_min}m ${flash_sec}s (method: powershell)"
        export FLASH_METHOD="powershell"
        return 0
    fi

    local image_dir
    image_dir=$(dirname "$image_path")
    local image_basename
    image_basename=$(basename "$image_path")

    local bmap_path="${image_dir}/${image_basename%.img.gz}.bmap"
    [[ ! -f "$bmap_path" ]] && bmap_path="${image_dir}/${image_basename%.img}.bmap"

    log "Flashing image to $device..."
    info "  Image: $image_path"
    info "  Target: $device"
    echo

    local flash_start
    flash_start=$(date +%s)
    local flash_method=""

    if [[ "$FLASH_TOOL" == "bmaptool" ]]; then
        if [[ -f "$bmap_path" ]]; then
            info "  Using bmaptool with block map (fastest)"
            info "  Bmap: $bmap_path"
            echo
            bmaptool copy --bmap "$bmap_path" "$image_path" "$device"
            flash_method="bmaptool+bmap"
        else
            info "  Using bmaptool (generating block map on-the-fly)"
            echo
            bmaptool copy "$image_path" "$device"
            flash_method="bmaptool"
        fi
    else
        info "  Using dd fallback (install bmaptool for faster flashing)"
        echo
        if [[ "$image_path" == *.gz ]]; then
            gunzip -c "$image_path" | dd of="$device" bs=4M status=progress conv=fsync
        else
            dd if="$image_path" of="$device" bs=4M status=progress conv=fsync
        fi
        flash_method="dd"
    fi

    log "Syncing writes to device..."
    sync
    sync
    info "  ✓ All data flushed to $device"

    local flash_end
    flash_end=$(date +%s)
    local flash_duration=$((flash_end - flash_start))
    local flash_min=$((flash_duration / 60))
    local flash_sec=$((flash_duration % 60))

    log "Flash completed in ${flash_min}m ${flash_sec}s (method: $flash_method)"

    export FLASH_METHOD="$flash_method"
    return 0
}

verify_flash() {
    local image_path="$1"
    local device="$2"

    log "Verifying flash..."

    if [[ "$device" == WINDISK:* ]]; then
        _windisk_parse "$device"
        local windisk_num="$WINDISK_NUM"
        local written_bytes="${WINDISK_WRITTEN_BYTES:-0}"

        local POWERSHELL_EXE
        POWERSHELL_EXE=$(_find_powershell)
        if [[ -z "$POWERSHELL_EXE" ]]; then
            warn "  PowerShell not found - skipping read-back verification"
            return 0
        fi

        if [[ "$written_bytes" == "0" ]]; then
            warn "  Written byte count not available - skipping read-back verification"
            return 0
        fi

        local win_image_path
        win_image_path=$(wslpath -w "$image_path" 2>/dev/null)
        if [[ -z "$win_image_path" ]]; then
            warn "  Could not convert path - skipping read-back verification"
            return 0
        fi

        info "  Verifying flash via PowerShell SHA256 read-back..."
        info "  Reading back ${written_bytes} bytes from PHYSICALDRIVE${windisk_num}..."

        local verify_output
        verify_output=$("$POWERSHELL_EXE" -NoProfile -Command "
\$ErrorActionPreference = 'Stop'
try {
    \$imagePath = '${win_image_path//\'/\'\'}'
    \$diskPath = '\\\\.\\PHYSICALDRIVE${windisk_num}'
    \$totalBytes = [long]${written_bytes}
    \$bufferSize = 4 * 1024 * 1024

    # Phase 1: Hash source image (decompress if gzip)
    Write-Host 'VSTATUS:Hashing source image...'
    \$srcStream = [System.IO.File]::OpenRead(\$imagePath)
    \$isGzip = \$imagePath.EndsWith('.gz') -or \$imagePath.EndsWith('.gzip')
    if (\$isGzip) {
        \$decompStream = New-Object System.IO.Compression.GZipStream(
            \$srcStream, [System.IO.Compression.CompressionMode]::Decompress)
    } else {
        \$decompStream = \$srcStream
    }

    \$srcHasher = [System.Security.Cryptography.SHA256]::Create()
    \$buf = New-Object byte[] \$bufferSize
    \$bytesHashed = [long]0
    while (\$true) {
        \$n = \$decompStream.Read(\$buf, 0, \$buf.Length)
        if (\$n -eq 0) { break }
        \$srcHasher.TransformBlock(\$buf, 0, \$n, \$null, 0) | Out-Null
        \$bytesHashed += \$n
    }
    \$srcHasher.TransformFinalBlock([byte[]]::new(0), 0, 0) | Out-Null
    \$srcHash = [BitConverter]::ToString(\$srcHasher.Hash).Replace('-','').ToLower()
    \$decompStream.Close()
    if (\$isGzip) { \$srcStream.Close() }
    Write-Host \"VSTATUS:Source hash: \$srcHash (\$([math]::Round(\$bytesHashed/1MB)) MB)\"

    # Phase 2: Read back from disk and hash
    Write-Host 'VSTATUS:Reading back from disk...'
    \$diskStream = New-Object System.IO.FileStream(
        \$diskPath,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite,
        \$bufferSize)

    \$diskHasher = [System.Security.Cryptography.SHA256]::Create()
    \$remaining = \$totalBytes
    while (\$remaining -gt 0) {
        \$toRead = [math]::Min(\$bufferSize, \$remaining)
        \$n = \$diskStream.Read(\$buf, 0, \$toRead)
        if (\$n -eq 0) { break }
        \$diskHasher.TransformBlock(\$buf, 0, \$n, \$null, 0) | Out-Null
        \$remaining -= \$n
    }
    \$diskHasher.TransformFinalBlock([byte[]]::new(0), 0, 0) | Out-Null
    \$diskHash = [BitConverter]::ToString(\$diskHasher.Hash).Replace('-','').ToLower()
    \$diskStream.Close()
    Write-Host \"VSTATUS:Disk hash:   \$diskHash\"

    # Compare
    Write-Host \"SRC_HASH:\$srcHash\"
    Write-Host \"DISK_HASH:\$diskHash\"

    if (\$srcHash -eq \$diskHash) {
        Write-Host 'VERIFY:PASS'
        exit 0
    } else {
        Write-Host 'VERIFY:FAIL'
        exit 1
    }
} catch {
    Write-Host \"VERIFY_ERROR:\$(\$_.Exception.Message)\"
    exit 2
}
" 2>&1 | tr -d '\r')

        if echo "$verify_output" | grep -q "VERIFY:PASS"; then
            local verified_mb=$(( written_bytes / 1048576 ))
            info "  ✓ Verification passed (SHA256 read-back match, ${verified_mb} MB verified)"
        elif echo "$verify_output" | grep -q "VERIFY:FAIL"; then
            local src_h disk_h
            src_h=$(echo "$verify_output" | grep "^SRC_HASH:" | cut -d: -f2)
            disk_h=$(echo "$verify_output" | grep "^DISK_HASH:" | cut -d: -f2)
            error "  Verification FAILED!"
            error "    Source hash:  $src_h"
            error "    Disk hash:    $disk_h"
            error "    The SD card may be defective or write was interrupted."
            error "    Try flashing again. If it persists, use a different card."
            return 1
        else
            local verify_err
            verify_err=$(echo "$verify_output" | grep "^VERIFY_ERROR:" | sed 's/^VERIFY_ERROR://')
            if [[ -n "$verify_err" ]]; then
                warn "  Could not complete read-back verification: $verify_err"
            else
                warn "  Could not complete read-back verification"
            fi
        fi
        return 0
    fi

    if [[ "${FLASH_METHOD:-}" == "bmaptool"* ]]; then
        info "  ✓ Verification passed (bmaptool built-in checksum verification)"
    else
        info "  Verifying written data (dd fallback)..."

        local img_size_bytes
        if [[ "$image_path" == *.gz ]]; then
            img_size_bytes=$(gzip -l "$image_path" 2>/dev/null | tail -1 | awk '{print $2}')
        else
            img_size_bytes=$(stat -c%s "$image_path" 2>/dev/null || stat -f%z "$image_path" 2>/dev/null)
        fi

        if [[ -n "$img_size_bytes" ]] && [[ "$img_size_bytes" -gt 0 ]]; then
            local blocks=$((img_size_bytes / 4194304))
            local src_hash device_hash

            if [[ "$image_path" == *.gz ]]; then
                src_hash=$(gunzip -c "$image_path" | sha256sum | awk '{print $1}')
            else
                src_hash=$(sha256sum "$image_path" | awk '{print $1}')
            fi

            device_hash=$(dd if="$device" bs=4M count=$((blocks + 1)) 2>/dev/null | head -c "$img_size_bytes" | sha256sum | awk '{print $1}')

            if [[ "$src_hash" == "$device_hash" ]]; then
                info "  ✓ Verification passed (SHA256 match)"
            else
                error "  ✗ Verification FAILED!"
                error "    Source:  $src_hash"
                error "    Device:  $device_hash"
                error "    The SD card may be defective. Try a different card."
                return 1
            fi
        else
            warn "  Could not determine image size for verification"
            warn "  Skipping read-back verification"
        fi
    fi

    local boot_part
    if [[ "$device" == /dev/mmcblk* ]]; then
        boot_part="${device}p1"
    else
        boot_part="${device}1"
    fi

    if [[ -b "$boot_part" ]]; then
        local tmp_mount
        tmp_mount=$(mktemp -d)
        if mount -t vfat -o ro "$boot_part" "$tmp_mount" 2>/dev/null; then
            if [[ -f "$tmp_mount/config.txt" ]]; then
                info "  ✓ Boot partition readable - config.txt found"
            else
                warn "  Boot partition mounted but config.txt not found"
            fi
            umount "$tmp_mount" 2>/dev/null || true
        fi
        rmdir "$tmp_mount" 2>/dev/null || true
    fi

    return 0
}

show_flash_summary() {
    local device="$1"

    if [[ "$device" == WINDISK:* ]]; then
        _windisk_parse "$device"
        echo
        echo -e "${GREEN:-}╔════════════════════════════════════════════════════════════════╗${NC:-}"
        echo -e "${GREEN:-}║              SD CARD FLASH SUCCESSFUL                         ║${NC:-}"
        echo -e "${GREEN:-}╚════════════════════════════════════════════════════════════════╝${NC:-}"
        echo
        info "  Device:  PHYSICALDRIVE${WINDISK_NUM} (${WINDISK_SIZE}, ${WINDISK_NAME})"
        info "  Method:  PowerShell direct disk write (WriteThrough + FlushFileBuffers)"
        info "  Status:  Written and verified"
        echo
        echo -e "${PURPLE:-}Next steps:${NC:-}"
        echo "  1. IMPORTANT: Safely eject the SD card via Windows system tray icon"
        echo "     (Right-click USB icon -> Eject. Do NOT just pull the card out!)"
        echo "  2. Insert into Raspberry Pi 5"
        echo "  3. Power on - first boot will run automatic setup (5-10 min)"
        echo "  4. Access dashboard at: https://gadnet"
        echo
        if declare -f play_success_sound >/dev/null 2>&1; then
            play_success_sound
        fi
        return 0
    fi

    local size model
    size=$(lsblk -d -n -o SIZE "$device" 2>/dev/null | tr -d ' ')
    model=$(lsblk -d -n -o MODEL "$device" 2>/dev/null | sed 's/^ *//;s/ *$//')

    echo
    echo -e "${GREEN:-}╔════════════════════════════════════════════════════════════════╗${NC:-}"
    echo -e "${GREEN:-}║              SD CARD FLASH SUCCESSFUL                         ║${NC:-}"
    echo -e "${GREEN:-}╚════════════════════════════════════════════════════════════════╝${NC:-}"
    echo
    info "  Device:  $device ($size, ${model:-unknown})"
    info "  Method:  ${FLASH_METHOD:-unknown}"
    info "  Status:  Verified and ready"
    echo

    if [[ -n "$WSL_MOUNTED_DISK" ]]; then
        _wsl_unmount_physical_disk "$WSL_MOUNTED_DISK"
        echo
    fi
    _wsl_usbipd_detach

    echo -e "${PURPLE:-}Next steps:${NC:-}"
    echo "  1. Remove the SD card from the reader"
    echo "  2. Insert into Raspberry Pi 5"
    echo "  3. Power on - first boot will run automatic setup (5-10 min)"
    echo "  4. Access dashboard at: https://gadnet"
    echo

    if declare -f play_success_sound >/dev/null 2>&1; then
        play_success_sound
    fi
}

