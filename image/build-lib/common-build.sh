#!/bin/bash

export RED="$(printf '\033[0;31m')"
export GREEN="$(printf '\033[0;32m')"
export YELLOW="$(printf '\033[1;33m')"
export BLUE="$(printf '\033[0;34m')"
export PURPLE="$(printf '\033[0;35m')"
export NC="$(printf '\033[0m')"
export COLOR_CYAN="$(printf '\033[0;36m')"

export COLOR_RED="$RED"
export COLOR_GREEN="$GREEN"
export COLOR_YELLOW="$YELLOW"
export COLOR_BLUE="$BLUE"
export COLOR_PURPLE="$PURPLE"
export COLOR_RESET="$NC"

log() {
    echo -e "${GREEN:-}[$(date +'%H:%M:%S')]${NC:-} $1" >&2
}

error() {
    echo -e "${RED:-}[$(date +'%H:%M:%S')] ERROR:${NC:-} $1" >&2
}

die() {
    error "$1"
    exit 1
}

warn() {
    echo -e "${YELLOW:-}[$(date +'%H:%M:%S')] WARNING:${NC:-} $1" >&2
}

info() {
    echo -e "${BLUE:-}[$(date +'%H:%M:%S')] INFO:${NC:-} $1" >&2
}

show_header() {
    echo -e "${PURPLE:-}"
    cat << 'EOF'
   ____            _            _
  / ___| __ _  __| |_ __   ___| |_
 | |  _ / _` |/ _` | '_ \ / _ \ __|
 | |_| | (_| | (_| | | | |  __/ |_
  \____|\__,_|\__,_|_| |_|\___|\__|(_)

  GADNET Alpine Linux Image Builder
  Raspberry Pi 5 Zero Trust Network Router
EOF
    echo -e "${NC:-}"
}

play_success_sound() {
    local ps_exe=""
    if command -v powershell.exe &>/dev/null; then
        ps_exe="powershell.exe"
    elif command -v pwsh.exe &>/dev/null; then
        ps_exe="pwsh.exe"
    elif [[ -x "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe" ]]; then
        ps_exe="/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
    fi
    if [[ -n "$ps_exe" ]]; then
        "$ps_exe" -NoProfile -NonInteractive -Command "[System.Media.SystemSounds]::Asterisk.Play()" 2>/dev/null || true
    fi
}

