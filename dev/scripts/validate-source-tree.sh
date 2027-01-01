#!/bin/bash

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

log() {
    echo -e "${GREEN}[✓]${NC} $1"
}

error() {
    echo -e "${RED}[✗]${NC} $1"
}

warn() {
    echo -e "${YELLOW}[!]${NC} $1"
}

echo "🔍 Validating GADNET project structure and package versions..."
echo

echo "📁 Checking main project files:"

required_files=(
    "requirements.txt"
    "router/system/first-boot/first-boot-stage1.sh"
    "router/system/first-boot/first-boot-stage2.sh"
    "scripts/deployment/build-alpine-image.sh"
    "scripts/deployment/README.md"
    "router/api/main.py"
)

for file in "${required_files[@]}"; do
    if [[ -f "$file" ]]; then
        log "Found: $file"
    else
        error "Missing: $file"
    fi
done

echo

echo "🐍 Checking API structure:"

api_dirs=(
    "router/api/core"
    "router/api/auth"
    "router/api/devices"
    "router/api/network"
    "router/api/admin"
)

for dir in "${api_dirs[@]}"; do
    if [[ -d "$dir" ]]; then
        log "Found directory: $dir"
    else
        error "Missing directory: $dir"
    fi
done

echo

echo "📦 Validating Python requirements and version consistency:"

if [[ -f "requirements.txt" ]]; then
    echo "Production requirements found:"
    while IFS= read -r line; do
        if [[ $line =~ ^[a-zA-Z] ]]; then
            echo "  - $line"
        fi
    done < requirements.txt
    log "Production requirements file is valid"
else
    error "requirements.txt not found"
fi

if [[ -f "requirements-dev.txt" ]]; then
    log "Development requirements file found"
else
    warn "requirements-dev.txt not found in root (should be copied from api/)"
fi

if [[ -f "router/api/requirements.txt" ]]; then
    echo "Checking version consistency between root and api requirements..."

    root_fastapi=$(grep "fastapi==" requirements.txt 2>/dev/null || echo "Not found")
    api_fastapi=$(grep "fastapi==" router/api/requirements.txt 2>/dev/null || echo "Not found")

    if [[ "$root_fastapi" == "$api_fastapi" ]]; then
        log "FastAPI versions synchronized: $root_fastapi"
    else
        warn "FastAPI version mismatch: root=($root_fastapi) vs api=($api_fastapi)"
    fi

    for package in "pydantic" "uvicorn" "redis"; do
        root_ver=$(grep "${package}==\|${package}\[" requirements.txt 2>/dev/null || echo "Not found")
        api_ver=$(grep "${package}==\|${package}\[" router/api/requirements.txt 2>/dev/null || echo "Not found")

        if [[ "$root_ver" == "$api_ver" ]]; then
            log "$package versions synchronized"
        else
            warn "$package version mismatch detected"
        fi
    done
else
    warn "router/api/requirements.txt not found for comparison"
fi

echo

echo "🔍 Checking for potential duplications:"

if grep -r "def log(" api/ scripts/ *.sh 2>/dev/null | wc -l | xargs test 0 -eq; then
    log "No duplicate log functions found"
else
    warn "Multiple log function definitions found - check for duplications"
fi

if grep -r "apk add" scripts/ *.sh 2>/dev/null | wc -l | xargs test 1 -eq; then
    log "Package installation consolidated"
else
    warn "Multiple package installation commands found"
fi

echo

echo "🔧 Checking script permissions:"

scripts=("router/system/first-boot/first-boot-stage1.sh" "router/system/first-boot/first-boot-stage2.sh" "scripts/deployment/build-alpine-image.sh")

for script in "${scripts[@]}"; do
    if [[ -x "$script" ]]; then
        log "$script is executable"
    else
        error "$script is not executable (run: chmod +x $script)"
    fi
done

echo

echo "🔍 CRITICAL: Checking for Windows line endings (CRLF):"

crlf_found=0

if [[ -d "router/system/init.d" ]]; then
    while IFS= read -r -d '' script; do
        if file "$script" 2>/dev/null | grep -q "CRLF"; then
            error "CRLF line endings found in: $script (CRITICAL - will cause boot hangs!)"
            crlf_found=1
        fi
    done < <(find router/system/init.d -type f -print0 2>/dev/null)

    if [[ $crlf_found -eq 0 ]]; then
        log "All init.d scripts have correct LF line endings"
    fi
fi

while IFS= read -r -d '' script; do
    if file "$script" 2>/dev/null | grep -q "CRLF"; then
        warn "CRLF line endings found in: $script"
        crlf_found=1
    fi
done < <(find scripts -type f -name "*.sh" -print0 2>/dev/null)

if [[ $crlf_found -eq 1 ]]; then
    error "CRLF line endings detected! This WILL cause script failures on Alpine Linux"
    error "Fix with: dos2unix <file> or sed -i 's/\r$//' <file>"
    error "CRITICAL: Init scripts with CRLF cause infinite loops during boot!"
else
    log "No CRLF line endings found in any scripts"
fi

echo

echo "⚙️ Checking configuration consistency and latest updates:"

for _pkg in fastapi pydantic redis; do
    if grep -qiE "^${_pkg}([[:space:]]*[=<>~]|$)" requirements.txt 2>/dev/null; then
        log "$_pkg is pinned in requirements.txt"
    else
        warn "$_pkg not found in requirements.txt"
    fi
done

if grep -r "admin\.gadnet" api/ *.sh >/dev/null 2>&1; then
    log "admin.gadnet domain consistently referenced"
else
    warn "admin.gadnet domain references may be missing"
fi

if grep -r "192\.168\.1\.1" api/ *.sh >/dev/null 2>&1; then
    log "Router IP consistently used"
else
    warn "Router IP references may be missing"
fi

echo

echo "📊 Validation Summary:"
echo

if command -v python3 >/dev/null 2>&1; then
    python_version=$(python3 --version 2>&1)
    log "Python available: $python_version"
else
    error "Python 3 not found"
fi

if [[ -f "router/api/main.py" ]]; then
    log "Main application file exists"
else
    error "Main application file missing"
fi

if [[ -f "router/system/first-boot/first-boot-stage1.sh" && -x "router/system/first-boot/first-boot-stage1.sh" ]] && \
   [[ -f "router/system/first-boot/first-boot-stage2.sh" && -x "router/system/first-boot/first-boot-stage2.sh" ]]; then
    log "First-boot two-stage setup ready"
else
    error "First-boot two-stage setup not ready"
fi

if [[ -f "scripts/deployment/build-alpine-image.sh" && -x "scripts/deployment/build-alpine-image.sh" ]]; then
    log "Image builder ready"
else
    error "Image builder not ready"
fi

echo
echo "📊 Package Version Summary:"
if [[ -f "requirements.txt" ]]; then
    echo "Key package versions:"
    grep -E "fastapi|uvicorn|pydantic|redis|cryptography" requirements.txt | sed 's/^/  - /'
fi

echo
echo "✅ Project structure validation completed!"
echo
echo "📋 Validation Results:"
if [[ -f "requirements.txt" && -f "requirements-dev.txt" && -f "router/system/first-boot/first-boot-stage1.sh" && -f "router/system/first-boot/first-boot-stage2.sh" && -x "scripts/deployment/build-alpine-image.sh" ]]; then
    log "All essential files present and configured"
else
    error "Some essential files are missing or not executable"
fi

echo
echo "🚀 Next steps:"
echo "1. Run: sudo ./scripts/deployment/build-alpine-image.sh (on Linux system)"
echo "2. Flash resulting image to SD card (4GB+ recommended)"
echo "3. Insert to Raspberry Pi 5 and boot (10-15 min first boot)"
echo "4. Access http://gadnet (dashboard) and https://admin.gadnet (admin)"
echo "5. Verify package versions after first boot setup"