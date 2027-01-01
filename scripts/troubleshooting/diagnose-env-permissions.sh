#!/bin/bash

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

CHECKMARK="✓"
CROSSMARK="✗"
WARNING="⚠"
WRENCH="🔧"

CONFIG_ENV="/etc/gadnet/config.env"
SYMLINK="/opt/gadnet/.env"
EXPECTED_PERMS="640"
EXPECTED_OWNER="root"
EXPECTED_GROUP="gadnet"
EXPECTED_USER="gadnet"

ISSUES_FOUND=0
ISSUES_FIXED=0
ISSUES_REMAINING=0

FIX_MODE=false
if [ "$1" = "--fix" ]; then
    FIX_MODE=true
fi

print_header() {
    echo ""
    echo "=========================================================================="
    echo "$1"
    echo "=========================================================================="
    echo ""
}

print_success() {
    echo -e "${GREEN}${CHECKMARK}${NC} $1"
}

print_error() {
    echo -e "${RED}${CROSSMARK}${NC} $1"
    ISSUES_FOUND=$((ISSUES_FOUND + 1))
}

print_warning() {
    echo -e "${YELLOW}${WARNING}${NC} $1"
}

print_info() {
    echo -e "${BLUE}ℹ${NC} $1"
}

print_fix() {
    echo -e "${GREEN}${WRENCH}${NC} $1"
}

attempt_fix() {
    local description="$1"
    local command="$2"

    if [ "$FIX_MODE" = true ]; then
        print_fix "Attempting to fix: $description"
        if bash -c "$command" 2>/dev/null; then
            print_success "Fixed: $description"
            ISSUES_FIXED=$((ISSUES_FIXED + 1))
            return 0
        else
            print_error "Failed to fix: $description"
            ISSUES_REMAINING=$((ISSUES_REMAINING + 1))
            return 0
        fi
    else
        echo "  Fix command: $command"
        ISSUES_REMAINING=$((ISSUES_REMAINING + 1))
        return 0
    fi
}

print_header "GADNET .env Permission Diagnostic Tool"

if [ "$FIX_MODE" = true ]; then
    print_info "Running in FIX mode - will attempt automatic repairs"
    if [ "$(id -u)" -ne 0 ]; then
        print_warning "Not running as root - some fixes may fail"
        print_info "For best results, run: sudo $0 --fix"
    fi
else
    print_info "Running in DIAGNOSTIC mode - no changes will be made"
    print_info "To apply fixes automatically, run: sudo $0 --fix"
fi

echo ""

print_header "1. Platform Detection"
if [ -f /etc/os-release ]; then
    . /etc/os-release
    print_success "Detected: $PRETTY_NAME"
    print_info "This diagnostic tool is designed for Alpine Linux deployments"
else
    print_warning "Cannot detect OS version"
fi

print_header "2. User and Group Validation"

if id "$EXPECTED_USER" >/dev/null 2>&1; then
    print_success "User '$EXPECTED_USER' exists"

    USER_UID=$(id -u "$EXPECTED_USER")
    USER_GID=$(id -g "$EXPECTED_USER")
    USER_GROUPS=$(groups "$EXPECTED_USER" 2>/dev/null | cut -d: -f2)

    print_info "UID: $USER_UID"
    print_info "Primary GID: $USER_GID"
    print_info "Groups:$USER_GROUPS"

    if echo "$USER_GROUPS" | grep -q '\bgadnet\b'; then
        print_success "User '$EXPECTED_USER' is in group '$EXPECTED_GROUP'"
    else
        print_error "User '$EXPECTED_USER' is NOT in group '$EXPECTED_GROUP'"
        attempt_fix "Add user to group" "usermod -a -G gadnet gadnet"
    fi
else
    print_error "User '$EXPECTED_USER' does not exist"
    print_info "This suggests first-boot setup was not completed"
    print_info "Run: /opt/gadnet/scripts/deployment/first-boot/first-boot-setup.sh"
fi

if getent group "$EXPECTED_GROUP" >/dev/null 2>&1; then
    print_success "Group '$EXPECTED_GROUP' exists"
    GROUP_GID=$(getent group "$EXPECTED_GROUP" | cut -d: -f3)
    GROUP_MEMBERS=$(getent group "$EXPECTED_GROUP" | cut -d: -f4)
    print_info "GID: $GROUP_GID"
    print_info "Members: ${GROUP_MEMBERS:-none}"
else
    print_error "Group '$EXPECTED_GROUP' does not exist"
    print_info "This suggests first-boot setup was not completed"
fi

print_header "3. Master Secrets File Validation"

if [ -f "$CONFIG_ENV" ]; then
    print_success "File exists: $CONFIG_ENV"

    ACTUAL_PERMS=$(stat -c '%a' "$CONFIG_ENV")
    if [ "$ACTUAL_PERMS" = "$EXPECTED_PERMS" ]; then
        print_success "Permissions: $ACTUAL_PERMS (correct)"
    else
        print_error "Permissions: $ACTUAL_PERMS (expected: $EXPECTED_PERMS)"
        attempt_fix "Set permissions to 640" "chmod 640 '$CONFIG_ENV'"
    fi

    ACTUAL_OWNER=$(stat -c '%U' "$CONFIG_ENV")
    ACTUAL_GROUP=$(stat -c '%G' "$CONFIG_ENV")

    if [ "$ACTUAL_OWNER" = "$EXPECTED_OWNER" ]; then
        print_success "Owner: $ACTUAL_OWNER (correct)"
    else
        print_error "Owner: $ACTUAL_OWNER (expected: $EXPECTED_OWNER)"
    fi

    if [ "$ACTUAL_GROUP" = "$EXPECTED_GROUP" ]; then
        print_success "Group: $ACTUAL_GROUP (correct)"
    else
        print_error "Group: $ACTUAL_GROUP (expected: $EXPECTED_GROUP)"
    fi

    if [ "$ACTUAL_OWNER" != "$EXPECTED_OWNER" ] || [ "$ACTUAL_GROUP" != "$EXPECTED_GROUP" ]; then
        attempt_fix "Set ownership to root:gadnet" "chown root:gadnet '$CONFIG_ENV'"
    fi

    FILE_SIZE=$(stat -c '%s' "$CONFIG_ENV")
    if [ "$FILE_SIZE" -gt 0 ]; then
        print_success "File size: $FILE_SIZE bytes (not empty)"
    else
        print_error "File size: $FILE_SIZE bytes (EMPTY!)"
        print_info "Run: /opt/gadnet/scripts/deployment/first-boot/first-boot-setup.sh"
    fi

    if [ -r "$CONFIG_ENV" ]; then
        print_success "Current user can read the file"
    else
        print_warning "Current user cannot read the file (this may be expected)"
    fi

else
    print_error "File NOT found: $CONFIG_ENV"
    print_info "Secrets file was not created during first-boot setup"
    print_info "Run: /opt/gadnet/scripts/deployment/first-boot/first-boot-setup.sh"
fi

print_header "4. Symlink Validation"

if [ -L "$SYMLINK" ]; then
    print_success "Symlink exists: $SYMLINK"

    ACTUAL_TARGET=$(readlink "$SYMLINK")
    if [ "$ACTUAL_TARGET" = "$CONFIG_ENV" ]; then
        print_success "Target: $ACTUAL_TARGET (correct)"
    else
        print_error "Target: $ACTUAL_TARGET (expected: $CONFIG_ENV)"
        attempt_fix "Fix symlink target" "rm -f '$SYMLINK' && ln -sf '$CONFIG_ENV' '$SYMLINK' && chown -h gadnet:gadnet '$SYMLINK'"
    fi

    SYMLINK_OWNER=$(stat -c '%U' "$SYMLINK")
    SYMLINK_GROUP=$(stat -c '%G' "$SYMLINK")

    if [ "$SYMLINK_OWNER" = "$EXPECTED_USER" ] && [ "$SYMLINK_GROUP" = "$EXPECTED_GROUP" ]; then
        print_success "Symlink ownership: $SYMLINK_OWNER:$SYMLINK_GROUP (correct)"
    else
        print_error "Symlink ownership: $SYMLINK_OWNER:$SYMLINK_GROUP (expected: gadnet:gadnet)"
        attempt_fix "Fix symlink ownership" "chown -h gadnet:gadnet '$SYMLINK'"
    fi

    if [ -f "$SYMLINK" ]; then
        print_success "Symlink target is accessible"
    else
        print_error "Symlink target does not exist or is not accessible"
    fi

elif [ -e "$SYMLINK" ]; then
    print_error "Path exists but is NOT a symlink: $SYMLINK"
    FILE_TYPE=$(stat -c '%F' "$SYMLINK")
    print_info "Type: $FILE_TYPE"
    attempt_fix "Remove file and create symlink" "rm -f '$SYMLINK' && ln -sf '$CONFIG_ENV' '$SYMLINK' && chown -h gadnet:gadnet '$SYMLINK'"
else
    print_error "Symlink NOT found: $SYMLINK"
    attempt_fix "Create symlink" "ln -sf '$CONFIG_ENV' '$SYMLINK' && chown -h gadnet:gadnet '$SYMLINK'"
fi

print_header "5. Access Test (as gadnet user)"

if id "$EXPECTED_USER" >/dev/null 2>&1; then
    if su -s /bin/sh "$EXPECTED_USER" -c "test -r '$SYMLINK'" 2>/dev/null; then
        print_success "User '$EXPECTED_USER' CAN read $SYMLINK"
    else
        print_error "User '$EXPECTED_USER' CANNOT read $SYMLINK"
        print_info "This will cause 'Permission Denied' errors when starting gadnet"

        if [ "$FIX_MODE" = false ]; then
            echo ""
            print_info "Suggested fixes (run with --fix to apply automatically):"
            echo "  1. sudo chmod 640 $CONFIG_ENV"
            echo "  2. sudo chown root:gadnet $CONFIG_ENV"
            echo "  3. sudo usermod -a -G gadnet gadnet"
            echo "  4. sudo ln -sf $CONFIG_ENV $SYMLINK"
            echo "  5. sudo chown -h gadnet:gadnet $SYMLINK"
        fi
    fi

    if su -s /bin/sh "$EXPECTED_USER" -c "test -r '$CONFIG_ENV'" 2>/dev/null; then
        print_success "User '$EXPECTED_USER' CAN read $CONFIG_ENV directly"
    else
        print_error "User '$EXPECTED_USER' CANNOT read $CONFIG_ENV directly"
    fi
else
    print_error "Cannot test access - user '$EXPECTED_USER' does not exist"
fi

print_header "6. Python Environment Check"

PYTHON_PATH="/opt/gadnet/venv/bin/python3"
if [ -f "$PYTHON_PATH" ]; then
    print_success "Python executable found: $PYTHON_PATH"

    if [ -f "/opt/gadnet/api/core/env_initializer.py" ]; then
        print_success "env_initializer.py module found"

        if id "$EXPECTED_USER" >/dev/null 2>&1; then
            print_info "Testing Python .env loading as '$EXPECTED_USER' user..."

            TEST_SCRIPT="
import sys
sys.path.insert(0, '/opt/gadnet')
try:
    from api.core.env_initializer import EnvironmentInitializer
    env_init = EnvironmentInitializer()
    print('SUCCESS: EnvironmentInitializer loaded')
except Exception as e:
    print(f'ERROR: {e}')
    sys.exit(1)
"
            if su -s /bin/sh "$EXPECTED_USER" -c "cd /opt/gadnet && $PYTHON_PATH -c \"$TEST_SCRIPT\"" 2>/dev/null; then
                print_success "Python can load EnvironmentInitializer module"
            else
                print_warning "Python cannot load EnvironmentInitializer (may be due to permissions)"
            fi
        fi
    else
        print_warning "env_initializer.py not found"
    fi
else
    print_warning "Python executable not found at $PYTHON_PATH"
    print_info "Virtual environment may not be set up"
fi

print_header "Diagnostic Summary"

echo "Total issues found: $ISSUES_FOUND"

if [ "$FIX_MODE" = true ]; then
    echo "Issues fixed: $ISSUES_FIXED"
    echo "Issues remaining: $ISSUES_REMAINING"

    echo ""
    if [ $ISSUES_REMAINING -eq 0 ]; then
        print_success "All issues have been resolved!"
        print_info "Restart gadnet service: sudo rc-service gadnet restart"
        exit 0
    elif [ $ISSUES_FIXED -gt 0 ]; then
        print_warning "Some issues were fixed, but $ISSUES_REMAINING issues remain"
        print_info "You may need to run this script as root: sudo $0 --fix"
        exit 1
    else
        print_error "No issues could be fixed automatically"
        print_info "Manual intervention may be required"
        exit 1
    fi
else
    echo ""
    if [ $ISSUES_FOUND -eq 0 ]; then
        print_success "No issues detected - permissions are correctly configured!"
        exit 0
    else
        print_warning "$ISSUES_FOUND issue(s) detected"
        print_info "To attempt automatic fixes, run: sudo $0 --fix"
        exit 1
    fi
fi
