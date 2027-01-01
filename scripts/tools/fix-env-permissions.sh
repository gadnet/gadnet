#!/bin/bash

set -e

echo "===== Gadnet .env Permission Fix ====="
echo ""

if [ "$EUID" -ne 0 ]; then
    echo "ERROR: This script must be run as root"
    echo "Usage: doas $0   (or run as root)"
    exit 1
fi

CONFIG_ENV="/etc/gadnet/config.env"
SYMLINK_PATH="/opt/gadnet/.env"
GADNET_USER="gadnet"
GADNET_GROUP="gadnet"

echo "Step 1: Checking if gadnet user exists..."
if id "$GADNET_USER" &>/dev/null; then
    echo "✅ User 'gadnet' exists"
else
    echo "❌ User 'gadnet' does not exist"
    echo "   Creating user 'gadnet'..."
    if command -v adduser >/dev/null 2>&1; then
        adduser -S -D -H -h /opt/gadnet -s /sbin/nologin "$GADNET_USER"
    elif command -v useradd >/dev/null 2>&1; then
        useradd -r -s /bin/false -d /opt/gadnet "$GADNET_USER"
    else
        echo "ERROR: neither adduser nor useradd is available"; exit 1
    fi
    echo "✅ User 'gadnet' created"
fi

echo ""
echo "Step 2: Checking if gadnet group exists..."
if getent group "$GADNET_GROUP" &>/dev/null; then
    echo "✅ Group 'gadnet' exists"
else
    echo "❌ Group 'gadnet' does not exist"
    echo "   Creating group 'gadnet'..."
    if command -v addgroup >/dev/null 2>&1; then
        addgroup -S "$GADNET_GROUP" 2>/dev/null || addgroup "$GADNET_GROUP"
    elif command -v groupadd >/dev/null 2>&1; then
        groupadd "$GADNET_GROUP"
    else
        echo "ERROR: neither addgroup nor groupadd is available"; exit 1
    fi
    echo "✅ Group 'gadnet' created"
fi

echo ""
echo "Step 3: Adding gadnet user to gadnet group..."
if groups gadnet 2>/dev/null | grep -q '\bgadnet\b'; then
    echo "✅ User 'gadnet' is already in group 'gadnet'"
else
    echo "   Adding user to group..."
    if command -v adduser >/dev/null 2>&1; then
        adduser "$GADNET_USER" "$GADNET_GROUP"
    elif command -v usermod >/dev/null 2>&1; then
        usermod -a -G "$GADNET_GROUP" "$GADNET_USER"
    else
        echo "ERROR: neither adduser nor usermod is available"; exit 1
    fi
    echo "✅ User 'gadnet' added to group 'gadnet'"
fi

echo ""
echo "Step 4: Checking /etc/gadnet directory..."
if [ ! -d "/etc/gadnet" ]; then
    echo "   Creating /etc/gadnet directory..."
    mkdir -p /etc/gadnet
    chown root:gadnet /etc/gadnet
    chmod 750 /etc/gadnet
    echo "✅ /etc/gadnet directory created"
else
    echo "✅ /etc/gadnet directory exists"
fi

echo ""
echo "Step 5: Checking config.env file..."
if [ -f "$CONFIG_ENV" ]; then
    echo "✅ $CONFIG_ENV exists"

    OWNER=$(stat -c '%U:%G' "$CONFIG_ENV")
    if [ "$OWNER" != "root:gadnet" ]; then
        echo "   Fixing ownership: $OWNER -> root:gadnet"
        chown root:gadnet "$CONFIG_ENV"
        echo "✅ Ownership fixed"
    else
        echo "✅ Ownership is correct (root:gadnet)"
    fi

    PERMS=$(stat -c '%a' "$CONFIG_ENV")
    if [ "$PERMS" != "640" ]; then
        echo "   Fixing permissions: $PERMS -> 640"
        chmod 640 "$CONFIG_ENV"
        echo "✅ Permissions fixed"
    else
        echo "✅ Permissions are correct (640)"
    fi
else
    echo "❌ $CONFIG_ENV does not exist"
    echo "   This file should contain your environment variables."
    echo "   You may need to copy /opt/gadnet/.env to $CONFIG_ENV"

    if [ -f "/opt/gadnet/.env" ] && [ ! -L "/opt/gadnet/.env" ]; then
        echo ""
        echo "   Found /opt/gadnet/.env (not a symlink)"
        read -p "   Copy it to $CONFIG_ENV? (y/N) " -n 1 -r
        echo
        if [[ $REPLY =~ ^[Yy]$ ]]; then
            cp /opt/gadnet/.env "$CONFIG_ENV"
            chown root:gadnet "$CONFIG_ENV"
            chmod 640 "$CONFIG_ENV"
            echo "✅ Copied and secured $CONFIG_ENV"
        fi
    fi
fi

echo ""
echo "Step 6: Checking symlink..."
if [ -L "$SYMLINK_PATH" ]; then
    ACTUAL_TARGET=$(readlink -f "$SYMLINK_PATH")
    EXPECTED_TARGET=$(readlink -f "$CONFIG_ENV")

    if [ "$ACTUAL_TARGET" = "$EXPECTED_TARGET" ]; then
        echo "✅ Symlink points to correct target"
    else
        echo "❌ Symlink points to wrong target:"
        echo "   Current:  $ACTUAL_TARGET"
        echo "   Expected: $EXPECTED_TARGET"
        echo "   Recreating symlink..."
        rm -f "$SYMLINK_PATH"
        ln -sf "$CONFIG_ENV" "$SYMLINK_PATH"
        chown -h gadnet:gadnet "$SYMLINK_PATH"
        echo "✅ Symlink recreated"
    fi

    SYMLINK_OWNER=$(stat -c '%U:%G' "$SYMLINK_PATH")
    if [ "$SYMLINK_OWNER" != "gadnet:gadnet" ]; then
        echo "   Fixing symlink ownership: $SYMLINK_OWNER -> gadnet:gadnet"
        chown -h gadnet:gadnet "$SYMLINK_PATH"
        echo "✅ Symlink ownership fixed"
    else
        echo "✅ Symlink ownership is correct (gadnet:gadnet)"
    fi

elif [ -e "$SYMLINK_PATH" ]; then
    echo "❌ $SYMLINK_PATH exists but is not a symlink"
    echo "   This should be a symlink to $CONFIG_ENV"
    read -p "   Remove and recreate as symlink? (y/N) " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        rm -f "$SYMLINK_PATH"
        ln -sf "$CONFIG_ENV" "$SYMLINK_PATH"
        chown -h gadnet:gadnet "$SYMLINK_PATH"
        echo "✅ Symlink created"
    fi
else
    echo "❌ Symlink does not exist"
    if [ -f "$CONFIG_ENV" ]; then
        echo "   Creating symlink..."
        ln -sf "$CONFIG_ENV" "$SYMLINK_PATH"
        chown -h gadnet:gadnet "$SYMLINK_PATH"
        echo "✅ Symlink created"
    else
        echo "   Cannot create symlink - $CONFIG_ENV does not exist"
    fi
fi

echo ""
echo "Step 7: Verifying access..."
if [ -f "$CONFIG_ENV" ]; then
    if su -s /bin/sh "$GADNET_USER" -c "test -r '$CONFIG_ENV'"; then
        echo "✅ User 'gadnet' can read $CONFIG_ENV"
    else
        echo "❌ User 'gadnet' cannot read $CONFIG_ENV"
        echo "   This indicates a permission issue that needs manual investigation"
    fi
fi

if [ -L "$SYMLINK_PATH" ]; then
    if su -s /bin/sh "$GADNET_USER" -c "test -r '$SYMLINK_PATH'"; then
        echo "✅ User 'gadnet' can read $SYMLINK_PATH"
    else
        echo "❌ User 'gadnet' cannot read $SYMLINK_PATH"
        echo "   This indicates a permission issue that needs manual investigation"
    fi
fi

echo ""
echo "===== Permission Fix Complete ====="
echo ""
echo "Summary:"
echo "  Config file: $CONFIG_ENV (root:gadnet, 640)"
echo "  Symlink:     $SYMLINK_PATH -> $CONFIG_ENV (gadnet:gadnet)"
echo ""
echo "If you continue to experience permission issues, check:"
echo "  1. SELinux/AppArmor policies if enabled"
echo "  2. Parent directory permissions (/etc/gadnet and /opt/gadnet)"
echo "  3. System logs for additional errors: journalctl -u gadnet"
echo ""
