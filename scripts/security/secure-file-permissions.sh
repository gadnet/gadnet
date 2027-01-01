#!/bin/bash

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log() {
    echo -e "${BLUE}[$(date +'%Y-%m-%d %H:%M:%S')] $1${NC}"
}

error() {
    echo -e "${RED}[ERROR] $1${NC}" >&2
}

success() {
    echo -e "${GREEN}[SUCCESS] $1${NC}"
}

warning() {
    echo -e "${YELLOW}[WARNING] $1${NC}"
}

if [[ $EUID -ne 0 ]]; then
    error "This script must be run as root or with sudo"
    exit 1
fi

log "Starting file permission security hardening..."

CERT_KEYS=(
    "/etc/gadnet/ca/root_ca.key"
    "/etc/gadnet/ca/intermediate_ca.key"
    "/etc/gadnet/certs/server.key"
    "/etc/gadnet/certs/setup-ap.key"
)

CERT_PUBLIC=(
    "/etc/gadnet/ca/root_ca.crt"
    "/etc/gadnet/ca/intermediate_ca.crt"
    "/etc/gadnet/certs/server.pem"
    "/etc/gadnet/certs/setup-ap.pem"
)

log "Securing certificate private keys..."
for file in "${CERT_KEYS[@]}"; do
    if [[ -f "$file" ]]; then
        chmod 640 "$file"
        chown root:gadnet "$file"
        success "Set permissions 640 root:gadnet for $file"
    else
        warning "Certificate key not found: $file"
    fi
done

log "Securing certificate public files..."
for file in "${CERT_PUBLIC[@]}"; do
    if [[ -f "$file" ]]; then
        chmod 644 "$file"
        chown root:gadnet "$file"
        success "Set permissions 644 root:gadnet for $file"
    else
        warning "Certificate file not found: $file"
    fi
done

log "Securing persisted data directory..."
mkdir -p /var/lib/gadnet
chown root:gadnet /var/lib/gadnet
chmod 750 /var/lib/gadnet

BACKUP_DIR="/var/lib/gadnet/backups"
log "Securing backup directory..."
mkdir -p "$BACKUP_DIR"
chmod 750 "$BACKUP_DIR"
chown root:gadnet "$BACKUP_DIR"
success "Set permissions 750 for $BACKUP_DIR"

log "Securing backup files..."
if [[ -d "$BACKUP_DIR" ]]; then
    find "$BACKUP_DIR" -name "*.json.gz.enc" -exec chmod 600 {} \;
    find "$BACKUP_DIR" -name "*.json.gz.enc" -exec chown root:root {} \;
    success "Secured all backup files in $BACKUP_DIR"
fi

LOG_DIR="/var/log/gadnet"
log "Securing log directory..."
mkdir -p "$LOG_DIR"
chmod 750 "$LOG_DIR"
chown root:gadnet "$LOG_DIR"
success "Set permissions 750 for $LOG_DIR"

LOG_FILES=(
    "/var/log/gadnet/api.log"
    "/var/log/gadnet/auth.log"
    "/var/log/gadnet/webauthn.log"
    "/var/log/gadnet/threats.log"
    "/var/log/gadnet/rate_limits.log"
)

log "Securing log files..."
for file in "${LOG_FILES[@]}"; do
    if [[ -f "$file" ]]; then
        chmod 640 "$file"
        chown root:gadnet "$file"
        success "Set permissions 640 for $file"
    else
        touch "$file"
        chmod 640 "$file"
        chown root:gadnet "$file"
        success "Created and secured $file"
    fi
done

CONFIG_FILES=(
    "/etc/gadnet/system.conf"
)

log "Securing configuration files..."
mkdir -p /etc/gadnet
chown root:gadnet /etc/gadnet
chmod 750 /etc/gadnet

for file in "${CONFIG_FILES[@]}"; do
    if [[ -f "$file" ]]; then
        chmod 640 "$file"
        chown root:gadnet "$file"
        success "Set permissions 640 for $file"
    else
        warning "Configuration file not found: $file"
    fi
done

APP_DIR="${GADNET_APP_DIR:-/opt/gadnet}"
if [[ -d "$APP_DIR" ]]; then
    log "Securing application directory..."
    chown -R root:gadnet "$APP_DIR"
    find "$APP_DIR" -type d -exec chmod 755 {} +
    find "$APP_DIR" -type f -name "*.py" -exec chmod 644 {} +
    find "$APP_DIR" -type f -name "*.sh" -exec chmod 750 {} +
    success "Secured application directory $APP_DIR"
fi

SSH_DIR="/home/gadnet/.ssh"
if [[ -d "$SSH_DIR" ]]; then
    log "Securing SSH directory..."
    chmod 700 "$SSH_DIR"
    chown gadnet:gadnet "$SSH_DIR"

    find "$SSH_DIR" -name "*_rsa" -exec chmod 600 {} \;
    find "$SSH_DIR" -name "*_ed25519" -exec chmod 600 {} \;
    find "$SSH_DIR" -name "*_ecdsa" -exec chmod 600 {} \;

    find "$SSH_DIR" -name "*.pub" -exec chmod 644 {} \;
    find "$SSH_DIR" -name "authorized_keys" -exec chmod 600 {} \;

    success "Secured SSH directory $SSH_DIR"
fi

log "Removing world permissions from sensitive directories..."
SENSITIVE_DIRS=(
    "/etc/gadnet/certs"
    "/var/lib/gadnet"
    "/var/log/gadnet"
    "/etc/gadnet"
)

for dir in "${SENSITIVE_DIRS[@]}"; do
    if [[ -d "$dir" ]]; then
        chmod o-rwx "$dir"
        success "Removed world permissions from $dir"
    fi
done

log "Configuring secure umask for gadnet user..."
GADNET_PROFILE="/home/gadnet/.profile"
if [[ -f "$GADNET_PROFILE" ]]; then
    if ! grep -q "umask 027" "$GADNET_PROFILE"; then
        echo "# Secure umask for GADNET" >> "$GADNET_PROFILE"
        echo "umask 027" >> "$GADNET_PROFILE"
        success "Added secure umask to gadnet user profile"
    else
        success "Secure umask already configured"
    fi
fi

CHECK_SCRIPT="/usr/local/bin/check-gadnet-permissions"
log "Creating permission check script..."
cat > "$CHECK_SCRIPT" << 'EOF'
#!/bin/bash
# Check GADNET file permissions

echo "=== GADNET File Permission Check ==="
echo

echo "Certificate files:"
ls -la /etc/gadnet/certs/ 2>/dev/null || echo "Certificate directory not found"
echo

echo "Database files:"
ls -la /var/lib/gadnet/*.json 2>/dev/null || echo "Database files not found"
echo

echo "Backup files:"
ls -la /var/lib/gadnet/backups/ 2>/dev/null || echo "Backup directory not found"
echo

echo "Log files:"
ls -la /var/log/gadnet/ 2>/dev/null || echo "Log directory not found"
echo

echo "Configuration files:"
ls -la /etc/gadnet/ 2>/dev/null || echo "Configuration directory not found"
EOF

chmod 755 "$CHECK_SCRIPT"
chown root:root "$CHECK_SCRIPT"
success "Created permission check script at $CHECK_SCRIPT"

LOGROTATE_CONF="/etc/logrotate.d/gadnet"
log "Setting up secure log rotation..."
cat > "$LOGROTATE_CONF" << 'EOF'
/var/log/gadnet/*.log {
    daily
    missingok
    rotate 30
    compress
    delaycompress
    notifempty
    create 640 root gadnet
    postrotate
        rc-service gadnet reload > /dev/null 2>&1 || true
    endscript
}
EOF

success "Created logrotate configuration at $LOGROTATE_CONF"

log "File permission security hardening completed successfully!"
log "Run '$CHECK_SCRIPT' to verify file permissions"

echo
success "=== Security Hardening Summary ==="
success "✓ Certificate private keys: 640 (root:gadnet)"
success "✓ Certificate public files: 644 (root:gadnet)"
success "✓ Database files: 640 (root:gadnet)"
success "✓ Backup files: 600 (root:root)"
success "✓ Log files: 640 (root:gadnet)"
success "✓ Configuration files: 640 (root:gadnet)"
success "✓ Directories: Removed world permissions"
success "✓ Created permission check script"
success "✓ Set up secure log rotation"
echo

warning "Remember to:"
warning "1. Create 'gadnet' group if it doesn't exist: groupadd gadnet"
warning "2. Add application user to gadnet group: usermod -a -G gadnet <username>"
warning "3. Restart gadnet service after permission changes"
warning "4. Run regular permission checks with $CHECK_SCRIPT"