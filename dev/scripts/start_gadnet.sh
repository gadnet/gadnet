#!/bin/bash

set -euo pipefail

GADNET_HOME="/app/alpine"
API_DIR="$GADNET_HOME/router/api"
LOG_DIR="/var/log/gadnet"
DATA_DIR="/var/lib/gadnet"
CERT_DIR="/etc/gadnet/certs"
USER="gadnet"
GROUP="gadnet"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
NC='\033[0m'

log() {
    echo -e "${GREEN}[$(date +'%Y-%m-%d %H:%M:%S')]${NC} $1"
}

error() {
    echo -e "${RED}[$(date +'%Y-%m-%d %H:%M:%S')] ERROR:${NC} $1" >&2
}

warn() {
    echo -e "${YELLOW}[$(date +'%Y-%m-%d %H:%M:%S')] WARNING:${NC} $1"
}

info() {
    echo -e "${BLUE}[$(date +'%Y-%m-%d %H:%M:%S')] INFO:${NC} $1"
}

echo -e "${PURPLE}"
cat << 'EOF'
   ____            _            _         _
  / ___| __ _  __| |_ __   ___| |_   _ _| |
 | |  _ / _` |/ _` | '_ \ / _ \ __| | ' | |
 | |_| | (_| | (_| | | | |  __/ |_ _| |_| |
  \____|\__,_|\__,_|_| |_|\___|\__|(_)   |

  Zero Trust Network Router v1.0.0
  Enhanced Security & PWA Administration
EOF
echo -e "${NC}"

if [[ $EUID -ne 0 ]]; then
   error "This script must be run as root for security hardening"
   exit 1
fi

check_requirements() {
    log "🔍 Checking system requirements..."

    if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
        error "Python 3.11+ is required"
        exit 1
    fi

    local fw_cmd="iptables"
    _dev_fw_is_nft && fw_cmd="nft"
    local required_commands=("$fw_cmd" "ip" "systemctl" "openssl" "redis-server")
    for cmd in "${required_commands[@]}"; do
        if ! command -v "$cmd" &> /dev/null; then
            error "Required command not found: $cmd"
            exit 1
        fi
    done

    log "✅ System requirements satisfied"
}

create_user() {
    if ! getent group "$GROUP" > /dev/null 2>&1; then
        log "👤 Creating group: $GROUP"
        groupadd "$GROUP"
    fi

    if ! getent passwd "$USER" > /dev/null 2>&1; then
        log "👤 Creating user: $USER"
        useradd -r -g "$GROUP" -s /bin/false -d "$DATA_DIR" "$USER"
    fi
}

setup_directories() {
    log "📁 Setting up directories..."

    local directories=(
        "$LOG_DIR"
        "$DATA_DIR"
        "$DATA_DIR/backups"
        "$CERT_DIR"
        "/etc/gadnet"
    )

    for dir in "${directories[@]}"; do
        if [[ ! -d "$dir" ]]; then
            mkdir -p "$dir"
            log "Created directory: $dir"
        fi

        chown "$USER:$GROUP" "$dir"
        chmod 750 "$dir"
    done
}

generate_certificates() {
    log "🔐 Checking SSL certificates..."

    if [[ ! -f "$CERT_DIR/server.pem" ]] || [[ ! -f "$CERT_DIR/server.key" ]]; then
        log "🔐 Generating SSL certificates for GADNET..."

        openssl req -new -x509 -days 3650 -nodes -out "$CERT_DIR/ca.pem" -keyout "$CERT_DIR/ca.key" \
            -subj "/C=US/ST=State/L=City/O=gadnet.pl/CN=gadnet.pl-CA"

        openssl genrsa -out "$CERT_DIR/server.key" 4096

        openssl req -new -key "$CERT_DIR/server.key" -out "$CERT_DIR/server.csr" \
            -subj "/C=US/ST=State/L=City/O=gadnet.pl/CN=192.168.1.1"

        openssl x509 -req -days 365 -in "$CERT_DIR/server.csr" -CA "$CERT_DIR/ca.pem" \
            -CAkey "$CERT_DIR/ca.key" -CAcreateserial -out "$CERT_DIR/server.pem"

        chmod 600 "$CERT_DIR"/*.key
        chmod 644 "$CERT_DIR"/*.pem
        chown root:root "$CERT_DIR"/*

        rm "$CERT_DIR/server.csr"
        log "✅ SSL certificates generated"
    else
        log "✅ SSL certificates found"
    fi
}

generate_secure_environment() {
    log "🔐 Ensuring secure environment variables..."

    local generator_script="$GADNET_HOME/scripts/setup/generate-secure-env.py"

    if [[ -f "$generator_script" ]]; then
        log "🔑 Generating secure secrets meeting OWASP 2024 standards..."

        cd "$GADNET_HOME" || { error "Cannot cd to $GADNET_HOME"; return 1; }
        if python3 "$generator_script" --env-file "$GADNET_HOME/.env"; then
            log "✅ Secure environment variables generated successfully"
        else
            warn "⚠️ Failed to generate some secure secrets, continuing with existing values"
        fi
    else
        warn "⚠️ Secure environment generator not found, using existing environment"
    fi
}

install_dependencies() {
    log "📦 Installing Python dependencies..."

    log "🐍 Creating Python virtual environment..."
    if [ -d "$GADNET_HOME/venv" ]; then
        warn "Virtual environment already exists, using existing..."
    else
        python3 -m venv "$GADNET_HOME/venv"
        log "✅ Virtual environment created at $GADNET_HOME/venv"
    fi

    cd "$API_DIR" || { error "Cannot cd to $API_DIR"; return 1; }

    log "📦 Upgrading pip to latest version in venv..."
    "$GADNET_HOME/venv/bin/python3" -m pip install --upgrade pip

    if [[ -f "requirements.txt" ]]; then
        "$GADNET_HOME/venv/bin/python3" -m pip install -r requirements.txt
        log "✅ Python dependencies installed"
    else
        error "requirements.txt not found"
        exit 1
    fi
}

setup_redis() {
    log "💾 Configuring Redis..."

    cat > /etc/redis/redis-gadnet.conf << EOF
# GADNET Redis Configuration
bind 127.0.0.1
port 6379
tcp-backlog 511
timeout 300
tcp-keepalive 60

# Security
protected-mode yes
requirepass $(openssl rand -hex 32)

# Persistence
save 900 1
save 300 10
save 60 10000
stop-writes-on-bgsave-error yes
rdbcompression yes
rdbchecksum yes
dbfilename gadnet.rdb
dir $DATA_DIR

# Logging
loglevel notice
logfile $LOG_DIR/redis.log

# Memory management
maxmemory 256mb
maxmemory-policy allkeys-lru
EOF

    rc-update add redis default
    rc-service redis start

    log "✅ Redis configured"
}

apply_security_hardening() {
    log "🔒 Applying security hardening..."

    local services_to_disable=("bluetooth" "cups" "avahi-daemon")
    for service in "${services_to_disable[@]}"; do
        if systemctl is-enabled "$service" 2>/dev/null; then
            systemctl disable "$service"
            systemctl stop "$service"
            log "Disabled service: $service"
        fi
    done

    cat > /etc/sysctl.d/99-gadnet-security.conf << EOF
# GADNET Security Hardening
net.ipv4.ip_forward=1
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.conf.all.secure_redirects=0
net.ipv4.conf.default.secure_redirects=0
net.ipv4.conf.all.log_martians=1
net.ipv4.conf.default.log_martians=1
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.icmp_ignore_bogus_error_responses=1
net.ipv4.tcp_syncookies=1
kernel.dmesg_restrict=1
kernel.kptr_restrict=2
EOF

    sysctl -p /etc/sysctl.d/99-gadnet-security.conf

    log "✅ Security hardening applied"
}

_dev_fw_is_nft() {
    local lib
    for lib in /opt/gadnet/scripts/lib/nft-common.sh \
               "$(dirname "$0")/../lib/nft-common.sh"; do
        if [ -r "$lib" ]; then
            [ "$( . "$lib" && firewall_backend)" = nftables ]
            return $?
        fi
    done
    case "$(cat /run/gadnet-firewall-backend 2>/dev/null)" in
        nftables) return 0 ;;
        iptables) return 1 ;;
    esac
    command -v nft >/dev/null 2>&1
}

setup_firewall_nft() {
    nft -f - <<'NFTEOF'
table inet gadnet_dev
delete table inet gadnet_dev
table inet gadnet_dev {
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state established,related accept
        tcp dport 22 limit rate 3/minute burst 3 packets accept
        udp dport 67-68 accept
        meta l4proto { tcp, udp } th dport 53 accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
    }
}
NFTEOF
}

setup_firewall() {
    log "🔥 Configuring firewall..."

    if _dev_fw_is_nft; then
        setup_firewall_nft
        log "✅ Firewall configured (nftables, table inet gadnet_dev)"
        return 0
    fi

    iptables-save > /etc/iptables/rules.v4.backup

    iptables -F
    iptables -X
    iptables -t nat -F
    iptables -t nat -X

    iptables -P INPUT DROP
    iptables -P FORWARD DROP
    iptables -P OUTPUT ACCEPT

    iptables -A INPUT -i lo -j ACCEPT
    iptables -A OUTPUT -o lo -j ACCEPT

    iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

    iptables -A INPUT -p tcp --dport 22 -m limit --limit 3/min --limit-burst 3 -j ACCEPT

    iptables -A INPUT -p udp --dport 67:68 -j ACCEPT

    iptables -A INPUT -p udp --dport 53 -j ACCEPT
    iptables -A INPUT -p tcp --dport 53 -j ACCEPT

    iptables-save > /etc/iptables/rules.v4

    log "✅ Firewall configured"
}

create_openrc_service() {
    log "⚙️ Creating OpenRC service for Alpine Linux..."

    cat > /etc/init.d/gadnet << EOF
#!/sbin/openrc-run

name="GADNET Zero Trust Network Router"
description="GADNET Zero Trust Network Router Service"

user="$USER"
group="$GROUP"
pidfile="/run/gadnet.pid"
command="$GADNET_HOME/venv/bin/python3"
command_args="$API_DIR/main.py"
command_background="yes"
start_stop_daemon_args="--user \$user --group \$group --chdir $API_DIR"

# CRITICAL: Log stdout/stderr to files so we can see what's happening
output_logger="$LOG_DIR/gadnet.log"
error_logger="$LOG_DIR/gadnet-error.log"

depend() {
    need net redis
    after firewall
}

start_pre() {
    # Emergency logging to /tmp in case normal logs fail
    echo "[\$(date +'%Y-%m-%d %H:%M:%S')] GADNET PRE-START CHECK" >> /tmp/gadnet-startup.log
    echo "  Working directory: $API_DIR" >> /tmp/gadnet-startup.log
    echo "  Python: $GADNET_HOME/venv/bin/python3" >> /tmp/gadnet-startup.log
    echo "  Log directory: $LOG_DIR" >> /tmp/gadnet-startup.log

    # Ensure directories exist with proper permissions (gadnet user can write)
    checkpath --directory --owner \$user:\$group --mode 0755 $DATA_DIR
    checkpath --directory --owner \$user:\$group --mode 0755 $LOG_DIR

    # Ensure log files exist with proper permissions
    checkpath --file --owner \$user:\$group --mode 0644 $LOG_DIR/gadnet.log
    checkpath --file --owner \$user:\$group --mode 0644 $LOG_DIR/gadnet-error.log

    echo "  Directories created, permissions set" >> /tmp/gadnet-startup.log

    # Set environment
    export PYTHONPATH="$API_DIR"
    export ZT_ENV="production"

    # Verify Python can be executed
    if [ ! -x "$GADNET_HOME/venv/bin/python3" ]; then
        echo "  ERROR: Python executable not found or not executable" >> /tmp/gadnet-startup.log
        eerror "Python executable not found: $GADNET_HOME/venv/bin/python3"
        return 1
    fi

    # Verify main.py exists
    if [ ! -f "$API_DIR/main.py" ]; then
        echo "  ERROR: main.py not found" >> /tmp/gadnet-startup.log
        eerror "main.py not found: $API_DIR/main.py"
        return 1
    fi

    echo "  Pre-checks passed, starting Python..." >> /tmp/gadnet-startup.log
    einfo "Starting GADNET - logs: $LOG_DIR/gadnet.log"
}

stop_post() {
    # Cleanup on stop
    [ -f "\$pidfile" ] && rm -f "\$pidfile"
    echo "[\$(date +'%Y-%m-%d %H:%M:%S')] GADNET STOPPED" >> /tmp/gadnet-startup.log
}
EOF

    chmod +x /etc/init.d/gadnet

    rc-update add gadnet default

    log "✅ OpenRC service created for Alpine Linux"
    log "   Logs will be written to: $LOG_DIR/gadnet.log"
    log "   Error logs: $LOG_DIR/gadnet-error.log"
    log "   Emergency log: /tmp/gadnet-startup.log"
}

generate_setup_qr() {
    log "📱 Generating initial setup QR code..."

    cd "$API_DIR" || { error "Cannot cd to $API_DIR"; return 1; }
    python3 -c "
import asyncio
import sys
sys.path.append('.')

async def generate_qr():
    try:
        from admin.setup import setup_manager
        device_info = {
            'hostname': 'console_setup',
            'ip_address': '192.168.1.1',
            'setup_type': 'initial'
        }
        qr_ascii = await setup_manager.generate_console_qr(device_info)
        print(qr_ascii)
    except Exception as e:
        print(f'Error generating QR code: {e}')

asyncio.run(generate_qr())
"
}

start_service() {
    log "🚀 Starting GADNET service with OpenRC..."

    rc-service gadnet start

    sleep 3

    if rc-service gadnet status > /dev/null 2>&1; then
        log "✅ GADNET service started successfully"

        rc-service gadnet status

        log "🌐 Admin panel available at: https://192.168.1.1:8443/admin/"
        log "📱 Scan the QR code above to register your first admin device"

    else
        error "Failed to start GADNET service"
        log "Checking logs at /var/log/gadnet/..."
        echo "=== Recent GADNET errors ==="
        tail -n 50 /var/log/gadnet/stderr.log 2>/dev/null || echo "No stderr.log found"
        echo "=== Recent GADNET output ==="
        tail -n 50 /var/log/gadnet/stdout.log 2>/dev/null || echo "No stdout.log found"
        exit 1
    fi
}

main() {
    log "🚀 Starting GADNET Zero Trust Network Router initialization..."

    check_requirements
    create_user
    setup_directories
    generate_secure_environment
    generate_certificates
    install_dependencies
    setup_redis
    apply_security_hardening
    setup_firewall
    create_openrc_service

    log "🎯 Initialization complete! Starting service..."
    start_service

    echo ""
    log "🎉 GADNET Zero Trust Network Router is now running!"
    log "🔒 Security hardening has been applied"
    log "📱 Access the admin panel and register your device to begin"

    generate_setup_qr
}

main "$@"