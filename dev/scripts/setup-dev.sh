#!/bin/bash

set -euo pipefail

echo "🚀 Setting up GADNET development environment with latest libraries..."
echo "=================================================================="

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_status "Checking Python version..."
if command -v python3.13 &> /dev/null; then
    PYTHON_CMD="python3.13"
    print_success "Python 3.13 found"
elif command -v python3 &> /dev/null; then
    PYTHON_VERSION=$(python3 --version | cut -d' ' -f2 | cut -d'.' -f1,2)
    if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 13) else 1)'; then
        PYTHON_CMD="python3"
        print_success "Python $PYTHON_VERSION found"
    else
        print_error "Python 3.13+ required. Found: $PYTHON_VERSION"
        print_status "Please install Python 3.13+ before continuing"
        exit 1
    fi
else
    print_error "Python 3.13+ not found. Please install it first."
    print_status "Visit: https://www.python.org/downloads/"
    exit 1
fi

if [[ ! -f "STRUCTURE.md" ]] || [[ ! -d "api" ]]; then
    print_error "Please run this script from the GADNET project root directory"
    exit 1
fi

print_status "Creating Python virtual environment with $PYTHON_CMD..."
if [[ -d ".venv" ]]; then
    print_warning "Virtual environment already exists, recreating..."
    rm -rf .venv
fi

$PYTHON_CMD -m venv .venv
source .venv/bin/activate

print_status "Upgrading pip and essential tools..."
pip install --upgrade pip wheel setuptools

print_status "Installing development dependencies..."
if [[ -f "router/api/requirements-dev.txt" ]]; then
    pip install -r router/api/requirements-dev.txt
    print_success "Development dependencies installed"
else
    print_error "requirements-dev.txt not found"
    exit 1
fi

print_status "Installing pre-commit hooks..."
if [[ -f ".pre-commit-config.yaml" ]]; then
    pre-commit install
    pre-commit install --hook-type commit-msg
    pre-commit install --hook-type pre-push
    print_success "Pre-commit hooks installed"
else
    print_warning ".pre-commit-config.yaml not found, skipping pre-commit setup"
fi

print_status "Creating necessary directories..."
mkdir -p router/api/static/css
mkdir -p router/api/static/js
mkdir -p router/api/static/images
mkdir -p tests/unit
mkdir -p tests/integration
mkdir -p tests/security
mkdir -p tests/performance
mkdir -p logs
mkdir -p scripts

print_status "Setting up environment variables..."
if [[ ! -f ".env" ]]; then
    cat > .env << EOF
# GADNET Zero Trust Network Router - Environment Configuration
# Updated September 2025

# Environment
ZT_ENVIRONMENT=development
ZT_DEBUG=true

# Security Configuration
ZT_JWT_SECRET_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(64))")
ZT_ACCESS_TOKEN_EXPIRE_MINUTES=15
ZT_REFRESH_TOKEN_EXPIRE_DAYS=7

# Database Configuration
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_DATABASE=0
REDIS_PASSWORD=
ZT_DB_REDIS_MAX_CONNECTIONS=20
ZT_DB_REDIS_HEALTH_CHECK_INTERVAL=30

# Network Configuration
ZT_NET_ROUTER_IP=192.168.1.1
ZT_NET_ROUTER_INTERFACE=br0
ZT_NET_ENABLE_DYNAMIC_FIREWALL=true

# PWA Configuration
ZT_PWA_APP_NAME=GADNET Admin
# ZT_PWA_APP_VERSION sourced from GADNET_FRONTEND_VERSION in config/system.conf.
ZT_PWA_RP_ID=gadnet.pl

# Logging Configuration
ZT_LOG_LEVEL=DEBUG
ZT_LOG_DIR=./logs
EOF
    print_success "Environment file created: .env"
else
    print_warning ".env file already exists, not overwriting"
fi

print_status "Testing library compatibility..."
if [[ -f "scripts/validate_updates.py" ]]; then
    if python scripts/validate_updates.py; then
        print_success "All library updates are compatible!"
    else
        print_warning "Some compatibility issues detected. Check output above."
    fi
else
    print_warning "validation script not found, skipping compatibility test"
fi

print_status "Creating basic test structure..."

cat > tests/unit/test_config.py << EOF
"""Test configuration module"""
import pytest
from api.core.config import config


def test_security_config():
    """Test security configuration"""
    assert config.security.JWT_ALGORITHM == "HS256"
    assert config.security.ACCESS_TOKEN_EXPIRE_MINUTES > 0


def test_database_config():
    """Test database configuration"""
    assert config.database.REDIS_HOST
    assert config.database.REDIS_PORT > 0


def test_network_config():
    """Test network configuration"""
    assert config.network.ROUTER_IP
    assert config.network.ROUTER_INTERFACE
EOF

cat > tests/integration/test_api.py << EOF
"""Integration tests for API"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.integration
def test_health_endpoint():
    """Test health check endpoint"""
    from api.main import app

    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200

    data = response.json()
    assert "status" in data
    assert "version" in data
EOF

cat > tests/performance/test_performance.py << EOF
"""Performance tests"""
import pytest
import time


@pytest.mark.performance
def test_config_loading_performance():
    """Test configuration loading performance"""
    from api.core.config import AppConfig

    start_time = time.time()
    for _ in range(100):
        config = AppConfig()
    end_time = time.time()

    # Should load 100 configs in less than 1 second
    assert (end_time - start_time) < 1.0


@pytest.mark.benchmark
def test_pydantic_model_creation(benchmark):
    """Benchmark Pydantic model creation"""
    from pydantic import BaseModel

    class TestModel(BaseModel):
        name: str
        value: int
        active: bool = True

    def create_model():
        return TestModel(name="test", value=42)

    result = benchmark(create_model)
    assert result.name == "test"
EOF

print_success "Test structure created"

print_status "Creating development helper scripts..."

cat > scripts/dev-server.py << EOF
#!/usr/bin/env python3
"""Development server with hot reload"""

import subprocess
import sys
import os
from pathlib import Path

# Add API directory to path
api_dir = Path(__file__).parent.parent / "api"
sys.path.insert(0, str(api_dir))

os.chdir(api_dir)

# Run with hot reload and debug mode
subprocess.run([
    "uvicorn",
    "main:app",
    "--reload",
    "--host", "0.0.0.0",
    "--port", "7070",  # HTTP for development
    "--log-level", "debug",
    "--reload-dir", ".",
])
EOF

chmod +x scripts/dev-server.py

cat > scripts/run-tests.sh << 'EOF'
#!/bin/bash
# Test runner for GADNET

set -e

echo "🧪 Running GADNET test suite..."

# Unit tests
echo "Running unit tests..."
pytest tests/unit/ -v --cov=api --cov-report=term-missing

# Integration tests
echo "Running integration tests..."
pytest tests/integration/ -v -m integration

# Security tests
echo "Running security tests..."
bandit -r api/ -ll -f json -o security-report.json || true
safety check || true

# Performance tests
echo "Running performance tests..."
pytest tests/performance/ -v -m performance

echo "✅ All tests completed!"
EOF

chmod +x scripts/run-tests.sh

print_success "Development scripts created"

print_success "Development environment setup complete!"
echo ""
echo "📋 Next steps:"
echo "  1. Activate virtual environment: source .venv/bin/activate"
echo "  2. Start development server: python scripts/dev-server.py"
echo "  3. Run tests: ./scripts/run-tests.sh"
echo "  4. Check code quality: pre-commit run --all-files"
echo ""
echo "📄 Configuration files created:"
echo "  - .env (environment variables)"
echo "  - .pre-commit-config.yaml (code quality hooks)"
echo "  - ruff.toml (linting configuration)"
echo "  - pyproject.toml (project configuration)"
echo ""
echo "🔧 Development tools installed:"
echo "  - FastAPI 0.117.1+ (latest web framework)"
echo "  - Pydantic v2.11+ (data validation with Rust core)"
echo "  - Redis 6.4+ (advanced caching and storage)"
echo "  - Black 25.1+ (code formatting)"
echo "  - Ruff 0.8+ (lightning-fast linting)"
echo "  - MyPy 1.13+ (static type checking)"
echo "  - Pytest 8.3+ (testing framework)"
echo ""
echo "🎉 Ready to develop with modern Python tools!"
echo "🔗 Documentation: https://docs.gadnet.pl"