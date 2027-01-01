#!/bin/bash

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CERT_TOOL="$PROJECT_ROOT/api/certificates/admin/tools.py"
if [ -d "$PROJECT_ROOT/router/api" ]; then
    CERT_TOOL="$PROJECT_ROOT/router/api/certificates/admin/tools.py"
fi
export PYTHONPATH="$PROJECT_ROOT${PYTHONPATH:+:$PYTHONPATH}"

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

print_header() {
    echo -e "${BLUE}"
    echo "╔══════════════════════════════════════╗"
    echo "║     GADNET Certificate Tool       ║"
    echo "║   Emergency Admin Access Manager     ║"
    echo "╚══════════════════════════════════════╝"
    echo -e "${NC}"
}

print_usage() {
    echo -e "${YELLOW}Usage:${NC}"
    echo "  $0 setup                    # Generate CA certificate (first time setup)"
    echo "  $0 create <username>        # Generate admin certificate for user"
    echo "  $0 list                     # List all certificates"
    echo ""
    echo -e "${YELLOW}Examples:${NC}"
    echo "  $0 setup"
    echo "  $0 create admin"
    echo "  $0 create john.doe"
}

check_requirements() {
    if ! command -v python3 &> /dev/null; then
        echo -e "${RED}Error: python3 is required but not installed.${NC}"
        exit 1
    fi

    if ! python3 -c "import cryptography" 2>/dev/null; then
        echo -e "${RED}Error: cryptography library is required.${NC}"
        echo "Install with: pip install cryptography"
        exit 1
    fi

    if [ ! -f "$CERT_TOOL" ]; then
        echo -e "${RED}Error: Certificate tool not found at $CERT_TOOL${NC}"
        exit 1
    fi
}

generate_ca() {
    echo -e "${GREEN}Setting up CA certificate...${NC}"
    python3 "$CERT_TOOL" --generate-ca
    echo -e "${GREEN}✅ CA setup complete!${NC}"
}

generate_admin_cert() {
    local username="$1"

    if [ -z "$username" ]; then
        echo -e "${RED}Error: Username is required${NC}"
        echo "Usage: $0 create <username>"
        exit 1
    fi

    if [[ ! "$username" =~ ^[a-zA-Z0-9._-]+$ ]]; then
        echo -e "${RED}Error: Invalid username format. Use only letters, numbers, dots, hyphens, and underscores.${NC}"
        exit 1
    fi

    echo -e "${GREEN}Generating admin certificate for: $username${NC}"

    mkdir -p ./admin-certificates

    if python3 "$CERT_TOOL" --generate-admin "$username" --output-dir ./admin-certificates; then
        echo -e "${GREEN}✅ Certificate generated successfully!${NC}"
        echo -e "${BLUE}Files created in ./admin-certificates/${NC}"
        echo "  - ${username}_admin.crt (certificate file)"
        echo "  - ${username}_admin.key (private key - keep secure!)"
        echo "  - ${username}_admin_instructions.txt (usage instructions)"
        echo ""
        echo -e "${YELLOW}⚠️  IMPORTANT SECURITY NOTES:${NC}"
        echo "  • Keep the private key file secure and never share it"
        echo "  • The certificate is valid for 1 year"
        echo "  • Use only for emergency access when passkeys fail"
        echo "  • All certificate access is logged and audited"
    else
        echo -e "${RED}❌ Certificate generation failed${NC}"
        exit 1
    fi
}

list_certificates() {
    echo -e "${GREEN}Listing certificates...${NC}"
    python3 "$CERT_TOOL" --list
}

main() {
    print_header

    case "${1:-}" in
        "setup")
            check_requirements
            generate_ca
            ;;
        "create")
            check_requirements
            generate_admin_cert "$2"
            ;;
        "list")
            check_requirements
            list_certificates
            ;;
        "help"|"--help"|"-h")
            print_usage
            ;;
        *)
            echo -e "${RED}Invalid command: ${1:-}${NC}"
            echo ""
            print_usage
            exit 1
            ;;
    esac
}

main "$@"