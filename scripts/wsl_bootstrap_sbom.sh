#!/bin/bash
set -euo pipefail

CYCLONEDX_NPM_VERSION=6.0.1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ ! -d .sbom-venv-linux ]]; then
    python3 -m venv .sbom-venv-linux
fi

source .sbom-venv-linux/bin/activate

python3 -m pip install --quiet --upgrade pip
pip install --quiet 'cyclonedx-bom>=7.3.0' 'pip-audit>=2.10.1'

deactivate

if command -v npm >/dev/null 2>&1; then
    (cd scripts && npm install --no-audit --no-fund --silent)
    npm install --prefix .sbom-npm --omit=optional --no-audit --no-fund --silent         "@cyclonedx/cyclonedx-npm@${CYCLONEDX_NPM_VERSION}"
else
    echo 'NOTE: npm missing. Run: sudo apt-get install -y nodejs npm   then re-run this bootstrap.'
fi

mkdir -p "$HOME/.local/bin"
if ! command -v syft >/dev/null 2>&1 && [[ ! -x "$HOME/.local/bin/syft" ]]; then
    curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh \
        | sh -s -- -b "$HOME/.local/bin" >/dev/null
fi

if ! command -v grype >/dev/null 2>&1 && [[ ! -x "$HOME/.local/bin/grype" ]]; then
    curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b "$HOME/.local/bin" >/dev/null
fi

case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "NOTE: $HOME/.local/bin not in PATH. Add to ~/.bashrc: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac

echo '--- SBOM toolchain status ---'

if .sbom-venv-linux/bin/python3 -m cyclonedx_py --version >/dev/null 2>&1; then
    ver=$(.sbom-venv-linux/bin/python3 -m cyclonedx_py --version 2>&1 | head -n1)
    echo "  OK:      cyclonedx-bom ($ver, .sbom-venv-linux)"
else
    echo '  MISSING: cyclonedx-bom — re-run: pip install cyclonedx-bom (in .sbom-venv-linux)'
fi

if .sbom-venv-linux/bin/python3 -m pip_audit --version >/dev/null 2>&1; then
    echo "  OK:      pip-audit (.sbom-venv-linux)"
else
    echo '  MISSING: pip-audit — re-run: pip install pip-audit (in .sbom-venv-linux)'
fi

if (cd .sbom-npm && npx --no-install @cyclonedx/cyclonedx-npm --version >/dev/null 2>&1); then
    ver=$(cd .sbom-npm && npx --no-install @cyclonedx/cyclonedx-npm --version 2>&1 | head -n1)
    echo "  OK:      @cyclonedx/cyclonedx-npm ($ver, .sbom-npm)"
else
    echo '  MISSING: @cyclonedx/cyclonedx-npm — re-run this bootstrap (installs into .sbom-npm)'
fi

if command -v syft >/dev/null 2>&1; then
    echo "  OK:      syft ($(syft version 2>/dev/null | awk '/Version:/{print $2; exit}'))"
elif [[ -x "$HOME/.local/bin/syft" ]]; then
    echo "  OK:      syft ($("$HOME/.local/bin/syft" version 2>/dev/null | awk '/Version:/{print $2; exit}'), $HOME/.local/bin/syft — not on PATH yet)"
else
    echo '  MISSING: syft — re-run this bootstrap, or: curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b "$HOME/.local/bin"'
fi

for tool in jq node npm grype; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "  OK:      $tool ($(command -v "$tool"))"
    else
        case "$tool" in
            jq)    echo '  MISSING: jq — sudo apt-get install -y jq' ;;
            node)  echo '  MISSING: node — sudo apt-get install -y nodejs' ;;
            npm)   echo '  MISSING: npm — sudo apt-get install -y npm' ;;
            grype) echo '  MISSING: grype (REQUIRED by scripts/sbom_scan.sh) — curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b "$HOME/.local/bin"' ;;
        esac
    fi
done
