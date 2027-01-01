#!/bin/bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

export PROJECT_ROOT

# shellcheck source=image/build-lib/common-build.sh
source "$PROJECT_ROOT/image/build-lib/common-build.sh"
# shellcheck source=image/build-lib/sbom-generator.sh
source "$PROJECT_ROOT/image/build-lib/sbom-generator.sh"

version=$(_sbom_project_version)
if [[ -z "$version" ]] || [[ "$version" == "unknown" ]]; then
    echo "ERROR: could not resolve project version from config/pyproject.toml" >&2
    exit 1
fi

epoch=$(_sbom_source_date_epoch)
export SOURCE_DATE_EPOCH="$epoch"

mkdir -p "$SBOM_OUTPUT_DIR"
_sbom_preserve_history

if ! command -v jq >/dev/null 2>&1; then
    echo "ERROR: jq is required for deterministic SBOM finalization" >&2
    exit 1
fi

python_ok=1
pwa_ok=1
generate_sbom_python "$version" || python_ok=0
generate_sbom_pwa    "$version" || pwa_ok=0
generate_sbom_root   "$version" "$epoch"

generate_sbom_condensed "$version" || echo "WARNING: condensed inventory not generated" >&2

generate_cve_report "$version" || echo "WARNING: cve-${version}.json not regenerated (grype scan failed)" >&2

if [[ "$python_ok" == "0" ]] || [[ "$pwa_ok" == "0" ]]; then
    echo "WARNING: one or more SBOMs did not regenerate. Alpine SBOM requires the full build." >&2
    exit 1
fi

_sbom_prune_old_releases "$version"

echo "Local SBOMs regenerated for version $version."
echo "Run the full build (scripts/deployment/build-alpine-image.sh) to refresh the Alpine SBOM."
