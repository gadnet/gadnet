#!/bin/bash

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ARTIFACTS_DIR="$PROJECT_ROOT/artifacts"
REPORT_DIR="$PROJECT_ROOT/audit-reports"
BASELINE="$ARTIFACTS_DIR/sbom-scan-baseline.json"
TODAY=$(date -u +%Y-%m-%d)
REPORT="$REPORT_DIR/supply-chain/sbom-scan.md"
HISTORY_DIR="$REPORT_DIR/history"
HISTORY_KEEP=10
ALERT_REPORT="$REPORT_DIR/sbom-scan-ALERT.md"
ALERT_SEVERITIES=("High" "Critical")

log()  { printf '[%s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
warn() { printf '[%s] WARN: %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2; }
fail() { printf '[%s] ERROR: %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2; exit 2; }

case "${1:-}" in
    "") image_preflight=0 ;;
    --image-preflight) image_preflight=1 ;;
    *) fail "Usage: $0 [--image-preflight]" ;;
esac

# shellcheck source=lib/find-grype.sh
. "$SCRIPT_DIR/lib/find-grype.sh"
gadnet_put_grype_on_path || true

command -v grype >/dev/null 2>&1 || fail "grype is not installed; see scripts/deployment/README.md"
command -v jq    >/dev/null 2>&1 || fail "jq is required for SBOM scan"

mkdir -p "$REPORT_DIR"

log "Refreshing grype vulnerability database..."
if ! grype db update >/dev/null 2>&1; then
    fail "grype db update failed; refusing to scan against a stale DB"
fi

version="${GADNET_VERSION:-}"
if [[ -z "$version" ]]; then
    version=$(sed -n 's/^[[:space:]]*export[[:space:]]\{1,\}GADNET_VERSION[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
        "$PROJECT_ROOT/config/system.conf" 2>/dev/null | head -n 1)
fi

surface_sboms=()
historical_alpine=""
for surface in python alpine pwa; do
    if [[ -n "$version" && -f "$ARTIFACTS_DIR/sbom-${surface}-${version}.json" ]]; then
        surface_sboms+=("$ARTIFACTS_DIR/sbom-${surface}-${version}.json")
        continue
    fi
    newest=$(find "$ARTIFACTS_DIR" -maxdepth 1 -name "sbom-${surface}-[0-9]*.json" -printf '%f\n' 2>/dev/null \
        | sed "s/^sbom-${surface}-//; s/\.json\$//" | sort -V | tail -n 1)
    if [[ -n "$newest" ]]; then
        [[ -n "$version" ]] && warn "no sbom-${surface}-${version}.json; scanning sbom-${surface}-${newest}.json"
        surface_sboms+=("$ARTIFACTS_DIR/sbom-${surface}-${newest}.json")
        if [[ "$surface" == alpine && -n "$version" && "$newest" != "$version" ]]; then
            historical_alpine="$newest"
        fi
    fi
done

if [[ ${#surface_sboms[@]} -eq 0 ]]; then
    fail "No surface SBOMs found under $ARTIFACTS_DIR; run scripts/sbom_regen_local.sh first"
fi

current_findings=""; tmp_out=""; merged=""; delta_new=""; delta_resolved=""
cleanup_tmp() { rm -f "$current_findings" "$tmp_out" "$merged" "$delta_new" "$delta_resolved" 2>/dev/null || true; }
trap cleanup_tmp EXIT INT TERM

current_findings=$(mktemp)
echo '[]' > "$current_findings"

for sbom in "${surface_sboms[@]}"; do
    surface=$(basename "$sbom" | sed -E 's/^sbom-([a-z]+)-.*/\1/')
    log "Scanning $surface SBOM: $(basename "$sbom")"
    tmp_out=$(mktemp)
    if ! grype "sbom:${sbom}" --output json --quiet > "$tmp_out" 2>/dev/null; then
        fail "grype failed on $sbom"
    fi
    jq -e '.matches | type == "array"' "$tmp_out" >/dev/null ||
        fail "missing Grype match list for $sbom"

    merged=$(mktemp)
    jq --arg surface "$surface" --slurpfile prev "$current_findings" '
        [
            .matches[]? | {
                surface: $surface,
                package: .artifact.name,
                version: .artifact.version,
                vulnerability: .vulnerability.id,
                severity: (.vulnerability.severity // "Unknown"),
                fix: (.vulnerability.fix.versions // []),
                urls: (.vulnerability.urls // [])
            }
        ] as $new
        | $prev[0] + $new
    ' "$tmp_out" > "$merged" || fail "invalid Grype results for $sbom"
    mv "$merged" "$current_findings"
    rm -f "$tmp_out"
done

delta_new=$(mktemp)
delta_resolved=$(mktemp)

if [[ -f "$BASELINE" ]]; then
    jq -n --slurpfile curr "$current_findings" --slurpfile base "$BASELINE" '
        ($curr[0] // []) as $c
        | ($base[0].findings // []) as $b
        | ($b | map(.surface + "|" + .package + "|" + .vulnerability)) as $b_keys
        | $c | map(select((.surface + "|" + .package + "|" + .vulnerability) as $k | ($b_keys | index($k) | not)))
    ' > "$delta_new" || fail "could not compute new SBOM findings"

    jq -n --slurpfile curr "$current_findings" --slurpfile base "$BASELINE" '
        ($curr[0] // []) as $c
        | ($base[0].findings // []) as $b
        | ($c | map(.surface + "|" + .package + "|" + .vulnerability)) as $c_keys
        | $b | map(select((.surface + "|" + .package + "|" + .vulnerability) as $k | ($c_keys | index($k) | not)))
    ' > "$delta_resolved" || fail "could not compute resolved SBOM findings"
else
    log "No baseline found; this scan becomes the initial baseline."
    cp "$current_findings" "$delta_new"
    echo '[]' > "$delta_resolved"
fi

mkdir -p "$(dirname "$REPORT")"
{
    printf '# SBOM CVE scan - %s\n\n' "$TODAY"
    printf '**Scanned:** %s surface SBOM(s) under artifacts/\n\n' "${#surface_sboms[@]}"
    printf '| SBOM | Components |\n|---|---|\n'
    for path in "${surface_sboms[@]}"; do
        printf '| %s | %s |\n' "$(basename "$path")" "$(jq '.components | length' "$path" 2>/dev/null || echo '?')"
    done
    printf '\n'
    printf '## Summary\n\n| Metric | Count |\n|---|---|\n'
    printf '| Total findings | %s |\n' "$(jq 'length' "$current_findings")"
    printf '| New since last scan | %s |\n' "$(jq 'length' "$delta_new")"
    printf '| Resolved since last scan | %s |\n\n' "$(jq 'length' "$delta_resolved")"

    printf '## New findings\n\n'
    if [[ "$(jq 'length' "$delta_new")" == "0" ]]; then
        printf 'None.\n\n'
    else
        printf '| Surface | Package | Version | Vulnerability | Severity | Fix |\n'
        printf '|---|---|---|---|---|---|\n'
        jq -r '.[] | "| \(.surface) | \(.package) | \(.version) | \(.vulnerability) | \(.severity) | \(.fix | join(", ")) |"' "$delta_new"
        printf '\n'
    fi

    printf '## Resolved findings\n\n'
    if [[ "$(jq 'length' "$delta_resolved")" == "0" ]]; then
        printf 'None.\n\n'
    else
        jq -r '.[] | "- \(.surface): \(.package)@\(.version) no longer flagged for \(.vulnerability)"' "$delta_resolved"
        printf '\n'
    fi
} > "$REPORT"

mkdir -p "$HISTORY_DIR"
cp "$REPORT" "$HISTORY_DIR/sbom-scan-${TODAY}.md"
ls -1 "$HISTORY_DIR"/sbom-scan-*.md 2>/dev/null | sort | head -n "-${HISTORY_KEEP}" \
    | while IFS= read -r stale; do rm -f "$stale"; done

log "Delta report: $REPORT"

alert_filter=$(printf '%s\n' "${ALERT_SEVERITIES[@]}" | jq -R . | jq -sc .)
if [[ "$image_preflight" == 1 ]]; then
    blocking=$(jq -e --argjson sev "$alert_filter" --arg old "$historical_alpine" '
        [.[] | select((.severity as $s | $sev | index($s)) != null)
             | select(.surface != "alpine" or $old == "")] | length
    ' "$delta_new") || fail "could not classify SBOM findings"
    [[ -z "$historical_alpine" ]] || warn "Historical Alpine SBOM $historical_alpine was scanned. The rebuilt Alpine inventory is evaluated after image construction."
    if (( blocking > 0 )); then
        warn "$blocking new HIGH/CRITICAL findings block image preflight"
        exit 1
    fi
    log "Image preflight scan complete"
    exit 0
fi
alerts=$(jq --argjson sev "$alert_filter" '[.[] | select(.severity as $s | $sev | index($s))]' "$delta_new")
alert_count=$(jq 'length' <<< "$alerts" 2>/dev/null || echo 0)
alert_count=${alert_count:-0}

if [[ "$alert_count" -gt 0 ]]; then
    {
        printf '# ALERT: new HIGH/CRITICAL findings (%s)\n\n' "$TODAY"
        printf 'One or more newly discovered vulnerabilities affect a shipped GADNET surface.\n\n'
        printf '| Surface | Package | Version | Vulnerability | Severity | Fix | Links |\n'
        printf '|---|---|---|---|---|---|---|\n'
        jq -r '.[] | "| \(.surface) | \(.package) | \(.version) | \(.vulnerability) | \(.severity) | \(.fix | join(", ")) | \(.urls | join(" ")) |"' <<< "$alerts"
    } > "$ALERT_REPORT"
    warn "Alert written: $ALERT_REPORT ($alert_count new HIGH/CRITICAL finding(s))"

    if [[ -n "${GADNET_SBOM_ALERT_WEBHOOK:-}" ]]; then
        curl -fsS -X POST -H 'Content-Type: application/json' \
            --data "$(jq -c --arg date "$TODAY" '{date: $date, new_high_critical: length, findings: .}' <<< "$alerts")" \
            "$GADNET_SBOM_ALERT_WEBHOOK" >/dev/null 2>&1 \
            || warn "webhook POST failed"
    fi
    if [[ -n "${GADNET_SBOM_ALERT_EMAIL:-}" ]] && command -v mail >/dev/null 2>&1; then
        mail -s "GADNET SBOM alert: $alert_count new HIGH/CRITICAL" "$GADNET_SBOM_ALERT_EMAIL" < "$ALERT_REPORT" \
            || warn "mail dispatch failed"
    fi
elif [[ -f "$ALERT_REPORT" ]]; then
    rm -f "$ALERT_REPORT"
    log "No new HIGH/CRITICAL findings; cleared stale $ALERT_REPORT"
fi

jq -n --slurpfile f "$current_findings" --arg date "$TODAY" '{
    date: $date,
    findings: ($f[0] // [])
}' > "$BASELINE"

rm -f "$current_findings" "$delta_new" "$delta_resolved"

if [[ "$alert_count" -gt 0 ]]; then
    exit 1
fi

log "Scan complete. No new HIGH/CRITICAL findings."
exit 0
