#!/bin/bash

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
REAL_SCAN="$REPO_ROOT/scripts/sbom_scan.sh"

pass_count=0
fail_count=0

ok()   { printf '  [PASS] %s\n' "$*"; pass_count=$((pass_count + 1)); }
bad()  { printf '  [FAIL] %s\n' "$*"; fail_count=$((fail_count + 1)); }
info() { printf '[test-sbom-scan-gate] %s\n' "$*"; }

if ! command -v jq >/dev/null 2>&1; then
    printf 'NOT VERIFIED: jq is not installed; the SBOM gate could not be tested.\n' >&2
    printf 'Install jq and re-run. Do not treat this exit code as a pass.\n' >&2
    exit 2
fi
[[ -f "$REAL_SCAN" ]] || { printf 'ERROR: %s not found\n' "$REAL_SCAN" >&2; exit 2; }

WORK="$(mktemp -d)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT INT TERM

mkdir -p "$WORK/scripts" "$WORK/artifacts" "$WORK/audit-reports" "$WORK/bin"
cp "$REAL_SCAN" "$WORK/scripts/sbom_scan.sh"
chmod +x "$WORK/scripts/sbom_scan.sh"

cat > "$WORK/artifacts/sbom-python-9.9.9.json" <<'SBOMEOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}
SBOMEOF

cat > "$WORK/bin/grype" <<'GRYPEEOF'
#!/bin/sh
if [ "${1:-}" = "db" ]; then exit 0; fi
cat "$GRYPE_FIXTURE"
GRYPEEOF
chmod +x "$WORK/bin/grype"

fixture_one_high="$WORK/fixture-one-high.json"
cat > "$fixture_one_high" <<'FIXEOF'
{"matches":[
  {"artifact":{"name":"pyjunk","version":"1.0.0"},
   "vulnerability":{"id":"CVE-2026-0001","severity":"High",
                    "fix":{"versions":["1.0.1"]},
                    "urls":["https://example.invalid/CVE-2026-0001"]}}
]}
FIXEOF

fixture_two="$WORK/fixture-two.json"
cat > "$fixture_two" <<'FIXEOF'
{"matches":[
  {"artifact":{"name":"pyjunk","version":"1.0.0"},
   "vulnerability":{"id":"CVE-2026-0001","severity":"High",
                    "fix":{"versions":["1.0.1"]},
                    "urls":["https://example.invalid/CVE-2026-0001"]}},
  {"artifact":{"name":"otherjunk","version":"2.0.0"},
   "vulnerability":{"id":"CVE-2026-0002","severity":"Critical",
                    "fix":{"versions":[]},"urls":[]}}
]}
FIXEOF

fixture_low="$WORK/fixture-low.json"
cat > "$fixture_low" <<'FIXEOF'
{"matches":[
  {"artifact":{"name":"lowjunk","version":"3.0.0"},
   "vulnerability":{"id":"CVE-2026-0003","severity":"Low",
                    "fix":{"versions":[]},"urls":[]}}
]}
FIXEOF

BASELINE="$WORK/artifacts/sbom-scan-baseline.json"
ALERT="$WORK/audit-reports/sbom-scan-ALERT.md"

run_scan() {
    GRYPE_FIXTURE="$1" PATH="$WORK/bin:$PATH" \
        bash "$WORK/scripts/sbom_scan.sh" >"$WORK/last-stdout.txt" 2>"$WORK/last-stderr.txt"
    printf '%s' "$?"
}

info "case 1: first scan, one HIGH finding -> must alert"
rm -f "$ALERT"
rc="$(run_scan "$fixture_one_high")"

[[ "$rc" == "1" ]] && ok "exit code 1" || bad "expected exit 1, got $rc"
[[ -f "$ALERT" ]] && ok "ALERT report written" || bad "ALERT report missing: $ALERT"
if [[ -f "$ALERT" ]] && grep -q 'CVE-2026-0001' "$ALERT"; then
    ok "ALERT names the CVE"
else
    bad "ALERT does not mention CVE-2026-0001"
fi

if [[ -s "$BASELINE" ]] && jq -e . "$BASELINE" >/dev/null 2>&1; then
    ok "baseline is non-empty valid JSON"
else
    bad "baseline is empty or invalid JSON"
fi
if [[ "$(jq -r '.findings | length' "$BASELINE" 2>/dev/null)" == "1" ]]; then
    ok "baseline recorded 1 finding"
else
    bad "baseline findings count wrong: $(jq -c '.findings // "absent"' "$BASELINE" 2>/dev/null)"
fi

info "case 2: re-scan, same finding already in baseline -> must not alert"
rm -f "$ALERT"
rc="$(run_scan "$fixture_one_high")"

[[ "$rc" == "0" ]] && ok "exit code 0" || bad "expected exit 0, got $rc"
[[ ! -f "$ALERT" ]] && ok "no ALERT report" || bad "ALERT written for an already-known finding"

info "case 3: new CRITICAL appears -> must alert"
rm -f "$ALERT"
rc="$(run_scan "$fixture_two")"

[[ "$rc" == "1" ]] && ok "exit code 1" || bad "expected exit 1, got $rc"
if [[ -f "$ALERT" ]] && grep -q 'CVE-2026-0002' "$ALERT"; then
    ok "ALERT names the new CVE"
else
    bad "ALERT does not mention CVE-2026-0002"
fi
if [[ -f "$ALERT" ]] && ! grep -q 'CVE-2026-0001' "$ALERT"; then
    ok "ALERT excludes the already-known finding"
else
    bad "ALERT re-reported CVE-2026-0001, which was already in the baseline"
fi

info "case 4: only a LOW finding -> must not alert"
rm -f "$ALERT"
rc="$(run_scan "$fixture_low")"

[[ "$rc" == "0" ]] && ok "exit code 0" || bad "expected exit 0, got $rc"
[[ ! -f "$ALERT" ]] && ok "no ALERT report" || bad "ALERT written for a LOW finding"

latest_report="$(ls -1 "$WORK/audit-reports"/sbom-scan-2*.md 2>/dev/null | tail -n 1)"
if [[ -n "$latest_report" ]] && grep -q 'CVE-2026-0002' "$latest_report"; then
    ok "report lists resolved findings"
else
    bad "resolved-findings delta empty; the second jq filter may be a no-op again"
fi

printf '\n[test-sbom-scan-gate] %s passed, %s failed\n' "$pass_count" "$fail_count"
[[ "$fail_count" -eq 0 ]] || exit 1
exit 0
