#!/bin/sh

set -eu

case "${1:-}" in
    "") ;;
    --image-preflight) ;;
    *) printf 'Usage: %s [--image-preflight]\n' "$0" >&2; exit 2 ;;
esac

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO_ROOT"

fail=0
incomplete=0
run() {
    name=$1
    shift
    printf '\n=== %s ===\n' "$name"
    if (cd "$REPO_ROOT" && "$@"); then
        printf '  [OK] %s\n' "$name"
    else
        printf '  [FAIL] %s (exit %s)\n' "$name" "$?"
        fail=1
    fi
}

run "ruff"  python -m ruff check .
run "black" python -m black --extend-exclude '/(audit-reports|artifacts)/' --check .

run "node --check" sh -c 'find router/api/static -name "*.js" -type f -print0 | xargs -0 -r -n1 node --check'
# shellcheck disable=SC2016
run "bash -n" sh -c 'rc=0; files=$(git ls-files "*.sh") || exit; for f in $files; do bash -n "$f" || rc=1; done; for f in router/system/init.d/*; do case "$f" in *.md) continue;; esac; [ -f "$f" ] && { bash -n "$f" || rc=1; }; done; exit $rc'

run "shell" sh scripts/shell-gate.sh

run "vendor-exception-revisit" python scripts/hooks/vendor-exception-revisit.py
run "vendored crypto" python scripts/vendor_forge.py --check

if [ "${SKIP_SLOW:-0}" != "1" ]; then
    run "mypy" python -m mypy --exclude '^(api/|services/(code-portal|distribution-registry|family-dns)/)' .
    for service in code-portal distribution-registry family-dns; do
        run "mypy $service" python -m mypy "services/$service"
    done
    stage1_test=tests/unit/coverage/startup/test_cov_startup_lifespan_flow.py::test_stage1_starts_early_http_and_probe_and_skips_zone_flag
    run_stage1_test() (
        unset PYTEST_ADDOPTS
        python -m pytest "$stage1_test" -q -s --cov=router/api --cov-branch --cov-report= --cov-fail-under=0
    )
    run "pytest Stage 1" run_stage1_test
    cov_json=${TMPDIR:-/tmp}/gadnet-ci-coverage.json
    run "pytest" python -m pytest --deselect "$stage1_test" --cov=router/api --cov-branch \
        --cov-append --cov-fail-under=88 --cov-report=term:skip-covered \
        --cov-report="json:$cov_json" -q
    run "coverage floor" python scripts/coverage_floor.py "$cov_json" --floor 78
    if command -v pip-audit >/dev/null 2>&1; then
        run "pip-audit" python scripts/dependency_audit.py
    else
        printf '\n=== pip-audit ===\n'
        printf '  [FAIL] pip-audit not installed\n'
        if [ "${CI_GATE_ALLOW_NO_PIP_AUDIT:-0}" != "1" ]; then
            fail=1
        else
            incomplete=1
        fi
    fi

    if [ "${1:-}" = "--image-preflight" ] && [ ! -d services ]; then
        printf '\n=== wp-agent ===\n  [SKIP] no services/ in this tree\n'
    elif [ "${1:-}" = "--image-preflight" ]; then
        if command -v go >/dev/null 2>&1; then
            # shellcheck disable=SC2016
            run "wp-agent gofmt" sh -c 'cd services/wp-agent && files=$(gofmt -l .) && [ -z "$files" ] || { printf "%s\n" "$files"; exit 1; }'
            run "wp-agent vet" sh -c 'cd services/wp-agent && go vet ./...'
            run "wp-agent tests" sh -c 'cd services/wp-agent && go test -race ./...'
            # shellcheck disable=SC2016
            run "wp-agent vulnerabilities" sh -c 'cd services/wp-agent && GOTOOLCHAIN=$(go env GOVERSION) go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...'
        else
            printf '\n=== wp-agent ===\n  [FAIL] go not installed\n'
            fail=1
        fi
    fi

    if command -v jq >/dev/null 2>&1 && command -v grype >/dev/null 2>&1; then
        run "sbom_scan" bash scripts/sbom_scan.sh "$@"
    else
        printf '\n=== sbom_scan ===\n  [FAIL] jq or grype missing\n'
        fail=1
    fi
fi

printf '\n----------------------------------------\n'
if [ "$fail" -ne 0 ]; then
    printf 'CI gate: FAILURES above — fix before declaring done\n'
elif [ "${SKIP_SLOW:-0}" = "1" ]; then
    printf 'CI gate: FAST CHECKS PASSED — full verification not run\n'
elif [ "$incomplete" -ne 0 ]; then
    printf 'CI gate: INCOMPLETE — dependency audit explicitly omitted\n'
else
    printf 'CI gate: ALL PASSED\n'
fi
exit "$fail"
