#!/usr/bin/env bash

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

if [ -t 1 ]; then
    C_BOLD=$'\e[1m'
    C_GREEN=$'\e[32m'
    C_RED=$'\e[31m'
    C_YELLOW=$'\e[33m'
    C_RESET=$'\e[0m'
else
    C_BOLD=""
    C_GREEN=""
    C_RED=""
    C_YELLOW=""
    C_RESET=""
fi

_step() {
    printf '\n%s== %s ==%s\n' "$C_BOLD" "$1" "$C_RESET"
}

_ok() {
    printf '%s[ OK ]%s %s\n' "$C_GREEN" "$C_RESET" "$1"
}

_fail() {
    printf '%s[FAIL]%s %s\n' "$C_RED" "$C_RESET" "$1" >&2
    exit 1
}

_skip() {
    printf '%s[SKIP]%s %s\n' "$C_YELLOW" "$C_RESET" "$1"
}

_step "pre-commit hooks (commit stage)"
if ! command -v pre-commit >/dev/null 2>&1; then
    _fail "pre-commit not installed. Install with: pip install pre-commit"
fi
pre-commit run --all-files --hook-stage commit || _fail "pre-commit (commit stage) failed"
_ok "commit-stage hooks green"

_step "pre-commit hooks (push stage — release gates)"
pre-commit run --all-files --hook-stage push || _fail "pre-commit (push stage) failed"
_ok "push-stage hooks green (pytest + sbom-release-gate)"

_step "pytest with coverage gate (>=30%)"
if ! command -v pytest >/dev/null 2>&1; then
    _skip "pytest not installed in this environment — covered by stage-push hook"
else
    pytest --cov-fail-under=30 || _fail "pytest coverage gate failed"
    _ok "pytest green; coverage >=30%"
fi

printf '\n%sAll gates green.%s Safe to push and open a PR.\n' "$C_GREEN$C_BOLD" "$C_RESET"
