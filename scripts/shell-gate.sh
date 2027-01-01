#!/bin/sh

set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO_ROOT"

fail=0

shell_files() {
    find scripts image release router/system router/scripts dev/scripts tools/router-recovery \( -path scripts/deployment/build -o -path scripts/deployment/.cache \) -prune \
        -o -name '*.sh' -type f -print
    for f in router/system/init.d/*; do
        [ -f "$f" ] || continue
        head -c 2 "$f" | grep -q '#!' && printf '%s\n' "$f"
    done
}

FILES=$(shell_files)
COUNT=$(printf '%s\n' "$FILES" | grep -c . || true)

printf '\n=== shellcheck (severity=error) ===\n'
if command -v shellcheck >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    if printf '%s\n' $FILES | xargs shellcheck --severity=error --exclude=SC1008 -f gcc; then
        printf '  [OK] %s scripts, no errors\n' "$COUNT"
    else
        printf '  [FAIL] shellcheck reported errors\n'
        fail=1
    fi
else
    printf '  [SKIP] shellcheck not installed\n'
fi

printf '\n=== line endings (CRLF) ===\n'
crlf=0
for f in $FILES; do
    if grep -qU "$(printf '\r')" "$f" 2>/dev/null; then
        printf '  CRLF: %s\n' "$f"
        crlf=1
    fi
done
if [ "$crlf" -eq 0 ]; then
    printf '  [OK] every file is LF\n'
else
    printf '  [FAIL] the files above contain CRLF - fix before building an image\n'
    fail=1
fi

printf '\n=== backticks in unquoted heredocs ===\n'
hd=$(printf '%s\n' $FILES | xargs awk '
    /<<[[:space:]]*[A-Za-z_][A-Za-z_0-9]*[[:space:]]*$/ && !in_hd {
        match($0, /<<[[:space:]]*[A-Za-z_][A-Za-z_0-9]*/)
        d = substr($0, RSTART, RLENGTH)
        sub(/<<[[:space:]]*/, "", d)
        delim = d; in_hd = 1; next
    }
    in_hd && $0 == delim { in_hd = 0; next }
    in_hd && /`/ { print FILENAME ":" FNR ": " $0 }
' 2>/dev/null || true)
if [ -z "$hd" ]; then
    printf '  [OK] none\n'
else
    printf '%s\n' "$hd"
    printf '  [FAIL] a backtick inside <<EOF runs as a command - use apostrophes or <<'"'"'EOF'"'"'\n'
    fail=1
fi

printf '\n----------------------------------------\n'
if [ "$fail" -eq 0 ]; then
    printf 'Shell gate: ALL PASSED (%s files)\n' "$COUNT"
else
    printf 'Shell gate: FAILURES above\n'
fi
exit "$fail"
