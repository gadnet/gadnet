#!/usr/bin/env python3
"""Admin-router admin-gate linter (AP-P0-012).

Walks every `APIRouter(...)` declaration in `api/admin/routes/*.py`,
`api/admin/pwa.py`, and `api/admin/api.py`. Each router MUST either:

1. Carry `dependencies=[Depends(require_admin)]` (or `require_roles(["admin"])`)
   in its constructor, OR
2. Be annotated with a `# F13.4-EXEMPT: <reason>` comment on the line
   above the `APIRouter(` call (e.g. for the public emergency-recovery
   router added in AP-P0-003 step 2 — explicitly mounted outside the
   admin gate).

The linter prevents regressions of:
  - AP-P0-001  (`pwa.py:api_router` previously had no admin gate; the
                fix promoted vulnerable endpoints per-route, not at the
                router level — this linter catches a future re-write
                that drops the per-route gate without restoring the
                router-level one)
  - AP-P0-012  (the formal closure of the same finding — every admin
                router gets an explicit, audit-visible gate marker).

Exit codes:
  0  All routers gated.
  1  At least one router lacks both a gate and an exemption comment.

Usage:
  python scripts/audit/lint_router_admin_gate.py
  python scripts/audit/lint_router_admin_gate.py --files api/admin/foo.py

Pre-commit hook integration:
  - id: lint-router-admin-gate
    name: Admin router admin-gate linter (AP-P0-012)
    entry: python scripts/audit/lint_router_admin_gate.py
    language: system
    pass_filenames: false
    files: ^api/admin/(.*\\.py)$
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TARGETS = (
    REPO_ROOT / "router/api" / "admin" / "api.py",
    REPO_ROOT / "router/api" / "admin" / "pwa.py",
)
ROUTES_DIR = REPO_ROOT / "router/api" / "admin" / "routes"

EXEMPT_RE = re.compile(r"#\s*F13\.4-EXEMPT(?::\s*.*)?", re.IGNORECASE)
ADMIN_DEP_HINTS = (
    "require_admin",
    'require_roles(["admin"])',
    "require_roles(['admin'])",
)


def _is_apirouter_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name) and func.id == "APIRouter":
        return True
    if isinstance(func, ast.Attribute) and func.attr == "APIRouter":
        return True
    return False


def _dump_keyword(kw: ast.keyword) -> str:
    try:
        return ast.unparse(kw.value)
    except Exception:
        return ""


def _has_admin_dep(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg != "dependencies":
            continue
        rendered = _dump_keyword(kw)
        for hint in ADMIN_DEP_HINTS:
            if hint in rendered:
                return True
    return False


def _has_exempt_comment(source_lines: list[str], call_lineno: int) -> bool:
    idx = call_lineno - 2
    while idx >= 0:
        line = source_lines[idx]
        if EXEMPT_RE.search(line):
            return True
        stripped = line.strip()
        if stripped == "" or stripped.startswith("#"):
            idx -= 1
            continue
        return False
    return False


def _scan_file(path: Path) -> list[tuple[Path, int, str]]:
    try:
        source = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    tree = ast.parse(source, filename=str(path))
    source_lines = source.splitlines()
    findings: list[tuple[Path, int, str]] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if not _is_apirouter_call(node.value):
            continue
        call = node.value
        if _has_admin_dep(call):
            continue
        if _has_exempt_comment(source_lines, call.lineno):
            continue
        try:
            snippet = ast.unparse(node)
        except Exception:
            snippet = "<unparseable>"
        findings.append((path, call.lineno, snippet[:200]))

    return findings


def _collect_targets(extra: list[str] | None) -> list[Path]:
    targets = list(DEFAULT_TARGETS)
    if ROUTES_DIR.is_dir():
        targets.extend(sorted(ROUTES_DIR.glob("*.py")))
    if extra:
        targets.extend(Path(p) for p in extra)
    seen: set[Path] = set()
    unique: list[Path] = []
    for t in targets:
        rt = t.resolve()
        if rt in seen:
            continue
        seen.add(rt)
        unique.append(t)
    return unique


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--files",
        nargs="*",
        help="Additional files to scan beyond the defaults.",
    )
    args = parser.parse_args()

    targets = _collect_targets(args.files)
    all_findings: list[tuple[Path, int, str]] = []
    for path in targets:
        if not path.is_file():
            continue
        all_findings.extend(_scan_file(path))

    if not all_findings:
        print(
            f"OK — every APIRouter() in {len(targets)} admin file(s) has an admin "
            "gate or F13.4-EXEMPT comment.",
        )
        return 0

    print("FAIL — APIRouter declarations without admin gate or F13.4-EXEMPT:")
    for path, line, snippet in all_findings:
        rel = path.relative_to(REPO_ROOT) if path.is_absolute() else path
        print(f"  {rel}:{line}  {snippet}")
    print()
    print(
        "Fix: add `dependencies=[Depends(require_admin)]` to the APIRouter "
        "constructor, OR (when the router is intentionally public) add a "
        "comment `# F13.4-EXEMPT: <reason>` on the line above.",
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
