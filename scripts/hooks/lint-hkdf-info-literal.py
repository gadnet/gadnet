#!/usr/bin/env python3

from __future__ import annotations

import ast
import os
import sys
from collections.abc import Iterator
from pathlib import Path

HKDF_CONSTRUCTORS = {"HKDF", "HKDFExpand"}
HKDF_DERIVE_FUNCS = {"derive", "derive_expand_only"}

SKIP_DIR_NAMES = {
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "htmlcov",
    "build",
    "dist",
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}

WHITELIST_PATH_PARTS = (
    ("api", "infrastructure", "security", "hkdf.py"),
    ("tests",),
)


def _iter_python_files(roots: list[Path]) -> Iterator[Path]:
    for root in roots:
        if root.is_file() and root.suffix == ".py":
            yield root
            continue
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
            for name in filenames:
                if name.endswith(".py"):
                    yield Path(dirpath) / name


def _is_whitelisted(path: Path, repo_root: Path) -> bool:
    try:
        rel = path.resolve().relative_to(repo_root)
    except ValueError:
        return False
    parts = rel.parts
    for suffix in WHITELIST_PATH_PARTS:
        if len(parts) >= len(suffix) and parts[: len(suffix)] == suffix:
            return True
        if suffix in tuple(
            tuple(parts[i : i + len(suffix)]) for i in range(len(parts))
        ):
            return True
    return False


def _resolve_target(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name):
        if func.id in HKDF_CONSTRUCTORS:
            return func.id
        if func.id in HKDF_DERIVE_FUNCS:
            return func.id
        return None
    if isinstance(func, ast.Attribute):
        attr = func.attr
        if attr in HKDF_CONSTRUCTORS:
            return attr
        if attr in HKDF_DERIVE_FUNCS:
            base = func.value
            if isinstance(base, ast.Name):
                return f"{base.id}.{attr}"
            return attr
    return None


def _info_kwarg(node: ast.Call) -> ast.expr | None:
    for kw in node.keywords:
        if kw.arg == "info":
            return kw.value
    return None


def _is_literal_bytes_or_str(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Constant):
        return isinstance(expr.value, (bytes, str))
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
        if isinstance(expr.func.value, ast.Constant) and isinstance(
            expr.func.value.value, (bytes, str)
        ):
            return True
    return False


def _is_hkdfinfo_member(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Attribute):
        base = expr.value
        if isinstance(base, ast.Name) and base.id == "HkdfInfo":
            return True
        if isinstance(base, ast.Attribute) and base.attr == "HkdfInfo":
            return True
    return False


def _scan_file(path: Path) -> list[tuple[int, str]]:
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [(0, f"could not read file: {exc}")]

    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        return [(exc.lineno or 0, f"syntax error: {exc.msg}")]

    findings: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target = _resolve_target(node)
        if target is None:
            continue
        info_expr = _info_kwarg(node)
        if info_expr is None:
            continue
        if _is_hkdfinfo_member(info_expr):
            continue
        if _is_literal_bytes_or_str(info_expr):
            findings.append(
                (
                    info_expr.lineno,
                    f"{target}: raw `info=` literal — must be an `HkdfInfo` "
                    "enum member from `api.infrastructure.security.hkdf` "
                    "(per RFC 5869 §3.1; COMM-KEY-03). Add a new enum "
                    "member to the registry instead of inlining a literal.",
                )
            )
    return findings


def main(argv: list[str]) -> int:
    here = Path(__file__).resolve().parent.parent.parent
    if argv:
        roots = [Path(p).resolve() for p in argv]
    else:
        roots = [here / "router/api"]

    files = sorted(set(_iter_python_files(roots)))
    if not files:
        print("lint-hkdf-info-literal: no Python files to scan", file=sys.stderr)
        return 0

    total_findings = 0
    for f in files:
        if _is_whitelisted(f, here):
            continue
        for line, msg in _scan_file(f):
            try:
                rel = f.relative_to(here)
            except ValueError:
                rel = f
            print(f"{rel.as_posix()}:{line}: {msg}")
            total_findings += 1

    if total_findings:
        print(
            f"\nlint-hkdf-info-literal: {total_findings} finding(s) — "
            "see COMM-KEY-03 in audit-reports/secure-comms-audit.md",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
