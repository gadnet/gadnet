#!/usr/bin/env python3

from __future__ import annotations

import ast
import os
import sys
from collections.abc import Iterator
from pathlib import Path

SUBPROCESS_FUNCS = {
    "run",
    "Popen",
    "call",
    "check_call",
    "check_output",
}
ASYNCIO_SUBPROCESS_FUNCS = {
    "create_subprocess_exec",
    "create_subprocess_shell",
}

SHELL_BANNED_FUNCS = SUBPROCESS_FUNCS | {"create_subprocess_shell"}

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


def _resolve_call_target(node: ast.Call) -> tuple[str, str] | None:
    func = node.func
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Name):
            mod = func.value.id
            name = func.attr
            if mod == "subprocess" and name in SUBPROCESS_FUNCS:
                return mod, name
            if mod == "asyncio" and name in ASYNCIO_SUBPROCESS_FUNCS:
                return mod, name
        return None
    if isinstance(func, ast.Name):
        if func.id in SUBPROCESS_FUNCS:
            return "subprocess", func.id
        if func.id in ASYNCIO_SUBPROCESS_FUNCS:
            return "asyncio", func.id
    return None


def _argv_positions(module: str, func: str, node: ast.Call) -> list[ast.expr]:
    if module == "asyncio" and func == "create_subprocess_exec":
        return list(node.args)
    if module == "asyncio" and func == "create_subprocess_shell":
        return list(node.args[:1])
    if module == "subprocess":
        if not node.args:
            return []
        argv = node.args[0]
        if isinstance(argv, (ast.List, ast.Tuple)):
            return list(argv.elts)
        return []
    return []


def _is_shell_form_call(module: str, func: str, node: ast.Call) -> bool:
    if module == "asyncio" and func == "create_subprocess_shell":
        return True
    if module == "subprocess" and func in SUBPROCESS_FUNCS:
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                if kw.value.value is True:
                    return True
    return False


def _is_dynamic_string(expr: ast.expr) -> tuple[bool, str]:
    if isinstance(expr, ast.JoinedStr):
        for value in expr.values:
            if isinstance(value, ast.FormattedValue):
                return True, "fstring"
        return False, ""
    if (
        isinstance(expr, ast.BinOp)
        and isinstance(expr.op, ast.Mod)
        and isinstance(expr.left, ast.Constant)
        and isinstance(expr.left.value, str)
    ):
        return True, "percent"
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "format"
        and isinstance(expr.func.value, ast.Constant)
        and isinstance(expr.func.value.value, str)
    ):
        return True, "format"
    return False, ""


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
        target = _resolve_call_target(node)
        if target is None:
            continue
        module, func = target

        if _is_shell_form_call(module, func, node):
            findings.append(
                (
                    node.lineno,
                    f"banned: {module}.{func}(..., shell-form) routes argv through "
                    "/bin/sh -c — use the explicit list form (SEC-MED-07).",
                )
            )
            continue

        for slot in _argv_positions(module, func, node):
            dynamic, kind = _is_dynamic_string(slot)
            if dynamic:
                findings.append(
                    (
                        slot.lineno,
                        f"{module}.{func}: {kind} interpolation in argv "
                        "position — validate against an allowlist and pass "
                        "the validated string by name (SEC-MED-07).",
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
        print("lint-subprocess-fstring: no Python files to scan", file=sys.stderr)
        return 0

    total_findings = 0
    for f in files:
        for line, msg in _scan_file(f):
            try:
                rel = f.relative_to(here)
            except ValueError:
                rel = f
            print(f"{rel.as_posix()}:{line}: {msg}")
            total_findings += 1

    if total_findings:
        print(
            f"\nlint-subprocess-fstring: {total_findings} finding(s) — "
            "see SEC-MED-07 in audit-reports/security-audit.md",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
