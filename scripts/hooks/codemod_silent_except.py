#!/usr/bin/env python3

from __future__ import annotations

import argparse
import ast
import os
import sys
from collections.abc import Iterator
from pathlib import Path

AUDIT_IMPORT = "from api.infrastructure.logging.audit_logger import audit_logger"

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

WHITELIST_SUFFIXES: tuple[tuple[str, ...], ...] = (
    ("api", "infrastructure", "logging", "audit_logger.py"),
    ("api", "__init__.py"),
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
            if "tests" in Path(dirpath).parts:
                continue
            for name in filenames:
                if name.endswith(".py"):
                    yield Path(dirpath) / name


def _is_whitelisted(path: Path, repo_root: Path) -> bool:
    try:
        rel = path.resolve().relative_to(repo_root)
    except ValueError:
        return False
    parts = rel.parts
    for suffix in WHITELIST_SUFFIXES:
        if len(parts) >= len(suffix) and parts[-len(suffix) :] == suffix:
            return True
    return False


def _is_silent_except(handler: ast.ExceptHandler) -> bool:
    return len(handler.body) == 1 and isinstance(handler.body[0], ast.Pass)


def _find_silent_handlers(tree: ast.AST) -> list[ast.ExceptHandler]:
    found: list[ast.ExceptHandler] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and _is_silent_except(node):
            found.append(node)
    return found


def _has_audit_import(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module and node.module.endswith("logging.audit_logger"):
                for alias in node.names:
                    if alias.name == "audit_logger":
                        return True
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.endswith("logging.audit_logger"):
                    return True
    return False


def _render_replacement(
    handler: ast.ExceptHandler,
    indent: str,
    body_indent: str,
) -> list[str]:
    if handler.type is None:
        type_clause = "Exception"
    else:
        type_clause = ast.unparse(handler.type)

    bound = handler.name or "_silent_err"
    head = f"{indent}except {type_clause} as {bound}:\n"
    body = (
        f"{body_indent}# SEC-LOW-01 — audit-logged silent swallow\n"
        f"{body_indent}audit_logger.debug("
        f'"silent_except: {{cls}}: {{err!r}}".format('
        f"cls=type({bound}).__name__, err={bound}))\n"
    )
    return [head, body]


def _rewrite_source(
    source: str,
    handlers: list[ast.ExceptHandler],
) -> tuple[str, int]:
    if not handlers:
        return source, 0

    lines = source.splitlines(keepends=True)
    handlers_sorted = sorted(handlers, key=lambda h: h.lineno, reverse=True)
    rewrites = 0
    for handler in handlers_sorted:
        except_idx = handler.lineno - 1
        pass_node = handler.body[0]
        pass_idx = pass_node.lineno - 1
        if except_idx >= len(lines) or pass_idx >= len(lines):
            continue
        if "except" not in lines[except_idx]:
            continue
        pass_line_stripped = lines[pass_idx].strip()
        if (
            pass_line_stripped != "pass"
            and not pass_line_stripped.startswith("pass ")
            and not pass_line_stripped.startswith("pass#")
        ):
            continue
        if (
            pass_line_stripped.startswith("pass")
            and len(pass_line_stripped) > 4
            and pass_line_stripped[4] not in (" ", "#")
        ):
            continue
        indent = lines[except_idx][
            : len(lines[except_idx]) - len(lines[except_idx].lstrip())
        ]
        body_indent = lines[pass_idx][
            : len(lines[pass_idx]) - len(lines[pass_idx].lstrip())
        ]
        replacement = _render_replacement(handler, indent, body_indent)
        lines[except_idx : pass_idx + 1] = replacement
        rewrites += 1
    return "".join(lines), rewrites


def _ensure_audit_import(source: str) -> str:
    if AUDIT_IMPORT in source:
        return source
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source
    last_end = 0
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            last_end = max(last_end, end)
    lines = source.splitlines(keepends=True)
    if last_end == 0:
        insert_at = 0
        if (
            tree.body
            and isinstance(tree.body[0], ast.Expr)
            and isinstance(tree.body[0].value, ast.Constant)
            and isinstance(tree.body[0].value.value, str)
        ):
            insert_at = (
                getattr(tree.body[0], "end_lineno", tree.body[0].lineno)
                or tree.body[0].lineno
            )
    else:
        insert_at = last_end
    lines.insert(insert_at, AUDIT_IMPORT + "\n")
    return "".join(lines)


def _process_file(
    path: Path,
    apply: bool,
) -> tuple[int, list[int]]:
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return 0, []
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError:
        return 0, []
    handlers = _find_silent_handlers(tree)
    if not handlers:
        return 0, []
    line_numbers = [h.lineno for h in handlers]
    if not apply:
        return len(handlers), line_numbers
    new_source, n = _rewrite_source(source, handlers)
    if n == 0:
        return 0, line_numbers
    if not _has_audit_import(tree):
        new_source = _ensure_audit_import(new_source)
    if new_source != source:
        path.write_text(new_source, encoding="utf-8")
    return n, line_numbers


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Codemod: rewrite silent ``except: pass`` swallows under api/ "
            "to emit a debug-level audit_logger entry. Idempotent."
        )
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["api"],
        help="Files or directories to process (default: api/)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Rewrite files in place. Without this flag, runs in dry mode.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Path fragment to skip (repeatable).",
    )
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent.parent
    roots = [Path(p).resolve() for p in args.paths]

    total_sites = 0
    files_touched: list[tuple[Path, int]] = []
    for path in _iter_python_files(roots):
        if _is_whitelisted(path, repo_root):
            continue
        if any(frag in str(path) for frag in args.exclude):
            continue
        n, lines = _process_file(path, apply=args.apply)
        if n == 0:
            continue
        rel = path.resolve().relative_to(repo_root) if path.is_absolute() else path
        if args.apply:
            print(f"{rel}: replaced {n} silent except site(s)")
        else:
            for ln in lines:
                print(f"{rel}:{ln}: silent ``except: pass`` (SEC-LOW-01)")
        total_sites += n
        files_touched.append((path, n))

    if args.apply:
        print(
            f"\n[codemod] applied: {total_sites} site(s) across "
            f"{len(files_touched)} file(s)"
        )
        return 0
    print(
        f"\n[codemod] dry-run: {total_sites} site(s) across "
        f"{len(files_touched)} file(s) — re-run with --apply to rewrite"
    )
    return 1 if total_sites else 0


if __name__ == "__main__":
    sys.exit(main())
