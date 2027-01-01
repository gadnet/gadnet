#!/usr/bin/env python3
"""Codemod: backfill ``summary=`` and ``status_code=`` on FastAPI route decorators.

Closes audit findings **API-STATUS-01** and **API-SUMMARY-01** (audit-reports/
api-contract-audit.md). API-TAGS-01 is partially handled at the ``APIRouter(...)``
level — every router in ``api/`` already declares ``tags=[...]``; per-decorator
``tags=`` overrides are intentional and not normalised by this codemod.

Why
---
- ``summary=`` populates the title row in /docs and ReDoc; without it FastAPI
  uses the function name (``create_zone`` instead of "Create a new network
  zone"), which makes the schema feel half-finished to integrators.
- ``status_code=`` controls the documented success status. The default is 200,
  but POST endpoints that create resources should return 201, and DELETE
  endpoints that succeed without a body should return 204. Wrong-status doc
  drift produces wrong client codegen.

Strategy
--------
Idempotent codemod. Walks ``api/**/routes/*.py`` plus ``api/**/endpoints*.py``,
parses each file with ``ast``, and for every route decorator
(``@<router>.{get,post,put,delete,patch}(...)``) determines:

1. **summary** — if the kwarg is missing AND the decorated function has a
   docstring, take the first non-empty line of the docstring (truncated to 80
   chars at a word boundary) and inject ``summary="..."``. If there is no
   docstring, **skip** — never invent prose.

2. **status_code** — if the kwarg is missing, infer from the HTTP method and
   path:
     * ``GET`` / ``PUT`` / ``PATCH`` → ``status.HTTP_200_OK``
     * ``POST`` → ``status.HTTP_201_CREATED`` UNLESS the path looks like an
       action (``/login``, ``/logout``, ``/refresh``, ``/upload``, ``/scan``,
       ``/test``, ``/save``, ``/reload``, ``/restart``, ``/start``, ``/stop``,
       ``/verify``, ``/check``, ``/finalize``, ``/migrate``, ``/clear``,
       ``/reset``, ``/sync``, ``/rotate``, ``/revoke``, ``/sign``,
       ``/validate``) — those keep the FastAPI default 200.
     * ``DELETE`` → ``status.HTTP_204_NO_CONTENT`` UNLESS the function returns
       a non-Response value (we conservatively keep 200 in that case).

Idempotent: if the kwarg already exists at decorator level, the site is
skipped. ``include_in_schema=False`` decorators are skipped wholesale (vendor
probes per rule ``40-captive-portal-bytes.md``, internal SW route, etc.).

The codemod also ensures ``from fastapi import status`` is present when
``status.HTTP_*`` is injected into a file.

Usage
-----
::

    python scripts/hooks/codemod_route_metadata.py api/                # dry-run
    python scripts/hooks/codemod_route_metadata.py api/ --apply        # rewrite
    python scripts/hooks/codemod_route_metadata.py api/ --apply --only summary
    python scripts/hooks/codemod_route_metadata.py api/ --apply --only status

Exit codes:
    0 — nothing to do (or ``--apply`` succeeded)
    1 — sites found in dry-run, or rewrite failed
    2 — usage / parse error

"""

from __future__ import annotations

import argparse
import ast
import os
import re
import sys
from collections.abc import Iterator
from pathlib import Path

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
    "tests",
    "migrations",
}

HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}

POST_ACTION_HINTS = (
    "login",
    "logout",
    "refresh",
    "upload",
    "scan",
    "test",
    "save",
    "reload",
    "restart",
    "start",
    "stop",
    "verify",
    "check",
    "finalize",
    "migrate",
    "clear",
    "reset",
    "sync",
    "rotate",
    "revoke",
    "sign",
    "validate",
    "search",
    "query",
    "send",
    "trigger",
    "reset-password",
    "change-password",
    "approve",
    "reject",
    "execute",
    "regenerate",
    "renew",
    "import",
    "export",
    "purge",
    "complete",
    "ack",
    "acknowledge",
    "challenge",
    "lookup",
    "status",
    "preview",
    "dry-run",
    "dryrun",
    "audit",
    "block",
    "unblock",
    "retry",
)


def is_route_file(path: Path) -> bool:
    if path.suffix != ".py":
        return False
    parts = path.parts
    if any(p in SKIP_DIR_NAMES for p in parts):
        return False
    if path.name.startswith("test_") or path.name == "conftest.py":
        return False
    if "routes" in parts:
        return True
    if path.name.startswith("endpoints"):
        return True
    return False


def iter_python_files(roots: list[Path]) -> Iterator[Path]:
    for root in roots:
        if root.is_file():
            if is_route_file(root):
                yield root
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
            for fn in filenames:
                p = Path(dirpath) / fn
                if is_route_file(p):
                    yield p


class RouteSite:
    __slots__ = (
        "decorator",
        "func_name",
        "func_node",
        "kwargs_present",
        "method",
        "path",
        "url_path",
    )

    def __init__(
        self,
        path: Path,
        func_name: str,
        method: str,
        decorator: ast.Call,
        url_path: str,
        kwargs_present: set[str],
        func_node: ast.AST,
    ) -> None:
        self.path = path
        self.func_name = func_name
        self.method = method
        self.decorator = decorator
        self.url_path = url_path
        self.kwargs_present = kwargs_present
        self.func_node = func_node


def find_route_sites(path: Path, tree: ast.AST) -> list[RouteSite]:
    sites: list[RouteSite] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call):
                continue
            fn = dec.func
            if not isinstance(fn, ast.Attribute):
                continue
            method = fn.attr
            if method not in HTTP_METHODS:
                continue
            url_path = ""
            if dec.args:
                first = dec.args[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    url_path = first.value
            kwargs_present = {kw.arg for kw in dec.keywords if kw.arg}
            if "include_in_schema" in kwargs_present:
                for kw in dec.keywords:
                    if (
                        kw.arg == "include_in_schema"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is False
                    ):
                        kwargs_present.add("__include_in_schema_false__")
                        break
            sites.append(
                RouteSite(
                    path=path,
                    func_name=node.name,
                    method=method,
                    decorator=dec,
                    url_path=url_path,
                    kwargs_present=kwargs_present,
                    func_node=node,
                )
            )
    return sites


def first_docstring_line(func: ast.AST) -> str | None:
    if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    if not func.body:
        return None
    first = func.body[0]
    if not isinstance(first, ast.Expr):
        return None
    if not isinstance(first.value, ast.Constant) or not isinstance(
        first.value.value, str
    ):
        return None
    raw = first.value.value
    for line in raw.splitlines():
        line = line.strip()
        if line:
            return line
    return None


def truncate_summary(text: str, limit: int = 80) -> str:
    text = text.strip()
    text = text.removesuffix(".")
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0]
    return cut.rstrip(",;:")


def infer_status_code(method: str, url_path: str, func: ast.AST) -> str | None:
    method = method.lower()
    path_lower = url_path.lower()

    if method in {"get", "head", "options"}:
        return "status.HTTP_200_OK"
    if method == "put" or method == "patch":
        return "status.HTTP_200_OK"
    if method == "post":
        for hint in POST_ACTION_HINTS:
            if f"/{hint}" in path_lower or path_lower.endswith(f"/{hint}"):
                return "status.HTTP_200_OK"
        if not url_path or url_path == "/":
            return None
        return "status.HTTP_201_CREATED"
    if method == "delete":
        if _function_returns_value(func):
            return "status.HTTP_200_OK"
        return "status.HTTP_204_NO_CONTENT"
    return None


def _function_returns_value(func: ast.AST) -> bool:
    if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for node in ast.walk(func):
        if isinstance(node, ast.Return):
            if node.value is None:
                continue
            if isinstance(node.value, ast.Constant) and node.value.value is None:
                continue
            return True
    return False


def has_status_import(src: str) -> bool:
    pattern = re.compile(
        r"^from\s+fastapi\s+import\s+([^\n]+)$",
        re.MULTILINE,
    )
    for m in pattern.finditer(src):
        names = [n.strip() for n in m.group(1).split(",")]
        if "status" in names:
            return True
    return False


def add_status_import(src: str) -> str:
    pattern = re.compile(
        r"^(from\s+fastapi\s+import\s+)([^\n#]+)(\s*(?:#.*)?)$",
        re.MULTILINE,
    )
    m = pattern.search(src)
    if m:
        prefix = m.group(1)
        body = m.group(2).rstrip()
        suffix = m.group(3)
        if "(" in body:
            return _add_to_paren_import(src)
        names = [n.strip() for n in body.split(",") if n.strip()]
        if "status" in names:
            return src
        names.append("status")
        names.sort()
        new_line = f"{prefix}{', '.join(names)}{suffix}"
        return src[: m.start()] + new_line + src[m.end() :]
    lines = src.splitlines(keepends=True)
    insert_at = 0
    for i, line in enumerate(lines):
        if (
            line.startswith("from __future__")
            or line.startswith("import")
            or line.startswith("from ")
        ):
            insert_at = i + 1
        elif line.strip() and not line.startswith("#") and not line.startswith('"""'):
            break
    lines.insert(insert_at, "from fastapi import status\n")
    return "".join(lines)


def _add_to_paren_import(src: str) -> str:
    pattern = re.compile(
        r"(from\s+fastapi\s+import\s*\()([^)]*)(\))",
        re.DOTALL,
    )
    m = pattern.search(src)
    if not m:
        return src
    body = m.group(2)
    names = [n.strip().rstrip(",") for n in body.split(",") if n.strip().rstrip(",")]
    if "status" in names:
        return src
    names.append("status")
    names = sorted(set(names))
    indent = "    "
    first_line = body.lstrip("\n").splitlines()
    if first_line:
        m2 = re.match(r"(\s*)", first_line[0])
        if m2 and m2.group(1):
            indent = m2.group(1)
    new_body = "\n" + ",\n".join(f"{indent}{n}" for n in names) + ",\n"
    new_block = f"{m.group(1)}{new_body}{m.group(3)}"
    return src[: m.start()] + new_block + src[m.end() :]


def patch_decorator(
    src: str,
    site: RouteSite,
    inject_summary: str | None,
    inject_status: str | None,
) -> str:
    if not inject_summary and not inject_status:
        return src

    dec = site.decorator
    end_lineno = dec.end_lineno
    end_col = dec.end_col_offset
    if end_lineno is None or end_col is None:
        return src

    lines = src.splitlines(keepends=True)
    if end_lineno > len(lines):
        return src
    line_start = sum(len(l) for l in lines[: end_lineno - 1])
    abs_end = line_start + end_col
    close_paren = abs_end - 1
    if close_paren < 0 or close_paren >= len(src) or src[close_paren] != ")":
        return src

    insert_at = close_paren
    j = close_paren - 1
    while j >= 0 and src[j] in " \t\r\n":
        j -= 1
    if j >= 0 and src[j] == ",":
        insert_at = j + 1
        between = src[j + 1 : close_paren]
        is_multiline = "\n" in between
    else:
        depth = 1
        k = close_paren - 1
        while k >= 0 and depth > 0:
            if src[k] == ")":
                depth += 1
            elif src[k] == "(":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        open_paren = k
        if open_paren < 0:
            return src
        between = src[open_paren + 1 : close_paren]
        is_multiline = "\n" in between
        insert_at = j + 1

    indent = ""
    if is_multiline:
        dec_line_idx = dec.lineno - 1
        if 0 <= dec_line_idx < len(lines):
            m = re.match(r"(\s*)", lines[dec_line_idx])
            if m:
                indent = m.group(1) + "    "

    new_kwargs: list[str] = []
    if inject_status:
        new_kwargs.append(f"status_code={inject_status}")
    if inject_summary:
        new_kwargs.append(f'summary="{inject_summary}"')

    if is_multiline:
        sep = ",\n" + indent
        prefix = ",\n" + indent
        if src[insert_at - 1 : insert_at] == ",":
            prefix = "\n" + indent
        injected = prefix + sep.join(new_kwargs) + ","
    else:
        prefix = ", "
        if src[insert_at - 1 : insert_at] == ",":
            prefix = " "
        injected = prefix + ", ".join(new_kwargs)

    return src[:insert_at] + injected + src[insert_at:]


def _lineno_start_offset(self):
    return self.lineno


ast.Call.lineno_start_offset = _lineno_start_offset


def process_file(
    path: Path,
    apply: bool,
    only_summary: bool,
    only_status: bool,
) -> tuple[int, int, int, bool]:
    src = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        print(f"PARSE-ERROR {path}: {e}", file=sys.stderr)
        return (0, 0, 0, False)

    sites = find_route_sites(path, tree)
    if not sites:
        return (0, 0, 0, False)

    patches: list[tuple[int, RouteSite, str | None, str | None]] = []
    for site in sites:
        if "__include_in_schema_false__" in site.kwargs_present:
            continue
        inject_summary = None
        inject_status = None
        if not only_status and "summary" not in site.kwargs_present:
            line = first_docstring_line(site.func_node)
            if line:
                cleaned = line.replace("\\", "\\\\").replace('"', '\\"')
                inject_summary = truncate_summary(cleaned)
        if not only_summary and "status_code" not in site.kwargs_present:
            inject_status = infer_status_code(
                site.method, site.url_path, site.func_node
            )
        if inject_summary or inject_status:
            patches.append(
                (
                    site.decorator.end_col_offset or 0,
                    site,
                    inject_summary,
                    inject_status,
                )
            )

    if not patches:
        return (len(sites), 0, 0, False)

    patches_sorted = sorted(
        patches,
        key=lambda p: (
            p[1].decorator.end_lineno or 0,
            p[1].decorator.end_col_offset or 0,
        ),
        reverse=True,
    )

    new_src = src
    summary_added = 0
    status_added = 0
    needs_status_import = False
    for _end, site, inj_sum, inj_status in patches_sorted:
        new_src = patch_decorator(new_src, site, inj_sum, inj_status)
        if inj_sum:
            summary_added += 1
        if inj_status:
            status_added += 1
            needs_status_import = True

    if needs_status_import and not has_status_import(new_src):
        new_src = add_status_import(new_src)

    if new_src == src:
        return (len(sites), 0, 0, False)

    if apply:
        path.write_text(new_src, encoding="utf-8")

    return (len(sites), summary_added, status_added, True)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("paths", nargs="+", type=Path)
    p.add_argument("--apply", action="store_true", help="Rewrite files in place")
    p.add_argument(
        "--only",
        choices=("summary", "status"),
        help="Limit to one finding (default: both)",
    )
    args = p.parse_args()

    only_summary = args.only == "summary"
    only_status = args.only == "status"

    files = list(iter_python_files(args.paths))
    files.sort()

    total_sites = 0
    total_summary = 0
    total_status = 0
    files_touched: list[Path] = []
    for f in files:
        sites, sum_added, st_added, modified = process_file(
            f, args.apply, only_summary, only_status
        )
        total_sites += sites
        total_summary += sum_added
        total_status += st_added
        if modified:
            files_touched.append(f)
            if args.apply:
                print(f"PATCH {f}: +summary={sum_added} +status_code={st_added}")
            else:
                print(f"WOULD-PATCH {f}: +summary={sum_added} +status_code={st_added}")

    print()
    print(f"Files scanned:      {len(files)}")
    print(f"Route decorators:   {total_sites}")
    print(f"summary added:      {total_summary}")
    print(f"status_code added:  {total_status}")
    print(f"Files modified:     {len(files_touched)}")

    if not args.apply and (total_summary or total_status):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
