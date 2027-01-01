"""F6.* follow-up — bulk endpoint enrichment for OpenAPI /docs completeness.

Reusable helper for GADNET audit Session 12. Walks a Python file, finds every
``@<router>.<method>("/path")`` decorator, and rewrites it as a multi-line
call with ``response_model``/``response_class`` and ``responses`` groups so
FastAPI/OpenAPI emits a complete contract for each route.

Only acts on decorators written in the compact single-line form with **only**
a path argument (no existing ``response_model=`` etc.). Decorators that are
already multi-line or already enriched are left alone — the script is safe
to re-run.

Usage:
  python scripts/audit/enrich_endpoints.py --dry-run <file> --router <name> --responses ADMIN_RESPONSES
  python scripts/audit/enrich_endpoints.py --apply   <file> --router <name> --responses ADMIN_RESPONSES

Path-parametrised routes (containing ``{<name>}``) also receive a 404 entry
merged into ``responses``.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

_DECORATOR_RE_TMPL = (
    r'^@{router}\.(get|post|put|delete|patch)\((?P<quote>["\'])'
    r"(?P<path>[^\"']+)(?P=quote)\)\s*$"
)


def _needs_404(path: str) -> bool:
    return bool(re.search(r"\{[^}]+\}", path))


def _build_replacement(
    router: str,
    method: str,
    path: str,
    response_model: str,
    responses: str,
    *,
    add_404: bool,
) -> str:
    resp = (
        responses
        if not add_404
        else (
            f'{responses} | {{404: {{"model": ErrorEnvelope, "description": "Resource not found."}}}}'
        )
    )
    return (
        f"@{router}.{method}(\n"
        f'    "{path}",\n'
        f"    {response_model},\n"
        f"    responses={resp},\n"
        f")"
    )


def process_file(
    path: Path,
    router: str,
    responses: str,
    *,
    response_model: str = "response_model=dict",
    html_response_model: str | None = None,
    apply: bool,
) -> tuple[int, int]:
    regex = re.compile(
        _DECORATOR_RE_TMPL.format(router=re.escape(router)), re.MULTILINE
    )
    source = path.read_text(encoding="utf-8")
    touched = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal touched
        method = match.group(1)
        route_path = match.group("path")
        add_404 = _needs_404(route_path)
        replacement = _build_replacement(
            router=router,
            method=method,
            path=route_path,
            response_model=response_model,
            responses=responses,
            add_404=add_404,
        )
        touched += 1
        return replacement

    new_source = regex.sub(_repl, source)
    if apply and new_source != source:
        path.write_text(new_source, encoding="utf-8")
    return touched, 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument(
        "--router", required=True, help="Router variable name (e.g. devices_router)"
    )
    parser.add_argument(
        "--responses",
        required=True,
        help="Responses group symbol (e.g. ADMIN_RESPONSES, AUTH_RESPONSES, PUBLIC_RESPONSES)",
    )
    parser.add_argument(
        "--response-model",
        default="response_model=dict",
        help="Response model kwarg verbatim (default: response_model=dict; pass response_class=HTMLResponse for templates)",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    touched, _ = process_file(
        path=args.file,
        router=args.router,
        responses=args.responses,
        response_model=args.response_model,
        apply=args.apply,
    )

    mode_word = "dry-run" if args.dry_run else "apply"
    print(f"[{mode_word}] {args.file}: {touched} decorator(s) rewritten")
    return 0


if __name__ == "__main__":
    sys.exit(main())
