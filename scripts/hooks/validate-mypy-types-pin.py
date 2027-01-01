#!/usr/bin/env python3

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PRE_COMMIT_CFG = REPO_ROOT / ".pre-commit-config.yaml"
REQS_DEV = REPO_ROOT / "requirements-dev.txt"
REQS_PROD = REPO_ROOT / "requirements.txt"

_TYPES_PIN_RE = re.compile(r"^\s*-?\s*(types-[A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9._-]+)")


def _parse_requirements(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line:
            continue
        m = _TYPES_PIN_RE.match(line)
        if not m:
            continue
        out[m.group(1).lower()] = m.group(2)
    return out


def _parse_precommit_mypy_deps(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    in_mypy_block = False
    in_addl_deps = False
    addl_deps_indent: int | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        stripped = raw.lstrip()
        indent = len(raw) - len(stripped)
        if stripped.startswith("- id: mypy"):
            in_mypy_block = True
            in_addl_deps = False
            addl_deps_indent = None
            continue
        if in_mypy_block and stripped.startswith("- id:"):
            in_mypy_block = False
            in_addl_deps = False
            addl_deps_indent = None
            continue
        if not in_mypy_block:
            continue
        if stripped.startswith("additional_dependencies:"):
            in_addl_deps = True
            addl_deps_indent = indent
            continue
        if in_addl_deps:
            if (
                addl_deps_indent is not None
                and stripped
                and not stripped.startswith("-")
                and indent <= addl_deps_indent
            ):
                in_addl_deps = False
                addl_deps_indent = None
                continue
            m = _TYPES_PIN_RE.match(raw)
            if m:
                out[m.group(1).lower()] = m.group(2)
    return out


def main() -> int:
    if not PRE_COMMIT_CFG.is_file():
        print(
            f"validate-mypy-types-pin: .pre-commit-config.yaml not found at {PRE_COMMIT_CFG}",
            file=sys.stderr,
        )
        return 2
    if not REQS_DEV.is_file() and not REQS_PROD.is_file():
        print(
            "validate-mypy-types-pin: neither requirements.txt nor requirements-dev.txt found",
            file=sys.stderr,
        )
        return 2

    reqs = {**_parse_requirements(REQS_PROD), **_parse_requirements(REQS_DEV)}
    hook_deps = _parse_precommit_mypy_deps(PRE_COMMIT_CFG)

    if not hook_deps:
        return 0

    drift: list[str] = []
    for pkg, hook_ver in hook_deps.items():
        req_ver = reqs.get(pkg)
        if req_ver is None:
            drift.append(
                f"  {pkg}: pinned to {hook_ver} in .pre-commit-config.yaml, "
                f"missing from requirements*.txt"
            )
            continue
        if req_ver != hook_ver:
            drift.append(
                f"  {pkg}: .pre-commit-config.yaml=={hook_ver} vs requirements*.txt=={req_ver}"
            )
    for pkg, req_ver in reqs.items():
        if pkg not in hook_deps:
            drift.append(
                f"  {pkg}: pinned to {req_ver} in requirements*.txt, "
                f"missing from .pre-commit-config.yaml mypy additional_dependencies"
            )

    if drift:
        print(
            f"validate-mypy-types-pin: {len(drift)} drift(s) between mypy hook and requirements*.txt",
            file=sys.stderr,
        )
        for line in drift:
            print(line, file=sys.stderr)
        print(
            "Action: realign the pinned versions so local mypy and pre-commit mypy "
            "see the same stubs.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
