from __future__ import annotations

import re
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_INITD_DIR = _REPO_ROOT / "router" / "system" / "init.d"

_AFTER_STAR_BASE_SERVICES: frozenset[str] = frozenset({"local"})


_DEPEND_BLOCK_RE = re.compile(r"^depend\(\)\s*\{(.*?)^\}", re.MULTILINE | re.DOTALL)
_NEED_LINE_RE = re.compile(r"^\s*need\s+(.+?)\s*$", re.MULTILINE)


def _parse_need_clauses(script_path: Path) -> set[str]:
    text = script_path.read_text(encoding="utf-8", errors="replace")
    match = _DEPEND_BLOCK_RE.search(text)
    if not match:
        return set()
    block = match.group(1)
    needed: set[str] = set()
    for need_match in _NEED_LINE_RE.finditer(block):
        for token in need_match.group(1).split():
            if token.startswith("#"):
                break
            needed.add(token)
    return needed


def _iter_initd_scripts() -> list[Path]:
    return sorted(
        p for p in _INITD_DIR.iterdir() if p.is_file() and not p.name.endswith(".md")
    )


def test_no_initd_needs_service_with_after_star() -> None:
    violations: list[str] = []
    for script in _iter_initd_scripts():
        needed = _parse_need_clauses(script)
        offenders = needed & _AFTER_STAR_BASE_SERVICES
        if offenders:
            violations.append(
                f"{script.name}: `need {sorted(offenders)}` — creates a cycle "
                f"with `after *` under rc_parallel='YES'. See "
                f".claude/rules/30-startup-order.md and "
                f"tests/test_initd_depend_no_after_star_cycle.py module docstring."
            )
    assert not violations, "\n".join(violations)


def test_no_initd_needs_itself() -> None:
    self_loops: list[str] = []
    for script in _iter_initd_scripts():
        needed = _parse_need_clauses(script)
        if script.name in needed:
            self_loops.append(f"{script.name}: `need {script.name}` (self-loop)")
    assert not self_loops, "\n".join(self_loops)


@pytest.mark.parametrize("base_service", sorted(_AFTER_STAR_BASE_SERVICES))
def test_after_star_inventory_remains_explicit(base_service: str) -> None:
    assert base_service and base_service.strip() == base_service
