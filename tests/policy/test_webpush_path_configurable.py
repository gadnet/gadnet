from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from api.core.config import _WEBPUSH_PAGE_PATH_DEFAULT

_ALLOWED_LITERAL_OWNERS = {
    Path("router/api/core/config.py"),
}

_NEEDLES = tuple({_WEBPUSH_PAGE_PATH_DEFAULT, "/webpush"})

_CONF = Path("config/system.conf")
_KNOB = re.compile(r'^export WEBPUSH_PAGE_PATH="([^"]*)"', re.MULTILINE)


def _shipped_knob() -> str:
    if not _CONF.exists():
        pytest.skip("config/system.conf not found")
    match = _KNOB.search(_CONF.read_text(encoding="utf-8"))
    assert match is not None, "WEBPUSH_PAGE_PATH knob missing from config/system.conf"
    return match.group(1)


def _python_sources() -> list[Path]:
    root = Path("router/api")
    if not root.exists():
        pytest.skip("api/ package not found")
    return sorted(root.rglob("*.py"))


def _code_lines(text: str) -> list[tuple[int, str]]:
    out = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        out.append((number, line))
    return out


def _browser_route_lines(text: str) -> set[int]:
    lines = set()
    for node in ast.walk(ast.parse(text)):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            method = decorator.func
            if (
                isinstance(method, ast.Attribute)
                and isinstance(method.value, ast.Name)
                and method.value.id == "browser_router"
            ):
                lines.update(
                    range(
                        decorator.lineno, (decorator.end_lineno or decorator.lineno) + 1
                    )
                )
    return lines


def test_no_python_source_hardcodes_the_route_literal() -> None:
    offenders = []
    for path in _python_sources():
        if path in _ALLOWED_LITERAL_OWNERS:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        browser_route_lines = (
            _browser_route_lines(text)
            if path == Path("router/api/browser/routes.py")
            else set()
        )
        for needle in _NEEDLES:
            if needle not in text:
                continue
            for number, line in _code_lines(text):
                if number in browser_route_lines:
                    continue
                if f'"{needle}"' in line or f"'{needle}'" in line:
                    offenders.append(f"{path.as_posix()}:{number}: {line.strip()}")

    assert not offenders, (
        "Hardcoded Web Push page path — call "
        "api.core.config.get_webpush_page_path() instead:\n" + "\n".join(offenders)
    )


def test_route_decorator_uses_the_resolved_constant() -> None:
    src = Path("router/api/routes/user_dashboard.py").read_text(encoding="utf-8")
    assert "get_webpush_page_path()" in src
    assert "user_dashboard_router.get(WEBPUSH_PAGE_PATH" in src


def test_subdomain_redirect_uses_the_resolved_constant() -> None:
    src = Path("router/api/infrastructure/middleware/domain_routing.py").read_text(
        encoding="utf-8"
    )
    assert "self.WEBPUSH_PAGE_PATH" in src


def test_service_worker_uses_the_substitution_placeholder() -> None:
    sw = Path("router/api/static/sw.js")
    if not sw.exists():
        pytest.skip("api/static/sw.js missing")
    src = sw.read_text(encoding="utf-8")

    assert "{{ WEBPUSH_PAGE_PATH }}" in src
    assert "openWindow('/security')" not in src

    factory = Path("router/api/app_factory.py").read_text(encoding="utf-8")
    assert (
        '"{{ WEBPUSH_PAGE_PATH }}"' in factory
    ), "sw.js declares the placeholder but _add_sw_route never substitutes it"


def test_system_conf_ships_a_knob_that_survives_validation(monkeypatch) -> None:
    shipped = _shipped_knob()

    from api.core import config as cfg

    snapshot = dict(cfg.SYSTEM_CONFIG)
    snapshot["WEBPUSH_PAGE_PATH"] = shipped
    monkeypatch.setattr(cfg, "SYSTEM_CONFIG", snapshot)

    assert cfg.get_webpush_page_path() == shipped, (
        f"shipped WEBPUSH_PAGE_PATH {shipped!r} fails validation and silently "
        "falls back — the path a device serves would not be the one shipped"
    )


def test_in_code_default_matches_the_shipped_knob() -> None:
    assert _shipped_knob() == _WEBPUSH_PAGE_PATH_DEFAULT
