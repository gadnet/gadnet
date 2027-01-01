from __future__ import annotations

import ast
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
_ENDPOINTS = _REPO / "router/api" / "auth" / "endpoints.py"
_HEADER = "Clear-Site-Data"


def _clear_site_data_values() -> list[tuple[int, str]]:
    tree = ast.parse(_ENDPOINTS.read_text(encoding="utf-8"))
    found: list[tuple[int, str]] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if not isinstance(target, ast.Subscript):
                continue
            key = target.slice
            if not (isinstance(key, ast.Constant) and key.value == _HEADER):
                continue
            if isinstance(node.value, ast.Constant) and isinstance(
                node.value.value, str
            ):
                found.append((node.lineno, node.value.value))
            else:
                found.append((node.lineno, "<computed>"))
    return found


def test_the_header_is_still_set_somewhere() -> None:
    assert _clear_site_data_values(), (
        f"no {_HEADER} assignment found in {_ENDPOINTS.name} - either logout "
        "stopped clearing browser state, or this test can no longer see it"
    )


def test_no_logout_path_clears_service_worker_storage() -> None:
    for lineno, value in _clear_site_data_values():
        assert value != "<computed>", (
            f"{_ENDPOINTS.name}:{lineno} builds {_HEADER} dynamically; this guard "
            "can no longer verify it"
        )
        assert "storage" not in value, (
            f'{_ENDPOINTS.name}:{lineno} sends {_HEADER} "storage", which clears '
            "the service worker registration and with it the Web Push "
            "subscription - the admin silently stops receiving threat alerts. "
            "Read this module's docstring before changing it back."
        )


def test_logout_still_clears_cookies_and_cache() -> None:
    for lineno, value in _clear_site_data_values():
        assert (
            "cookies" in value
        ), f"{_ENDPOINTS.name}:{lineno} stopped clearing cookies"
        assert (
            "cache" in value
        ), f"{_ENDPOINTS.name}:{lineno} stopped clearing the HTTP cache"


def test_the_client_side_replacement_exists_and_spares_the_service_worker() -> None:
    js = (_REPO / "router/api" / "static" / "js" / "shared-auth.js").read_text(
        encoding="utf-8"
    )

    assert (
        "clearClientStorageOnLogout" in js
    ), "nothing replaced the server-enforced storage clearing"
    assert "await this.clearClientStorageOnLogout()" in js

    start = js.index("async clearClientStorageOnLogout()")
    body = js[start:]
    end = body.find("\n    }\n")
    if end != -1:
        body = body[:end]

    assert "localStorage.clear()" in body
    assert "sessionStorage.clear()" in body
    assert "deleteDatabase" in body

    assert "unregister" not in body, (
        "unregistering the service worker would destroy the push subscription - "
        "the exact failure this change exists to fix"
    )
    assert (
        "caches.delete" not in body
    ), "clearing CacheStorage would take out the PWA offline shell too"
