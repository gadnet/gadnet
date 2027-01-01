from __future__ import annotations

from collections import defaultdict

import pytest
from starlette.routing import Mount

KNOWN_SHADOWED: set[tuple[str, str]] = set()


def _registrations() -> dict[tuple[str, str], list[str]]:
    from api.app_factory import create_app

    app = create_app()
    seen: dict[tuple[str, str], list[str]] = defaultdict(list)
    from api.core.route_inventory import iter_routes

    for entry in iter_routes(app):
        if isinstance(entry.route, Mount):
            continue
        endpoint = entry.endpoint
        name = f"{getattr(endpoint, '__module__', '?')}.{getattr(endpoint, '__qualname__', '?')}"
        for method in entry.methods:
            if method != "HEAD":
                seen[(method, entry.path)].append(name)
    if not any(path.startswith("/admin/api/") for _, path in seen):
        pytest.skip("admin routers did not load in this environment")
    return seen


def test_no_method_and_path_is_registered_twice() -> None:
    duplicates = {
        key: names
        for key, names in _registrations().items()
        if len(names) > 1 and key not in KNOWN_SHADOWED
    }
    assert not duplicates, f"routes registered more than once: {duplicates}"


def test_known_shadowed_routes_are_still_open() -> None:
    registrations = _registrations()
    fixed = {key for key in KNOWN_SHADOWED if len(registrations.get(key, [])) < 2}
    assert not fixed, f"conflict resolved, drop it from KNOWN_SHADOWED: {fixed}"
