from __future__ import annotations

import inspect

import pytest
from fastapi import Depends
from fastapi.params import Depends as DependsClass

from api.auth.dependencies import get_current_user, get_current_user_from_request


def _dependency_callables(endpoint) -> list:
    found = []
    for param in inspect.signature(endpoint).parameters.values():
        default = param.default
        if isinstance(default, DependsClass) and default.dependency is not None:
            found.append(default.dependency)
    return found


def _routes_of(router):
    return [r for r in router.routes if getattr(r, "endpoint", None) is not None]


def _browser_routers():
    from api.admin.routes.push_protection import push_protection_router
    from api.admin.routes.updates import updates_router
    from api.routes.provisioning import router as provisioning_router

    return [
        ("updates", updates_router),
        ("push_protection", push_protection_router),
        ("provisioning", provisioning_router),
    ]


@pytest.mark.parametrize("name,router", _browser_routers())
def test_browser_router_never_uses_header_only_dependency(name, router):
    offenders = [
        f"{name}:{route.path}"
        for route in _routes_of(router)
        if get_current_user in _dependency_callables(route.endpoint)
    ]
    assert not offenders, (
        "These browser-facing routes depend on get_current_user (HTTPBearer, "
        "Authorization header only) and will answer 401 to a cookie session: "
        f"{offenders}. Use get_current_user_from_request instead."
    )


def test_updates_routes_use_the_cookie_aware_dependency():
    from api.admin.routes.updates import updates_router

    wanted = {"/updates/status", "/updates/vulnerabilities", "/updates/sbom/summary"}
    seen = {}
    for route in _routes_of(updates_router):
        if route.path in wanted:
            seen[route.path] = _dependency_callables(route.endpoint)

    assert wanted <= set(seen), f"routes missing from the router: {wanted - set(seen)}"
    for path, deps in seen.items():
        assert get_current_user_from_request in deps, (
            f"{path} does not depend on get_current_user_from_request; "
            "a cookie-authenticated admin cannot reach it"
        )


def test_the_two_dependencies_are_actually_different_objects():
    assert get_current_user is not get_current_user_from_request


def test_header_only_dependency_rejects_a_request_without_authorization():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app = FastAPI()

    @app.get("/header-only")
    async def _header_only(user=Depends(get_current_user)):  # pragma: no cover
        return {"user": getattr(user, "username", None)}

    with TestClient(app) as client:
        resp = client.get("/header-only", cookies={"access_token": "irrelevant"})

    assert resp.status_code == 401, (
        "HTTPBearer no longer 401s a cookie-only request; the H1 failure mode "
        "changed shape and this suite needs revisiting"
    )
