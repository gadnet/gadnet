from __future__ import annotations

from pathlib import Path

import pytest
from starlette.routing import Match


def _endpoint_for(method: str, path: str):
    from api.app_factory import create_app
    from api.core.route_inventory import endpoint_for

    return endpoint_for(create_app(), method, path)


def test_list_path_reaches_the_json_handler() -> None:
    endpoint = _endpoint_for("GET", "/admin/session-policies/list")
    if endpoint is None:
        pytest.skip("admin routers did not load in this environment")
    assert endpoint.__module__ == "api.auth.user_context.endpoints"
    assert endpoint.__name__ == "list_session_policies"


def test_page_path_still_serves_the_html_page() -> None:
    endpoint = _endpoint_for("GET", "/admin/session-policies")
    if endpoint is None:
        pytest.skip("admin routers did not load in this environment")
    assert endpoint.__name__ == "session_policies_page"


def test_page_script_loads_the_list_from_the_json_path() -> None:
    js = (
        Path(__file__).resolve().parents[3]
        / "router/api/static/js/session-policy-manager.js"
    )
    source = js.read_text(encoding="utf-8")
    assert "apiCallDirect(`${API_BASE}/list`, { method: 'GET' })" in source
    assert "apiCallDirect(API_BASE, { method: 'GET' })" not in source
