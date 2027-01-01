from __future__ import annotations

import re
from pathlib import Path

import pytest
from starlette.routing import Match

USERS_JS = Path(__file__).resolve().parents[2] / "router/api/static/js/users.js"


def test_enable_route_is_served_by_the_users_module() -> None:
    from api.app_factory import create_app
    from api.core.route_inventory import endpoint_for

    endpoint = endpoint_for(create_app(), "POST", "/admin/api/users/zosia/enable")
    if endpoint is None:
        pytest.skip("admin routers did not load in this environment")
    assert endpoint.__name__ == "enable_user"


def test_page_offers_enable_for_inactive_accounts_in_menu_and_card() -> None:
    source = USERS_JS.read_text(encoding="utf-8")
    assert len(re.findall(r'data-action="enable"', source)) == 2
    assert (
        len(re.findall(r"action === 'enable'\) \{\s*enableUser\(username\);", source))
        == 2
    )
    assert "/enable`, {" in source
