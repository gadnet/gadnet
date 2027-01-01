from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from starlette.requests import Request

from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.safe_search_status import named_safe_search_snapshot
from api.admin.voice.status_reads import read_status
from api.network.dns_filter import safe_search_lookup
from api.network.dns_filter.category_manager import category_manager
from api.network.dns_filter.models import DomainFilterPolicy, PolicyAssignment


@pytest.mark.parametrize(
    ("prompt", "operation", "target"),
    [
        ("Czy mam SafeSearch?", "get_client_safe_search", None),
        ("Is SafeSearch enabled for me?", "get_client_safe_search", None),
        ("SafeSearch dla mojego urządzenia", "get_client_safe_search", None),
        ("Pokaż SafeSearch dla urządzenia Laptop", "get_device", "Laptop"),
        ("Check SafeSearch for device Laptop", "get_device", "Laptop"),
    ],
)
def test_safe_search_intent(prompt, operation, target):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == (operation, target)
    if target is not None:
        assert command.device_view == "safe_search"


async def test_safe_search_uses_renderer_netblocks_for_named_device_and_request(
    monkeypatch,
):
    address = "192.0.2.9"
    mac = "02:00:00:00:00:09"
    data = {
        "safe_search_device_uuids": [mac],
        "safe_search_usernames": ["private-account"],
        "safe_search_roles": ["private-role"],
        "safe_search_youtube_strict": True,
    }
    read = AsyncMock(return_value=[data])
    monkeypatch.setattr(
        safe_search_lookup, "get_db", lambda: SimpleNamespace(mget_primary=read)
    )
    rules = AsyncMock(
        return_value=[
            DomainFilterPolicy(
                policy_id="safe-policy", name="Safe policy", safe_search=True
            )
        ]
    )
    assignments = AsyncMock(
        return_value=[
            PolicyAssignment(
                policy_id="safe-policy",
                scope="zone",
                zone_id="guest",
                excluded_device_uuids=[mac],
            )
        ]
    )
    zone_input = AsyncMock(
        return_value=(
            {"guest": ["192.0.2.0/28"]},
            {mac: address},
            {"private-account": [address]},
        )
    )
    roles = AsyncMock(return_value={"private-role": [address]})
    monkeypatch.setattr(category_manager, "list_policies", rules)
    monkeypatch.setattr(category_manager, "list_policy_assignments", assignments)
    monkeypatch.setattr(category_manager, "_build_zone_inputs", zone_input)
    monkeypatch.setattr(category_manager, "_build_role_ips", roles)

    answer = await named_safe_search_snapshot("Laptop", mac, "en")
    zone_input.assert_awaited_once_with(require_zones=True, confirm_topology=True)
    assert answer["data"] == {
        "basis": "configured_safe_search",
        "enabled": True,
        "scopes": ["account", "device", "role", "zone"],
        "youtube_mode": "strict",
    }
    assert "private" not in repr(answer) and address not in repr(answer)
    rules.assert_awaited_once_with(include_templates=False, primary_only=True)
    assignments.assert_awaited_once_with(primary_only=True)
    roles.assert_awaited_once_with(
        {"private-account": [address]}, require_complete=True
    )

    data["safe_search_router_wide"] = True
    request = Request({"type": "http", "client": (address, 123), "headers": []})
    result = await read_status("get_client_safe_search", "pl", request=request)
    assert result.success and result.details["scopes"] == ["router_wide"]
    assert roles.await_count == 1

    missing = await named_safe_search_snapshot("Other", "02:00:00:00:00:ff", "pl")
    assert not missing["success"] and "potwierdzić" in missing["message"]
    data.clear()
    rules.return_value = []
    disabled = await read_status("get_client_safe_search", "pl", request=request)
    assert disabled.success and disabled.details["enabled"] is False

    read.side_effect = OSError("private Redis error")
    unavailable = await read_status("get_client_safe_search", "pl", request=request)
    assert not unavailable.success and "private" not in unavailable.model_dump_json()
