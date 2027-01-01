from datetime import UTC, datetime

import pytest

from api.network.zones.models import NetworkZone, ZoneType


def _zone(zone_id: str, access: dict[str, bool]) -> NetworkZone:
    return NetworkZone(
        zone_id=zone_id,
        zone_name=zone_id.title(),
        zone_type=ZoneType.CUSTOM,
        vlan_id=10,
        subnet="10.10.0.0/24",
        interface_name="eth0.10",
        bridge_name=f"br-{zone_id}",
        inter_zone_access=dict(access),
        created_at=datetime.now(UTC),
        last_modified=datetime.now(UTC),
    )


def test_create_request_accepts_the_list_the_ui_sends():
    from api.admin.models.requests import ZoneCreateRequest

    req = ZoneCreateRequest(
        zone_id="lab",
        zone_name="Lab",
        vlan_id=42,
        subnet="10.42.0.0/24",
        inter_zone_access=["trusted", "iot"],
    )
    assert req.inter_zone_access == {"trusted": True, "iot": True}

    req_dict = ZoneCreateRequest(
        zone_id="lab",
        zone_name="Lab",
        vlan_id=42,
        subnet="10.42.0.0/24",
        inter_zone_access={"trusted": False},
    )
    assert req_dict.inter_zone_access == {"trusted": False}

    empty = ZoneCreateRequest(
        zone_id="lab",
        zone_name="Lab",
        vlan_id=42,
        subnet="10.42.0.0/24",
        inter_zone_access=[],
    )
    assert empty.inter_zone_access == {}


@pytest.fixture
def manager():
    from api.network.zones.manager import ZoneManager

    mgr = ZoneManager.__new__(ZoneManager)
    mgr.zones = {
        "trusted": _zone("trusted", {"guest": True}),
        "guest": _zone("guest", {"trusted": False}),
    }
    return mgr


def test_symmetry_check_rejects_a_new_zone_without_completion(manager):
    from api.core.exceptions import ValidationError
    from api.network.zones.manager import ZoneManager

    new = _zone("lab", {"trusted": False, "guest": False})
    with pytest.raises(ValidationError, match="missing entries for \\['lab'\\]"):
        ZoneManager._assert_inter_zone_symmetry({**manager.zones, "lab": new})


def test_complete_matrix_makes_the_check_pass_and_is_deny_by_default(manager):
    from api.network.zones.manager import ZoneManager

    new = _zone("lab", {"trusted": True})
    added_to = manager._complete_inter_zone_matrix(new)

    assert sorted(added_to) == ["guest", "trusted"]
    assert new.inter_zone_access == {"trusted": True, "guest": False}
    assert manager.zones["trusted"].inter_zone_access["lab"] is False
    assert manager.zones["guest"].inter_zone_access["lab"] is False
    ZoneManager._assert_inter_zone_symmetry({**manager.zones, "lab": new})


def test_complete_matrix_is_idempotent_and_reports_only_changes(manager):
    manager.zones["trusted"].inter_zone_access["lab"] = True
    new = _zone("lab", {})
    added_to = manager._complete_inter_zone_matrix(new)
    assert added_to == ["guest"]
    assert manager.zones["trusted"].inter_zone_access["lab"] is True


def test_revert_removes_only_what_completion_added(manager):
    manager.zones["trusted"].inter_zone_access["lab"] = True
    new = _zone("lab", {})
    added_to = manager._complete_inter_zone_matrix(new)
    manager._revert_inter_zone_references("lab", added_to)
    assert "lab" not in manager.zones["guest"].inter_zone_access
    assert manager.zones["trusted"].inter_zone_access["lab"] is True


@pytest.mark.asyncio
async def test_persist_references_writes_each_modified_zone(manager):
    from unittest.mock import AsyncMock, MagicMock

    manager._persistence_svc = MagicMock(sync_zone_to_file_and_redis=AsyncMock())
    manager._firewall_svc = MagicMock(
        create_firewall_rules_for_zone=AsyncMock(),
        create_ipv6_firewall_rules_for_zone=AsyncMock(),
    )
    new = _zone("lab", {})
    added_to = manager._complete_inter_zone_matrix(new)
    await manager._persist_inter_zone_references(added_to, is_flat=False)

    persisted = {
        c.args[0].zone_id
        for c in manager._persistence_svc.sync_zone_to_file_and_redis.call_args_list
    }
    assert persisted == {"trusted", "guest"}
    assert manager._firewall_svc.create_firewall_rules_for_zone.await_count == 2
