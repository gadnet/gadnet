import pytest
from pydantic import ValidationError

from api.network.dns_filter.models import (
    CustomListAction,
    CustomListAssignmentCreate,
    CustomListAssignmentScope,
    PolicyAssignment,
    PolicyAssignmentCreate,
    PolicyAssignmentScope,
)

UUID = "3F2504E0-4F89-11D3-9A0C-0305E82C3301"
LIST_ID = "6f9619ff-8b86-d011-b42d-00c04fc964ff"


def test_policy_create_normalises_mac_and_uuid():
    a = PolicyAssignmentCreate(
        policy_id="p1",
        scope=PolicyAssignmentScope.DEVICE,
        device_uuid="AA-BB-CC-DD-EE-FF",
    )
    assert a.device_uuid == "aa:bb:cc:dd:ee:ff"

    z = PolicyAssignmentCreate(
        policy_id="p1",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="trusted",
        excluded_device_uuids=[UUID, "AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"],
    )
    assert z.excluded_device_uuids == [UUID.lower(), "aa:bb:cc:dd:ee:ff"]


def test_stored_mac_in_another_form_is_exempted():
    stored = PolicyAssignment(
        policy_id="p1",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="trusted",
        excluded_device_uuids=["AA-BB-CC-DD-EE-FF"],
    )
    assert stored.exempts("aa:bb:cc:dd:ee:ff", None)


@pytest.mark.parametrize("bad", ["undefined", "null", "device-123"])
def test_policy_create_refuses_a_non_device_key(bad):
    with pytest.raises(ValidationError):
        PolicyAssignmentCreate(
            policy_id="p1", scope=PolicyAssignmentScope.DEVICE, device_uuid=bad
        )
    with pytest.raises(ValidationError):
        PolicyAssignmentCreate(
            policy_id="p1",
            scope=PolicyAssignmentScope.ALL,
            excluded_device_uuids=[bad],
        )


def test_stored_assignment_with_a_legacy_value_still_loads():
    a = PolicyAssignment(
        policy_id="p1",
        scope=PolicyAssignmentScope.DEVICE,
        device_uuid="undefined",
    )
    assert a.device_uuid == "undefined"


@pytest.mark.parametrize(
    "value, ok",
    [
        (UUID.lower(), True),
        ("aa:bb:cc:dd:ee:ff", True),
        ("AA-BB-CC-DD-EE-FF", True),
        ("undefined", False),
        ("aa:bb:cc:dd:ee", False),
    ],
)
def test_override_route_path_accepts_uuid_or_mac(value, ok):
    import re

    from api.admin.routes.dns_filter import _DEVICE_KEY_PATTERN

    assert bool(re.fullmatch(_DEVICE_KEY_PATTERN, value)) is ok


@pytest.mark.asyncio
async def test_override_route_knows_a_device_by_mac(monkeypatch):
    from api.admin.routes import dns_filter as routes
    from api.core.database_keys import DatabaseKeys

    stored = {
        DatabaseKeys.device_info_key("aa:bb:cc:dd:ee:ff"): "{}",
        DatabaseKeys.device_uuid_key(UUID.lower()): "{}",
    }

    class _Db:
        async def get(self, key):
            return stored.get(key)

    monkeypatch.setattr(routes, "db", _Db())
    assert await routes._device_is_known("aa:bb:cc:dd:ee:ff")
    assert await routes._device_is_known(UUID.lower())
    assert not await routes._device_is_known("aa:bb:cc:00:11:22")


def test_list_assignment_create_normalises_and_refuses():
    ok = CustomListAssignmentCreate(
        list_id=LIST_ID,
        scope=CustomListAssignmentScope.DEVICE,
        action=CustomListAction.BLOCK,
        device_uuid="AA:BB:CC:DD:EE:FF",
    )
    assert ok.device_uuid == "aa:bb:cc:dd:ee:ff"
    with pytest.raises(ValidationError):
        CustomListAssignmentCreate(
            list_id=LIST_ID,
            scope=CustomListAssignmentScope.DEVICE,
            action=CustomListAction.BLOCK,
            device_uuid="undefined",
        )
