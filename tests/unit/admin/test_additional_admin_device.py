from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.admin.models.requests import (
    DeviceAuthorizationRequest,
    DeviceZoneAssignmentRequest,
)
from api.admin.routes import devices
from api.core.exceptions import HTTPAuthorizationError
from api.devices.manager import DeviceUtils
from api.infrastructure.validation.validators.unified import validate_zone

MAC = "aa:bb:cc:dd:ee:02"


def test_admin_zone_is_valid_for_admin_device_operations_only():
    assert DeviceAuthorizationRequest(mac_address=MAC, zone="admin").zone == "admin"
    assert DeviceUtils.validate_zone("admin")
    assert validate_zone("admin") is None
    assert validate_zone("arbitrary", allow_admin=True) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "binding,owner,allowed",
    [
        (None, "admin", True),
        ({"username": "admin"}, None, True),
        (None, "member", False),
        (None, None, False),
        ({"username": "other-admin"}, "admin", False),
    ],
)
async def test_second_admin_device_policy(binding, owner, allowed):
    with (
        patch.object(
            devices, "db", SimpleNamespace(get=AsyncMock(return_value=binding))
        ),
        patch.object(
            devices.device_ownership_manager,
            "get_device_owner",
            AsyncMock(return_value=(owner, "uuid")),
        ),
        patch.object(
            devices.zone_manager,
            "get_zone_devices",
            AsyncMock(return_value=[{"device_mac": "aa:bb:cc:dd:ee:01"}]),
        ),
        patch.object(devices.audit_logger, "log_security_event", AsyncMock()),
    ):
        if allowed:
            await devices._require_admin_zone_device(MAC, "admin", "admin")
        else:
            with pytest.raises(HTTPAuthorizationError):
                await devices._require_admin_zone_device(MAC, "admin", "admin")


@pytest.mark.asyncio
async def test_db_failure_does_not_promote_a_device():
    with (
        patch.object(
            devices,
            "db",
            SimpleNamespace(get=AsyncMock(side_effect=RuntimeError("offline"))),
        ),
        patch.object(devices.audit_logger, "log_security_event", AsyncMock()),
    ):
        with pytest.raises(HTTPAuthorizationError):
            await devices._require_admin_zone_device(MAC, "admin", "admin")


@pytest.mark.asyncio
@pytest.mark.parametrize("via_authorize", [True, False])
async def test_both_routes_refuse_unowned_device_before_mutation(via_authorize):
    fake_db = AsyncMock()
    fake_db.get.return_value = None
    with (
        patch.object(devices, "db", fake_db),
        patch.object(devices, "_enforce_action_rate_limit", AsyncMock()),
        patch.object(devices, "_refuse_own_admin_device", AsyncMock()),
        patch.object(
            devices,
            "resolve_device_identifier",
            AsyncMock(return_value=(f"device:{MAC}", MAC)),
        ),
        patch.object(
            devices.device_ownership_manager,
            "get_device_owner",
            AsyncMock(return_value=("member", "uuid")),
        ),
        patch.object(
            devices.zone_manager,
            "get_zone_devices",
            AsyncMock(return_value=[{"device_mac": "first"}]),
        ),
        patch.object(devices.audit_logger, "log_security_event", AsyncMock()),
    ):
        with pytest.raises(HTTPAuthorizationError):
            if via_authorize:
                await devices.authorize_device(
                    DeviceAuthorizationRequest(mac_address=MAC, zone="admin"),
                    SimpleNamespace(),
                    SimpleNamespace(username="admin"),
                )
            else:
                await devices.assign_device_to_zone(
                    MAC,
                    DeviceZoneAssignmentRequest(
                        device_mac=MAC, device_name="phone", zone_id="admin"
                    ),
                    SimpleNamespace(),
                    SimpleNamespace(username="admin"),
                )
        fake_db.set_nx.assert_not_awaited()
