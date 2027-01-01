from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.admin.routes import devices
from api.core.exceptions import HTTPConflictError

OWN = "3a:ce:1c:00:53:d5"


def _req(ip="192.168.1.234"):
    return SimpleNamespace(client=SimpleNamespace(host=ip), headers={})


def _guard(target, zone, caller_mac=OWN):
    with (
        patch("api.network.utilities.get_client_ip", return_value="192.168.1.234"),
        patch(
            "api.network.utilities.get_mac_from_ip",
            AsyncMock(return_value=caller_mac),
        ),
        patch.object(
            devices,
            "resolve_device_identifier",
            AsyncMock(return_value=(f"device:{target}", target)),
        ),
        patch.object(devices, "audit_logger", AsyncMock()),
    ):
        asyncio.run(devices._refuse_own_admin_device(_req(), target, zone, "admin"))


@pytest.mark.parametrize("zone", ["trusted", "guest", "iot", "isolation", "blocked"])
def test_own_device_out_of_admin_zone_is_refused(zone):
    with pytest.raises(HTTPConflictError) as exc:
        _guard(OWN.upper(), zone)
    assert exc.value.status_code == 409


def test_own_device_into_admin_zone_is_allowed():
    _guard(OWN, "admin")


def test_another_device_is_allowed():
    _guard("aa:bb:cc:dd:ee:ff", "trusted")


def test_unknown_caller_mac_does_not_block():
    _guard(OWN, "trusted", caller_mac=None)


@pytest.mark.parametrize(
    "path",
    [
        "/devices/authorize",
        "/devices/{device_id}/assign-zone",
        "/devices/{device_id}/isolate",
        "/devices/block",
    ],
)
def test_routes_receive_the_request_object(path):
    route = next(
        r
        for r in devices.devices_router.routes
        if getattr(r, "path", "").endswith(path)
    )
    assert route.dependant.request_param_name == "http_request"
