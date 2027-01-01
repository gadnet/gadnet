from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.registration.certificate import network_routes as nr

DEVICE = "4325e825-2531-43e7-b7a5-7e3a91ca2858"
RESERVED = "192.168.1.7"


def _request(ip: str):
    return SimpleNamespace(client=SimpleNamespace(host=ip), headers={})


@pytest.fixture
def no_token(monkeypatch):
    from api.network.infrastructure.vlan_transition import vlan_transition_manager

    monkeypatch.setattr(
        vlan_transition_manager, "get_transition_status", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(nr, "get_client_ip", lambda request: request.client.host)


@pytest.mark.asyncio
async def test_flat_mode_reports_arrival_at_the_reserved_ip(no_token, monkeypatch):
    monkeypatch.setattr(nr, "_reserved_ip_for_device", AsyncMock(return_value=RESERVED))
    still_moving = json.loads(
        (await nr.get_transition_status(_request("192.168.1.69"), DEVICE)).body
    )
    assert still_moving["found"] is False
    assert still_moving["target_ip"] == RESERVED
    assert still_moving["caller_ip"] == "192.168.1.69"
    assert still_moving["at_target_ip"] is False

    arrived = json.loads(
        (await nr.get_transition_status(_request(RESERVED), DEVICE)).body
    )
    assert arrived["at_target_ip"] is True


@pytest.mark.asyncio
async def test_no_reservation_never_claims_arrival(no_token, monkeypatch):
    monkeypatch.setattr(nr, "_reserved_ip_for_device", AsyncMock(return_value=None))
    body = json.loads((await nr.get_transition_status(_request(RESERVED), DEVICE)).body)
    assert body["target_ip"] is None
    assert body["at_target_ip"] is False


@pytest.mark.asyncio
async def test_reserved_ip_comes_from_the_devices_certificate(monkeypatch):
    from api.certificates.network.ip_binding import cert_ip_binding_manager

    monkeypatch.setattr(
        cert_ip_binding_manager,
        "get_binding_by_uuid",
        AsyncMock(return_value=SimpleNamespace(certificate_serial="serial-1")),
    )
    reserved = AsyncMock(return_value=RESERVED)
    monkeypatch.setattr(cert_ip_binding_manager, "get_reserved_static_ip", reserved)
    assert await nr._reserved_ip_for_device(DEVICE) == RESERVED
    reserved.assert_awaited_once_with("serial-1")

    monkeypatch.setattr(
        cert_ip_binding_manager, "get_binding_by_uuid", AsyncMock(return_value=None)
    )
    assert await nr._reserved_ip_for_device(DEVICE) is None
