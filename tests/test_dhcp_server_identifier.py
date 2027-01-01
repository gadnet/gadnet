from __future__ import annotations

from unittest.mock import patch

import pytest

from api.network.infrastructure.dhcp_events import DHCPEvent, DHCPEventHandler


@pytest.fixture
def gateways_patched():
    with patch.object(
        DHCPEventHandler,
        "_known_gateways",
        staticmethod(lambda: {"192.168.1.1", "192.168.20.1"}),
    ):
        yield


def test_missing_server_id_accepted(gateways_patched):
    assert DHCPEventHandler._server_id_valid(None, action="add")
    assert not DHCPEventHandler._server_id_valid(None, action="del")


def test_matching_server_id_accepted(gateways_patched):
    assert DHCPEventHandler._server_id_valid("192.168.1.1", action="del")


def test_renewal_with_known_gateway_server_id_accepted(gateways_patched):
    assert DHCPEventHandler._server_id_valid("192.168.1.1", action="old")
    assert DHCPEventHandler._server_id_valid("192.168.20.1", action="old")


def test_foreign_server_id_rejected(gateways_patched):
    assert not DHCPEventHandler._server_id_valid("10.0.0.1", action="del")


def test_unknown_inventory_is_permissive():
    with patch.object(
        DHCPEventHandler,
        "_known_gateways",
        staticmethod(lambda: set()),
    ):
        assert not DHCPEventHandler._server_id_valid("anything", action="del")


def test_event_model_accepts_server_id_field():
    event = DHCPEvent(
        action="add",
        mac_address="aa:bb:cc:dd:ee:ff",
        ip_address="192.168.1.50",
        server_id="192.168.1.1",
    )
    assert event.server_id == "192.168.1.1"
