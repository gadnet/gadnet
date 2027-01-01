from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from tests.unit.browser.conftest import FakeDb

from api.browser import remote_admission, remote_routes
from api.browser.remote_config import RemoteSettings, registration_url, relay_url

MAC = "aa:bb:cc:dd:ee:ff"


class Zones:
    def __init__(self, lease="192.168.20.10"):
        self.calls = 0
        self.lease_calls = 0
        device = SimpleNamespace(
            device_mac=MAC,
            device_name="nas",
            zone_id="trusted",
            assignment_id="asg-1",
            assigned_at=datetime.fromisoformat("2026-10-01T10:00:00+00:00"),
            current_ip=None,
            is_active=True,
        )
        zones = self
        self.zones = {
            "trusted": SimpleNamespace(default_gateway="192.168.20.1"),
            "admin": SimpleNamespace(default_gateway="192.168.10.1"),
            "isolation": SimpleNamespace(default_gateway="192.168.30.1"),
        }

        class Devices:
            async def get_zone_devices(self, zone_id):
                zones.calls += 1
                return [device] if zone_id == "trusted" else []

        class Firewall:
            async def lease_ips_by_mac(self, extra_pins=None):
                zones.lease_calls += 1
                return {MAC: lease} if lease else {}

        self.device_service = Devices()
        self.firewall_service = Firewall()


async def _with_lease_ips(devices, firewall, *, lease_ips=None):
    leases = lease_ips if lease_ips is not None else await firewall.lease_ips_by_mac()
    for d in devices:
        d.current_ip = leases.get(d.device_mac)
    return devices


@pytest.fixture
def zones():
    remote_admission.invalidate()
    z = Zones()
    with (
        patch("api.network.zones.manager.zone_manager", z),
        patch("api.network.pinhole_targets.with_lease_ips", _with_lease_ips),
        patch.object(remote_admission, "_router_addresses", lambda: {"192.168.20.1"}),
    ):
        yield z


@pytest.mark.asyncio
async def test_snapshot_is_shared_within_the_ttl_and_rebuilt_on_demand(zones):
    first = await remote_admission.snapshot()
    assert first.candidates[0]["device_mac"] == MAC
    assert first.candidates[0]["current_ip"] == "192.168.20.10"
    assert first.leases == {MAC: "192.168.20.10"}
    assert "admin" not in {c["zone_id"] for c in first.candidates}
    assert await remote_admission.snapshot() is first
    assert zones.calls == 1
    assert zones.lease_calls == 1
    assert await remote_admission.snapshot(fresh=True) is not first
    assert zones.calls == 2
    assert zones.lease_calls == 2


@pytest.mark.asyncio
async def test_no_lease_state_is_a_503_never_an_admission(zones):
    zones.firewall_service = None
    with pytest.raises(LookupError):
        await remote_admission.snapshot()


def _db(resource):
    db = FakeDb(users={"kid": {"username": "kid", "uuid": "u-kid", "is_active": True}})
    db.kv["browser:remote:settings"] = {"requested_enabled": True}
    db.kv["browser:remote:resource:" + resource["id"]] = resource
    return db


def _resource(**over):
    return {
        "id": "12345678-1234-4123-8123-123456789012",
        "label": "NAS",
        "device_mac": MAC,
        "service": "https",
        "port": 5001,
        "users": ["kid"],
        "user_uuids": {"kid": "u-kid"},
        "enabled": True,
        "sensitive": True,
        "expires_at": None,
        "device_binding": {
            "assignment_id": "asg-1",
            "assigned_at": "2026-10-01T10:00:00+00:00",
            "zone_id": "trusted",
        },
        "updated_at": "2026-10-01T10:00:00+00:00",
    } | over


SESSION = {"session_id": "sess-1", "username": "kid", "user_uuid": "u-kid"}


@pytest.mark.asyncio
async def test_target_admits_the_live_lease_only(zones):
    resource = _resource()
    with patch("api.core.database.db", _db(resource)):
        record, resolved = await remote_routes.target(resource["id"], SESSION)
    assert record["id"] == resource["id"]
    assert resolved["address"] == "192.168.20.10" and resolved["port"] == 5001
    assert resolved["revision"]


@pytest.mark.asyncio
async def test_target_refuses_a_lost_lease_a_router_address_and_a_moved_device():
    remote_admission.invalidate()
    resource = _resource()
    with patch("api.core.database.db", _db(resource)):
        zones = Zones(lease=None)
        with (
            patch("api.network.zones.manager.zone_manager", zones),
            patch("api.network.pinhole_targets.with_lease_ips", _with_lease_ips),
            patch.object(remote_admission, "_router_addresses", lambda: set()),
            pytest.raises(HTTPException) as refused,
        ):
            await remote_routes.target(resource["id"], SESSION, audit_refusal=True)
        assert refused.value.detail == "lease_unavailable"

        remote_admission.invalidate()
        zones = Zones(lease="192.168.20.1")
        with (
            patch("api.network.zones.manager.zone_manager", zones),
            patch("api.network.pinhole_targets.with_lease_ips", _with_lease_ips),
            patch.object(
                remote_admission, "_router_addresses", lambda: {"192.168.20.1"}
            ),
            pytest.raises(HTTPException) as refused,
        ):
            await remote_routes.target(resource["id"], SESSION)
        assert refused.value.detail == "resource_unavailable"
        assert str(refused.value.__cause__) == "unsafe_target"

    moved = _resource(
        device_binding={
            "assignment_id": "asg-OLD",
            "assigned_at": "x",
            "zone_id": "trusted",
        }
    )
    remote_admission.invalidate()
    with (
        patch("api.core.database.db", _db(moved)),
        patch("api.network.zones.manager.zone_manager", Zones()),
        patch("api.network.pinhole_targets.with_lease_ips", _with_lease_ips),
        patch.object(remote_admission, "_router_addresses", lambda: set()),
        pytest.raises(HTTPException) as refused,
    ):
        await remote_routes.target(moved["id"], SESSION)
    assert str(refused.value.__cause__) == "device_changed"


def test_relay_url_and_limits_come_from_system_conf():
    assert relay_url().startswith("wss://")
    assert registration_url() == "https://" + relay_url()[6:] + "/register"
    assert RemoteSettings().relay_url == relay_url()
    with pytest.raises(ValueError):
        RemoteSettings(relay_url="wss://elsewhere.example/remote/v1")
    with patch("api.browser.remote_config._get_system_value", return_value="http://x"):
        assert relay_url() == "wss://updates.gadnet.pl/remote/v1"


async def test_inactive_assignment_is_never_a_candidate(zones):
    device = (await zones.device_service.get_zone_devices("trusted"))[0]
    assert [c["device_mac"] for c in await remote_admission.candidates()] == [MAC]

    device.is_active = False
    assert await remote_admission.candidates() == []


async def test_assignment_without_mac_is_never_a_candidate(zones):
    device = (await zones.device_service.get_zone_devices("trusted"))[0]
    device.device_mac = ""
    assert await remote_admission.candidates() == []


@pytest.mark.parametrize("missing", ["device_service", "firewall_service"])
async def test_no_candidates_without_zone_services(zones, missing):
    setattr(zones, missing, None)
    assert await remote_admission.candidates() == []
