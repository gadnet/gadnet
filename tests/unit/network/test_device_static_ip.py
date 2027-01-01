from __future__ import annotations

import asyncio
import fnmatch
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.zones.models import DeviceZoneAssignment
from api.network.zones.services import device_service as device_mod
from api.network.zones.services import static_ip as static_ip_mod
from api.network.zones.services.device_service import DeviceService
from api.network.zones.services.dhcp_service import DHCPService

MAC = "aa:bb:cc:dd:ee:01"
OTHER = "aa:bb:cc:dd:ee:02"
ROUTER = "192.168.1.1"
RANGE = ("192.168.1.11", "192.168.1.20")


def _assignment(zone: str = "trusted", **extra) -> DeviceZoneAssignment:
    from datetime import UTC, datetime

    return DeviceZoneAssignment(
        assignment_id=f"{MAC.replace(':', '')}_{zone}",
        device_mac=MAC,
        device_name="printer",
        zone_id=zone,
        assigned_by="admin",
        assigned_at=datetime.now(UTC),
        **extra,
    )


def _hosts_lines(tmp_path, monkeypatch, static_ip: str) -> list[str]:
    monkeypatch.setattr(DHCPService, "DHCP_HOSTS_DIR", str(tmp_path))
    svc = DHCPService.__new__(DHCPService)
    svc._logger = MagicMock()
    key = f"zone_assignment:{MAC.replace(':', '')}_trusted"
    store = {
        "network_zone:trusted": {
            "flat_mode_ip_start": RANGE[0],
            "flat_mode_ip_end": RANGE[1],
        },
        key: _assignment(static_ip=static_ip).model_dump(mode="json"),
    }

    async def _get(k, *a, **kw):
        return store.get(k)

    async def _keys(pattern, *a, **kw):
        return [k for k in store if fnmatch.fnmatch(k, pattern)]

    db = MagicMock()
    db.get = AsyncMock(side_effect=_get)
    db.mget = AsyncMock(side_effect=lambda keys: [store.get(key) for key in keys])
    db.keys = AsyncMock(side_effect=_keys)
    db.smembers = AsyncMock(return_value={key})
    db.sadd = AsyncMock()

    async def go():
        with (
            patch("api.core.database.db", db),
            patch(
                "api.network.zones.services.dhcp_service._execute_validated_command",
                new=AsyncMock(return_value=(0, "", "")),
            ),
        ):
            await svc.generate_flat_mode_hosts("trusted")

    asyncio.run(go())
    return [
        line
        for line in (tmp_path / "trusted.conf").read_text().splitlines()
        if line.startswith("set:")
    ]


def test_hosts_file_pins_the_admin_chosen_address(tmp_path, monkeypatch):
    lines = _hosts_lines(tmp_path, monkeypatch, "192.168.1.15")
    assert lines == [f"set:zone_trusted,{MAC},192.168.1.15  # printer"]


def test_hosts_file_downgrades_a_pin_outside_the_zone_range(tmp_path, monkeypatch):
    lines = _hosts_lines(tmp_path, monkeypatch, "192.168.1.60")
    assert lines == [f"set:zone_trusted,{MAC}  # printer"]


class _FakeDB:
    def __init__(self, records: dict) -> None:
        self.records = records

    async def smembers(self, key, **kw):
        return {k for k in self.records if k.startswith("zone_assignment:")}

    async def mget(self, keys, **kw):
        return [self.records.get(k) for k in keys]

    async def scan(self, cursor=0, match="*", count=100, **kw):
        return 0, [k for k in self.records if fnmatch.fnmatch(k, match)]

    async def get(self, key, **kw):
        return self.records.get(key)


@pytest.fixture
def env(monkeypatch):
    assignment = _assignment()
    records = {
        "network_zone:trusted": {
            "flat_mode_ip_start": RANGE[0],
            "flat_mode_ip_end": RANGE[1],
        },
        "zone_assignment:aabbccddee02_trusted": {
            "device_mac": OTHER,
            "zone_id": "trusted",
            "static_ip": "192.168.1.13",
        },
        "static_ip_cert:192.168.1.14": "SERIAL",
    }
    monkeypatch.setattr(static_ip_mod, "db", _FakeDB(records))
    monkeypatch.setattr(
        static_ip_mod, "_get_system_value", lambda key, default=None: ROUTER
    )
    monkeypatch.setattr(static_ip_mod, "_flat_mode", AsyncMock(return_value=True))
    monkeypatch.setattr(
        static_ip_mod,
        "_find_assignment",
        AsyncMock(side_effect=lambda mac: ("trusted", assignment)),
    )
    monkeypatch.setattr(static_ip_mod.audit_logger, "log_security_event", AsyncMock())

    dhcp = MagicMock()
    dhcp.lease_file_holders = AsyncMock(
        return_value={"192.168.1.12": MAC, "192.168.1.16": OTHER}
    )
    dhcp.current_lease_ip = AsyncMock(return_value="192.168.1.12")
    dhcp.generate_flat_mode_hosts = AsyncMock(return_value=True)
    dhcp.reload_dnsmasq_debounced = AsyncMock(return_value=True)
    dhcp.release_and_remove_lease = AsyncMock(return_value=True)
    dhcp.nudge_client_redhcp = AsyncMock(return_value="wifi")
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.DHCPService", lambda: dhcp
    )

    device_service = MagicMock()
    device_service.save_zone_device = AsyncMock()
    zm = MagicMock(device_service=device_service)
    monkeypatch.setattr("api.network.zones.manager.zone_manager", zm)
    return {"assignment": assignment, "dhcp": dhcp, "device_service": device_service}


async def test_describe_lists_only_addresses_nobody_else_holds(env):
    state = await static_ip_mod.describe(MAC)

    assert state.supported is True
    assert (state.range_start, state.range_end) == RANGE
    assert state.current_ip == "192.168.1.12"
    assert state.current_ip_pinnable is True
    assert state.free_addresses == [
        "192.168.1.11",
        "192.168.1.12",
        "192.168.1.15",
        "192.168.1.17",
        "192.168.1.18",
        "192.168.1.19",
        "192.168.1.20",
    ]


@pytest.mark.parametrize(
    ("ip", "code", "status"),
    [
        ("192.168.1.60", "outside_zone_range", 422),
        ("192.168.1.13", "address_pinned", 409),
        ("192.168.1.14", "address_reserved", 409),
        ("192.168.1.16", "address_leased", 409),
        ("not-an-ip", "invalid_ip", 422),
    ],
)
async def test_pin_refuses_what_the_generator_would_drop(env, ip, code, status):
    with pytest.raises(static_ip_mod.StaticIpError) as err:
        await static_ip_mod.pin(MAC, ip, "admin")
    assert (err.value.code, err.value.status) == (code, status)
    env["device_service"].save_zone_device.assert_not_awaited()


@pytest.mark.parametrize("zone", ["admin", "isolation"])
async def test_pin_refuses_admin_and_isolation_zones(env, monkeypatch, zone):
    monkeypatch.setattr(
        static_ip_mod,
        "_find_assignment",
        AsyncMock(return_value=(zone, _assignment(zone))),
    )
    with pytest.raises(static_ip_mod.StaticIpError) as err:
        await static_ip_mod.pin(MAC, "192.168.1.15", "admin")
    assert err.value.code == f"zone_{zone}"


async def test_pin_is_refused_in_vlan_mode(env, monkeypatch):
    monkeypatch.setattr(static_ip_mod, "_flat_mode", AsyncMock(return_value=False))
    with pytest.raises(static_ip_mod.StaticIpError) as err:
        await static_ip_mod.pin(MAC, "192.168.1.15", "admin")
    assert err.value.code == "vlan_mode"


async def test_pin_a_new_address_saves_renders_and_moves_the_device(env):
    result = await static_ip_mod.pin(MAC, "192.168.1.15", "admin")

    assert env["assignment"].static_ip == "192.168.1.15"
    env["device_service"].save_zone_device.assert_awaited_once_with(
        "trusted", env["assignment"]
    )
    env["dhcp"].generate_flat_mode_hosts.assert_awaited_once_with("trusted")
    env["dhcp"].reload_dnsmasq_debounced.assert_awaited_once()
    env["dhcp"].release_and_remove_lease.assert_awaited_once_with(
        MAC, lease_ip_hint="192.168.1.12", expected_ip="192.168.1.12"
    )
    env["dhcp"].nudge_client_redhcp.assert_awaited_once_with(MAC, "192.168.1.12")
    assert result["moved"] is True


async def test_pin_the_current_address_does_not_disturb_the_device(env):
    result = await static_ip_mod.pin(MAC, "192.168.1.12", "admin")

    assert env["assignment"].static_ip == "192.168.1.12"
    env["dhcp"].release_and_remove_lease.assert_not_awaited()
    env["dhcp"].nudge_client_redhcp.assert_not_awaited()
    assert result["moved"] is False


async def test_unpin_clears_the_address_and_re_renders(env):
    env["assignment"].static_ip = "192.168.1.15"

    result = await static_ip_mod.unpin(MAC, "admin")

    assert env["assignment"].static_ip is None
    assert result["previous"] == "192.168.1.15"
    env["device_service"].save_zone_device.assert_awaited_once()
    env["dhcp"].generate_flat_mode_hosts.assert_awaited_once_with("trusted")
    env["dhcp"].release_and_remove_lease.assert_not_awaited()


class _StoreDB:
    def __init__(self) -> None:
        self.store: dict = {}

    async def set(self, key, value, **kw):
        self.store[key] = value
        return True

    async def get(self, key, **kw):
        return self.store.get(key)

    async def delete(self, key, **kw):
        return self.store.pop(key, None) is not None

    async def scan(self, cursor=0, match="*", count=100, **kw):
        return 0, [k for k in self.store if fnmatch.fnmatch(k, match)]

    async def incr(self, key, amount=1):
        return 1

    async def sadd(self, *a, **k):
        return 1

    async def srem(self, *a, **k):
        return 1


@pytest.fixture
def zone_db(monkeypatch):
    fake = _StoreDB()
    monkeypatch.setattr(device_mod, "db", fake)
    monkeypatch.setattr(device_mod.audit_logger, "log_security_event", AsyncMock())
    fake.store["zone_assignment:aabbccddee01_trusted"] = _assignment(
        static_ip="192.168.1.15"
    ).model_dump(mode="json")
    return fake


def _device_service() -> DeviceService:
    zones = {
        zid: MagicMock(
            zone_id=zid,
            zone_name=zid.title(),
            device_count=0,
            model_dump=lambda zid=zid: {"zone_id": zid},
        )
        for zid in ("trusted", "guest")
    }
    svc = DeviceService(zones)
    svc.get_zone_device_count = AsyncMock(return_value=0)
    return svc


async def test_same_zone_reassignment_keeps_the_pin(zone_db):
    assignment, _old = await _device_service().begin_zone_change(
        MAC, "printer", "trusted", "admin"
    )
    assert assignment.static_ip == "192.168.1.15"
    assert zone_db.store["zone_assignment:aabbccddee01_trusted"]["static_ip"] == (
        "192.168.1.15"
    )


async def test_move_to_another_zone_drops_the_pin(zone_db):
    assignment, old = await _device_service().begin_zone_change(
        MAC, "printer", "guest", "admin"
    )
    assert old == ["trusted"]
    assert assignment.static_ip is None
    assert "zone_assignment:aabbccddee01_trusted" not in zone_db.store


def test_capability_save_round_trip_keeps_the_pin():
    data = _assignment(static_ip="192.168.1.15").model_dump(mode="json")
    rebuilt = DeviceZoneAssignment(**data)
    rebuilt.browser_only = True
    assert rebuilt.model_dump(mode="json")["static_ip"] == "192.168.1.15"


async def test_address_answering_in_the_neighbour_table_is_not_offered(env):
    static_ip_mod.db.records["snapshot:arp_neigh"] = {
        "entries": {
            "192.168.1.17": {"mac": "aa:bb:cc:dd:ee:09", "state": "REACHABLE"},
            "192.168.1.18": {"mac": "aa:bb:cc:dd:ee:0a", "state": "FAILED"},
            "192.168.1.12": {"mac": MAC, "state": "REACHABLE"},
        }
    }
    state = await static_ip_mod.describe(MAC)
    assert "192.168.1.17" not in state.free_addresses
    assert "192.168.1.18" in state.free_addresses
    assert state.current_ip_pinnable is True

    with pytest.raises(static_ip_mod.StaticIpError) as err:
        await static_ip_mod.pin(MAC, "192.168.1.17", "admin")
    assert err.value.code == "address_in_use"


@pytest.mark.parametrize(
    ("pinned", "effective"),
    [("192.168.1.15", True), ("192.168.1.60", False), ("192.168.1.16", False)],
)
async def test_describe_says_whether_the_saved_pin_is_still_served(
    env, pinned, effective
):
    env["assignment"].static_ip = pinned
    state = await static_ip_mod.describe(MAC)
    assert state.static_ip_effective is effective


async def test_route_refuses_while_a_zone_change_runs(monkeypatch):
    from api.admin.routes import device_static_ip as route
    from api.core.exceptions import HTTPConflictError

    fake = MagicMock()
    fake.exists = AsyncMock(return_value=True)
    monkeypatch.setattr(route, "db", fake)
    with pytest.raises(HTTPConflictError):
        await route._refuse_while_zone_change_runs(MAC)
    fake.exists.assert_awaited_once_with(f"zone_change_inflight:{MAC}")


@pytest.mark.parametrize(
    ("caller_mac", "target_ip", "refused"),
    [
        (MAC, "192.168.1.15", True),
        (MAC, "192.168.1.12", False),
        (OTHER, "192.168.1.15", False),
        (None, "192.168.1.15", False),
    ],
)
async def test_route_refuses_to_readdress_the_callers_own_device(
    monkeypatch, caller_mac, target_ip, refused
):
    from api.admin.routes import device_static_ip as route
    from api.core.exceptions import HTTPConflictError

    monkeypatch.setattr(
        "api.network.utilities.get_client_ip", lambda request: "192.168.1.12"
    )
    monkeypatch.setattr(
        "api.network.utilities.get_mac_from_ip",
        AsyncMock(return_value=caller_mac),
    )
    monkeypatch.setattr(route.audit_logger, "log_security_event", AsyncMock())
    call = route._refuse_moving_own_device(
        MagicMock(), MAC, target_ip, "192.168.1.12", "admin"
    )
    if refused:
        with pytest.raises(HTTPConflictError):
            await call
    else:
        await call
