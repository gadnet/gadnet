from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from api.core.database_keys import DatabaseKeys
from api.network.ui.network_map import (
    DeviceType,
    NetworkMapDevice,
    NetworkMapService,
    Position,
)

@pytest.fixture
def service() -> NetworkMapService:
    return NetworkMapService()


def _raw(mac: str, **extra) -> dict:
    data = {
        "mac_address": mac,
        "ip_address": "192.168.1.50",
        "hostname": "test-device",
        "zone": "trusted",
        "is_online": True,
    }
    data.update(extra)
    return data


def test_unlocked_device_is_left_to_the_layout(service):
    out = service._transform_device_info_to_network_map(_raw("AA:BB:CC:DD:EE:01"))

    assert out["position"] == {"x": 0, "y": 0}
    assert "auto_positioned" not in out


def test_locked_position_is_never_auto_laid_out(service):
    out = service._transform_device_info_to_network_map(
        _raw(
            "AA:BB:CC:DD:EE:02",
            position={"x": 733, "y": 412},
            position_locked=True,
        )
    )

    assert out["position"] == {"x": 733, "y": 412}
    assert out["position_locked"] is True


def test_locked_position_at_origin_survives(service):
    out = service._transform_device_info_to_network_map(
        _raw("AA:BB:CC:DD:EE:03", position={"x": 0, "y": 0}, position_locked=True)
    )

    assert out["position"] == {"x": 0, "y": 0}


def test_unlocked_stored_position_follows_the_layout(service):
    out = service._transform_device_info_to_network_map(
        _raw("AA:BB:CC:DD:EE:04", position={"x": 640, "y": 180})
    )

    assert out["position"] == {"x": 0, "y": 0}


def _dev(mac: str, zone: str, **extra) -> NetworkMapDevice:
    data = {"mac_address": mac, "name": mac[-5:], "zone": zone}
    data.update(extra)
    return NetworkMapDevice(**data)


def _household() -> list[NetworkMapDevice]:
    devices = [
        _dev("AA:00:00:00:00:FE", "infrastructure", device_type=DeviceType.ROUTER),
        _dev(
            "AA:00:00:00:00:01",
            "infrastructure",
            device_type=DeviceType.ROUTER,
            connected_to="AA:00:00:00:00:FE",
        ),
    ]
    zones = ["trusted"] * 9 + ["iot"] * 6 + ["guest"] * 3 + ["isolation"] * 2
    zones += ["kids", "kids"]
    for n, zone in enumerate(zones):
        devices.append(_dev(f"AA:00:00:00:01:{n:02X}", zone))
    return devices


def test_gadnet_router_is_the_centre_and_upstream_sits_above(service):
    devices = service._apply_auto_layout(_household(), set())
    upstream, gadnet = devices[0], devices[1]
    assert (gadnet.position.x, gadnet.position.y) == service._LAYOUT_CENTER
    assert upstream.position.x == gadnet.position.x
    assert gadnet.position.y - upstream.position.y >= 120


def test_no_two_cards_overlap_including_custom_zones(service):
    devices = service._apply_auto_layout(_household(), set())
    for i, a in enumerate(devices):
        for b in devices[i + 1 :]:
            assert not (
                abs(a.position.x - b.position.x) < 90
                and abs(a.position.y - b.position.y) < 70
            ), (a.mac_address, b.mac_address)


def test_layout_is_balanced_around_the_router(service):
    devices = service._apply_auto_layout(_household(), set())
    cx, cy = service._LAYOUT_CENTER
    xs = [d.position.x for d in devices]
    left, right = cx - min(xs), max(xs) - cx
    assert max(left, right) / min(left, right) < 1.6
    trusted = [d for d in devices if d.zone == "trusted"]
    assert all(abs(d.position.y - cy) < 200 for d in trusted)


def test_layout_does_not_depend_on_arrival_order(service):
    first = service._apply_auto_layout(_household(), set())
    second = service._apply_auto_layout(list(reversed(_household())), set())
    pos = {d.mac_address: (d.position.x, d.position.y) for d in first}
    assert all(pos[d.mac_address] == (d.position.x, d.position.y) for d in second)


def test_a_locked_device_stays_and_a_locked_router_moves_the_centre(service):
    devices = _household()
    devices[1].position = Position(x=900, y=700)
    devices[5].position = Position(x=50, y=60)
    locked = {devices[1].mac_address.lower(), devices[5].mac_address.lower()}
    out = service._apply_auto_layout(devices, locked)
    assert (out[1].position.x, out[1].position.y) == (900, 700)
    assert (out[5].position.x, out[5].position.y) == (50, 60)
    assert out[0].position.x == 900


def test_layout_normalizes_clusters_before_validating_positions(service):
    router = _dev("AA:00:00:00:00:01", "infrastructure", device_type=DeviceType.ROUTER)
    router.position = Position(x=20, y=1000)
    trusted = _dev("AA:00:00:00:00:02", "trusted")
    guest = _dev("AA:00:00:00:00:03", "guest")

    service._apply_auto_layout([router, trusted, guest], {router.mac_address.lower()})

    assert router.position == Position(x=20, y=1000)
    assert guest.position.x == service._LAYOUT_CARD_HALF[0]
    assert trusted.position.x > guest.position.x


def test_switch_and_laptop_form_a_vertical_branch_across_zones(service):
    devices = _household()
    gateway, router = devices[:2]
    switch = _dev(
        "6C:4C:BC:00:53:30",
        "infrastructure",
        device_type=DeviceType.SWITCH,
        connected_to=router.mac_address,
    )
    laptop = _dev(
        "00:E0:4C:00:53:5D",
        "admin",
        device_type=DeviceType.LAPTOP,
        connected_to=switch.mac_address,
    )
    devices.extend([switch, laptop])
    service._apply_auto_layout(devices, set())

    assert (
        gateway.position.x
        == router.position.x
        == switch.position.x
        == laptop.position.x
    )
    assert (
        gateway.position.y < router.position.y < switch.position.y < laptop.position.y
    )
    assert laptop.position.y - switch.position.y >= 120


def test_switch_layout_keeps_a_manually_placed_client(service):
    devices = _household()
    router = devices[1]
    switch = _dev(
        "6C:4C:BC:00:53:30",
        "infrastructure",
        device_type=DeviceType.SWITCH,
        connected_to=router.mac_address,
    )
    laptop = _dev(
        "00:E0:4C:00:53:5D",
        "admin",
        connected_to=switch.mac_address,
        position=Position(x=340, y=510),
    )
    service._apply_auto_layout([*devices, switch, laptop], {laptop.mac_address.lower()})

    assert laptop.position == Position(x=340, y=510)
    assert router.position.y < switch.position.y


def test_positions_stay_positive_for_a_large_network(service):
    devices = _household() + [
        _dev(f"AA:00:00:00:02:{n:02X}", "trusted") for n in range(150)
    ]
    out = service._apply_auto_layout(devices, set())
    assert min(d.position.x for d in out) >= 0
    assert min(d.position.y for d in out) >= 0


@pytest.mark.parametrize(
    ("offered", "stored"),
    [("smart_tv", "tv"), ("gaming", "console"), ("nas", "nas"), ("laptop", "laptop")],
)
def test_editor_device_types_are_storable(offered, stored):
    from api.network.ui.network_map import DeviceUpdateRequest

    assert DeviceUpdateRequest(device_type=offered).device_type == stored


def test_unknown_device_type_is_rejected():
    from pydantic import ValidationError

    from api.network.ui.network_map import DeviceUpdateRequest

    with pytest.raises(ValidationError):
        DeviceUpdateRequest(device_type="toaster")


class _FakePipeline:
    def __init__(self, store: dict):
        self._store = store
        self._ops: list = []

    def set(self, key, value):
        self._ops.append(("set", key, value))

    def sadd(self, key, *members):
        self._ops.append(("sadd", key, members))

    async def execute(self):
        for op in self._ops:
            if op[0] == "set":
                self._store[op[1]] = op[2]
        self._ops = []
        return []


class _FakeDb:

    def __init__(self, store: dict):
        self.store = store

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    def pipeline(self):
        return _FakePipeline(self.store)


@pytest.mark.asyncio
async def test_write_behind_does_not_clobber_a_concurrent_drag():
    key = "device_info:AA:BB:CC:DD:EE:10"
    store = {
        key: {
            "mac_address": "AA:BB:CC:DD:EE:10",
            "position": {"x": 733, "y": 412},
            "position_locked": True,
        }
    }
    db = _FakeDb(store)

    written = await NetworkMapService._flush_write_behind(
        db, {key: {"position": {"x": 100, "y": 100}}}
    )

    assert written == 0
    assert store[key]["position"] == {"x": 733, "y": 412}


@pytest.mark.asyncio
async def test_write_behind_still_heals_zone_on_a_locked_record():
    key = "device_info:AA:BB:CC:DD:EE:11"
    store = {
        key: {
            "mac_address": "AA:BB:CC:DD:EE:11",
            "zone": "isolation",
            "position": {"x": 733, "y": 412},
            "position_locked": True,
        }
    }
    db = _FakeDb(store)

    written = await NetworkMapService._flush_write_behind(
        db, {key: {"position": {"x": 100, "y": 100}, "zone": "trusted"}}
    )

    assert written == 1
    assert store[key]["zone"] == "trusted"
    assert store[key]["position"] == {"x": 733, "y": 412}


@pytest.mark.asyncio
async def test_write_behind_yields_to_an_unlocked_position_written_meanwhile():
    key = "device_info:AA:BB:CC:DD:EE:12"
    store = {
        key: {"mac_address": "AA:BB:CC:DD:EE:12", "position": {"x": 640, "y": 480}}
    }
    db = _FakeDb(store)

    await NetworkMapService._flush_write_behind(
        db, {key: {"position": {"x": 100, "y": 100}}}
    )

    assert store[key]["position"] == {"x": 640, "y": 480}


@pytest.mark.asyncio
async def test_write_behind_persists_when_nothing_raced_it():
    key = "device_info:AA:BB:CC:DD:EE:13"
    store = {key: {"mac_address": "AA:BB:CC:DD:EE:13"}}
    db = _FakeDb(store)

    written = await NetworkMapService._flush_write_behind(
        db, {key: {"position": {"x": 180, "y": 260}}}
    )

    assert written == 1
    assert store[key]["position"] == {"x": 180, "y": 260}


@pytest.mark.asyncio
async def test_write_behind_skips_a_record_deleted_mid_build():
    key = "device_info:AA:BB:CC:DD:EE:14"
    db = _FakeDb({})

    written = await NetworkMapService._flush_write_behind(
        db, {key: {"position": {"x": 1, "y": 2}}}
    )

    assert written == 0


def _device(mac: str, x: int, y: int, name: str = "d") -> NetworkMapDevice:
    return NetworkMapDevice(
        mac_address=mac,
        ip_address="192.168.1.60",
        name=name,
        device_type=DeviceType.LAPTOP,
        zone="trusted",
        online=True,
        position=Position(x=x, y=y),
    )


def test_dedupe_keeps_the_entry_that_has_a_position():
    placed = _device("AA:BB:CC:DD:EE:20", 733, 412, name="placed")
    ghost = _device("aa:bb:cc:dd:ee:20", 0, 0, name="ghost")

    out = NetworkMapService._dedupe_devices_by_mac([ghost, placed])

    assert len(out) == 1
    assert out[0].name == "placed"


def test_dedupe_preserves_order_and_distinct_devices():
    a = _device("AA:BB:CC:DD:EE:21", 10, 10, name="a")
    b = _device("AA:BB:CC:DD:EE:22", 20, 20, name="b")
    a_twin = _device("aa:bb:cc:dd:ee:21", 0, 0, name="a-twin")

    out = NetworkMapService._dedupe_devices_by_mac([a, b, a_twin])

    assert [d.name for d in out] == ["a", "b"]


def test_dedupe_is_a_noop_without_duplicates():
    devices = [
        _device("AA:BB:CC:DD:EE:23", 1, 1),
        _device("AA:BB:CC:DD:EE:24", 2, 2),
    ]

    assert NetworkMapService._dedupe_devices_by_mac(devices) == devices


@pytest.mark.asyncio
async def test_update_device_position_sets_the_lock(monkeypatch):
    stored: dict = {}

    async def _get(_key):
        return {"mac_address": "AA:BB:CC:DD:EE:30", "zone": "trusted"}

    async def _set(key, value, *args, **kwargs):
        stored[key] = value
        return True

    import api.network.ui.network_map as nm

    monkeypatch.setattr(nm.db, "get", _get, raising=False)
    monkeypatch.setattr(nm.db, "set", _set, raising=False)

    service = NetworkMapService()
    monkeypatch.setattr(
        service, "_invalidate_network_map_cache", AsyncMock(), raising=False
    )

    await service.update_device_position(
        "AA:BB:CC:DD:EE:30", Position(x=733, y=412), admin_user="admin"
    )

    record = stored[DatabaseKeys.device_info_key("AA:BB:CC:DD:EE:30")]
    assert record["position"] == {"x": 733.0, "y": 412.0}
    assert record["position_locked"] is True
