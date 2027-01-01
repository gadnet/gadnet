import importlib
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_dns_filter_helpers import FakeAudit, fake_db  # noqa: F401

from api.core.database_keys import DatabaseKeys
from api.network.dns_filter import device_keys
from api.network.dns_filter.models import (
    CustomDomainListCreate,
    CustomListAssignmentCreate,
    ListType,
    PolicyAssignment,
    PolicyAssignmentScope,
)
from api.network.dns_filter.unbound_config_generator import zone_locks_for

dl = importlib.import_module("api.network.dns_filter.domain_lookup")
mm = importlib.import_module("api.network.dns_filter.manager")
de = importlib.import_module("api.network.infrastructure.dhcp_events")
se = importlib.import_module("api.network.dns_filter.schedule_evaluator")
cb = importlib.import_module("api.browser.content_blocking")
bp = importlib.import_module("api.browser.policy")

MAC = "AA:BB:CC:DD:EE:01"
UUID = "12345678-1234-1234-1234-123456789abc"


async def test_lease_wins_over_the_stored_assignment_address(fake_db):  # noqa: F811
    await fake_db.set(f"dhcp_lease:{MAC}", {"ip_address": "192.168.1.60"})
    moved = SimpleNamespace(device_mac=MAC.lower(), current_ip="192.168.1.20")
    no_ip = SimpleNamespace(device_mac=MAC, current_ip=None, ip_address=None)
    cert = SimpleNamespace(device_mac=None, current_ip="192.168.1.5")
    live = await device_keys.lease_addresses([moved, no_ip, cert])
    assert device_keys.device_address(moved, live) == "192.168.1.60"
    assert device_keys.device_address(no_ip, live) == "192.168.1.60"
    assert device_keys.device_address(cert, live) == "192.168.1.5"


async def test_confirmed_lease_batches_are_bounded_and_propagate_failure(monkeypatch):
    async def records(keys):
        return [{"ip_address": "192.0.2.10"} for _ in keys]

    read = AsyncMock(side_effect=records)
    monkeypatch.setattr("api.core.config.IS_DEVELOPMENT", False)
    monkeypatch.setattr("api.core.config.IS_WINDOWS", False)
    monkeypatch.setattr(
        "api.core.database.db", SimpleNamespace(mget=AsyncMock(), mget_primary=read)
    )
    devices = [
        SimpleNamespace(device_mac=f"02:00:00:00:00:{index:02x}")
        for index in range(101)
    ]
    addresses = await device_keys.lease_addresses(
        [*devices, devices[0]], require_complete=True
    )
    assert len(addresses) == 101
    assert [len(call.args[0]) for call in read.await_args_list] == [100, 1]

    read.side_effect = OSError("Redis unavailable")
    with pytest.raises(OSError, match="Redis unavailable"):
        await device_keys.lease_addresses(devices, require_complete=True)


async def test_lease_updates_assignment_address_and_reapplies(
    fake_db, monkeypatch  # noqa: F811
):
    key = "zone_assignment:AABBCCDDEE01_trusted"
    await fake_db.set(
        key, {"device_mac": MAC, "zone_id": "trusted", "current_ip": "192.168.1.20"}
    )
    await fake_db.set(
        "zone_assignment:cert:S1", {"zone_id": "admin", "current_ip": "192.168.1.9"}
    )
    calls: list = []
    monkeypatch.setattr(de, "_schedule_dns_reapply_coalesced", lambda: calls.append(1))

    sync = de.DHCPEventHandler._sync_assignment_address
    assert await sync(MAC, "192.168.1.60", "S1")
    assert fake_db.store[key]["current_ip"] == "192.168.1.60"
    assert fake_db.store["zone_assignment:cert:S1"]["current_ip"] == "192.168.1.60"
    assert calls == [1]
    assert not await sync(MAC, "192.168.1.60", "S1")
    assert calls == [1]


def test_reapply_burst_is_coalesced(monkeypatch):
    spawned: list = []

    def _spawn(coro, name):
        spawned.append(name)
        coro.close()

    monkeypatch.setattr(de, "_spawn_bg", _spawn)
    monkeypatch.setattr(de, "_DNS_REAPPLY_PENDING", False)
    de._schedule_dns_reapply_coalesced()
    de._schedule_dns_reapply_coalesced()
    assert spawned == ["dns_reapply:lease_address"]


async def test_zone_move_reapplies_dns_and_tells_internet_access(monkeypatch):
    dsm = importlib.import_module("api.network.zones.services.device_service")
    store = importlib.import_module("api.auth.roles.store")
    reasons: list = []
    monkeypatch.setattr(store, "schedule_dns_reapply", reasons.append)
    hook = AsyncMock()
    fake = ModuleType("api.network.internet_access.service")
    fake.device_zone_changed = hook  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "api.network.internet_access.service", fake)
    svc = dsm.DeviceService.__new__(dsm.DeviceService)
    svc._logger = SimpleNamespace(debug=lambda *a, **k: None)
    svc._current_lease_ip = AsyncMock(return_value="192.168.1.60")

    await svc._after_zone_move(MAC, "192.168.1.20")
    assert reasons == ["device_zone_move"]
    hook.assert_awaited_once_with(MAC, "192.168.1.60")


async def test_tick_hash_sees_a_device_address_change(monkeypatch):
    cmod = importlib.import_module("api.network.dns_filter.category_manager")
    inputs = AsyncMock(
        return_value=({}, {MAC.lower(): "192.168.1.20"}, {"kid": ["192.168.1.20"]})
    )
    monkeypatch.setattr(cmod.category_manager, "_build_zone_inputs", inputs)
    before = await se.device_address_signature()
    inputs.return_value = (
        {},
        {MAC.lower(): "192.168.1.60"},
        {"kid": ["192.168.1.60"]},
    )
    after = await se.device_address_signature()
    assert ("owner_ip", "kid@192.168.1.60") in after
    assert se.hash_active_set(before) != se.hash_active_set(after)


def test_shared_address_ignores_a_persons_exemption():
    zone = PolicyAssignment(
        policy_id="z",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="trusted",
        excluded_usernames=["parent"],
    )
    role = PolicyAssignment(
        policy_id="r",
        scope=PolicyAssignmentScope.ROLE,
        role="child",
        excluded_usernames=["parent"],
    )
    shared = dl._Client({"trusted"}, None, {"parent", "kid"}, {"child"})
    assert dl._policy_routes([zone, role], shared) == {
        "z": {"zone"},
        "r": {"person"},
    }
    alone = dl._Client({"trusted"}, None, {"parent"}, {"child"})
    assert dl._policy_routes([zone, role], alone) == {}
    dev = dl._Client({"trusted"}, None, {"parent", "kid"}, set(), {MAC.lower()})
    zone.excluded_device_uuids = [MAC.lower()]
    assert dl._policy_routes([zone], dev) == {}


def test_zone_lock_holds_on_a_shared_address():
    lock = PolicyAssignment(
        policy_id="z",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="trusted",
        allow_user_override=False,
        excluded_usernames=["parent"],
    )
    assert zone_locks_for({"trusted"}, [lock], None, {"parent"}) == (False, False)
    assert zone_locks_for({"trusted"}, [lock], None, {"parent", "kid"})[0]


async def test_explain_for_a_device_uses_its_other_key(monkeypatch):
    cmod = importlib.import_module("api.network.dns_filter.category_manager")
    monkeypatch.setattr(
        cmod.category_manager,
        "_build_zone_inputs",
        AsyncMock(
            return_value=(
                {"trusted": ["192.168.1.0/24"]},
                {MAC.lower(): "192.168.1.60", UUID: "192.168.1.60"},
                {},
            )
        ),
    )
    monkeypatch.setattr(dl, "_roles_of", AsyncMock(return_value=set()))
    client = await dl._client_for_device(MAC.lower(), None)
    assert client.device_keys == {MAC.lower(), UUID}
    assert client.zone_ids == {"trusted"}


@pytest.fixture
def mgr(fake_db, monkeypatch):  # noqa: F811
    m = mm.DNSFilterManager()
    monkeypatch.setattr(mm, "audit_logger", FakeAudit())
    monkeypatch.setattr(mm, "_browser_policy_dirty", lambda reason: None)
    zm = importlib.import_module("api.network.zones.manager")
    zones = [SimpleNamespace(zone_id="trusted")]
    monkeypatch.setattr(
        zm, "zone_manager", SimpleNamespace(list_zones=AsyncMock(return_value=zones))
    )
    m.db = fake_db
    return m


async def _zone_list(m, zone_id):
    named = await m.create_custom_list(
        CustomDomainListCreate(
            name=f"L-{zone_id}", list_type=ListType.BLACKLIST, domains=["x.example"]
        )
    )
    await m.create_assignment(
        CustomListAssignmentCreate(
            list_id=named.list_id, scope="zone", action="block", zone_id=zone_id
        )
    )


async def test_render_does_not_resurrect_a_deleted_zone(mgr):
    await _zone_list(mgr, "gone")
    await _zone_list(mgr, "trusted")
    names = {sl.name for sl in await mgr.collect_scoped_domain_lists()}
    assert "zone-trusted" in names and "zone-gone" not in names
    assert not await mgr.db.exists(DatabaseKeys.dns_zone_assignment_key("gone"))
    assert not await mgr.db.exists(DatabaseKeys.dns_zone_assignment_key("trusted"))


async def test_cleanup_zone_drops_its_list_and_policy_assignments(mgr, monkeypatch):
    await _zone_list(mgr, "gone")
    await _zone_list(mgr, "trusted")
    cmod = importlib.import_module("api.network.dns_filter.category_manager")
    pas = [
        PolicyAssignment(
            assignment_id="pa-gone",
            policy_id="p",
            scope=PolicyAssignmentScope.ZONE,
            zone_id="gone",
        ),
        PolicyAssignment(
            assignment_id="pa-keep",
            policy_id="p",
            scope=PolicyAssignmentScope.ZONE,
            zone_id="trusted",
        ),
    ]
    for pa in pas:
        await mgr.db.set(
            DatabaseKeys.dns_policy_assignment_key(pa.assignment_id), pa.model_dump()
        )
    monkeypatch.setattr(
        cmod.category_manager, "list_policy_assignments", AsyncMock(return_value=pas)
    )
    monkeypatch.setattr(mm.rpz_generator, "remove_zone_rpz", AsyncMock())
    mgr.RPZ_ENABLED = False

    await mgr.cleanup_zone("gone")
    left = {a.zone_id for a in await mgr.list_assignments()}
    assert left == {"trusted"}
    assert not await mgr.db.exists(DatabaseKeys.dns_policy_assignment_key("pa-gone"))
    assert await mgr.db.exists(DatabaseKeys.dns_policy_assignment_key("pa-keep"))


def test_place_returns_every_key_of_the_address():
    zones, keys = cb._place(
        "192.168.1.60",
        {"trusted": ["192.168.1.0/24"]},
        {MAC.lower(): "192.168.1.60", UUID: "192.168.1.60", "x": "192.168.1.7"},
    )
    assert zones == {"trusted"} and keys == {MAC.lower(), UUID}


async def test_ai_device_rule_by_uuid_reaches_page_controls(monkeypatch):
    service = importlib.import_module("api.network.ai_access.service")
    plan = SimpleNamespace(
        page_rules=[
            SimpleNamespace(
                scope="device",
                target=UUID,
                blocked=frozenset({"google-search-ai"}),
                allowed=frozenset(),
            )
        ]
    )
    monkeypatch.setattr(
        service, "current_plan", AsyncMock(return_value=(None, None, plan))
    )

    async def controls(*, username, roles, zone_ids, device_uuid):
        if device_uuid == UUID:
            return [{"service": "google-search-ai", "selector": "#ai"}]
        return []

    monkeypatch.setattr(service, "browser_page_controls", controls)
    out = await bp._page_controls("kid", [], ["trusted"], {MAC.lower(), UUID})
    assert out == [{"service": "google-search-ai", "selector": "#ai"}]


async def test_lease_sync_reads_direct_keys_of_known_zones(
    fake_db, monkeypatch  # noqa: F811
):
    zones_mod = importlib.import_module("api.network.zones")
    monkeypatch.setattr(
        zones_mod.zone_manager, "zones", {"trusted": object(), "iot": object()}
    )
    key = "zone_assignment:AABBCCDDEE01_trusted"
    await fake_db.set(
        key, {"device_mac": MAC, "zone_id": "trusted", "current_ip": "192.168.1.20"}
    )

    async def _no_scan(*_a, **_k):
        raise AssertionError("a lease must not scan the keyspace")

    monkeypatch.setattr(fake_db, "scan", _no_scan, raising=False)
    monkeypatch.setattr(de, "_schedule_dns_reapply_coalesced", lambda: None)

    assert await de.DHCPEventHandler._sync_assignment_address(MAC, "192.168.1.61", None)
    assert fake_db.store[key]["current_ip"] == "192.168.1.61"
