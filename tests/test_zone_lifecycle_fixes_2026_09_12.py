from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from threading import Event
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import ValidationError as PydanticValidationError

from api.admin.models.requests import ZoneCreateRequest
from api.core.exceptions import NetworkError, ValidationError
from api.infrastructure.validation.core.sanitizers import (
    sanitize_device_name,
    sanitize_zone_name,
)
from api.network.zones.manager import ZoneManager
from api.network.zones.models import (
    NetworkTopology,
    NetworkZone,
    ZoneBackup,
    ZoneDeletionBackup,
    ZoneStatus,
    ZoneType,
)
from api.network.zones.services import backup_service as backup_mod
from api.network.zones.services import dhcp_service as dhcp_mod
from api.network.zones.services.backup_service import (
    BackupService,
    parse_bridge_addresses,
)
from api.network.zones.services.device_service import (
    zone_count_key,
    zone_devices_index_key,
)

ROUTER_SUBNET = "192.168.1.0/24"
ROUTER_IP = "192.168.1.1"

FLAT_RANGES = {
    "admin": ("192.168.1.2", "192.168.1.10"),
    "trusted": ("192.168.1.11", "192.168.1.50"),
    "guest": ("192.168.1.51", "192.168.1.100"),
    "iot": ("192.168.1.101", "192.168.1.150"),
    "isolation": ("192.168.1.200", "192.168.1.250"),
}

IP_ADDR_SHOW = """\
5: br-lan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP
    link/ether d8:3a:dd:11:22:33 brd ff:ff:ff:ff:ff:ff
    inet 192.168.1.1/24 brd 192.168.1.255 scope global br-lan
       valid_lft forever preferred_lft forever
    inet6 fd12:3456:789a:1::1/64 scope global
       valid_lft forever preferred_lft forever
    inet6 fe80::da3a:ddff:fe11:2233/64 scope link
       valid_lft forever preferred_lft forever
"""


def _zone(template: str, **overrides) -> NetworkZone:
    start, end = FLAT_RANGES[template]
    inter = {other: False for other in FLAT_RANGES if other != template}
    fields = {
        "zone_id": template,
        "zone_name": template.title(),
        "zone_type": ZoneType(template),
        "vlan_id": {"admin": 5, "trusted": 10, "guest": 20, "iot": 30, "isolation": 99}[
            template
        ],
        "subnet": ROUTER_SUBNET,
        "interface_name": "br-lan",
        "bridge_name": "br-lan",
        "dhcp_range_start": start,
        "dhcp_range_end": end,
        "flat_mode_ip_start": start,
        "flat_mode_ip_end": end,
        "inter_zone_access": inter,
        "dns_servers": [ROUTER_IP],
        "status": ZoneStatus.ACTIVE,
        "created_at": datetime.now(UTC),
        "last_modified": datetime.now(UTC),
    }
    fields.update(overrides)
    return NetworkZone(**fields)


def _fake_network_config(pool_start="192.168.1.11", pool_end="192.168.1.199"):
    return SimpleNamespace(
        network=SimpleNamespace(
            SETUP_LAN_DHCP_START=pool_start,
            SETUP_LAN_DHCP_END=pool_end,
            ROUTER_IP=ROUTER_IP,
            VLAN_BASE_INTERFACE="eth1",
            get_zone_ipv6_subnet=lambda _zone_id: None,
        )
    )


class _Harness:

    def __init__(self, topology=NetworkTopology.FLAT_NETWORK):
        self.commands: list[list[str]] = []
        mgr = ZoneManager.__new__(ZoneManager)
        mgr.zones = {zid: _zone(zid) for zid in FLAT_RANGES}
        mgr._topology = topology
        mgr._initialized = True
        mgr.router_ip = ROUTER_IP
        mgr.base_interface = "br-lan"
        mgr._crud_lock = asyncio.Lock()
        mgr.last_init_error = None
        mgr._ensure_initialized = MagicMock(return_value=None)
        mgr._invalidate_firewall_zone_cache = MagicMock()
        mgr._notify_zone_change = AsyncMock()

        mgr._persistence_svc = MagicMock(
            sync_zone_to_file_and_redis=AsyncMock(),
            save_zone_config=AsyncMock(),
            delete_zone_config=AsyncMock(),
        )
        mgr._dhcp_svc = MagicMock(
            update_zone_dhcp=AsyncMock(),
            configure_dhcp=AsyncMock(),
            remove_zone_dhcp=AsyncMock(),
            read_zone_dhcp_config=AsyncMock(return_value=None),
            restore_dhcp_config=AsyncMock(),
        )
        mgr._qos_svc = MagicMock(
            update_bandwidth_limit=AsyncMock(),
            configure_qos=AsyncMock(),
            remove_zone_class=AsyncMock(),
        )
        mgr._interface_svc = MagicMock(
            configure_flat_zone=AsyncMock(),
            remove_bridge_ip=AsyncMock(),
            add_bridge_ip=AsyncMock(),
        )
        mgr._firewall_svc = MagicMock(
            create_firewall_rules_for_zone=AsyncMock(),
            create_ipv6_firewall_rules_for_zone=AsyncMock(),
            remove_zone_firewall_rules=AsyncMock(),
            remove_ipv6_firewall_rules=AsyncMock(),
            ensure_ra_guard=AsyncMock(),
        )
        mgr._device_svc = MagicMock(
            get_zone_devices=AsyncMock(return_value=[]),
            migrate_zone_devices=AsyncMock(),
        )
        mgr._backup_svc = BackupService(
            mgr.zones,
            mgr._persistence_svc,
            mgr._dhcp_svc,
            firewall_svc=mgr._firewall_svc,
        )
        self.mgr = mgr

    async def fake_exec(self, cmd, *args, **kwargs):
        self.commands.append(list(cmd))
        if cmd[1:3] == ["addr", "show"]:
            return (0, IP_ADDR_SHOW, "")
        return (0, "", "")

    def flushes(self) -> list[list[str]]:
        return [c for c in self.commands if "flush" in c]


@pytest.fixture
def harness(monkeypatch):
    h = _Harness()
    monkeypatch.setattr(backup_mod, "_execute_validated_command", h.fake_exec)
    monkeypatch.setattr(
        backup_mod,
        "db",
        SimpleNamespace(set=AsyncMock(return_value=True), sadd=AsyncMock()),
    )
    monkeypatch.setattr(
        "api.network.zones.manager._get_system_value",
        lambda key, default=None, **kw: default,
    )
    monkeypatch.setattr(
        "api.network.zones.manager.get_config", lambda: _fake_network_config()
    )
    monkeypatch.setattr(
        "api.network.zones.manager.security_logger.log_admin_action", AsyncMock()
    )
    monkeypatch.setattr(
        "api.network.zones.manager.db", SimpleNamespace(delete=AsyncMock())
    )
    return h


async def test_nm02_flat_subnet_update_rejected_without_side_effects(harness):
    mgr = harness.mgr
    with pytest.raises(ValidationError, match="flat network mode"):
        await mgr.update_zone("guest", {"subnet": "192.168.50.0/24"})

    assert harness.flushes() == []
    assert harness.commands == []
    mgr._dhcp_svc.update_zone_dhcp.assert_not_awaited()
    mgr._firewall_svc.create_firewall_rules_for_zone.assert_not_awaited()
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_not_awaited()
    assert mgr.zones["guest"].subnet == ROUTER_SUBNET


async def test_nm02_failed_dhcp_step_rolls_back_without_touching_bridge(harness):
    mgr = harness.mgr
    mgr._dhcp_svc.update_zone_dhcp.side_effect = RuntimeError("dnsmasq refused")

    with pytest.raises(NetworkError, match="dnsmasq refused"):
        await mgr.update_zone("guest", {"dhcp_lease_time": "24h"})

    assert harness.flushes() == []
    assert not [
        c for c in harness.commands if c[1:3] in (["addr", "del"], ["addr", "add"])
    ]
    assert mgr.zones["guest"].dhcp_lease_time == "12h"


async def test_nm02_rollback_diffs_addresses_instead_of_flushing(monkeypatch):
    commands: list[list[str]] = []

    async def fake_exec(cmd, *a, **k):
        commands.append(list(cmd))
        if cmd[1:3] == ["addr", "show"]:
            return (
                0,
                "    inet 192.168.9.1/24 brd 192.168.9.255 scope global br-lan\n"
                "    inet6 fe80::1/64 scope link\n",
                "",
            )
        return (0, "", "")

    monkeypatch.setattr(backup_mod, "_execute_validated_command", fake_exec)
    svc = BackupService({}, MagicMock(), MagicMock())
    backup_addresses = parse_bridge_addresses(IP_ADDR_SHOW)
    assert backup_addresses == [
        "192.168.1.1/24 brd 192.168.1.255",
        "fd12:3456:789a:1::1/64",
    ]

    await svc.restore_bridge_addresses("br-lan", backup_addresses)

    assert not any("flush" in c for c in commands)
    mutating = [c[2:] for c in commands if c[1] == "addr" and c[2] != "show"]
    assert ["del", "192.168.9.1/24", "dev", "br-lan"] in mutating
    assert [
        "add",
        "192.168.1.1/24",
        "brd",
        "192.168.1.255",
        "dev",
        "br-lan",
    ] in mutating
    assert ["add", "fd12:3456:789a:1::1/64", "dev", "br-lan"] in mutating
    assert not any("fe80::" in " ".join(c) for c in mutating)


async def test_nm02_rollback_zone_state_skips_bridge_when_not_touched(harness):
    svc = harness.mgr._backup_svc
    backup = ZoneBackup(
        zone_data=harness.mgr.zones["guest"].model_dump(),
        bridge_ips=["192.168.1.1/24 brd 192.168.1.255"],
    )
    await svc.rollback_zone_state("guest", backup, restore_bridge_ips=False)
    assert harness.commands == []

    await svc.rollback_zone_state("guest", backup, restore_bridge_ips=True)
    assert harness.flushes() == []
    assert [c for c in harness.commands if c[1:3] == ["addr", "show"]]


async def test_nm03_flat_range_change_cleans_old_range_then_creates_new(harness):
    mgr = harness.mgr
    fw = mgr._firewall_svc
    order: list[tuple[str, str, str]] = []

    async def record_remove(zone):
        order.append(("remove", zone.flat_mode_ip_start, zone.flat_mode_ip_end))

    async def record_create(zone, flat_mode=False):
        order.append(
            ("create:" + zone.zone_id, zone.flat_mode_ip_start, zone.flat_mode_ip_end)
        )

    fw.remove_zone_firewall_rules.side_effect = record_remove
    fw.create_firewall_rules_for_zone.side_effect = record_create
    mgr.zones["trusted"].inter_zone_access["guest"] = True

    ok = await mgr.update_zone(
        "guest",
        {"flat_mode_ip_start": "192.168.1.151", "flat_mode_ip_end": "192.168.1.199"},
    )
    assert ok is True

    assert order[0] == ("remove", "192.168.1.51", "192.168.1.100")
    assert order[1] == ("create:guest", "192.168.1.151", "192.168.1.199")
    regenerated = {entry[0] for entry in order[2:]}
    assert regenerated == {
        "create:admin",
        "create:trusted",
        "create:iot",
        "create:isolation",
    }
    mgr._dhcp_svc.update_zone_dhcp.assert_awaited_once()
    assert mgr.zones["guest"].flat_mode_ip_start == "192.168.1.151"
    assert harness.flushes() == []


async def test_nm03_failed_range_change_restores_old_range_and_rules(harness):
    mgr = harness.mgr
    calls = 0

    async def fail_first(zone, flat_mode=False):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("iptables exploded")

    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = fail_first
    with pytest.raises(NetworkError):
        await mgr.update_zone(
            "guest",
            {
                "flat_mode_ip_start": "192.168.1.151",
                "flat_mode_ip_end": "192.168.1.199",
            },
        )
    assert mgr.zones["guest"].flat_mode_ip_start == "192.168.1.51"
    guest_calls = [
        c.args[0].flat_mode_ip_start
        for c in mgr._firewall_svc.create_firewall_rules_for_zone.await_args_list
        if c.args[0].zone_id == "guest"
    ]
    assert guest_calls == ["192.168.1.151", "192.168.1.51"]


async def test_cancelled_zone_update_restores_dhcp_before_unlock(
    harness, monkeypatch, tmp_path
):
    mgr = harness.mgr
    dhcp = dhcp_mod.DHCPService()
    dhcp.DHCP_CONFIG_DIR = str(tmp_path)
    mgr._dhcp_svc = dhcp
    mgr._backup_svc._dhcp_svc = dhcp
    fragment = tmp_path / "guest.conf"
    write_started = asyncio.Event()
    restart_started = asyncio.Event()
    release_write = Event()
    release_restart = asyncio.Event()
    loop = asyncio.get_running_loop()
    write_atomic = dhcp_mod.write_override_atomic
    previous_lease_time = mgr.zones["guest"].dhcp_lease_time

    def delayed_write(path, content):
        loop.call_soon_threadsafe(write_started.set)
        if not release_write.wait(5):
            raise TimeoutError("test did not release the DHCP write")
        write_atomic(path, content)

    async def restart():
        restart_started.set()
        await release_restart.wait()
        return True

    monkeypatch.setattr(dhcp_mod, "write_override_atomic", delayed_write)
    dhcp.restart_dnsmasq = AsyncMock(side_effect=restart)
    update = asyncio.create_task(mgr.update_zone("guest", {"dhcp_lease_time": "30m"}))
    try:
        async with asyncio.timeout(5):
            await write_started.wait()
            update.cancel()
            release_write.set()
            await restart_started.wait()
            assert not fragment.exists()
            update.cancel()
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(asyncio.shield(update), timeout=0.05)
            assert mgr._crud_lock.locked()
    finally:
        release_write.set()
        release_restart.set()
        (result,) = await asyncio.wait_for(
            asyncio.gather(update, return_exceptions=True), timeout=5
        )

    assert isinstance(result, asyncio.CancelledError)
    assert not mgr._crud_lock.locked()
    assert mgr.zones["guest"].dhcp_lease_time == previous_lease_time
    dhcp.restart_dnsmasq.assert_awaited_once()
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_not_awaited()


async def test_cancelled_zone_update_finishes_commit(harness):
    mgr = harness.mgr
    persist_started = asyncio.Event()
    release_persist = asyncio.Event()

    async def persist(_zone):
        persist_started.set()
        await release_persist.wait()

    mgr._persistence_svc.sync_zone_to_file_and_redis.side_effect = persist
    update = asyncio.create_task(mgr.update_zone("guest", {"dhcp_lease_time": "30m"}))
    try:
        await asyncio.wait_for(persist_started.wait(), timeout=5)
        update.cancel()
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(asyncio.shield(update), timeout=0.05)
        assert mgr._crud_lock.locked()
    finally:
        release_persist.set()
        (result,) = await asyncio.wait_for(
            asyncio.gather(update, return_exceptions=True), timeout=5
        )

    assert isinstance(result, asyncio.CancelledError)
    assert not mgr._crud_lock.locked()
    assert mgr.zones["guest"].dhcp_lease_time == "30m"
    mgr._persistence_svc.save_zone_config.assert_not_awaited()
    mgr._notify_zone_change.assert_awaited_once()


async def test_failed_audit_after_zone_commit_keeps_zone(harness, monkeypatch):
    mgr = harness.mgr
    audit = AsyncMock(side_effect=RuntimeError("audit unavailable"))
    monkeypatch.setattr(
        "api.network.zones.manager.security_logger.log_admin_action", audit
    )

    assert await mgr.update_zone("guest", {"dhcp_lease_time": "30m"}) is True

    assert mgr.zones["guest"].dhcp_lease_time == "30m"
    mgr._dhcp_svc.restore_dhcp_config.assert_not_awaited()
    mgr._persistence_svc.save_zone_config.assert_not_awaited()
    audit.assert_awaited_once()


def _create_payload(**overrides) -> dict:
    payload = {
        "zone_id": "lab",
        "zone_name": "Lab Zone",
        "vlan_id": 40,
        "subnet": ROUTER_SUBNET,
        "flat_mode_ip_start": "192.168.1.151",
        "flat_mode_ip_end": "192.168.1.199",
    }
    payload.update(overrides)
    return payload


@pytest.mark.parametrize(
    "bad_name",
    [
        "x\naddress=/bank.pl/203.0.113.9\n#",
        "lab\rdhcp-script=/tmp/x",
        "lab,extra",
        "lab\x00",
    ],
)
def test_nm05_zone_name_with_control_chars_or_comma_is_rejected(bad_name):
    with pytest.raises(PydanticValidationError):
        ZoneCreateRequest(**_create_payload(zone_name=bad_name))


def test_nm05_sanitize_zone_name_neutralizes_delimiters():
    assert (
        sanitize_zone_name("x\naddress=/bank.pl/1.2.3.4\n#")
        == "x address=/bank.pl/1.2.3.4 #"
    )
    assert sanitize_zone_name("  a,b\r\n c  ") == "a b c"


def test_nm28_sanitize_device_name_neutralizes_dhcp_host_delimiters():
    assert (
        sanitize_device_name("tv,set:admin\ndhcp-host=x") == "tv set:admin dhcp-host=x"
    )
    assert "\n" not in sanitize_device_name("a\nb")
    assert "," not in sanitize_device_name("a,b")


def test_nm06_create_request_accepts_flat_fields():
    req = ZoneCreateRequest(**_create_payload())
    assert (req.flat_mode_ip_start, req.flat_mode_ip_end) == (
        "192.168.1.151",
        "192.168.1.199",
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"flat_mode_ip_end": None},
        {"flat_mode_ip_start": "192.168.1.199", "flat_mode_ip_end": "192.168.1.151"},
        {"flat_mode_ip_start": "192.168.1.151/32"},
        {"dhcp_range_start": "192.168.1.160"},
        {"dhcp_range_start": "192.168.1.170", "dhcp_range_end": "192.168.1.160"},
        {"dhcp_range_start": "10.0.0.5", "dhcp_range_end": "10.0.0.9"},
    ],
)
def test_nm06_nm19_create_request_range_cross_validation(overrides):
    with pytest.raises(PydanticValidationError):
        ZoneCreateRequest(**_create_payload(**overrides))


def test_nm19_create_request_accepts_complete_dhcp_range():
    req = ZoneCreateRequest(
        **_create_payload(
            dhcp_range_start="192.168.1.160", dhcp_range_end="192.168.1.170"
        )
    )
    assert req.dhcp_range_end == "192.168.1.170"


def test_nm16_zone_id_longer_than_10_is_rejected():
    with pytest.raises(PydanticValidationError):
        ZoneCreateRequest(**_create_payload(zone_id="abcdefghijk"))
    assert (
        ZoneCreateRequest(**_create_payload(zone_id="abcdefghij")).zone_id
        == "abcdefghij"
    )


async def test_nm16_manager_guards_zone_id_length(harness):
    zone = _zone(
        "guest",
        zone_id="abcdefghijk",
        flat_mode_ip_start="192.168.1.151",
        flat_mode_ip_end="192.168.1.199",
        dhcp_range_start="192.168.1.151",
        dhcp_range_end="192.168.1.199",
        inter_zone_access={},
    )
    with pytest.raises(ValidationError, match="longer than 10"):
        await harness.mgr._validate_zone_config(zone)


async def test_nm06_create_zone_flat_without_range_rejected_before_side_effects(
    harness,
):
    mgr = harness.mgr
    zone = _zone(
        "guest",
        zone_id="lab",
        vlan_id=40,
        flat_mode_ip_start=None,
        flat_mode_ip_end=None,
        inter_zone_access=dict.fromkeys(FLAT_RANGES, False),
    )
    with pytest.raises(ValidationError, match="flat_mode_ip_start"):
        await mgr.create_zone(zone)
    mgr._dhcp_svc.configure_dhcp.assert_not_awaited()
    mgr._firewall_svc.create_firewall_rules_for_zone.assert_not_awaited()
    assert "lab" not in mgr.zones


async def test_nm06_create_zone_failure_after_dhcp_removes_fragment(harness):
    mgr = harness.mgr
    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = RuntimeError("boom")
    zone = _zone(
        "guest",
        zone_id="lab",
        vlan_id=40,
        flat_mode_ip_start="192.168.1.151",
        flat_mode_ip_end="192.168.1.199",
        dhcp_range_start="192.168.1.151",
        dhcp_range_end="192.168.1.199",
        inter_zone_access=dict.fromkeys(FLAT_RANGES, False),
    )
    for existing in mgr.zones.values():
        existing.inter_zone_access["lab"] = False
    with patch("api.network.zones.manager.dns_filter_manager", create=True):
        ok = await mgr.create_zone(zone)
    assert ok is False
    mgr._dhcp_svc.configure_dhcp.assert_awaited_once()
    mgr._dhcp_svc.remove_zone_dhcp.assert_awaited_once_with("lab")
    assert "lab" not in mgr.zones


async def test_nm17_concurrent_updates_serialize(harness):
    mgr = harness.mgr
    active = 0
    peak = 0

    async def slow_dhcp(zone, flat_mode=None):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1

    mgr._dhcp_svc.update_zone_dhcp.side_effect = slow_dhcp
    await asyncio.gather(
        mgr.update_zone("guest", {"dhcp_lease_time": "24h"}),
        mgr.update_zone("iot", {"dhcp_lease_time": "6h"}),
        mgr.update_zone("trusted", {"dhcp_lease_time": "1h"}),
    )
    assert peak == 1
    assert mgr.zones["guest"].dhcp_lease_time == "24h"
    assert mgr.zones["iot"].dhcp_lease_time == "6h"


def test_nm17_crud_methods_do_not_call_each_other():
    import inspect

    for name in ("_create_zone_locked", "_update_zone_locked", "_delete_zone_locked"):
        src = inspect.getsource(getattr(ZoneManager, name))
        for other in ("self.create_zone(", "self.update_zone(", "self.delete_zone("):
            assert other not in src, f"{name} calls {other}"


@pytest.mark.parametrize(
    "start,end,what",
    [
        ("192.168.1.0", "192.168.1.9", "network address"),
        ("192.168.1.1", "192.168.1.9", "router IP"),
        ("192.168.1.240", "192.168.1.255", "broadcast address"),
    ],
)
async def test_nm20_flat_range_with_reserved_address_rejected_on_update(
    harness, start, end, what
):
    mgr = harness.mgr
    mgr.zones["admin"].flat_mode_ip_start = "192.168.1.160"
    mgr.zones["admin"].flat_mode_ip_end = "192.168.1.170"
    mgr.zones["isolation"].flat_mode_ip_start = "192.168.1.200"
    mgr.zones["isolation"].flat_mode_ip_end = "192.168.1.230"
    with pytest.raises(ValidationError, match=what):
        await mgr.update_zone(
            "guest", {"flat_mode_ip_start": start, "flat_mode_ip_end": end}
        )
    assert harness.commands == []


async def test_nm20_flat_range_with_reserved_address_rejected_on_create(harness):
    zone = _zone(
        "guest",
        zone_id="lab",
        vlan_id=40,
        flat_mode_ip_start="192.168.1.151",
        flat_mode_ip_end="192.168.1.255",
        dhcp_range_start="192.168.1.151",
        dhcp_range_end="192.168.1.199",
        inter_zone_access=dict.fromkeys(FLAT_RANGES, False),
    )
    with pytest.raises(ValidationError, match="broadcast"):
        await harness.mgr.create_zone(zone)
    harness.mgr._dhcp_svc.configure_dhcp.assert_not_awaited()


async def test_nm20_stage1_pool_rejected_when_operator_keeps_it_separate(
    harness, monkeypatch
):
    mgr = harness.mgr
    monkeypatch.setattr(
        "api.network.zones.manager.get_config",
        lambda: _fake_network_config("192.168.1.180", "192.168.1.199"),
    )
    conf = {
        "FLAT_ISOLATION_IP_START": "192.168.1.200",
        "FLAT_ISOLATION_IP_END": "192.168.1.250",
    }
    monkeypatch.setattr(
        "api.network.zones.manager._get_system_value",
        lambda key, default=None, **kw: conf.get(key, default),
    )
    with pytest.raises(ValidationError, match="Stage-1 setup DHCP pool"):
        await mgr.update_zone(
            "guest",
            {
                "flat_mode_ip_start": "192.168.1.151",
                "flat_mode_ip_end": "192.168.1.185",
            },
        )
    assert await mgr.update_zone(
        "guest",
        {"flat_mode_ip_start": "192.168.1.151", "flat_mode_ip_end": "192.168.1.179"},
    )


async def test_nm20_shipped_layout_carving_the_pool_still_validates(harness):
    for zone in harness.mgr.zones.values():
        await harness.mgr._validate_zone_config(zone)


async def test_nm31_validation_error_is_not_wrapped(harness):
    with pytest.raises(ValidationError):
        await harness.mgr.update_zone(
            "guest", {"dhcp_range_start": "not-an-ip", "dhcp_range_end": "192.168.1.60"}
        )


async def test_nm31_zone_type_and_unknown_fields_rejected(harness):
    with pytest.raises(ValidationError, match="zone_type"):
        await harness.mgr.update_zone("guest", {"zone_type": "iot"})
    with pytest.raises(ValidationError, match="Unsupported"):
        await harness.mgr.update_zone("guest", {"bogus": 1})


@pytest.mark.parametrize(
    "lease", [" \n12h", "12h\n", "12h\ndhcp-script=/tmp/x", "١٢h", "-1h", ""]
)
async def test_lease_time_that_could_split_the_dnsmasq_line_is_rejected(harness, lease):
    with pytest.raises(ValidationError, match="dnsmasq lease time"):
        await harness.mgr.update_zone("guest", {"dhcp_lease_time": lease})
    assert harness.mgr.zones["guest"].dhcp_lease_time == "12h"


@pytest.mark.parametrize("lease", ["12h", "30m", "86400", "1w", "infinite"])
async def test_lease_time_in_dnsmasq_syntax_is_accepted(harness, lease):
    await harness.mgr.update_zone("guest", {"dhcp_lease_time": lease})
    assert harness.mgr.zones["guest"].dhcp_lease_time == lease


async def test_nm31_lease_domain_and_ipv6_fields_are_applied(harness):
    mgr = harness.mgr
    ok = await mgr.update_zone(
        "guest",
        {
            "dhcp_lease_time": "24h",
            "dhcp_domain_name": "guest.lan",
            "subnet_v6": "fd12:3456:789a:20::/64",
            "gateway_v6": "fd12:3456:789a:20::1",
            "ipv6_enabled": True,
        },
    )
    assert ok is True
    zone = mgr.zones["guest"]
    assert (zone.dhcp_lease_time, zone.dhcp_domain_name) == ("24h", "guest.lan")
    assert zone.subnet_v6 == "fd12:3456:789a:20::/64"
    mgr._dhcp_svc.update_zone_dhcp.assert_awaited_once()
    mgr._firewall_svc.remove_ipv6_firewall_rules.assert_awaited_once()
    expected = [zone] + [
        peer
        for peer_id, peer in mgr.zones.items()
        if peer_id != zone.zone_id and zone.zone_id in peer.inter_zone_access
    ]
    calls = mgr._firewall_svc.create_ipv6_firewall_rules_for_zone.await_args_list
    assert [args.args[0].zone_id for args in calls] == [z.zone_id for z in expected]
    assert all(args.kwargs == {"flat_mode": True} for args in calls)
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_awaited_once()


@pytest.mark.parametrize(
    "updates",
    [
        {"dhcp_lease_time": "soon"},
        {"dhcp_domain_name": "bad domain\nname"},
        {"subnet_v6": "not-v6"},
        {"dns_servers": ["1.1.1.1", "nope"]},
        {"dhcp_range_end": None},
    ],
)
async def test_nm31_nm19_bad_update_values_rejected(harness, updates):
    with pytest.raises(ValidationError):
        await harness.mgr.update_zone("guest", updates)
    assert harness.commands == []


async def test_nm18_rollback_zone_deletion_undoes_migration(harness, monkeypatch):
    mgr = harness.mgr
    store: dict[str, object] = {}
    sets: dict[str, set] = {}
    counters: dict[str, int] = {zone_count_key("trusted"): 3, zone_count_key("lab"): 0}

    async def db_get(key):
        return store.get(key)

    async def db_set(key, value):
        store[key] = value
        return True

    async def db_delete(key):
        return store.pop(key, None) is not None

    async def db_sadd(key, *members):
        sets.setdefault(key, set()).update(members)
        return len(members)

    async def db_srem(key, *members):
        sets.setdefault(key, set()).difference_update(members)
        return len(members)

    async def db_incr(key, amount=1):
        counters[key] = counters.get(key, 0) + amount
        return counters[key]

    fake_db = SimpleNamespace(
        get=db_get,
        set=db_set,
        delete=db_delete,
        sadd=db_sadd,
        srem=db_srem,
        incr=db_incr,
    )
    monkeypatch.setattr(backup_mod, "db", fake_db)

    mac = "aa:bb:cc:dd:ee:01"
    migrated_key = "zone_assignment:aabbccddee01_trusted"
    store[migrated_key] = {
        "assignment_id": "aabbccddee01_trusted",
        "zone_id": "trusted",
        "device_mac": mac,
    }
    store[f"device_info:{mac}"] = {"zone": "trusted"}
    sets["index:zone_assignment"] = {migrated_key}
    sets[zone_devices_index_key("trusted")] = {migrated_key}

    lab = _zone(
        "guest",
        zone_id="lab",
        vlan_id=40,
        flat_mode_ip_start="192.168.1.151",
        flat_mode_ip_end="192.168.1.199",
        inter_zone_access=dict.fromkeys(FLAT_RANGES, False),
    )
    trusted_before = mgr.zones["trusted"].model_copy(deep=True)
    trusted_before.inter_zone_access["lab"] = True
    backup = ZoneDeletionBackup(
        zone_data=lab.model_dump(),
        device_assignments=[
            {
                "assignment_id": "aabbccddee01_lab",
                "device_mac": mac,
                "device_name": "printer",
                "zone_id": "lab",
                "assigned_by": "admin",
                "assigned_at": datetime.now(UTC),
            }
        ],
        firewall_rules="*filter\n:FORWARD DROP\nCOMMIT\n",
        dhcp_config="dhcp-range=tag:lab,192.168.1.151,192.168.1.199,12h\n",
        affected_zones={"trusted": trusted_before.model_dump()},
    )

    await mgr._backup_svc.rollback_zone_deletion(
        "lab", backup, target_zone_id="trusted", flat_mode=True
    )

    assert migrated_key not in store
    assert store["zone_assignment:aabbccddee01_lab"]["zone_id"] == "lab"
    assert sets["index:zone_assignment"] == {"zone_assignment:aabbccddee01_lab"}
    assert sets[zone_devices_index_key("trusted")] == set()
    assert sets[zone_devices_index_key("lab")] == {"zone_assignment:aabbccddee01_lab"}
    assert counters[zone_count_key("trusted")] == 2
    assert store[zone_count_key("lab")] == 1
    assert store[f"device_info:{mac}"]["zone"] == "lab"

    rebuilt = [
        c.args[0].zone_id
        for c in mgr._firewall_svc.create_firewall_rules_for_zone.await_args_list
    ]
    assert rebuilt == ["lab", "trusted"]
    assert not any(c[0] == "iptables-restore" for c in harness.commands)
    assert mgr.zones["lab"].zone_id == "lab"
    assert mgr.zones["trusted"].inter_zone_access["lab"] is True
    mgr._dhcp_svc.restore_dhcp_config.assert_awaited_once()


@pytest.mark.parametrize(
    "payload",
    [
        {"dhcp_range_start": "192.168.1.60"},
        {"dhcp_range_end": None, "dhcp_range_start": "192.168.1.60"},
        {"dhcp_range_start": "192.168.1.70", "dhcp_range_end": "192.168.1.60"},
        {"flat_mode_ip_end": "192.168.1.90"},
        {"flat_mode_ip_start": "192.168.1.90", "flat_mode_ip_end": "192.168.1.60"},
        {
            "subnet": "192.168.1.0/24",
            "dhcp_range_start": "10.0.0.5",
            "dhcp_range_end": "10.0.0.9",
        },
    ],
)
def test_nm19_update_request_range_cross_validation(payload):
    from api.network.zones.models import ZoneUpdateRequest

    with pytest.raises(PydanticValidationError):
        ZoneUpdateRequest(**payload)


def test_nm19_update_request_accepts_complete_pairs():
    from api.network.zones.models import ZoneUpdateRequest

    req = ZoneUpdateRequest(
        dhcp_range_start="192.168.1.60",
        dhcp_range_end="192.168.1.70",
        flat_mode_ip_start="192.168.1.60",
        flat_mode_ip_end="192.168.1.70",
    )
    assert req.model_dump(exclude_unset=True) == {
        "dhcp_range_start": "192.168.1.60",
        "dhcp_range_end": "192.168.1.70",
        "flat_mode_ip_start": "192.168.1.60",
        "flat_mode_ip_end": "192.168.1.70",
    }
    assert ZoneUpdateRequest(dhcp_range_start=None, dhcp_range_end=None)


async def test_nm03_failed_range_change_regenerates_peers_with_old_range(harness):
    mgr = harness.mgr
    creates: list[tuple[str, str]] = []
    failed = False

    async def record_create(zone, flat_mode=False):
        nonlocal failed
        creates.append((zone.zone_id, zone.flat_mode_ip_start))
        if zone.zone_id != "guest" and not failed:
            failed = True
            raise RuntimeError("peer rebuild exploded")

    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = record_create
    with pytest.raises(NetworkError, match="peer rebuild exploded"):
        await mgr.update_zone(
            "guest",
            {
                "flat_mode_ip_start": "192.168.1.151",
                "flat_mode_ip_end": "192.168.1.199",
            },
        )

    assert mgr.zones["guest"].flat_mode_ip_start == "192.168.1.51"
    assert creates[0] == ("guest", "192.168.1.151")
    after_failure = creates[2:]
    assert after_failure[0] == ("guest", "192.168.1.51")
    assert {zone_id for zone_id, _ in after_failure[1:]} == {
        "admin",
        "trusted",
        "iot",
        "isolation",
    }
    assert harness.flushes() == []


async def test_qos_flat_range_change_reclassifies_bandwidth_filters(harness):
    mgr = harness.mgr
    mgr.zones["guest"].bandwidth_limit_mbps = 50
    ok = await mgr.update_zone(
        "guest",
        {"flat_mode_ip_start": "192.168.1.151", "flat_mode_ip_end": "192.168.1.199"},
    )
    assert ok is True
    mgr._qos_svc.configure_qos.assert_awaited_once()
    zone = mgr._qos_svc.configure_qos.await_args.args[0]
    assert (zone.flat_mode_ip_start, zone.flat_mode_ip_end) == (
        "192.168.1.151",
        "192.168.1.199",
    )
    assert mgr._qos_svc.configure_qos.await_args.kwargs == {
        "flat_mode": True,
        "strict": False,
    }


@pytest.mark.parametrize("change_ipv6", [False, True])
async def test_qos_rate_and_address_changes_apply_once(harness, change_ipv6):
    mgr = harness.mgr
    mgr.zones["guest"].bandwidth_limit_mbps = 50
    updates: dict[str, int | str | list[str]] = {
        "bandwidth_limit_mbps": 90,
        "upload_bandwidth_limit_mbps": 35,
        "flat_mode_ip_start": "192.168.1.151",
        "flat_mode_ip_end": "192.168.1.199",
    }
    if change_ipv6:
        updates["ipv6_hosts"] = ["2001:db8::51"]
    assert await mgr.update_zone("guest", updates)

    zone = mgr.zones["guest"]
    assert (zone.bandwidth_limit_mbps, zone.upload_bandwidth_limit_mbps) == (90, 35)
    assert zone.flat_mode_ip_start == "192.168.1.151"
    if change_ipv6:
        assert zone.ipv6_hosts == ["2001:db8::51"]
    mgr._qos_svc.configure_qos.assert_awaited_once_with(
        zone, flat_mode=True, strict=True
    )
    mgr._qos_svc.update_bandwidth_limit.assert_not_awaited()


async def test_qos_unchanged_rates_skip_shaper_calls(harness):
    mgr = harness.mgr
    mgr.zones["guest"].bandwidth_limit_mbps = 50
    assert await mgr.update_zone("guest", {"bandwidth_limit_mbps": 50})
    mgr._qos_svc.update_bandwidth_limit.assert_not_awaited()
    mgr._qos_svc.configure_qos.assert_not_awaited()


async def test_qos_flat_range_change_without_limit_touches_no_shaper(harness):
    mgr = harness.mgr
    mgr.zones["guest"].bandwidth_limit_mbps = None
    await mgr.update_zone(
        "guest",
        {"flat_mode_ip_start": "192.168.1.151", "flat_mode_ip_end": "192.168.1.199"},
    )
    mgr._qos_svc.configure_qos.assert_not_awaited()


@pytest.mark.parametrize("old_limit", [None, 50])
async def test_qos_flat_rollback_restores_previous_limit_and_range(harness, old_limit):
    mgr = harness.mgr
    guest = mgr.zones["guest"]
    guest.bandwidth_limit_mbps = old_limit
    guest.upload_bandwidth_limit_mbps = 25 if old_limit else None
    mgr._persistence_svc.sync_zone_to_file_and_redis.side_effect = RuntimeError(
        "zone write refused"
    )

    with pytest.raises(NetworkError, match="zone write refused"):
        await mgr.update_zone(
            "guest",
            {
                "bandwidth_limit_mbps": 90,
                "upload_bandwidth_limit_mbps": 35,
                "flat_mode_ip_start": "192.168.1.151",
                "flat_mode_ip_end": "192.168.1.199",
            },
        )

    qos = mgr._qos_svc
    if old_limit:
        restore = qos.configure_qos.await_args
        previous = restore.args[0]
        assert previous.bandwidth_limit_mbps == 50
        assert previous.upload_bandwidth_limit_mbps == 25
        assert restore.kwargs == {"flat_mode": True, "strict": True}
        qos.remove_zone_class.assert_not_awaited()
    else:
        restore = qos.remove_zone_class.await_args
        previous = restore.args[0]
        assert previous.bandwidth_limit_mbps is None
        assert restore.kwargs == {"strict": True}
    assert previous.flat_mode_ip_start == "192.168.1.51"
    assert previous.flat_mode_ip_end == "192.168.1.100"


async def test_qos_rollback_refusal_is_reported(harness):
    mgr = harness.mgr
    mgr._persistence_svc.sync_zone_to_file_and_redis.side_effect = RuntimeError(
        "zone write refused"
    )
    mgr._qos_svc.remove_zone_class.side_effect = NetworkError("tc refused")
    with pytest.raises(NetworkError, match="Rollback incomplete"):
        await mgr.update_zone("guest", {"bandwidth_limit_mbps": 50})
    assert mgr.zones["guest"].bandwidth_limit_mbps is None


async def test_qos_ipv6_identity_change_reclassifies_before_update_completes(harness):
    mgr = harness.mgr
    mgr.zones["guest"].bandwidth_limit_mbps = 50
    hosts = ["2001:db8:1::51", "2001:db8:2::51", "fe80::51"]
    assert await mgr.update_zone("guest", {"ipv6_hosts": hosts})
    mgr._qos_svc.configure_qos.assert_awaited_once_with(
        mgr.zones["guest"], flat_mode=True, strict=True
    )
    assert mgr.zones["guest"].ipv6_hosts == hosts


async def test_qos_ipv6_reclassification_failure_aborts_zone_update(harness):
    mgr = harness.mgr
    mgr.zones["guest"].bandwidth_limit_mbps = 50
    previous = list(mgr.zones["guest"].ipv6_hosts)
    mgr._qos_svc.configure_qos.side_effect = NetworkError("IPv6 QoS filter failed")
    with pytest.raises(NetworkError, match="IPv6 QoS filter failed"):
        await mgr.update_zone("guest", {"ipv6_hosts": ["2001:db8::51"]})
    assert mgr.zones["guest"].ipv6_hosts == previous
