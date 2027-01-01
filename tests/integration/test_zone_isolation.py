from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from tests.nft_rules import chain, verdict

from api.network.netfilter import nft
from api.network.zones import NetworkZone, ZoneManager, ZoneStatus, ZoneType

_ZONES = "api.network.zones.services"
INTERNET = "93.184.216.34"


def _zone(zone_id: str, subnet: str, zone_type=ZoneType.TRUSTED, **kw) -> NetworkZone:
    now = datetime.now(UTC)
    fields = {
        "zone_name": zone_id.title(),
        "vlan_id": int(subnet.split(".")[2]) + 1,
        "interface_name": "eth0",
        "bridge_name": f"br-{zone_id}"[:15],
        "internet_access": True,
        "inter_zone_access": {},
    } | kw
    return NetworkZone(
        zone_id=zone_id,
        zone_type=zone_type,
        subnet=subnet,
        created_at=now,
        last_modified=now,
        status=ZoneStatus.INACTIVE,
        **fields,
    )


@pytest_asyncio.fixture
async def zone_manager():
    manager = ZoneManager()
    manager._initialized = True
    manager._init_services_with_zones()
    with (
        patch(
            f"{_ZONES}.interface_service.InterfaceService.create_vlan_interface",
            new_callable=AsyncMock,
        ),
        patch(
            f"{_ZONES}.interface_service.InterfaceService.create_bridge",
            new_callable=AsyncMock,
        ),
        patch(
            f"{_ZONES}.dhcp_service.DHCPService.configure_dhcp", new_callable=AsyncMock
        ),
        patch(f"{_ZONES}.qos_service.QoSService.configure_qos", new_callable=AsyncMock),
        patch(
            f"{_ZONES}.persistence_service.PersistenceService.sync_zone_to_file_and_redis",
            new_callable=AsyncMock,
        ),
        patch(
            "api.infrastructure.logging.security.security_logger.log_admin_action",
            new_callable=AsyncMock,
        ),
    ):
        yield manager


async def _create(manager: ZoneManager, zone: NetworkZone) -> nft.Captured:
    with nft.capture() as rec:
        await manager.create_zone(zone)
    return rec


def _last_chain(rec: nft.Captured, name: str) -> list[str]:
    for script in reversed(rec.scripts):
        if rules := chain(script, name):
            return rules
    raise AssertionError(f"{name} was never written:\n{rec.text}")


class _NoInternetRules(dict):

    def get(self, name, default=None):
        return [] if name.startswith("GADNET_INET_") else default


def _new(rules: list[str], src: str, dst: str) -> str | None:
    return verdict(
        rules,
        chains=_NoInternetRules(),
        saddr=src,
        daddr=dst,
        proto="tcp",
        dport="443",
        ct="new",
    )


@pytest.mark.asyncio
async def test_a_zone_without_grants_reaches_only_itself(zone_manager):
    iot = _zone("iot", "192.168.200.0/24", ZoneType.IOT, internet_access=False)
    rules = _last_chain(await _create(zone_manager, iot), "ZONE_IOT")
    assert _new(rules, "192.168.200.5", "192.168.200.6") == "accept"
    for dst in ("192.168.1.5", "10.0.0.5", "172.16.0.5", INTERNET):
        assert _new(rules, "192.168.200.5", dst) in ("drop", "reject"), dst


@pytest.mark.asyncio
async def test_internet_access_does_not_open_private_networks(zone_manager):
    guest = _zone("guest", "192.168.100.0/24", ZoneType.GUEST)
    rules = _last_chain(await _create(zone_manager, guest), "ZONE_GUEST")
    assert _new(rules, "192.168.100.5", INTERNET) == "accept"
    for dst in ("192.168.1.5", "10.0.0.5", "172.16.0.5"):
        assert _new(rules, "192.168.100.5", dst) in ("drop", "reject"), dst


@pytest.mark.asyncio
async def test_a_grant_opens_its_target_and_nothing_else(zone_manager):
    zone_manager.zones["trusted"] = _zone(
        "trusted", "192.168.20.0/24", inter_zone_access={"guest": False}
    )
    zone_manager.zones["guest"] = _zone(
        "guest",
        "192.168.25.0/24",
        ZoneType.GUEST,
        inter_zone_access={"trusted": False},
    )
    admin = _zone(
        "admin",
        "192.168.5.0/24",
        inter_zone_access={"trusted": True, "guest": True},
    )
    rules = _last_chain(await _create(zone_manager, admin), "ZONE_ADMIN")
    assert _new(rules, "192.168.5.2", "192.168.20.7") == "accept"
    assert _new(rules, "192.168.5.2", "192.168.25.7") == "accept"
    assert _new(rules, "192.168.5.2", "192.168.99.7") in ("drop", "reject")


@pytest.mark.asyncio
async def test_a_grant_is_one_way(zone_manager):
    zone_manager.zones["dmz"] = _zone("dmz", "192.168.10.0/24", ZoneType.ISOLATED)
    trusted = _zone("trusted", "192.168.1.0/24", inter_zone_access={"dmz": True})
    rules = _last_chain(await _create(zone_manager, trusted), "ZONE_TRUSTED")
    assert _new(rules, "192.168.1.5", "192.168.10.5") == "accept"
    assert _new(rules, "192.168.10.5", "192.168.1.5") != "accept"
    assert (
        verdict(
            rules,
            chains=_NoInternetRules(),
            saddr="192.168.10.5",
            daddr="192.168.1.5",
            proto="tcp",
            dport="50000",
            ct="established",
        )
        == "accept"
    )


@pytest.mark.asyncio
async def test_an_unknown_zone_reference_opens_nothing(zone_manager):
    trusted = _zone(
        "trusted", "192.168.1.0/24", inter_zone_access={"nonexistent": True}
    )
    rec = await _create(zone_manager, trusted)
    assert "nonexistent" not in rec.text
    rules = _last_chain(rec, "ZONE_TRUSTED")
    assert _new(rules, "192.168.1.5", "192.168.77.5") in ("drop", "reject")


@pytest.mark.asyncio
async def test_special_references_are_accepted(zone_manager):
    management = _zone("management", "192.168.99.0/24", inter_zone_access={"all": True})
    rules = _last_chain(await _create(zone_manager, management), "ZONE_MANAGEMENT")
    assert _new(rules, "192.168.99.5", INTERNET) == "accept"


@pytest.mark.asyncio
async def test_a_chain_is_never_dispatched_half_built(zone_manager):
    rec = await _create(zone_manager, _zone("trusted", "192.168.1.0/24"))
    for script in rec.scripts:
        if rules := chain(script, "ZONE_TRUSTED"):
            assert _new(rules, "192.168.1.5", "192.168.77.5") in ("drop", "reject")


@pytest.mark.asyncio
async def test_zones_do_not_share_a_chain(zone_manager):
    await _create(zone_manager, _zone("trusted", "192.168.1.0/24"))
    rec = await _create(
        zone_manager, _zone("guest", "192.168.100.0/24", ZoneType.GUEST)
    )
    rules = _last_chain(rec, "ZONE_GUEST")
    assert _new(rules, "192.168.100.5", "192.168.1.5") in ("drop", "reject")


@pytest.mark.asyncio
async def test_blocked_traffic_is_logged(zone_manager):
    iot = _zone("iot", "192.168.200.0/24", ZoneType.IOT, internet_access=False)
    rules = _last_chain(await _create(zone_manager, iot), "ZONE_IOT")
    assert any("log prefix" in r for r in rules)
