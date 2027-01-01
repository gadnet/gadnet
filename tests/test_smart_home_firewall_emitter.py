from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network.netfilter import nft
from api.network.zones.models import DeviceZoneAssignment
from api.network.zones.services.firewall_service import FirewallService

RECEIVER = "aa:bb:cc:dd:ee:01"
DISCOVERER = "11:22:33:44:55:66"


def _assignment(
    mac: str | None,
    zone_id: str,
    *,
    receiver: bool = False,
    discoverer: bool = False,
    active: bool = True,
) -> DeviceZoneAssignment:
    return DeviceZoneAssignment(
        assignment_id=f"a-{(mac or 'cert').replace(':', '')}",
        device_mac=mac,
        device_name=f"dev-{mac}",
        zone_id=zone_id,
        assigned_by="test",
        assigned_at=datetime.now(UTC),
        is_active=active,
        cast_receiver=receiver,
        cast_discoverer=discoverer,
    )


async def _apply(devices, *, log_limit="5/min", bridges=None):
    bridges = bridges or {"trusted": "br-trusted", "iot": "br-iot"}
    service = FirewallService(
        zones_dict={z: SimpleNamespace(bridge_name=b) for z, b in bridges.items()}
    )
    with (
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
        patch(
            "api.network.smart_home.knobs.mdns_filter_drop_log_limit",
            return_value=log_limit,
        ),
        nft.capture() as rec,
    ):
        ok, message = await service.apply_smart_home_firewall_rules(devices)
    assert ok, message
    assert len(rec.scripts) == 1
    return tuple(
        [
            line.removeprefix(f"add rule inet gadnet {chain} ")
            for line in rec.text.splitlines()
            if line.startswith(f"add rule inet gadnet {chain} ")
        ]
        for chain in ("MDNS_FILTER", "MDNS_INPUT")
    )


async def test_empty_device_list_emits_no_rules():
    assert await _apply([]) == ([], [])


async def test_receiver_and_discoverer_are_accepted_before_the_drops():
    forward, reflector = await _apply(
        [
            _assignment(RECEIVER.upper(), "iot", receiver=True),
            _assignment(DISCOVERER, "trusted", discoverer=True),
        ]
    )
    accepts = [r for r in forward if r.endswith("accept")]
    assert accepts == forward[: len(accepts)] and len(accepts) == 2
    for rule in [*accepts, *reflector]:
        assert f'"br-iot" . {RECEIVER}' in rule
        assert f'"br-trusted" . {DISCOVERER}' in rule
        assert "udp dport 5353" in rule
    for group in (accepts, reflector, forward[-2:]):
        assert "ip daddr 224.0.0.251" in group[0]
        assert "ip6 daddr ff02::fb" in group[1]
    assert all(r.endswith("drop") for r in forward[-2:])


async def test_log_limit_propagates_from_config():
    forward, _ = await _apply(
        [_assignment(RECEIVER, "iot", receiver=True)], log_limit="20/sec"
    )
    logs = [r for r in forward if "MDNS_BLOCK" in r]
    assert logs and all("20/second" in r for r in logs)


@pytest.mark.parametrize(
    "excluded",
    [
        _assignment(RECEIVER, "iot", receiver=True, active=False),
        _assignment(None, "iot", receiver=True),
        _assignment(RECEIVER, "iot"),
    ],
    ids=["inactive", "no-mac", "no-capability"],
)
async def test_device_without_a_usable_capability_is_excluded(excluded):
    forward, reflector = await _apply(
        [excluded, _assignment(DISCOVERER, "trusted", discoverer=True)]
    )
    text = "\n".join([*forward, *reflector])
    assert DISCOVERER in text
    assert RECEIVER not in text and '"br-iot" .' not in text


async def test_one_log_rule_per_distinct_bridge_and_family():
    forward, _ = await _apply(
        [_assignment(RECEIVER, "iot", receiver=True)],
        bridges={"iot": "br-iot", "trusted": "br-trusted", "guest": "br-iot"},
    )
    logs = [r for r in forward if "MDNS_BLOCK" in r]
    assert len(logs) == 4
    for bridge in ("br-iot", "br-trusted"):
        own = [r for r in logs if f"MDNS_BLOCK[{bridge}]:" in r]
        assert len(own) == 2
        assert all(r.startswith(f'iifname "{bridge}" ') for r in own)
