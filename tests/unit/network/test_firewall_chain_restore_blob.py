from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.zones.services.firewall_service import FirewallService

def _make_zone(
    *,
    zone_id: str = "test",
    zone_name: str = "Test",
    bridge_name: str = "br-test",
    subnet: str = "192.168.99.0/24",
    subnet_v6: str | None = "fd12:3456:789a:99::/64",
    flat_start: str | None = None,
    flat_end: str | None = None,
    inter_zone_access: dict[str, bool] | None = None,
    internet_access: bool = True,
    dns_servers: list[str] | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        zone_id=zone_id,
        zone_name=zone_name,
        bridge_name=bridge_name,
        subnet=subnet,
        subnet_v6=subnet_v6,
        flat_mode_ip_start=flat_start,
        flat_mode_ip_end=flat_end,
        inter_zone_access=inter_zone_access or {},
        internet_access=internet_access,
        dns_servers=dns_servers if dns_servers is not None else [],
    )


@pytest.fixture
def _firewall_svc_v6(monkeypatch):
    zone = _make_zone(
        zone_id="trusted",
        zone_name="Trusted",
        bridge_name="br-trusted",
        subnet="192.168.10.0/24",
        subnet_v6="fd12:3456:789a:10::/64",
        inter_zone_access={"iot": True},
    )
    iot = _make_zone(
        zone_id="iot",
        zone_name="IoT",
        bridge_name="br-iot",
        subnet_v6="fd12:3456:789a:20::/64",
    )
    zones_dict = {"trusted": zone, "iot": iot}
    svc = FirewallService(zones_dict=zones_dict)

    captured_exec: list[list[str]] = []

    async def _capture_exec(argv, ignore_errors=False):
        captured_exec.append(list(argv))
        return (0, "", "")

    monkeypatch.setattr(
        "api.network.zones.services.firewall_service._execute_validated_command",
        _capture_exec,
    )

    helper_calls: list[tuple[str, str, str, list[list[str]]]] = []

    async def _capture_helper(family, table, chain_name, rules, *, hook_edits=()):
        helper_calls.append((family, table, chain_name, [list(r) for r in rules]))

    svc._apply_chain_rules_via_restore = _capture_helper  # type: ignore[assignment]
    svc._get_router_link_local = AsyncMock(return_value="fe80::1")  # type: ignore[assignment]
    svc._create_ipv6_input_rules_for_zone = AsyncMock()  # type: ignore[assignment]
    svc._persist_ip6tables = AsyncMock()  # type: ignore[assignment]

    return svc, zone, captured_exec, helper_calls


@pytest.mark.asyncio
async def test_ipv6_no_per_rule_a_against_chain(_firewall_svc_v6) -> None:
    svc, zone, captured_exec, _ = _firewall_svc_v6
    await svc.create_ipv6_firewall_rules_for_zone(zone, flat_mode=False)

    illegal = [
        cmd
        for cmd in captured_exec
        if len(cmd) >= 3
        and cmd[0] == "ip6tables"
        and cmd[1] == "-A"
        and cmd[2].startswith("ZONE6_")
    ]
    assert (
        illegal == []
    ), f"per-rule -A against custom IPv6 chain leaked through subprocess: {illegal}"


