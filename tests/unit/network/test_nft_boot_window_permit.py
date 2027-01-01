from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.core import config as cfg
from api.network.netfilter import names, nft
from api.network.zones.services.firewall_service import FirewallService


def _rule(chain: str, handle: int, comment: str) -> dict:
    return {
        "rule": {
            "family": "inet",
            "table": "gadnet",
            "chain": chain,
            "handle": handle,
            "comment": comment,
            "expr": [{"accept": None}],
        }
    }


@pytest.mark.asyncio
async def test_permits_deleted_by_handle_only(monkeypatch) -> None:
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")
    svc = FirewallService.__new__(FirewallService)
    svc._logger = __import__("logging").getLogger("t")
    listings = {
        f"chain inet gadnet {names.BASE_RULES_FORWARD}": {
            "nftables": [
                _rule(
                    names.BASE_RULES_FORWARD, 11, "gadnet:post_admin:boot_window_permit"
                ),
                _rule(names.BASE_RULES_FORWARD, 12, "gadnet:fw:base:v4fwd_001"),
            ]
        },
        f"chain inet gadnet {names.ZONES_FORWARD}": {
            "nftables": [
                _rule(
                    names.ZONES_FORWARD, 30, "gadnet:iptables_zones:deferred_permissive"
                )
            ]
        },
    }
    with nft.capture(listings) as rec:
        removed = await svc.remove_boot_window_permit()
    assert removed == 2
    assert len(rec.scripts) == 1
    assert rec.scripts[0].splitlines() == [
        f"delete rule inet gadnet {names.BASE_RULES_FORWARD} handle 11",
        f"delete rule inet gadnet {names.ZONES_FORWARD} handle 30",
    ]


@pytest.mark.asyncio
async def test_nothing_to_remove_applies_nothing(monkeypatch) -> None:
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")
    svc = FirewallService.__new__(FirewallService)
    svc._logger = __import__("logging").getLogger("t")
    with nft.capture() as rec:
        assert await svc.remove_boot_window_permit() == 0
    assert rec.scripts == []


@pytest.mark.parametrize("missing", ["base", "scope", "zone", "combined", None])
@pytest.mark.asyncio
async def test_nft_permit_removal_requires_live_chain_and_scopes(monkeypatch, missing):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")
    svc = FirewallService({})
    zone = SimpleNamespace(
        zone_id="trusted",
        flat_mode_ip_start="192.168.1.11",
        flat_mode_ip_end="192.168.1.50",
    )
    permit = _rule(names.BASE_RULES_FORWARD, 11, "gadnet:post_admin:boot_window_permit")
    base = _rule(names.BASE_FORWARD, 12, "")
    base["rule"]["expr"] = [{"jump": {"target": names.ZONE_DISPATCH}}]
    scope = {"range": [zone.flat_mode_ip_start, zone.flat_mode_ip_end]}

    def dispatch(handle, field):
        rule = _rule(names.ZONE_DISPATCH, handle, "")
        rule["rule"]["expr"] = [
            {
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": "ip", "field": field}},
                    "right": scope,
                }
            },
            {"jump": {"target": "ZONE_TRUSTED"}},
        ]
        return rule

    inbound = dispatch(13, "saddr")
    outbound = dispatch(14, "saddr" if missing == "scope" else "daddr")
    dispatches = [inbound, outbound]
    if missing == "combined":
        inbound["rule"]["expr"].insert(1, outbound["rule"]["expr"][0])
        dispatches = [inbound]
    document = {
        "nftables": [
            permit,
            *([base] if missing != "base" else []),
            *dispatches,
            *([_rule("ZONE_TRUSTED", 15, "")] if missing != "zone" else []),
        ]
    }
    monkeypatch.setattr(
        nft, "table_rules", AsyncMock(return_value=nft.rules_from(document))
    )
    remove = AsyncMock(return_value=1)
    monkeypatch.setattr(svc, "remove_boot_window_permit", remove)
    await svc.reconcile_boot_window_permit([zone], flat_mode=True)
    assert remove.await_count == (1 if missing is None else 0)
