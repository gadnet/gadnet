from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network import firewall_nft as fwn
from api.network.firewall import FirewallManager

ZONES = {
    "admin": SimpleNamespace(interface="br-admin"),
    "trusted": SimpleNamespace(interface="br-trusted"),
    "lab": SimpleNamespace(interface="br-lab"),
}


def _manager() -> FirewallManager:
    fm = FirewallManager()
    fm.zones = dict(ZONES)
    fm.refresh_zones = lambda: None
    return fm


def _common(fm, *, admin=True, flat=False):
    return (
        patch.object(type(fm), "enabled", property(lambda self: True)),
        patch(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=admin)
        ),
        patch.object(fm, "_is_flat_mode", return_value=flat),
        patch.object(fm, "_validate_interface", side_effect=lambda i: i),
    )


@pytest.mark.asyncio
async def test_flat_mode_needs_nothing():
    fm = _manager()
    write = AsyncMock()
    p = _common(fm, flat=True)
    with p[0], p[1], p[2], p[3], patch.object(fwn, "write_chains", write):
        assert await fm.refresh_household_zone_inputs() == 0


@pytest.mark.asyncio
async def test_refresh_never_raises():
    fm = _manager()
    p = _common(fm)
    write = AsyncMock(side_effect=OSError("no nft"))
    with p[0], p[1], p[2], p[3], patch.object(fwn, "write_chains", write):
        assert await fm.refresh_household_zone_inputs() == 0


@pytest.mark.asyncio
async def test_rewrites_its_own_chain_whole():
    fm = _manager()
    write = AsyncMock()
    p = _common(fm)
    with p[0], p[1], p[2], p[3], patch.object(fwn, "write_chains", write):
        written = await fm.refresh_household_zone_inputs()

    (chains,) = write.await_args.args
    assert set(chains) == {fwn.FW_INPUT_HOUSEHOLD}
    rules = chains[fwn.FW_INPUT_HOUSEHOLD]
    assert written == len(rules) == 8
    assert (
        'iifname "br-lab" tcp dport { 8445, 8446, 80 } counter accept '
        'comment "gadnet:fw:household"'
    ) in rules
    assert 'iifname "br-lab" udp dport 3478 counter accept comment ' in rules[-1]


@pytest.mark.asyncio
async def test_stage1_empties_the_chain():
    fm = _manager()
    write = AsyncMock()
    p = _common(fm, admin=False)
    with p[0], p[1], p[2], p[3], patch.object(fwn, "write_chains", write):
        assert await fm.refresh_household_zone_inputs() == 0
    write.assert_awaited_once_with({fwn.FW_INPUT_HOUSEHOLD: []})


def test_household_chain_is_dispatched_after_the_unzoned_guard():
    subs = fwn.DISPATCH[fwn.names.FW_INPUT]
    assert subs.index(fwn.FW_INPUT_UNZONED) < subs.index(fwn.FW_INPUT_HOUSEHOLD)
    assert subs.index(fwn.FW_INPUT_HOUSEHOLD) < subs.index(fwn.FW_INPUT_DNS)
    assert fwn.FW_INPUT_HOUSEHOLD in fwn.OWNED_CHAINS


def test_render_skips_what_does_not_validate():
    rules = fwn.render_household_input(
        ["br-ok", "br-x;rm"], ["8445", "80", "80", "nope"], "99999"
    )
    assert rules == [
        'iifname "br-ok" tcp dport { 8445, 80 } counter accept '
        'comment "gadnet:fw:household"'
    ]
