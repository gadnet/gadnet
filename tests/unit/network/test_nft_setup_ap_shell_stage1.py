from __future__ import annotations

import json

import pytest

from api.core import config as cfg
from api.network.netfilter import names, nft
from api.network.wireless import setup_ap_nft

from .test_nft_setup_ap import _manager, _no_subprocess, _sysconf


@pytest.fixture(autouse=True)
def _nft_backend(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")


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


def _listings() -> dict:
    def chain(name: str, *rules: dict) -> tuple[str, dict]:
        return f"chain inet gadnet {name}", {"nftables": list(rules)}

    return dict(
        [
            chain(
                names.BASE_RULES_FORWARD,
                _rule(names.BASE_RULES_FORWARD, 11, "gadnet:first_boot:lan_permissive"),
                _rule(names.BASE_RULES_FORWARD, 12, "gadnet:first_boot:gw_accept"),
                _rule(names.BASE_RULES_FORWARD, 13, "gadnet:base:established"),
            ),
            chain(
                names.BASE_RULES_INPUT,
                _rule(names.BASE_RULES_INPUT, 21, "gadnet:first_boot:v4in_008"),
            ),
            chain(
                names.ZONES_FORWARD,
                _rule(names.ZONES_FORWARD, 31, "gadnet:setup_mode:fwd_reject"),
                _rule(names.ZONES_FORWARD, 32, "gadnet:zone:admin"),
            ),
            chain(
                names.ZONES_FORWARD_LATE,
                _rule(
                    names.ZONES_FORWARD_LATE,
                    41,
                    "gadnet:iptables_zones:deferred_permissive",
                ),
            ),
            chain(
                names.ZONES_PREROUTING,
                _rule(names.ZONES_PREROUTING, 51, "gadnet:setup_mode:dns_dnat"),
            ),
        ]
    )


def _deleted(text: str) -> set[tuple[str, int]]:
    out = set()
    for ln in text.splitlines():
        if ln.startswith("delete rule inet gadnet "):
            parts = ln.split()
            out.add((parts[4], int(parts[-1])))
    return out


@pytest.mark.asyncio
async def test_finalize_deletes_shell_stage1_rules_by_handle():
    m = _manager("bridged")
    with _sysconf("bridged"), _no_subprocess(), nft.capture(_listings()) as rec:
        await m._nft_finalize_sweep()
    assert _deleted(rec.text) == {
        (names.BASE_RULES_FORWARD, 11),
        (names.BASE_RULES_FORWARD, 12),
        (names.BASE_RULES_INPUT, 21),
        (names.ZONES_FORWARD, 31),
        (names.ZONES_PREROUTING, 51),
    }
    assert sum("delete rule" in s for s in rec.scripts) == 1, "one transaction"


@pytest.mark.asyncio
async def test_stop_deletes_exactly_the_iptables_stop_set(monkeypatch):
    from api.network.captive_portal import setup_https_grant

    monkeypatch.setattr(setup_https_grant, "IS_WINDOWS", False)
    m = _manager("bridged")
    with _sysconf("bridged"), _no_subprocess(), nft.capture(_listings()) as rec:
        await m._nft_stop_setup_ap_firewall()
    assert _deleted(rec.text) == {
        (names.BASE_RULES_FORWARD, 11),
        (names.BASE_RULES_FORWARD, 12),
        (names.ZONES_FORWARD, 31),
        (names.ZONES_FORWARD_LATE, 41),
        (names.ZONES_PREROUTING, 51),
    }


def test_only_shell_chains_are_read():
    assert set(setup_ap_nft.SHELL_STAGE1_CHAINS) == {
        names.BASE_RULES_INPUT,
        names.BASE_RULES_FORWARD_PRE,
        names.BASE_RULES_FORWARD,
        names.ZONES_INPUT,
        names.ZONES_FORWARD,
        names.ZONES_FORWARD_LATE,
        names.ZONES_PREROUTING,
    }


@pytest.mark.asyncio
async def test_retries_once_on_stale_handle():
    listings = _listings()
    applied: list[str] = []
    lists = 0

    async def runner(op, args, stdin):
        nonlocal lists
        if op == "nft_list":
            lists += 1
            data = listings.get(" ".join(args), {"nftables": []})
            if lists > len(setup_ap_nft.SHELL_STAGE1_CHAINS):
                data = json.loads(json.dumps(data).replace('"handle": ', '"handle": 7'))
            return json.dumps(data).encode()
        applied.append(stdin.decode())
        if len(applied) == 1:
            raise nft.NftError("Could not process rule: No such file or directory")
        return b""

    nft.set_runner(runner)
    try:
        n = await setup_ap_nft.delete_shell_stage1_rules(
            setup_ap_nft.FINALIZE_SHELL_TAGS
        )
    finally:
        nft.set_runner(None)
    assert len(applied) == 2 and n == 5
    assert "handle 11" in applied[0] and "handle 711" in applied[1]


@pytest.mark.asyncio
async def test_gives_up_after_one_retry():
    async def runner(op, args, stdin):
        if op == "nft_list":
            return json.dumps(
                _listings().get(" ".join(args), {"nftables": []})
            ).encode()
        raise nft.NftError("stale")

    nft.set_runner(runner)
    try:
        with pytest.raises(nft.NftError):
            await setup_ap_nft.delete_shell_stage1_rules(setup_ap_nft.STOP_SHELL_TAGS)
        m = _manager("bridged")
        assert await m._nft_delete_shell_stage1(setup_ap_nft.STOP_SHELL_TAGS) == 0
    finally:
        nft.set_runner(None)


@pytest.mark.asyncio
async def test_no_shell_rules_no_transaction():
    with nft.capture() as rec:
        n = await setup_ap_nft.delete_shell_stage1_rules(setup_ap_nft.STOP_SHELL_TAGS)
    assert n == 0 and not rec.scripts
