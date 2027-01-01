from __future__ import annotations

import fnmatch
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from api.core import config as cfg
from api.network.netfilter import names, nft


@pytest.fixture(autouse=True)
def _nft_backend(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")


def _p2p(**over):
    from api.network.p2p_block import P2PBlockManager

    base = {
        "P2P_BLOCK_ENABLED": True,
        "P2P_BLOCK_TCP_PORTS": "6881:6889",
        "P2P_BLOCK_UDP_PORTS": "6881,6969",
        "P2P_BLOCK_CHAIN": "GADNET_P2P_BLOCK",
    }
    base.update(over)
    m = P2PBlockManager()
    m._cfg = lambda: SimpleNamespace(**base)  # type: ignore[method-assign]
    return m


@pytest.mark.asyncio
async def test_p2p_writes_one_inet_chain() -> None:
    m = _p2p()
    with nft.capture() as rec:
        res = await m.apply_p2p_block()
    assert res["applied"] is True
    assert len(rec.scripts) == 1
    text = rec.text
    assert f"flush chain inet gadnet {names.P2P_BLOCK}" in text
    assert "tcp dport 6881-6889 counter drop" in text
    assert "udp dport { 6881, 6969 } counter drop" in text
    assert "forward" not in text.split()


@pytest.mark.asyncio
async def test_p2p_disabled_empties_chain_never_deletes() -> None:
    m = _p2p(P2P_BLOCK_ENABLED=False)
    with nft.capture() as rec:
        res = await m.apply_p2p_block()
    assert res["reason"] == "disabled_or_empty"
    assert f"flush chain inet gadnet {names.P2P_BLOCK}" in rec.text
    assert "delete chain" not in rec.text


@pytest.mark.asyncio
async def test_p2p_stage1_writes_nothing() -> None:
    with nft.capture() as rec:
        await _p2p().apply_p2p_block(admin_configured=False)
    assert rec.scripts == []


LOCATIONS = """geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name
100,en,EU,Europe,RU,Russia
300,en,AS,Asia,KP,North Korea
"""


def _geo(tmp_path, n_v4: int = 600, **over):
    from api.network.geoblock_manager import GeoBlockManager

    rows = ["network,geoname_id,registered_country_geoname_id"]
    rows += [f"5.{i // 256}.{i % 256}.0/24,100,100" for i in range(n_v4)]
    rows.append("10.0.0.0/8,100,100")
    v4 = tmp_path / "v4.csv"
    v4.write_text("\n".join(rows) + "\n", encoding="utf-8")
    v6 = tmp_path / "v6.csv"
    v6.write_text(
        "network,geoname_id,registered_country_geoname_id\n2a00:1450::/32,100,100\n",
        encoding="utf-8",
    )
    loc = tmp_path / "loc.csv"
    loc.write_text(LOCATIONS, encoding="utf-8")
    base = {
        "GEOBLOCK_ENABLED": True,
        "GEOBLOCK_COUNTRIES": "RU,KP",
        "GEOBLOCK_DIRECTION": "both",
        "GEOBLOCK_CHAIN": "GADNET_GEOBLOCK",
        "GEOBLOCK_BLOCKS_V4_CSV_PATH": str(v4),
        "GEOBLOCK_BLOCKS_V6_CSV_PATH": str(v6),
        "GEOBLOCK_LOCATIONS_CSV_PATH": str(loc),
    }
    base.update(over)
    m = GeoBlockManager()
    m._cfg = lambda: SimpleNamespace(**base)  # type: ignore[method-assign]
    return m


@pytest.mark.asyncio
async def test_geoblock_loads_interval_sets_and_one_chain(tmp_path) -> None:
    m = _geo(tmp_path)
    with (nft.capture() as rec,):
        res = await m.apply_geoblock()
    assert res == {"applied": True, "reason": "ok", "countries": ["RU"]}
    assert len(rec.scripts) == 1
    v4_load = v6_load = chain = rec.scripts[0]
    assert "add set inet gadnet G_GEO_RU_V4 { type ipv4_addr; flags interval;" in (
        v4_load
    )
    assert "flush set inet gadnet G_GEO_RU_V4" in v4_load
    assert v4_load.count("add element inet gadnet G_GEO_RU_V4") == 2
    assert "10.0.0.0/8" not in v4_load
    assert "G_GEO_RU_V6" in v6_load and "2a00:1450::/32" in v6_load
    assert f"flush chain inet gadnet {names.GEOBLOCK}" in chain
    for line in (
        "ip daddr @G_GEO_RU_V4 counter drop",
        "ip6 daddr @G_GEO_RU_V6 counter drop",
        "ip saddr @G_GEO_RU_V4 counter drop",
        "ip6 saddr @G_GEO_RU_V6 counter drop",
    ):
        assert line in chain
    assert "G_GEO_KP" not in chain


@pytest.mark.asyncio
async def test_geoblock_only_references_loaded_family(tmp_path) -> None:
    m = _geo(tmp_path, GEOBLOCK_DIRECTION="dst")
    (tmp_path / "v6.csv").write_text(
        "network,geoname_id,registered_country_geoname_id\n", encoding="utf-8"
    )
    with nft.capture() as rec:
        await m.apply_geoblock(["RU"])
    chain = rec.scripts[-1]
    assert "ip daddr @G_GEO_RU_V4" in chain
    assert "G_GEO_RU_V6" not in chain
    assert "saddr" not in chain


@pytest.mark.asyncio
async def test_geoblock_failed_load_is_not_enforced(tmp_path) -> None:
    m = _geo(tmp_path, GEOBLOCK_COUNTRIES="RU")

    async def failing(op, args, stdin):
        if op == "nft_apply" and b"add set" in (stdin or b""):
            raise nft.NftError("boom")
        return b""

    nft.set_runner(failing)
    try:
        res = await m.apply_geoblock()
    finally:
        nft.set_runner(None)
    assert res["applied"] is False and res["reason"] == "apply_failed"
    assert "boom" in res["error"]


@pytest.mark.asyncio
async def test_geoblock_remove_flushes_chain() -> None:
    from api.network.geoblock_manager import GeoBlockManager

    with nft.capture() as rec:
        assert await GeoBlockManager().remove_geoblock() is True
    assert rec.text.strip().endswith(f"flush chain inet gadnet {names.GEOBLOCK}")


class _FakeDB:
    def __init__(self, store: dict[str, Any] | None = None):
        self.store: dict[str, Any] = dict(store or {})

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **_kw):
        self.store[key] = value
        return True

    async def set_nx(self, key, value, expire=None):
        self.store.setdefault(key, value)
        return True

    async def delete(self, key):
        self.store.pop(key, None)
        return True

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in list(self.store) if fnmatch.fnmatch(k, match)]

    async def incr(self, key, amount=1):
        return 1

    async def expire(self, key, seconds):
        return True

    async def rpush(self, key, *values):
        return 0


def _set_listing(name: str, elems: list[Any]) -> dict[str, Any]:
    return {
        "nftables": [
            {"set": {"family": "inet", "table": "gadnet", "name": name, "elem": elems}}
        ]
    }


@pytest.mark.asyncio
async def test_tls_initialize_declares_timeout_sets_and_rewrites_chain() -> None:
    from api.network.tls_fingerprint import enforcer as enf_mod

    enf = enf_mod.TLSEnforcer()
    with (
        patch.object(enf_mod, "IS_WINDOWS", False),
        patch("api.core.database.db", _FakeDB()),
        nft.capture() as rec,
    ):
        assert await enf.initialize() is True
    (script,) = rec.scripts
    assert "add set inet gadnet G_TLSFP_V4 { type ipv4_addr; flags timeout; }" in (
        script
    )
    assert "flush set inet gadnet G_TLSFP_V6" in script
    assert f"flush chain inet gadnet {names.TLS_FP}" in script
    assert "ip saddr @G_TLSFP_V4 counter drop" in script
    assert "ip6 saddr @G_TLSFP_V6 counter drop" in script
    assert " forward " not in script


@pytest.mark.asyncio
async def test_tls_block_is_a_timed_element_and_v6_works() -> None:
    from api.detection.enforcement_gate import EnforcementMode
    from api.network.tls_fingerprint import enforcer as enf_mod

    enf = enf_mod.TLSEnforcer()
    enf._chain_initialized = True
    db = _FakeDB()
    with (
        patch.object(enf_mod, "IS_WINDOWS", False),
        patch("api.core.database.db", db),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.AUTO,
        ),
        nft.capture() as rec,
    ):
        assert await enf.block_ip("192.0.2.5", reason="ja3", duration=300)
        assert await enf.block_ip("2001:DB8::5", reason="ja4", duration=120)
        assert await enf.unblock_ip("192.0.2.5")
    assert "add element inet gadnet G_TLSFP_V4 { 192.0.2.5 timeout 300s }" in (rec.text)
    assert "add element inet gadnet G_TLSFP_V6 { 2001:db8::5 timeout 120s }" in (
        rec.text
    )
    assert "destroy element inet gadnet G_TLSFP_V4 { 192.0.2.5 }" in rec.text
    assert "tls_fp_block:192.0.2.5" not in db.store
    assert "tls_fp_block:2001:DB8::5" in db.store


@pytest.mark.asyncio
async def test_tls_dry_run_writes_nothing() -> None:
    from api.detection.enforcement_gate import EnforcementMode
    from api.network.tls_fingerprint import enforcer as enf_mod

    enf = enf_mod.TLSEnforcer()
    enf._chain_initialized = True
    with (
        patch.object(enf_mod, "IS_WINDOWS", False),
        patch("api.core.database.db", _FakeDB()),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.DRY_RUN,
        ),
        nft.capture() as rec,
    ):
        assert await enf.block_ip("192.0.2.5", duration=300) is False
    assert rec.scripts == []


@pytest.mark.asyncio
async def test_tls_reconcile_reaps_unowned_elements_from_the_set() -> None:
    from datetime import UTC, datetime, timedelta

    from api.network.tls_fingerprint import enforcer as enf_mod

    owned = "192.0.2.5"
    orphan = "198.51.100.7"
    db = _FakeDB(
        {
            f"{enf_mod.BLOCK_ROW_PREFIX}{owned}": {
                "ip": owned,
                "expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
            },
            f"{enf_mod.BLOCK_ROW_PREFIX}2001:DB8::9": {
                "ip": "2001:DB8::9",
                "expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
            },
        }
    )
    listings = {
        "set inet gadnet G_TLSFP_V4": _set_listing(
            "G_TLSFP_V4",
            [
                {"elem": {"val": owned, "timeout": 300, "expires": 200}},
                {"elem": {"val": orphan, "timeout": 300, "expires": 100}},
            ],
        ),
        "set inet gadnet G_TLSFP_V6": _set_listing(
            "G_TLSFP_V6", [{"elem": {"val": "2001:db8::9", "timeout": 300}}]
        ),
    }
    enf = enf_mod.TLSEnforcer()
    with (
        patch.object(enf_mod, "IS_WINDOWS", False),
        patch("api.core.database.db", db),
        nft.capture(listings) as rec,
    ):
        stats = await enf.reconcile_blocks()
    assert stats == {"expired": 0, "orphans_removed": 1, "failures": 0}
    assert rec.text.strip() == f"destroy element inet gadnet G_TLSFP_V4 {{ {orphan} }}"


@pytest.mark.asyncio
async def test_tls_reconcile_expires_overdue_rows() -> None:
    from datetime import UTC, datetime, timedelta

    from api.network.tls_fingerprint import enforcer as enf_mod

    db = _FakeDB(
        {
            f"{enf_mod.BLOCK_ROW_PREFIX}192.0.2.5": {
                "ip": "192.0.2.5",
                "expires_at": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
            }
        }
    )
    enf = enf_mod.TLSEnforcer()
    with (
        patch.object(enf_mod, "IS_WINDOWS", False),
        patch("api.core.database.db", db),
        nft.capture() as rec,
    ):
        stats = await enf.reconcile_blocks()
    assert stats["expired"] == 1
    assert "destroy element inet gadnet G_TLSFP_V4 { 192.0.2.5 }" in rec.text
    assert db.store == {}


def _dispatch_listing(*targets: str) -> dict[str, Any]:
    return {
        "nftables": [
            {
                "rule": {
                    "family": "inet",
                    "table": "gadnet",
                    "chain": names.COND_DISPATCH,
                    "handle": 10 + i,
                    "expr": [
                        {"counter": {"packets": 0, "bytes": 0}},
                        {"jump": {"target": t}},
                    ],
                }
            }
            for i, t in enumerate(targets)
        ]
    }


_DISPATCH_KEY = f"chain inet gadnet {names.COND_DISPATCH}"


@pytest.mark.asyncio
async def test_cond_install_writes_chain_and_whole_dispatch_in_one_go() -> None:
    from api.network.dns_filter import conditional_l3_enforcer as l3

    with (
        nft.capture(
            {_DISPATCH_KEY: _dispatch_listing("GADNET_COND_BLOCK_11111111")}
        ) as rec,
    ):
        chain = await l3.install_block_chain(
            "deadbeef-0000",
            "GADNET_COND_BLOCK_",
            ["192.168.1.0/24"],
            ["fd00:1::/64"],
            "G_COND_V4_deadbeef",
            "G_COND_V6_deadbeef",
        )
    assert chain == "GADNET_COND_BLOCK_deadbeef"
    (script,) = rec.scripts
    lines = script.splitlines()
    assert lines[0].startswith(
        "add set inet gadnet G_COND_V4_deadbeef { type ipv4_addr"
    )
    assert lines[1].startswith(
        "add set inet gadnet G_COND_V6_deadbeef { type ipv6_addr"
    )
    assert "add chain inet gadnet GADNET_COND_BLOCK_deadbeef" in lines
    assert (
        "add rule inet gadnet GADNET_COND_BLOCK_deadbeef ip saddr 192.168.1.0/24 "
        "ip daddr @G_COND_V4_deadbeef counter drop" in script
    )
    assert "ip6 saddr fd00:1::/64 ip6 daddr @G_COND_V6_deadbeef counter drop" in (
        script
    )
    assert f"flush chain inet gadnet {names.COND_DISPATCH}" in lines
    jumps = [
        ln
        for ln in lines
        if ln.startswith(f"add rule inet gadnet {names.COND_DISPATCH}")
    ]
    assert jumps == [
        f"add rule inet gadnet {names.COND_DISPATCH} counter jump GADNET_COND_BLOCK_11111111",
        f"add rule inet gadnet {names.COND_DISPATCH} counter jump GADNET_COND_BLOCK_deadbeef",
    ]
    assert lines.index(
        "add chain inet gadnet GADNET_COND_BLOCK_deadbeef"
    ) < lines.index(f"flush chain inet gadnet {names.COND_DISPATCH}")


@pytest.mark.asyncio
async def test_cond_remove_drops_jump_and_chain_in_one_transaction() -> None:
    from api.network.dns_filter import conditional_l3_enforcer as l3

    listing = _dispatch_listing(
        "GADNET_COND_BLOCK_deadbeef", "GADNET_RD_BLOCK_deadbeef"
    )
    with nft.capture({_DISPATCH_KEY: listing}) as rec:
        assert await l3.remove_block_chain("GADNET_COND_BLOCK_deadbeef") is True
    (script,) = rec.scripts
    lines = script.splitlines()
    assert (
        f"add rule inet gadnet {names.COND_DISPATCH} counter jump GADNET_RD_BLOCK_deadbeef"
        in lines
    )
    assert not any("jump GADNET_COND_BLOCK_deadbeef" in ln for ln in lines)
    assert lines[-1] == "delete chain inet gadnet GADNET_COND_BLOCK_deadbeef"


@pytest.mark.asyncio
async def test_cond_port_block_single_family() -> None:
    from api.network.dns_filter import conditional_l3_enforcer as l3

    with nft.capture() as rec:
        chain = await l3.install_port_block(
            "abcdef12",
            "GADNET_RD_BLOCK_",
            "192.168.1.50",
            ["3389", "5900:5906"],
            ["3389"],
        )
    assert chain == "GADNET_RD_BLOCK_abcdef12"
    assert (
        "ip saddr 192.168.1.50 tcp dport { 3389, 5900-5906 } counter drop" in rec.text
    )
    assert "ip saddr 192.168.1.50 udp dport 3389 counter drop" in rec.text
    assert "jump GADNET_RD_BLOCK_abcdef12" in rec.text


@pytest.mark.asyncio
async def test_cond_list_installed_chains_reads_nft() -> None:
    from api.network.dns_filter import conditional_l3_enforcer as l3

    table = {
        "nftables": [
            {"table": {"family": "inet", "name": "gadnet"}},
            {"chain": {"name": "GADNET_COND_BLOCK_aaaa0000"}},
            {"chain": {"name": "GADNET_RD_BLOCK_bbbb0000"}},
            {"chain": {"name": names.COND_DISPATCH}},
            {"chain": {"name": names.GEOBLOCK}},
        ]
    }
    with (nft.capture({"table inet gadnet": table}),):
        found = await l3.list_installed_chains(
            ("GADNET_COND_BLOCK_", "GADNET_RD_BLOCK_")
        )
    assert found == {"GADNET_COND_BLOCK_aaaa0000", "GADNET_RD_BLOCK_bbbb0000"}


@pytest.mark.asyncio
async def test_cond_empty_sources_still_refused() -> None:
    from api.network.dns_filter import conditional_l3_enforcer as l3

    with nft.capture() as rec, pytest.raises(l3.EmptySourceCIDRError):
        await l3.install_block_chain("x", "GADNET_COND_BLOCK_", [], [], "A", "B")
    assert rec.scripts == []
