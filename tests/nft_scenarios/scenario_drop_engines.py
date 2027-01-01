from __future__ import annotations

import fnmatch
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch


class _MemDB:
    def __init__(self) -> None:
        self.store: dict[str, Any] = {}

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


async def p2p_block() -> None:
    from api.network.p2p_block import P2PBlockManager

    m = P2PBlockManager()
    m._cfg = lambda: SimpleNamespace(  # type: ignore[method-assign]
        P2P_BLOCK_ENABLED=True,
        P2P_BLOCK_TCP_PORTS="6881:6889,51413",
        P2P_BLOCK_UDP_PORTS="6881,6969,51413",
        P2P_BLOCK_CHAIN="GADNET_P2P_BLOCK",
    )
    await m.apply_p2p_block()
    await m.apply_p2p_block()


async def geoblock_few_hundred_cidrs() -> None:
    from api.network.geoblock_manager import GeoBlockManager

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "loc.csv").write_text(
            "geoname_id,country_iso_code\n100,RU\n200,KP\n", encoding="utf-8"
        )
        rows = ["network,geoname_id,registered_country_geoname_id"]
        rows += [f"5.{i // 256}.{i % 256}.0/24,100,100" for i in range(700)]
        rows += [f"175.45.{i}.0/24,200,200" for i in range(4)]
        (d / "v4.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")
        rows6 = ["network,geoname_id,registered_country_geoname_id"]
        rows6 += [f"2a00:{i:x}::/32,100,100" for i in range(1, 120)]
        (d / "v6.csv").write_text("\n".join(rows6) + "\n", encoding="utf-8")
        m = GeoBlockManager()
        m._cfg = lambda: SimpleNamespace(  # type: ignore[method-assign]
            GEOBLOCK_ENABLED=True,
            GEOBLOCK_COUNTRIES="RU,KP",
            GEOBLOCK_DIRECTION="both",
            GEOBLOCK_CHAIN="GADNET_GEOBLOCK",
            GEOBLOCK_BLOCKS_V4_CSV_PATH=str(d / "v4.csv"),
            GEOBLOCK_BLOCKS_V6_CSV_PATH=str(d / "v6.csv"),
            GEOBLOCK_LOCATIONS_CSV_PATH=str(d / "loc.csv"),
        )
        res = await m.apply_geoblock()
        assert res["countries"] == ["RU", "KP"], res
        await m.apply_geoblock()
        await m.remove_geoblock()


async def tls_fp_block_cycle() -> None:
    from api.detection.enforcement_gate import EnforcementMode
    from api.network.tls_fingerprint import enforcer as enf_mod

    enf = enf_mod.TLSEnforcer()
    with (
        patch.object(enf_mod, "IS_WINDOWS", False),
        patch("api.core.database.db", _MemDB()),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.AUTO,
        ),
    ):
        assert await enf.initialize()
        assert await enf.block_ip("192.0.2.5", reason="ja3", duration=300)
        assert await enf.block_ip("2001:db8::5", reason="ja4", duration=120)
        assert await enf.unblock_ip("192.0.2.5")
        assert await enf.unblock_ip("198.51.100.9")
        await enf.reconcile_blocks()


async def cond_activation_create_then_delete() -> None:
    from api.network.dns_filter import conditional_l3_enforcer as l3

    live: set[str] = set()

    async def dispatched() -> set[str]:
        return set(live)

    with patch.object(l3, "_nft_dispatched_chains", dispatched):
        first = await l3.install_block_chain(
            "aaaa1111-2222",
            "GADNET_COND_BLOCK_",
            ["192.168.1.0/24", "192.168.1.77"],
            ["fd00:1::/64"],
            "G_COND_V4_aaaa1111",
            "G_COND_V6_aaaa1111",
        )
        live.add(first)
        port = await l3.install_port_block(
            "aaaa1111-2222",
            "GADNET_RD_BLOCK_",
            "192.168.1.77",
            ["3389", "5900:5906"],
            [],
        )
        assert port
        live.add(port)
        second = await l3.install_block_chain(
            "bbbb3333",
            "GADNET_COND_BLOCK_",
            ["192.168.20.0/24"],
            [],
            "G_COND_V4_bbbb3333",
            "G_COND_V6_bbbb3333",
        )
        live.add(second)
        await l3.install_block_chain(
            "bbbb3333",
            "GADNET_COND_BLOCK_",
            ["192.168.20.0/24", "192.168.21.0/24"],
            [],
            "G_COND_V4_bbbb3333",
            "G_COND_V6_bbbb3333",
        )
        assert await l3.remove_block_chain(first)
        live.discard(first)
        assert await l3.remove_port_block(port)
        live.discard(port)
        assert await l3.remove_block_chain(first)


SCENARIOS = [
    ("p2p_block", p2p_block),
    ("geoblock_few_hundred_cidrs", geoblock_few_hundred_cidrs),
    ("tls_fp_block_cycle", tls_fp_block_cycle),
    ("cond_activation_create_then_delete", cond_activation_create_then_delete),
]
