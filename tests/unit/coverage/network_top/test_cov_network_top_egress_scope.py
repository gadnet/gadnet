from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.network import connection_rule_scope as crs
from api.network import firewall_push_egress as pe
from api.network import p2p_block as p2p
from api.network.netfilter import nft as nftmod


def _p2p_cfg(enabled=True, tcp="6881:6889,6969", udp="6881"):
    return SimpleNamespace(
        P2P_BLOCK_CHAIN="GADNET_P2P_BLOCK",
        P2P_BLOCK_ENABLED=enabled,
        P2P_BLOCK_TCP_PORTS=tcp,
        P2P_BLOCK_UDP_PORTS=udp,
    )


@pytest.fixture
def p2pmgr(monkeypatch):
    mgr = p2p.P2PBlockManager()
    cfg = _p2p_cfg()
    monkeypatch.setattr(mgr, "_cfg", lambda: cfg)
    return mgr, cfg


class TestP2P:
    async def test_stage1_skips(self, p2pmgr):
        mgr, _ = p2pmgr
        assert await mgr.apply_p2p_block(admin_configured=False) == {
            "applied": False,
            "reason": "stage1",
        }

    async def test_nft_paths(self, p2pmgr, monkeypatch):
        mgr, cfg = p2pmgr

        replace = AsyncMock()
        flush = AsyncMock()
        monkeypatch.setattr(nftmod, "replace_chain", replace)
        monkeypatch.setattr(nftmod, "flush_chain", flush)
        res = await mgr.apply_p2p_block()
        assert res["applied"] is True
        chain, rules = replace.await_args.args
        assert len(rules) == 2 and "counter drop" in rules[0]
        assert await mgr.remove_p2p_block() is True
        flush.assert_awaited_once()
        flush.side_effect = RuntimeError("nft")
        assert await mgr.remove_p2p_block() is False

    def test_rules_nft_skips_bad_ports(self, monkeypatch):
        import api.network.netfilter.expr as ex

        real = ex.ports

        def ports(specs):
            if "bad" in specs:
                raise ValueError("bad")
            return real(specs)

        monkeypatch.setattr(ex, "ports", ports)
        rules = p2p.P2PBlockManager.p2p_rules_nft(["bad"], ["53"])
        assert len(rules) == 1 and rules[0].startswith("udp dport")
        assert p2p.P2PBlockManager.p2p_rules_nft([], []) == []

    def test_real_config_reader(self):
        cfg = p2p.P2PBlockManager()._cfg()
        assert hasattr(cfg, "P2P_BLOCK_CHAIN")


class TestPushEgress:

    def test_emit_nft(self):
        rules = pe._emit_push_egress_nft(wan_interface="eth0", fcm_ports=["5228", "x!"])
        assert len(rules) == 2
        assert "@" + pe.PUSH_IPSET_V4 in rules[0]
        assert "5228" in rules[0] and "x!" not in rules[0]

    async def test_apply_nft_and_failure(self, monkeypatch):

        replace = AsyncMock()
        monkeypatch.setattr(pe.nft, "replace_chain", replace)
        monkeypatch.setattr(pe.audit_logger, "log_event", AsyncMock())
        svc = SimpleNamespace(wan_interface="eth0")
        ok, _ = await pe.apply_push_egress_rules(
            firewall_service=svc, enabled=True, fcm_ports=["5228"]
        )
        assert ok is True
        assert "before" in replace.await_args.kwargs
        ok, _ = await pe.apply_push_egress_rules(
            firewall_service=svc, enabled=False, fcm_ports=[]
        )
        assert replace.await_args.args == ("PUSH_EGRESS", [])
        replace.side_effect = RuntimeError("nft")
        ok, msg = await pe.apply_push_egress_rules(
            firewall_service=svc, enabled=False, fcm_ports=[]
        )
        assert ok is False and "nft" in msg


class TestConnectionRuleScope:
    def test_addresses(self):
        assert crs.canonical_mac(" aa-bb-cc-dd-ee-ff ") == "AA:BB:CC:DD:EE:FF"
        got = crs.usable_scope_addresses(
            [
                "fd00::5",
                "192.168.1.9",
                "8.8.8.8",
                "224.0.0.1",
                "x",
                "192.168.1.9",
                "fe80::1%br-lan",
                "0.0.0.0",
                "127.0.0.1",
            ]
        )
        assert got == ["192.168.1.9", "fd00::5", "fe80::1"]
        assert crs.peer_addresses(
            {"AA:BB:CC:DD:EE:FF": ["10.0.0.1"]}, "aa:bb:cc:dd:ee:ff"
        ) == ["10.0.0.1"]
        assert crs.address_slug("192.168.1.20") == "v4-192-168-1-20"
        assert crs.address_slug("fd00::5") == "v6-fd00--5"
        assert crs.address_family("fd00::5") == "ipv6"
        assert crs.address_family("10.0.0.1") == "ipv4"

    def test_ipv6_flag(self, monkeypatch):
        import api.core.config as cfg

        monkeypatch.setattr(
            cfg,
            "get_config",
            lambda: SimpleNamespace(network=SimpleNamespace(IPV6_ENABLED=True)),
        )
        assert crs.ipv6_scoping_enabled() is True
        monkeypatch.setattr(cfg, "get_config", MagicMock(side_effect=RuntimeError()))
        assert crs.ipv6_scoping_enabled() is False

    def test_parse_neighbors(self):
        out = (
            "fd00::5 dev br-lan lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
            "fd00::6 dev br-lan lladdr aa:bb:cc:dd:ee:01 FAILED\n"
            "fd00::7 dev br-lan INCOMPLETE\n"
            "fd00::8 dev br-lan x y lladdr\n"
        )
        assert crs.parse_ipv6_neighbors(out) == {"AA:BB:CC:DD:EE:FF": ["fd00::5"]}
        assert crs.parse_ipv6_neighbors(None) == {}

    async def test_read_neighbors(self, monkeypatch):
        import api.network.zones.utils as zu

        run = AsyncMock(
            return_value=(0, "fd00::5 dev b lladdr aa:bb:cc:dd:ee:ff STALE", "")
        )
        monkeypatch.setattr(zu, "_execute_validated_command", run)
        assert await crs.read_ipv6_neighbors() == {"AA:BB:CC:DD:EE:FF": ["fd00::5"]}
        run.return_value = (1, "", "")
        assert await crs.read_ipv6_neighbors() == {}
        run.side_effect = RuntimeError("x")
        assert await crs.read_ipv6_neighbors() == {}

    async def test_resolve_peer_addresses(self, monkeypatch):
        from api.network.zones.manager import zone_manager

        assert await crs.resolve_peer_addresses([]) == {}
        svc = SimpleNamespace(
            lease_ips_by_mac=AsyncMock(
                return_value={
                    "aa:bb:cc:dd:ee:ff": "192.168.1.20",
                    "aa:bb:cc:dd:ee:01": "192.168.1.21",
                    "11:11:11:11:11:11": "192.168.1.99",
                }
            )
        )
        monkeypatch.setattr(zone_manager, "_firewall_svc", svc)
        monkeypatch.setattr(crs, "ipv6_scoping_enabled", lambda: True)
        monkeypatch.setattr(
            crs,
            "read_ipv6_neighbors",
            AsyncMock(
                return_value={"AA:BB:CC:DD:EE:FF": ["fd00::5"], "ZZ": ["fd00::9"]}
            ),
        )
        found = await crs.resolve_peer_addresses(
            ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-01", ""],
            exclude=[("aa:bb:cc:dd:ee:01", "192.168.1.21")],
        )
        assert found == {
            "AA:BB:CC:DD:EE:FF": ["192.168.1.20", "fd00::5"],
            "AA:BB:CC:DD:EE:01": [],
        }
        svc.lease_ips_by_mac.side_effect = RuntimeError("leases")
        monkeypatch.setattr(crs, "ipv6_scoping_enabled", lambda: False)
        assert await crs.resolve_peer_addresses(["aa:bb:cc:dd:ee:ff"]) == {
            "AA:BB:CC:DD:EE:FF": []
        }
        monkeypatch.setattr(zone_manager, "_firewall_svc", None)
        assert await crs.resolve_peer_addresses(["aa:bb:cc:dd:ee:ff"]) == {
            "AA:BB:CC:DD:EE:FF": []
        }
