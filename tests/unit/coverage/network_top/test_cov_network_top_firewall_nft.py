from __future__ import annotations

import builtins
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.core.exceptions import NetworkError
from api.network import firewall as fwmod
from api.network import firewall_nft as fn
from api.network.firewall import (
    FirewallAction,
    FirewallChain,
    FirewallManager,
    FirewallRule,
    ZoneConfig,
)
from api.network.netfilter import names
from api.network.netfilter.nft import NftError, NftRule

MAC = "aa:bb:cc:dd:ee:01"


class FakeNft:
    def __init__(self):
        self.applied: list[str] = []
        self.chains: dict[str, list[NftRule]] = {}
        self.fail = False

    async def apply(self, script):
        if self.fail:
            raise NftError("refused")
        self.applied.append(script if isinstance(script, str) else script.render())

    async def list_chain(self, chain, *a, **k):
        return list(self.chains.get(chain, []))

    async def table_rules(self, *a, **k):
        return [r for rules in self.chains.values() for r in rules]


def _live(chain, handle, comment, verdict="accept", packets=0):
    return NftRule(
        family=names.FAMILY,
        table=names.TABLE,
        chain=chain,
        handle=handle,
        comment=comment,
        packets=packets,
        bytes=0,
        expr=[{verdict: None}],
    )


@pytest.fixture
def nftf(monkeypatch):
    fake = FakeNft()
    monkeypatch.setattr(fn.nft, "apply", fake.apply)
    monkeypatch.setattr(fn.nft, "list_chain", fake.list_chain)
    monkeypatch.setattr(fn.nft, "table_rules", fake.table_rules)
    return fake


@pytest.fixture
def fm(monkeypatch):
    monkeypatch.setattr(FirewallManager, "enabled", property(lambda self: True))

    monkeypatch.setattr(fn.audit_logger, "log_security_event", AsyncMock())
    mgr = FirewallManager()
    mgr.zones = {
        "trusted": ZoneConfig(
            zone_name="trusted",
            interface="br-trusted",
            subnet="192.168.20.0/24",
            inter_zone_access={"guest": True, "ghost": True},
            flat_mode_ip_start="192.168.1.100",
            flat_mode_ip_end="192.168.1.150",
        ),
        "guest": ZoneConfig(
            zone_name="guest",
            interface="br-guest",
            subnet="192.168.30.0/24",
            inter_zone_access={"trusted": False},
            internet_access=False,
            flat_mode_ip_start="192.168.1.151",
            flat_mode_ip_end="192.168.1.199",
        ),
        "iot": ZoneConfig(
            zone_name="iot",
            interface="bad iface",
            subnet="10.0.0.0/24",
            inter_zone_access={"trusted": False},
        ),
    }
    return mgr


def _rule(rule_id="r1", **kw):
    base = {
        "rule_id": rule_id,
        "chain": FirewallChain.FORWARD,
        "action": FirewallAction.ACCEPT,
        "created_at": datetime.now(UTC),
        "created_by": "t",
    }
    base.update(kw)
    return FirewallRule(**base)


class TestRenderers:
    def test_render_rule_variants(self):
        text = fn.render_rule(
            _rule(source_ip="192.168.1.5", protocol="tcp", dest_port="443"), "hi"
        )
        assert text.startswith("meta nfproto ipv4 ")
        assert "ip saddr 192.168.1.5" in text and "tcp dport 443" in text
        mac_only = fn.render_rule(
            _rule(source_mac=MAC, interface_out="br-lan", protocol="icmp"), ""
        )
        assert "meta nfproto" not in mac_only
        assert "meta l4proto icmp" in mac_only
        v6 = fn.render_rule(
            _rule(
                source_ip="fd00::1",
                family="ipv6",
                action=FirewallAction.REJECT,
                interface_in="br-lan",
                protocol="udp",
                source_port="53",
            ),
            "",
        )
        assert "ip6 saddr fd00::1" in v6 and "reject with icmpx" in v6

    @pytest.mark.parametrize(
        "kw",
        [
            {"source_ip": "fd00::1"},
            {"source_ip": "192.168.1.5", "family": "ipv6"},
            {"source_mac": MAC, "dest_port": "80"},
            {"source_mac": MAC, "protocol": "gre"},
        ],
    )
    def test_render_rule_invalid(self, kw):
        with pytest.raises(ValueError):
            fn.render_rule(_rule(**kw), "")

    def test_rule_chain_and_comment(self):
        assert fn.rule_chain(_rule(chain=FirewallChain.INPUT)) == fn.FW_INPUT_RULES
        assert fn.rule_chain(_rule()) == fn.FW_FORWARD_RULES
        assert (
            fn.rule_chain(_rule(action=FirewallAction.DROP)) == fn.FW_FORWARD_DROP_RULES
        )
        with pytest.raises(ValueError):
            fn.rule_chain(_rule(chain=FirewallChain.OUTPUT))
        assert fn.rule_comment("x", "text") == "gadnet:x:text"
        assert fn.rule_comment("x", "y" * 200) == "gadnet:x"
        with pytest.raises(ValueError):
            fn.rule_comment("z" * 130, "")

    def test_dns_renderers(self):
        rules = fn.render_dns_dnat(
            router_ip="192.168.1.1",
            client_ifaces=("br-lan",),
            front_port=5335,
            force=True,
            ipv6=True,
        )
        assert len(rules) == 6
        assert "dnat ip to 192.168.1.1:5335" in rules[0]
        assert 'iifname "br-lan"' in rules[0]
        assert "redirect to :5335" in rules[-1]
        off = fn.render_dns_dnat(
            router_ip="192.168.1.1",
            client_ifaces=("br-lan",),
            front_port=None,
            force=True,
            ipv6=False,
        )
        assert len(off) == 2 and "192.168.1.1:53" in off[0]
        assert (
            fn.render_dns_front_accept(
                client_ifaces=("br-lan",), front_port=None, ipv6=False
            )
            == []
        )
        accept = fn.render_dns_front_accept(
            client_ifaces=("br-lan",), front_port=5335, ipv6=False
        )
        assert len(accept) == 2 and "ct status dnat" in accept[0]

    def test_doh_block(self):
        rules = fn.render_doh_block(
            ipv4_list=["1.1.1.1", "1.0.0.0/31", "bogus"],
            ipv6_list=["2606:4700::1111"],
            per_zone_ifaces=[("guest", "br-guest")],
            ipv6=True,
            block_doq=True,
        )
        assert len(rules) == 8
        assert all('iifname "br-guest"' in r for r in rules)
        assert any("zone=guest" in r for r in rules)
        glob = fn.render_doh_block(
            ipv4_list=["1.1.1.1"],
            ipv6_list=[],
            per_zone_ifaces=[],
            ipv6=False,
            block_doq=False,
        )
        assert len(glob) == 3

    def test_unzoned(self):
        chain = fn.render_unzoned_chain([("192.168.1.50", MAC), ("bad", MAC)])
        assert len(chain) == 5
        assert chain[-1] == "meta nfproto ipv4 counter drop"
        assert fn.render_unzoned_exempt("x", MAC) is None
        dispatch = fn.render_unzoned_dispatch(
            [("192.168.1.2", "192.168.1.9")], "br-lan"
        )
        assert "192.168.1.2-192.168.1.9" in dispatch[0]

    def test_ddos(self):
        chains = fn.render_ddos()
        assert set(chains) >= {fn.FW_INPUT_DDOS}
        assert all(isinstance(r, str) for rules in chains.values() for r in rules)


class TestChainWrites:
    async def test_write_chains_and_batch(self, nftf):
        await fn.write_chains({"GADNET_X": ["counter accept"]})
        assert "add rule" in nftf.applied[-1]
        assert fn.in_batch() is False
        async with fn.batch(flush=["GADNET_Y"]) as b:
            assert fn.in_batch() is True
            await fn.write_chains({"GADNET_Z": ["counter drop"]})
            await fn.upsert_rule(fn.FW_INPUT_RULES, "gadnet:a", "counter accept", 2.0)
            await fn.upsert_rule(fn.FW_INPUT_RULES, "gadnet:b", "counter drop", 1.0)
            assert await fn.delete_rule(fn.FW_INPUT_RULES, "gadnet:b") == 1
            assert await fn.delete_rule(fn.FW_INPUT_RULES, "gadnet:none") == 0
            assert "GADNET_Z" in b.chains
        script = nftf.applied[-1]
        assert "flush chain inet gadnet GADNET_Y" in script
        input_rules = [
            line
            for line in script.splitlines()
            if f"add rule inet gadnet {fn.FW_INPUT_RULES}" in line
        ]
        assert input_rules == [
            f"add rule inet gadnet {fn.FW_INPUT_RULES} counter accept"
        ]
        assert "add rule inet gadnet GADNET_Z counter drop" in script

    async def test_upsert_and_delete_live(self, nftf):
        nftf.chains[fn.FW_INPUT_RULES] = [
            _live(fn.FW_INPUT_RULES, 7, "gadnet:r1:old"),
            _live(fn.FW_INPUT_RULES, 8, "gadnet:r10"),
        ]
        await fn.upsert_rule(fn.FW_INPUT_RULES, "gadnet:r1", "counter accept", 1.0)
        script = nftf.applied[-1]
        assert "handle 7" in script and "handle 8" not in script
        assert "insert rule" in script
        assert await fn.delete_rule(fn.FW_INPUT_RULES, "gadnet:r10") == 1
        assert await fn.delete_rule(fn.FW_INPUT_RULES, "gadnet:none") == 0

    async def test_record_ids_lookup(self, nftf):
        nftf.chains[fn.FW_FORWARD_RULES] = [_live(fn.FW_FORWARD_RULES, 3, "gadnet:x")]
        out = await fn.nft_rules_for_record_ids(["x", "y"])
        assert [r.handle for r in out["x"]] == [3]
        assert out["y"] == []


class TestMixinRules:
    async def test_apply_and_remove(self, fm, nftf):
        assert await fm._apply_rule(_rule(source_mac=MAC, comment="hello")) is True
        assert "gadnet:r1:hello" in nftf.applied[-1]
        assert await fm._remove_rule_locked(_rule(source_mac=MAC)) is True
        assert await fm._apply_rule(_rule()) is False
        assert await fm._remove_rule_locked(_rule()) is False
        bad_chain = _rule(chain=FirewallChain.OUTPUT, source_mac=MAC)
        assert await fm._apply_rule(bad_chain) is False
        assert await fm._remove_rule_locked(bad_chain) is False
        fm._max_operations_per_minute = 0
        assert await fm._apply_rule(_rule(source_mac=MAC)) is False

    async def test_nft_errors(self, fm, nftf):
        nftf.fail = True
        nftf.chains[fn.FW_FORWARD_RULES] = [_live(fn.FW_FORWARD_RULES, 1, "gadnet:r1")]
        assert await fm._apply_rule(_rule(source_mac=MAC)) is False
        assert await fm._remove_rule_locked(_rule(source_mac=MAC)) is False

    def test_rule_is_owned(self):
        assert FirewallManager._nft_rule_is_owned(_live(fn.FW_INPUT_RULES, 1, "x")) is (
            fn.FW_INPUT_RULES in fn.OWNED_CHAINS
        )
        assert FirewallManager._nft_rule_is_owned(_live("OTHER", 1, "x")) is False

    async def test_statistics(self, fm, nftf, tmp_path, monkeypatch):
        nftf.chains["c1"] = [
            _live("c1", 1, "x", "accept", 5),
            _live("c1", 2, "y", "drop", 3),
            _live("c2", 3, "z", "return", 1),
        ]
        counter = tmp_path / "count"
        counter.write_text("12")
        monkeypatch.setattr(
            fn, "open", lambda *a, **k: builtins.open(counter), raising=False
        )
        stats = await fm.get_statistics()
        assert stats["rules"]["total"] == 3
        assert stats["packets"] == {"accepted": 5, "dropped": 3, "rejected": 0}
        assert stats["connections"]["active"] == 12
        monkeypatch.setattr(fn.nft, "table_rules", AsyncMock(side_effect=RuntimeError))
        assert await fm.get_statistics() == {}

    async def test_restore(self, fm, nftf, tmp_path):
        assert await fm.restore_rules(str(tmp_path / "none")) is False
        ipt = tmp_path / "rules.v4"
        ipt.write_text("*filter\nCOMMIT\n")
        assert await fm.restore_rules(str(ipt)) is False
        script = tmp_path / "rules.nft"
        script.write_text("add chain inet gadnet X\n")
        assert await fm.restore_rules(str(script)) is True
        assert nftf.applied[-1] == "add chain inet gadnet X\n"
        nftf.fail = True
        assert await fm.restore_rules(str(script)) is False

    async def test_ddos(self, fm, nftf):
        assert await fm.add_ddos_protection() is True
        nftf.fail = True
        assert await fm.add_ddos_protection() is False


class TestMixinZones:
    async def test_zone_rules_vlan_and_flat(self, fm, nftf, monkeypatch):
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: False)
        await fm._apply_zone_rules()
        script = nftf.applied[-1]
        assert "gadnet:fw:zone:trusted" in script
        assert "gadnet:fw:zone:guest" not in script
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: True)
        await fm._apply_zone_rules()
        assert "gadnet:fw:zone:" not in nftf.applied[-1]

    def test_interzone_rules(self, fm):
        rules = fm._nft_interzone_rules()
        assert any(
            'iifname "br-trusted" oifname "br-guest" counter accept' in r for r in rules
        )
        assert any(
            'iifname "br-guest" oifname "br-trusted" counter drop' in r for r in rules
        )
        implicit = [r for r in rules if "implicit" in r]
        assert implicit == []

    def test_flat_rules(self, fm, monkeypatch):
        monkeypatch.setattr(
            FirewallManager, "_nft_ipv6_enabled", staticmethod(lambda: True)
        )
        rules = fm._nft_flat_rules()
        assert (
            "ip saddr 192.168.1.151-192.168.1.199 ip daddr 192.168.1.100-192.168.1.150"
            in rules[0]
        )
        assert "flat-implicit-drop-v6" in rules[-1]

    async def test_inter_zone_apply(self, fm, nftf, monkeypatch):
        log_event = AsyncMock()
        monkeypatch.setattr(fn.audit_logger, "log_event", log_event, raising=False)
        monkeypatch.setattr(
            FirewallManager, "_nft_ipv6_enabled", staticmethod(lambda: True)
        )
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: True)
        await fm._nft_apply_inter_zone_rules()
        assert "flat-implicit-drop" in nftf.applied[-1]
        log_event.assert_awaited_once()
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: False)
        await fm._nft_apply_inter_zone_rules()
        assert "gadnet:fw:interzone" in nftf.applied[-1]


class TestMixinDns:
    async def test_dns_policy_front_body(self, fm, nftf, monkeypatch):
        monkeypatch.setattr(fm, "_dns_front_port", lambda: 5335)
        assert (
            await fm._nft_apply_dns_policy_front_rules("192.168.1.1", "eth0", True, "")
            == 5335
        )
        assert "192.168.1.1:5335" in nftf.applied[-1]
        assert (
            await fm._nft_apply_dns_policy_front_rules(
                "192.168.1.1", "eth0", False, "front down"
            )
            == 53
        )

    async def test_force_routing_and_doh(self, fm, nftf, monkeypatch):
        doh = AsyncMock(side_effect=RuntimeError("x"))
        monkeypatch.setattr(fm, "_apply_doh_block_rules", doh)
        await fm._nft_apply_dns_force_routing_rules("192.168.1.1", "eth0", 5335, True)
        doh.assert_awaited_once_with("eth0")

    async def test_doh_block_chain(self, fm, nftf, monkeypatch):
        monkeypatch.setattr(
            fm, "_resolve_doh_block_zones", AsyncMock(return_value=([], []))
        )
        await fm._nft_apply_doh_block_rules()
        assert "FW-HIGH-02 doh-block" in nftf.applied[-1]
        details = fn.audit_logger.log_security_event.await_args.kwargs["details"]
        assert details["mode"] == "global"
        monkeypatch.setattr(
            fm,
            "_resolve_doh_block_zones",
            AsyncMock(return_value=(["guest"], [("guest", "br-guest")])),
        )
        fn.audit_logger.log_security_event.side_effect = RuntimeError("audit")
        await fm._nft_apply_doh_block_rules()
        assert 'iifname "br-guest"' in nftf.applied[-1]

    async def test_doh_block_disabled(self, fm, nftf, monkeypatch):
        cfg = SimpleNamespace(dns=SimpleNamespace(ZT_BLOCK_PUBLIC_DOH=False))
        monkeypatch.setattr(fn, "get_config", lambda: cfg)
        await fm._nft_apply_doh_block_rules()
        assert "FW-HIGH-02" not in nftf.applied[-1]
        assert FirewallManager._nft_force_dns() is False
        assert FirewallManager._nft_ipv6_enabled() is False
        monkeypatch.setattr(fn, "get_config", MagicMock(side_effect=RuntimeError()))
        assert FirewallManager._nft_force_dns() is False
        assert FirewallManager._nft_ipv6_enabled() is False

    async def test_base_rules(self, fm, nftf, monkeypatch):
        monkeypatch.setattr(
            fwmod, "resolve_network_mode", AsyncMock(return_value="vlan")
        )
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: False)
        monkeypatch.setattr(
            "api.core.admin_state.pre_admin_access_confirmed",
            AsyncMock(side_effect=RuntimeError),
        )
        monkeypatch.setattr(
            fm,
            "_apply_dns_policy_front_rules",
            AsyncMock(return_value=5335),
        )
        force = AsyncMock()
        monkeypatch.setattr(fm, "_apply_dns_force_routing_rules", force)
        await fm._nft_apply_base_rules()
        assert any("gadnet:fw:base" in s for s in nftf.applied)
        assert force.await_args.args[3] == 5335

    @pytest.mark.parametrize("flat", [False, True])
    async def test_unknown_admin_state_keeps_stage2_restrictions(
        self, fm, nftf, monkeypatch, flat
    ):
        monkeypatch.setattr(fwmod, "resolve_network_mode", AsyncMock())
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: flat)
        monkeypatch.setattr(
            "api.core.admin_state.pre_admin_access_confirmed",
            AsyncMock(side_effect=RuntimeError("admin state unavailable")),
        )
        household = AsyncMock()
        guard = AsyncMock()
        monkeypatch.setattr(fm, "_nft_apply_household_inputs", household)
        monkeypatch.setattr(fm, "_apply_unzoned_source_guard", guard)
        monkeypatch.setattr(
            fm, "_apply_dns_policy_front_rules", AsyncMock(return_value=53)
        )
        monkeypatch.setattr(fm, "_apply_dns_force_routing_rules", AsyncMock())

        await fm._nft_apply_base_rules()

        household.assert_awaited_once_with(admin_exists=True, flat=flat)
        if flat:
            guard.assert_awaited_once()

    async def test_base_rules_flat_admin(self, fm, nftf, monkeypatch):
        monkeypatch.setattr(
            fwmod, "resolve_network_mode", AsyncMock(return_value="flat")
        )
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: True)
        monkeypatch.setattr(
            "api.core.admin_state.pre_admin_access_confirmed",
            AsyncMock(return_value=False),
        )
        guard = AsyncMock()
        monkeypatch.setattr(fm, "_apply_unzoned_source_guard", guard)
        monkeypatch.setattr(
            fm, "_apply_dns_policy_front_rules", AsyncMock(return_value=5335)
        )
        monkeypatch.setattr(fm, "_apply_dns_force_routing_rules", AsyncMock())
        await fm._nft_apply_base_rules()
        guard.assert_awaited_once()
        monkeypatch.setattr(
            fwmod, "resolve_network_mode", AsyncMock(side_effect=RuntimeError())
        )
        with pytest.raises(RuntimeError):
            await fm._nft_apply_base_rules()


class TestMixinUnzonedAndInit:
    async def test_unzoned_guard_and_exempt(self, fm, nftf, fake_db):
        await fm._nft_apply_unzoned_guard([("192.168.1.2", "192.168.1.9")])
        assert names.UNZONED_SRC in nftf.applied[-1]
        assert await fm._nft_exempt_unzoned_source("bad", MAC) is False
        assert await fm._nft_exempt_unzoned_source("192.168.1.50", MAC) is False
        nftf.chains[names.UNZONED_SRC] = [_live(names.UNZONED_SRC, 1, "other")]
        assert await fm._nft_exempt_unzoned_source("192.168.1.50", MAC) is True
        assert "insert rule" in nftf.applied[-1]
        tag = f"{fn.unzoned_exempt_tag('192.168.1.50')}:{MAC}"
        nftf.chains[names.UNZONED_SRC].append(_live(names.UNZONED_SRC, 2, tag))
        before = len(nftf.applied)
        assert await fm._nft_exempt_unzoned_source("192.168.1.50", MAC) is True
        assert len(nftf.applied) == before
        assert await fm._nft_unexempt_unzoned_source("192.168.1.50") == 1
        assert "handle 2" in nftf.applied[-1]
        assert await fm._nft_unexempt_unzoned_source("192.168.1.77") == 0
        assert await fm._nft_unexempt_unzoned_source("bad") == 0

    async def test_initialize(self, fm, nftf, monkeypatch):
        monkeypatch.setattr(
            fwmod, "resolve_network_mode", AsyncMock(return_value="vlan")
        )
        for name in (
            "_apply_base_rules",
            "_apply_zone_rules",
            "_apply_inter_zone_rules",
            "_replay_netmap_rules",
            "_replay_persisted_rules",
        ):
            monkeypatch.setattr(fm, name, AsyncMock())
        monkeypatch.setattr(fm, "assert_inter_zone_symmetry", lambda: None)
        monkeypatch.setattr(fm, "_count_installed_rules", AsyncMock(return_value=9))
        await fm._nft_initialize_firewall()
        details = fn.audit_logger.log_security_event.await_args.kwargs["details"]
        assert details == {
            "ipv4_rules": 9,
            "ipv6_rules": 9,
            "rolled_back": False,
            "backend": "nftables",
        }
        fm._apply_zone_rules.side_effect = RuntimeError("boom")
        with pytest.raises(NetworkError):
            await fm._nft_initialize_firewall()
        fm._apply_zone_rules.side_effect = NetworkError("direct")
        with pytest.raises(NetworkError):
            await fm._nft_initialize_firewall()
