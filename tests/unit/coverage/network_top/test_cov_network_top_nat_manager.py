from __future__ import annotations

import builtins
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.core.exceptions import NetworkError
from api.network import nat_manager as natmod
from api.network.nat_manager import NATManager, NATRule, NATType


class Exec:

    def __init__(self):
        self.calls: list[list[str]] = []
        self.check_rc = 1
        self.rc = 0
        self.stdout = ""
        self.fail_prefix: list[str] | None = None

    async def __call__(self, cmd, command_type=None, ignore_errors=False, **_kw):
        self.calls.append(list(cmd))
        if self.fail_prefix and cmd[: len(self.fail_prefix)] == self.fail_prefix:
            return SimpleNamespace(return_code=1, stdout="", stderr="no")
        if "-C" in cmd:
            return SimpleNamespace(return_code=self.check_rc, stdout="", stderr="")
        return SimpleNamespace(return_code=self.rc, stdout=self.stdout, stderr="err")


@pytest.fixture
def ex(monkeypatch):
    fake = Exec()
    monkeypatch.setattr(natmod.CommandExecutor, "execute_validated_command", fake)
    return fake


@pytest.fixture
def iptables_mode(monkeypatch):
    pass


@pytest.fixture
def nft_mode(monkeypatch):

    scripts: list[str] = []

    async def apply(script):
        scripts.append(script.render())

    monkeypatch.setattr(natmod.nft, "apply", apply)
    return scripts


@pytest.fixture
def nm():
    mgr = NATManager()
    mgr._iptables_cmd = "iptables"
    return mgr


def _dnat(**kw):
    base = {
        "name": "web",
        "nat_type": NATType.DNAT,
        "destination_port": 8080,
        "protocol": "tcp",
        "translated_address": "192.168.1.50",
        "translated_port": 80,
        "in_interface": "eth0",
        "destination_address": "203.0.113.5",
    }
    base.update(kw)
    return NATRule(**base)


class TestModel:
    def test_round_trip(self):
        rule = _dnat()
        data = rule.to_dict()
        assert data["nat_type"] == "DNAT"
        assert NATRule.from_dict(data) == rule

    def test_internal_subnet(self, nm):
        assert nm._get_internal_subnet_for_ip("192.168.1.50") == "192.168.1.0/24"


class TestIptablesBackend:

    async def test_setup_chains_nft_noop(self, nm, ex, nft_mode):
        await nm.setup_nat_chains()
        assert ex.calls == []

    async def test_remove_rule_db_failure(self, nm, ex, fake_db, iptables_mode):
        nm.rules["x"] = NATRule(name="x", nat_type=NATType.MASQUERADE)
        fake_db.fail.add("delete")
        with pytest.raises(NetworkError):
            await nm.remove_rule("x")

    async def test_execute_command_paths(self, nm, ex):
        ex.stdout = " out \n"
        assert await nm._execute_command(["x"], return_output=True) == "out"
        assert await nm._execute_command(["x"]) is None
        ex.rc = 2
        with pytest.raises(Exception, match="non-zero"):
            await nm._execute_command(["x"])
        assert await nm._execute_command(["x"], check=False) is None

    async def test_sysctl_fallback(self, nm, ex, tmp_path, monkeypatch):
        ex.rc = 1
        target = tmp_path / "v"
        monkeypatch.setattr(
            natmod,
            "open",
            lambda p, mode="r": builtins.open(target, mode),
            raising=False,
        )
        await nm._set_sysctl("net.netfilter.x", "5")
        assert target.read_text() == "5"
        monkeypatch.setattr(
            natmod, "open", MagicMock(side_effect=OSError("ro")), raising=False
        )
        await nm._set_sysctl("net.netfilter.x", "6")

    async def test_connection_tracking(self, nm, monkeypatch):
        commands = AsyncMock()
        monkeypatch.setattr(nm, "_execute_command", commands)
        setter = AsyncMock()
        monkeypatch.setattr(nm, "_set_sysctl", setter)
        await nm.enable_connection_tracking()
        assert [c.args[0][1] for c in commands.await_args_list] == [
            "nf_conntrack",
            "nf_conntrack_ipv4",
            "nf_nat",
        ]
        params = dict(c.args for c in setter.await_args_list)
        assert params["net.netfilter.nf_conntrack_tcp_loose"] == "0"
        commands.side_effect = RuntimeError("x")
        await nm.enable_connection_tracking()

    async def test_initialize(self, nm, monkeypatch):
        for name in (
            "load_rules",
            "setup_nat_chains",
            "apply_all_rules",
            "enable_connection_tracking",
        ):
            monkeypatch.setattr(nm, name, AsyncMock())
        await nm.initialize()
        assert nm._initialized is True
        nm.setup_nat_chains.side_effect = RuntimeError("x")
        with pytest.raises(NetworkError):
            await nm.initialize()


class TestLoadAndStats:
    async def test_load_rules(self, nm, fake_db):
        good = NATRule(name="a", nat_type=NATType.MASQUERADE)
        fake_db.store["nat_rules:a"] = json.dumps(good.to_dict())
        fake_db.store["nat_rules:b"] = NATRule(
            name="b", nat_type=NATType.SNAT
        ).to_dict()
        fake_db.store["nat_rules:c"] = "{bad"
        fake_db.store["nat_rules:d"] = None
        await nm.load_rules()
        assert set(nm.rules) == {"a", "b"}
        assert nm._rules_loaded is True

    async def test_load_rules_listing_error(self, nm, monkeypatch, fake_db):
        monkeypatch.setattr(fake_db, "keys", AsyncMock(side_effect=RuntimeError()))
        await nm.load_rules()
        assert nm._rules_loaded is False

    async def test_statistics(self, nm, tmp_path, monkeypatch):
        files = {"nf_conntrack_count": "50", "nf_conntrack_max": "200"}

        def fake_open(path, mode="r"):
            target = tmp_path / path.rsplit("/", 1)[-1]
            target.write_text(files[target.name])
            return builtins.open(target, mode)

        monkeypatch.setattr(natmod, "open", fake_open, raising=False)
        nm.rules = {
            "a": NATRule(name="a", nat_type=NATType.SNAT),
            "b": NATRule(name="b", nat_type=NATType.SNAT, enabled=False),
            "c": NATRule(name="c", nat_type=NATType.DNAT),
        }
        stats = await nm.get_statistics()
        assert stats["enabled_rules"] == 2
        assert stats["rules_by_type"] == {"SNAT": 2, "DNAT": 1}
        assert stats["connection_tracking"]["percentage"] == 25.0
        monkeypatch.setattr(
            natmod, "open", MagicMock(side_effect=OSError()), raising=False
        )
        stats = await nm.get_statistics()
        assert stats["connection_tracking"]["percentage"] == 0
        nm.rules = {"x": None}
        assert await nm.get_statistics() == {}

    def test_singleton(self, monkeypatch):
        monkeypatch.setattr(natmod, "_nat_manager_instance", None)
        first = natmod.get_nat_manager()
        assert natmod.get_nat_manager() is first


class TestNftBackend:
    def test_rule_text_variants(self):
        masq = NATRule(
            name="m",
            nat_type=NATType.MASQUERADE,
            source_address="192.168.1.0/24",
            out_interface="eth0",
        )
        chain, body = NATManager._nft_rule_text(masq)
        assert chain == "GADNET_MASQUERADE"
        assert "ip saddr 192.168.1.0/24" in body and "masquerade" in body
        chain, body = NATManager._nft_rule_text(_dnat())
        assert chain == "GADNET_DNAT"
        assert "th dport 8080" in body and "dnat ip to 192.168.1.50:80" in body
        chain, body = NATManager._nft_rule_text(
            _dnat(
                translated_address="fd00::5",
                destination_address=None,
                destination_port=None,
                protocol="udp",
                in_interface=None,
            )
        )
        assert "dnat ip6 to [fd00::5]:80" in body
        assert "meta l4proto udp" in body
        snat = NATRule(
            name="s",
            nat_type=NATType.SNAT,
            source_address="10.0.0.0/8",
            out_interface="eth0",
            translated_address="203.0.113.9",
        )
        assert NATManager._nft_rule_text(snat)[0] == "GADNET_SNAT"
        assert (
            NATManager._nft_rule_text(NATRule(name="r", nat_type=NATType.REDIRECT))
            is None
        )

    @pytest.mark.parametrize(
        "rule",
        [
            NATRule(name="d", nat_type=NATType.DNAT),
            NATRule(name="s", nat_type=NATType.SNAT),
            NATRule(
                name="p",
                nat_type=NATType.DNAT,
                translated_address="192.168.1.2",
                translated_port=80,
                protocol="icmp",
            ),
        ],
    )
    def test_rule_text_invalid(self, rule):
        with pytest.raises(ValueError):
            NATManager._nft_rule_text(rule)

    def test_port_match(self):
        assert NATManager._nft_port_match("tcp", None) == ""
        with pytest.raises(ValueError):
            NATManager._nft_port_match("icmp", 80)

    async def test_render_chains(self, nm, fake_db, nft_mode):
        nm._rules_loaded = True
        nm.rules = {
            "d": _dnat(name="d"),
            "bad": NATRule(name="bad", nat_type=NATType.SNAT),
            "off": NATRule(name="off", nat_type=NATType.MASQUERADE, enabled=False),
        }
        await nm.apply_all_rules()
        script = nft_mode[0]
        assert "flush chain" in script
        assert "gadnet:hairpin_d" in script
        assert "jump GADNET_MASQUERADE" in script
        assert "gadnet:off" not in script
        assert "gadnet:bad" not in script

    async def test_masquerade_nft_and_rollback(
        self, nm, fake_db, nft_mode, monkeypatch
    ):
        rule = await nm.add_masquerade_rule("wan", "eth0")
        assert nm._rules_loaded is True
        assert "gadnet:wan" in nft_mode[-1]
        assert "nat_rules:wan" in fake_db.store

        async def fail(_script):
            raise RuntimeError("nft refused")

        monkeypatch.setattr(natmod.nft, "apply", fail)
        with pytest.raises(NetworkError):
            await nm.add_masquerade_rule("wan", "eth1")
        assert nm.rules["wan"] is rule
        with pytest.raises(NetworkError):
            await nm.add_masquerade_rule("new", "eth1")
        assert "new" not in nm.rules
        assert await nm.remove_rule("wan") is True
        assert "nat_rules:wan" not in fake_db.store
        await nm.apply_all_rules()
