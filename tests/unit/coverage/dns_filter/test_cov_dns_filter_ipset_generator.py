import importlib
import re
import socket
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from api.network.dns_filter.models import ConditionalRule, ConditionalRuleMode

dig = importlib.import_module("api.network.dns_filter.dnsmasq_ipset_generator")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(dig, "DNSMASQ_IPSET_CONF", str(tmp_path / "cond.conf"))
    monkeypatch.setattr(dig, "DNSMASQ_IPSET_PUSH_CONF", str(tmp_path / "push.conf"))
    monkeypatch.setattr(dig, "DNSMASQ_IPSET_BROWSER_OS_CONF", str(tmp_path / "os.conf"))

    async def _write(path, content, **kw):
        Path(path).write_text(content, newline="\n")
        return True

    monkeypatch.setattr(dig, "atomic_write", _write)
    applied: list = []

    async def _apply(script):
        applied.append(script)

    monkeypatch.setattr(dig.nft, "apply", _apply)

    return type("Env", (), {"applied": applied, "tmp": tmp_path})


def _rule(name, blocked, trigger=(), mode=ConditionalRuleMode.TRIGGERED, enabled=True):
    return ConditionalRule(
        name=name,
        blocked_domains=list(blocked),
        trigger_domains=list(trigger),
        mode=mode,
        enabled=enabled,
    )


def test_line_splitting_and_names(monkeypatch):
    domains = [f"d{i}.example" for i in range(200)]
    lines = dig._ipset_lines(domains, "A,B")
    assert len(lines) > 1 and all(len(line) <= 900 for line in lines)
    assert sum(line.count(".example") for line in lines) == 200
    assert dig._build_ipset_name("abcd-ef12-3456", is_v6=True) == "G_COND_V6_abcdef12"

    nft_lines = dig._set_lines(["a.example"], "S4", "S6")
    assert nft_lines[0].startswith(
        "nftset=/a.example/4#inet#gadnet#S4,6#inet#gadnet#S6"
    )
    assert dig.nft_set_spec("G_COND_V4_x") == ("ipv4_addr", ("interval",))
    assert dig.nft_set_spec("G_COND_V6_x", True)[0] == "ipv6_addr"


def test_expand_interval():
    assert dig._expand_interval("10.0.0.1-10.0.0.3") == [
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.3",
    ]
    assert dig._expand_interval("10.0.0.0-10.0.9.0") == ["10.0.0.0-10.0.9.0"]
    assert dig._expand_interval("10.0.0.4/31") == ["10.0.0.4", "10.0.0.5"]
    assert dig._expand_interval("10.0.0.7/32") == ["10.0.0.7"]
    assert dig._expand_interval("10.0.0.0/16") == ["10.0.0.0/16"]
    assert dig._expand_interval("garbage-x") == ["garbage-x"]


async def test_nft_backend_paths(env, monkeypatch):

    await dig.ensure_ipset_exists("G_COND_V4_aa")
    assert len(env.applied) == 1
    assert await dig.add_ipset_member("G_COND_V6_aa", "fd00::1") is True
    assert await dig.add_ipset_member("G_COND_V4_aa", "not an ip") is False
    monkeypatch.setattr(dig.nft, "list_set", AsyncMock(return_value={"x": 1}))
    monkeypatch.setattr(
        dig.nft, "element_values", lambda info: ["10.0.0.4/31", "10.0.0.5", "1.1.1.1"]
    )
    assert await dig.get_ipset_members("G_COND_V4_aa") == [
        "10.0.0.4",
        "10.0.0.5",
        "1.1.1.1",
    ]
    monkeypatch.setattr(
        dig.nft, "list_set", AsyncMock(side_effect=RuntimeError("no set"))
    )
    assert await dig.get_ipset_members("G_COND_V4_aa") == []

    async def _fail(script):
        raise RuntimeError("nft rejected")

    monkeypatch.setattr(dig.nft, "apply", _fail)
    await dig.ensure_ipset_exists("G_COND_V4_bb")
    assert await dig._nft_add_members({"S4": ["1.2.3.4"]}, label="t") == 0
    assert await dig._nft_add_members({"S4": ["bad"], "S6": []}, label="t") == 0


async def test_sync_dnsmasq_ipsets(env):
    rules = [
        _rule("a", ["anydesk.com"], ["bank.example", "anydesk.com", "shared.example"]),
        _rule("b", ["shared.example"], mode=ConditionalRuleMode.ALWAYS),
        _rule("off", ["x.example"], enabled=False),
        _rule("empty", []),
    ]
    assert await dig.sync_dnsmasq_ipsets(rules) is True
    text = (env.tmp / "cond.conf").read_text()
    assert "nftset=/anydesk.com/4#inet#gadnet#G_COND_V4_" in text
    trigger = "/bank.example/4#inet#gadnet#G_TRIG_V4,6#inet#gadnet#G_TRIG_V6"
    assert trigger in text
    assert not re.search(r"shared\.example/[^\n]*G_TRIG", text)
    assert await dig.sync_dnsmasq_ipsets(rules) is False

    async def _broken(path, content, **kw):
        raise OSError("ro")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(dig, "atomic_write", _broken)
        assert await dig.sync_dnsmasq_ipsets([]) is False


async def test_push_and_os_allow_configs(env, monkeypatch):
    assert await dig.sync_push_service_ipsets(["fcm.googleapis.com"]) is True
    assert "G_PUSH_V4" in (env.tmp / "push.conf").read_text()
    assert await dig.sync_push_service_ipsets(["fcm.googleapis.com"]) is False
    assert await dig.sync_push_service_ipsets([]) is True
    assert await dig.sync_os_allowlist_ipsets(["time.example"]) is True
    assert await dig.sync_os_allowlist_ipsets(["time.example"]) is False
    assert await dig.sync_os_allowlist_ipsets([]) is True

    async def _broken(path, content, **kw):
        raise OSError("ro")

    monkeypatch.setattr(dig, "atomic_write", _broken)
    assert await dig.sync_push_service_ipsets(["a.example"]) is False
    assert await dig.sync_os_allowlist_ipsets(["a.example"]) is False


class _Loop:
    def __init__(self, answers):
        self.answers = answers

    async def getaddrinfo(self, host, port, type=None, proto=None):
        value = self.answers[host]
        if isinstance(value, BaseException):
            raise value
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in value]


async def test_warm_seed_counts_unique_addresses(env, monkeypatch):
    import asyncio

    loop = _Loop(
        {
            "a.example": ["1.1.1.1", "2001:db8::1"],
            "b.example": ["1.1.1.1"],
            "slow.example": TimeoutError(),
            "bad.example": OSError("nxdomain"),
        }
    )
    monkeypatch.setattr(asyncio, "get_event_loop", lambda: loop)
    assert await dig._warm_seed_sets([], v4="A", v6="B", label="x") == 0
    added = await dig.warm_seed_push_ipsets(
        ["a.example", "b.example", "slow.example", "bad.example"]
    )
    assert added == 2
    seeded = env.applied[-1].render()
    assert "G_PUSH_V4 { 1.1.1.1" in seeded and "G_PUSH_V6 { 2001:db8::1" in seeded
    added = await dig.warm_seed_os_allowlist_ipsets(
        ["b.example"], ["17.0.0.0/8", "2620:149::/32"]
    )
    assert added == 3


async def test_warm_seed_nft_backend(env, monkeypatch):
    import asyncio

    monkeypatch.setattr(
        asyncio, "get_event_loop", lambda: _Loop({"a.example": ["1.1.1.1"]})
    )
    assert await dig.warm_seed_push_ipsets(["a.example"]) == 1
    added = await dig.warm_seed_os_allowlist_ipsets(
        [], ["17.0.0.0/8", "2620:149::/32", "x/y"]
    )
    assert added == 2
