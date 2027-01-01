from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.firewall_terminal as ft
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus


@pytest.mark.parametrize(
    "command,argv",
    [
        ("ip -4 addr", ["ip", "-4", "addr"]),
        ("ip neighbour ls br-lan", ["ip", "neigh", "show", "br-lan"]),
        (
            "ip route show table main dev br-lan",
            ["ip", "route", "show", "table", "main", "dev", "br-lan"],
        ),
        ("tc qdisc ls dev eth0 root", ["tc", "qdisc", "show", "dev", "eth0", "root"]),
    ],
)
def test_valid_commands(command, argv):
    ok, err, parts = ft.validate_terminal_command(command)
    assert (ok, err) == (True, "")
    assert parts == argv


@pytest.mark.parametrize(
    "command,fragment",
    [
        ("   ", "Empty"),
        ("nft list ruleset; reboot", "blocked character"),
        ("rm -rf /", "not allowed"),
        ("iptables -L", "native nftables"),
        ("iptables-save", "native nftables"),
        ("ip", "valid subcommand"),
        ("ip netns exec", "subcommand 'netns'"),
        ("ip route add 1.2.3.4", "write operations are blocked"),
        ("ip link show ../etc", "is not allowed"),
        ("ip link show dev", "is not allowed after"),
        ("ip link show dev ../x", "is not allowed"),
        ("tc", "must start with qdisc"),
        ("tc qdisc add", "must include 'show'"),
        ("tc qdisc show handle 1", "not allowed after"),
        ("tc qdisc show dev ../x", "is not allowed"),
        ("ip link show café", "non-printable"),
    ],
)
def test_rejected_commands(command, fragment):
    ok, err, parts = ft.validate_terminal_command(command)
    assert ok is False and parts == []
    assert fragment in err


def test_nft_grammar():
    assert ft.validate_terminal_command("nft list ruleset")[2] == [
        "nft",
        "list",
        "ruleset",
    ]
    assert ft.validate_terminal_command("nft list table inet gadnet")[0] is True
    ok, _err, parts = ft.validate_terminal_command(
        "nft list chain inet gadnet GADNET_DNS_DNAT"
    )
    assert parts[-1] == "GADNET_DNS_DNAT"
    for command, fragment in (
        ("nft flush ruleset", "must start with 'list'"),
        ("nft list sets", "accepts only"),
        ("nft list table inet", "Usage"),
        ("nft list table ip filter", "not one of GADNET's"),
        ("nft list chain inet gadnet 9bad", "not a valid chain name"),
    ):
        ok, err, _ = ft.validate_terminal_command(command)
        assert ok is False and fragment in err


RULESET = (
    "table inet gadnet {\n"
    "\tchain A {\n"
    "\t\tcounter accept\n"
    "\t}\n"
    "\tchain B {\n"
    "\t\tcounter drop\n"
    "\t}\n"
    "}\n"
    "table bridge gadnet_br {\n"
    "\tchain C {\n"
    "\t}\n"
)


def test_slice_ruleset():
    assert ft._slice_ruleset(RULESET, ["nft", "list", "ruleset"]) == RULESET
    table = ft._slice_ruleset(RULESET, ["nft", "list", "table", "inet", "gadnet"])
    assert table.startswith("table inet gadnet {") and "chain B" in table
    assert "gadnet_br" not in table
    chain = ft._slice_ruleset(RULESET, ["nft", "list", "chain", "inet", "gadnet", "B"])
    assert chain == "table inet gadnet {\n\tchain B {\n\t\tcounter drop\n\t}\n}\n"
    assert ft._slice_ruleset(RULESET, ["nft", "list", "table", "arp", "x"]) is None
    assert (
        ft._slice_ruleset(RULESET, ["nft", "list", "chain", "inet", "gadnet", "Z"])
        is None
    )
    tail = ft._slice_ruleset(RULESET, ["nft", "list", "table", "bridge", "gadnet_br"])
    assert tail.endswith("\t}\n")


async def test_run_nft_view(monkeypatch):
    nft = module("api.network.netfilter.nft")

    async def text():
        return RULESET

    monkeypatch.setattr(nft, "list_ruleset_text", text)
    rc, out, err = await ft._run_nft_view(
        ["nft", "list", "chain", "inet", "gadnet", "A"]
    )
    assert rc == 0 and "counter accept" in out
    rc, out, err = await ft._run_nft_view(["nft", "list", "table", "arp", "gadnet_arp"])
    assert rc == 1 and "No such file" in err

    async def broken():
        raise nft.NftError("doas denied")

    monkeypatch.setattr(nft, "list_ruleset_text", broken)
    assert await ft._run_nft_view(["nft", "list", "ruleset"]) == (1, "", "doas denied")


async def test_run_terminal_command_dispatch(monkeypatch):
    calls = []

    async def validated(argv, category, timeout, admin_username):
        calls.append(("validator", argv, admin_username))
        return 0, "link", ""

    async def nft_view(argv):
        calls.append(("nft", argv))
        return 0, "", ""

    monkeypatch.setattr(ft._command_validator, "execute_validated_command", validated)
    monkeypatch.setattr(ft, "_run_nft_view", nft_view)
    await ft._run_terminal_command(["ip", "link"], "admin")
    await ft._run_terminal_command(["nft", "list", "ruleset"], "admin")
    assert [c[0] for c in calls] == ["validator", "nft"]
    assert calls[0][2] == "admin"


@pytest.fixture
def route_env(monkeypatch):
    audit = patch_audit(monkeypatch, ft)
    statuses: list = []

    async def check(identifier, max_requests, window_seconds):
        return statuses.pop(0) if statuses else (RateLimitStatus.ALLOWED, {})

    monkeypatch.setattr(ft.redis_rate_limiter, "check_rate_limit", check)
    result = {"value": (0, "Chain INPUT", "")}

    async def run(argv, username):
        if isinstance(result["value"], Exception):
            raise result["value"]
        return result["value"]

    monkeypatch.setattr(ft, "_run_terminal_command", run)
    return SimpleNamespace(
        audit=audit, statuses=statuses, result=result, u=admin_user()
    )


async def test_execute_endpoint_paths(route_env):
    u = route_env.u
    out = await ft.execute_terminal_command(
        ft.TerminalCommandRequest(command="help"), current_user=u
    )
    assert out.success is True and route_env.audit.calls == []
    out = await ft.execute_terminal_command(
        ft.TerminalCommandRequest(command="reboot"), current_user=u
    )
    assert out.success is False and "not allowed" in out.error

    out = await ft.execute_terminal_command(
        ft.TerminalCommandRequest(command="nft list ruleset"), current_user=u
    )
    assert (out.success, out.output) == (True, "Chain INPUT")
    ev = route_env.audit.events("log_security_event")[-1]
    assert (
        ev["details"]["argv"] == "nft list ruleset" and ev["details"]["exit_code"] == 0
    )

    route_env.result["value"] = (2, "", "")
    out = await ft.execute_terminal_command(
        ft.TerminalCommandRequest(command="nft list ruleset"), current_user=u
    )
    assert out.error == "Command exited with code 2"
    route_env.result["value"] = RuntimeError("timeout")
    out = await ft.execute_terminal_command(
        ft.TerminalCommandRequest(command="nft list ruleset"), current_user=u
    )
    assert out.error == "Command execution error: timeout"
    assert (
        route_env.audit.events("log_security_event")[-1]["details"]["exit_code"] == -1
    )

    route_env.statuses.append((RateLimitStatus.LIMITED, {"reset_at": time.time() + 3}))
    with pytest.raises(HTTPException) as exc:
        await ft.execute_terminal_command(
            ft.TerminalCommandRequest(command="nft list ruleset"), current_user=u
        )
    assert exc.value.status_code == 429


def test_request_model_validation():
    with pytest.raises(ValueError):
        ft.TerminalCommandRequest(command="   ")
    with pytest.raises(ValueError):
        ft.TerminalCommandRequest(command="x" * 501)
    assert ft.TerminalCommandRequest(command="  ip link  ").command == "ip link"


async def test_reload_firewall(route_env, monkeypatch):
    fw = module("api.network.firewall")
    state = {"error": None}

    class FakeFw:
        async def initialize_firewall(self):
            if state["error"]:
                raise state["error"]

    monkeypatch.setattr(fw, "firewall_manager", FakeFw(), raising=False)
    out = await ft.reload_firewall(current_user=route_env.u)
    assert out.success is True
    assert route_env.audit.event_types() == ["firewall_reloaded"]
    state["error"] = RuntimeError("iptables-restore failed")
    with pytest.raises(HTTPException) as exc:
        await ft.reload_firewall(current_user=route_env.u)
    assert exc.value.status_code == 500
    assert route_env.audit.event_types()[-1] == "firewall_reload_failed"
