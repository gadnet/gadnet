import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

l3 = importlib.import_module("api.network.dns_filter.conditional_l3_enforcer")
nft = importlib.import_module("api.network.netfilter.nft")


@pytest.fixture
def nftenv(monkeypatch):

    applied: list = []

    async def _apply(script):
        applied.append(script.render())

    monkeypatch.setattr(nft, "apply", _apply)
    monkeypatch.setattr(
        nft,
        "list_chain",
        AsyncMock(
            return_value=[
                SimpleNamespace(verdict="jump GADNET_COND_BLOCK_old"),
                SimpleNamespace(verdict="accept"),
            ]
        ),
    )
    return applied


async def test_nft_block_and_port_chains(nftenv, monkeypatch):
    chain = await l3.install_block_chain(
        "feedbeef-1",
        "GADNET_COND_BLOCK_",
        ["10.0.0.5/32", "fd00::1/128", "junk"],
        ["fd00::5/128"],
        "G_COND_V4_x",
        "G_COND_V6_x",
    )
    assert chain == "GADNET_COND_BLOCK_feedbeef"
    script = nftenv[-1]
    assert "@G_COND_V4_x" in script and "jump GADNET_COND_BLOCK_old" in script
    assert script.count("saddr") == 2
    with pytest.raises(l3.EmptySourceCIDRError):
        await l3.install_block_chain("x", "P_", ["junk"], [], "S4", "S6")
    port = await l3.install_port_block(
        "a2", "GADNET_RD_BLOCK_", "10.0.0.5", ["3389"], ["bad port"]
    )
    assert port == "GADNET_RD_BLOCK_a2"
    assert "tcp dport" in nftenv[-1] and "udp dport" not in nftenv[-1]
    assert (
        await l3.install_port_block("a3", "GADNET_RD_BLOCK_", "10.0.0.5", ["nope"], [])
        is None
    )
    assert await l3.remove_port_block(port) is True
    assert "delete chain" in nftenv[-1]
    assert await l3.remove_block_chain(chain) is True
    monkeypatch.setattr(
        nft, "list_chains", AsyncMock(return_value=["GADNET_COND_BLOCK_1", "X"])
    )
    assert await l3.list_installed_chains(["GADNET_COND_BLOCK_"]) == {
        "GADNET_COND_BLOCK_1"
    }


async def test_conntrack_flush_and_recent_flow(monkeypatch, tmp_path):
    run = AsyncMock(return_value=(0, "", ""))
    monkeypatch.setattr(l3, "run_command_with_timeout", run)
    await l3.flush_conntrack(
        ["10.0.0.0/24"], ["fd00::/64"], ["1.1.1.1"], ["2001:db8::1"]
    )
    assert [c.args[0][4] for c in run.await_args_list] == ["ipv4", "ipv6"]
    run.return_value = (2, "", "")
    await l3._conntrack_delete("ipv4", "a", "b")
    run.side_effect = FileNotFoundError
    await l3._conntrack_delete("ipv4", "a", "b")
    run.side_effect = RuntimeError("x")
    await l3._conntrack_delete("ipv4", "a", "b")

    proc = tmp_path / "timeout"
    monkeypatch.setattr(l3, "_TCP_ESTABLISHED_TIMEOUT_PROC", str(proc))
    assert l3._tcp_established_timeout() == 7440
    proc.write_text("3600\n")
    assert l3._tcp_established_timeout() == 3600

    out = (
        "short\n"
        "tcp 6 abc ESTABLISHED src=10.0.0.5 dst=1.1.1.1\n"
        "tcp 6 3500 ESTABLISHED src=10.0.0.5 dst=9.9.9.9\n"
        "tcp 6 10 ESTABLISHED src=10.0.0.5 dst=1.1.1.1\n"
        "tcp 6 3550 ESTABLISHED src=10.0.0.5 dst=1.1.1.1\n"
    )
    assert l3.recent_flow_in(out, {"1.1.1.1"}, 120, 3600) is True
    assert (
        l3.recent_flow_in("tcp 6 10 TIME_WAIT src=a dst=1.1.1.1", {"1.1.1.1"}, 60, 3600)
        is False
    )
    assert (
        l3.recent_flow_in("udp 17 20 src=a dst=1.1.1.1", {"1.1.1.1"}, 60, 3600) is True
    )

    run.side_effect = None
    run.return_value = (0, "udp 17 20 src=10.0.0.5 dst=1.1.1.1", "")
    assert await l3.has_recent_flow("10.0.0.5", ["1.1.1.1/32"], 60) is True
    assert run.await_args.args[0][4] == "ipv4"
    assert await l3.has_recent_flow("fd00::5", [], 60) is False
    run.return_value = (1, "", "")
    assert await l3.has_recent_flow("fd00::5", ["2001:db8::1"], 60) is False
    run.side_effect = RuntimeError("doas")
    assert await l3.has_recent_flow("10.0.0.5", ["1.1.1.1"], 60) is False
