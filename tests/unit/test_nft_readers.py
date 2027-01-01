from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.netfilter import names, nft

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "nft"
TABLE_KEY = "table inet gadnet"


def _table() -> dict[str, Any]:
    return json.loads((FIXTURES / "inet_gadnet_with_rules.json").read_text("utf-8"))


def _ruleset_text() -> str:
    return (FIXTURES / "ruleset_with_rules.txt").read_text("utf-8")


def _without_rules(data: dict[str, Any], chain: str) -> dict[str, Any]:
    out = copy.deepcopy(data)
    out["nftables"] = [
        i for i in out["nftables"] if i.get("rule", {}).get("chain") != chain
    ]
    return out


def _forward_rules(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        i
        for i in data["nftables"]
        if i.get("rule", {}).get("chain") == names.BASE_FORWARD
    ]


@pytest.fixture
def nft_backend(monkeypatch, tmp_path):
    from api.core import config

    monkeypatch.setitem(config.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")
    marker = tmp_path / "firewall-backend"
    marker.write_text("nftables\n", encoding="ascii")
    monkeypatch.setitem(
        config.SYSTEM_CONFIG, "FIREWALL_BACKEND_MARKER_PATH", str(marker)
    )


def _failing_runner(message: str = "Error: Could not process rule"):
    async def _run(op: str, args: list[str], stdin: bytes | None) -> bytes:
        raise nft.NftError(message)

    return _run


EXPECTED_FILTER_RULES = (
    len(names.INPUT_DISPATCH)
    + len(names.FORWARD_DISPATCH)
    + len(names.OUTPUT_DISPATCH)
    + len(names.MANGLE_FORWARD_DISPATCH)
    + len(names.WG_PREROUTING_DISPATCH)
    + 2
    + 1
    + 1
    + 2
    + 2
    + 1
    + 1
)


@pytest.mark.asyncio
async def test_filter_summary_counts_filter_rules_and_counters():
    from api.monitoring import nft_state

    with nft.capture(listings={TABLE_KEY: _table()}) as cap:
        view = await nft_state.read_table()
    assert cap.lists == [["--terse", "table", "inet", "gadnet"]]

    summary = nft_state.filter_summary(view)
    assert summary["rule_count"] == EXPECTED_FILTER_RULES
    chains = summary["chains"]
    assert chains["ZONE_TRUSTED"] == {"rule_count": 1, "packets": 100, "bytes": 90000}
    assert chains["GADNET_BASE_FORWARD"]["bytes"] == 6000000 + 540
    assert chains["forward"]["rule_count"] == len(names.FORWARD_DISPATCH)
    assert chains["GADNET_GEOBLOCK"] == {"rule_count": 0, "packets": 0, "bytes": 0}
    for nat_chain in (
        "prerouting",
        "postrouting",
        "GADNET_ZONE_MASQ",
        "GADNET_DNS_DNAT",
    ):
        assert nat_chain not in chains
    assert nft_state.filter_rule_count(view) == EXPECTED_FILTER_RULES


@pytest.mark.asyncio
async def test_read_table_shares_one_listing_until_a_write():
    from api.monitoring import nft_state

    with nft.capture(listings={TABLE_KEY: _table()}) as cap:
        first = await nft_state.read_table()
        assert await nft_state.read_table() is first
        assert len(cap.lists) == 1
        await nft_state.read_table(max_age=0)
        assert len(cap.lists) == 2
        await nft.flush_chain("GADNET_PORTSCAN")
        await nft_state.read_table()
        assert len(cap.lists) == 3


@pytest.mark.asyncio
async def test_read_table_cache_expires_and_never_keeps_a_failure(monkeypatch):
    from api.monitoring import nft_state

    clock = [1000.0]
    monkeypatch.setattr(nft_state.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(nft_state, "_cache_seconds", lambda: 25.0)
    with nft.capture(listings={TABLE_KEY: _table()}) as cap:
        await nft_state.read_table()
        clock[0] += 24
        await nft_state.read_table()
        assert len(cap.lists) == 1
        clock[0] += 2
        await nft_state.read_table()
        assert len(cap.lists) == 2

    async def _refuse(op, args, stdin):
        raise nft.NftError("refused")

    nft.set_runner(_refuse)
    try:
        with pytest.raises(nft.NftError):
            await nft_state.read_table()
        with pytest.raises(nft.NftError):
            await nft_state.read_table()
    finally:
        nft.set_runner(None)


@pytest.mark.asyncio
async def test_forward_dispatch_intact_on_the_skeleton():
    from api.monitoring import nft_state

    with nft.capture(listings={TABLE_KEY: _table()}):
        status = nft_state.forward_dispatch(await nft_state.read_table())
    assert status.intact
    assert status.in_order == len(names.FORWARD_DISPATCH)
    assert status.missing == [] and status.unexpected == []


@pytest.mark.asyncio
async def test_masquerade_is_found_by_verdict():
    from api.monitoring import nft_state

    with nft.capture(listings={TABLE_KEY: _table()}):
        assert nft_state.has_masquerade(await nft_state.read_table())
    with nft.capture(
        listings={TABLE_KEY: _without_rules(_table(), "GADNET_ZONE_MASQ")}
    ):
        assert not nft_state.has_masquerade(await nft_state.read_table())


@pytest.mark.asyncio
async def test_snapshot_worker_nft_keeps_the_snapshot_shape(nft_backend):
    from api.admin.snapshots.worker import SnapshotWorker

    errors: dict[str, str] = {}
    exec_mock = AsyncMock()
    with (
        nft.capture(listings={TABLE_KEY: _table()}),
        patch("api.infrastructure.system.execute_validated_network_command", exec_mock),
    ):
        payload = await SnapshotWorker()._snapshot_firewall(errors)
    exec_mock.assert_not_awaited()
    assert errors == {}
    assert payload is not None
    assert set(payload) == {"ts", "rule_count", "chains"}
    assert payload["rule_count"] == EXPECTED_FILTER_RULES
    assert payload["chains"]["ZONE_IOT"]["rule_count"] == 1


@pytest.mark.asyncio
async def test_snapshot_worker_nft_read_failure_is_reported(nft_backend):
    from api.admin.snapshots.worker import SnapshotWorker

    errors: dict[str, str] = {}
    nft.set_runner(_failing_runner("nft_list: table 'inet nope'"))
    try:
        payload = await SnapshotWorker()._snapshot_firewall(errors)
    finally:
        nft.set_runner(None)
    assert payload is None
    assert "nft_list" in errors["firewall"]


@pytest.mark.asyncio
async def test_monitor_rule_count_nft(nft_backend):
    from api.network.monitor import NetworkMonitor

    mon = NetworkMonitor()
    mon._fw_rule_count_cache = None
    with nft.capture(listings={TABLE_KEY: _table()}) as cap:
        assert await mon._get_firewall_rule_count() == EXPECTED_FILTER_RULES
        assert await mon._get_firewall_rule_count() == EXPECTED_FILTER_RULES
    assert len(cap.lists) == 1


@pytest.mark.asyncio
async def test_monitor_rule_count_nft_failure_is_zero(nft_backend):
    from api.network.monitor import NetworkMonitor

    mon = NetworkMonitor()
    mon._fw_rule_count_cache = None
    nft.set_runner(_failing_runner())
    try:
        assert await mon._get_firewall_rule_count() == 0
    finally:
        nft.set_runner(None)


@pytest.fixture
def checker():
    from api.monitoring.dashboard_health import DashboardHealthChecker

    inst = DashboardHealthChecker()
    DashboardHealthChecker._health_cache = None
    DashboardHealthChecker._health_cache_time = 0.0
    return inst


def _zone_manager(*zone_ids: str):
    return MagicMock(_initialized=True, zones={z: object() for z in zone_ids})


async def _run_check(checker, listing, zone_manager, initializing=False):
    with (
        nft.capture(listings={TABLE_KEY: listing}),
        patch("api.network.firewall_manager", MagicMock(enabled=True)),
        patch("api.network.zones.zone_manager", zone_manager),
        patch("api.network.zones.utils._execute_validated_command", AsyncMock()) as ipt,
        patch.object(
            checker, "_is_firewall_initializing", AsyncMock(return_value=initializing)
        ),
    ):
        result = await checker._check_firewall()
    ipt.assert_not_awaited()
    return result


@pytest.mark.asyncio
async def test_dashboard_firewall_nft_healthy(nft_backend, checker):
    result = await _run_check(checker, _table(), _zone_manager("trusted", "iot"))
    assert result == {
        "status": "healthy",
        "enabled": True,
        "forward_rule_count": len(names.FORWARD_DISPATCH),
        "zone_chains": {"ZONE_TRUSTED": "present", "ZONE_IOT": "present"},
    }


@pytest.mark.asyncio
async def test_dashboard_firewall_nft_missing_zone_chain(nft_backend, checker):
    result = await _run_check(checker, _table(), _zone_manager("trusted", "guest-wifi"))
    assert result["status"] == "degraded"
    assert result["reason"] == "zone_chains_missing"
    assert result["zone_chains"]["ZONE_GUEST_WIFI"] == "missing"
    assert result["details"] == {"chains": "ZONE_GUEST_WIFI"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("words", "reason"),
    [
        ("emergency\n", "firewall_fallback"),
        ("previous\n", "firewall_fallback"),
        ("dnsmasq_no_nftset\n", "domain_rules_off"),
        ("unknown words\n", None),
    ],
)
async def test_dashboard_firewall_reports_a_degraded_start(
    nft_backend, checker, monkeypatch, tmp_path, words, reason
):
    from api.network.netfilter import backend

    flag = tmp_path / "degraded"
    flag.write_text(words, encoding="ascii")
    monkeypatch.setattr(backend, "_DEGRADED_FILE", str(flag))
    result = await _run_check(checker, _table(), _zone_manager("trusted"))
    assert result.get("reason") == reason
    assert result["status"] == ("degraded" if reason else "healthy")


def test_degraded_words_match_the_shell_writer():
    from pathlib import Path

    from api.network.netfilter import backend

    root = Path(__file__).resolve().parents[2]
    lib = (root / "scripts/lib/nft-common.sh").read_text(encoding="utf-8")
    base = (root / "router/system/init.d/iptables-base").read_text(encoding="utf-8")
    assert f"FIREWALL_DEGRADED_FILE={backend._DEGRADED_FILE}\n" in lib
    written = {
        line.split()[1]
        for line in base.splitlines()
        if "firewall_degraded_add " in line
    }
    assert written == backend._DEGRADED_WORDS


@pytest.mark.asyncio
async def test_dashboard_firewall_nft_flushed_forward(nft_backend, checker):
    listing = _without_rules(_table(), names.BASE_FORWARD)
    result = await _run_check(checker, listing, _zone_manager())
    assert result["status"] == "degraded"
    assert result["reason"] == "forward_flushed"
    assert result["details"] == {"count": 0, "min": len(names.FORWARD_DISPATCH)}
    assert result["remediation"]


@pytest.mark.asyncio
async def test_dashboard_firewall_nft_flushed_while_initializing(nft_backend, checker):
    listing = _without_rules(_table(), names.BASE_FORWARD)
    result = await _run_check(checker, listing, _zone_manager(), initializing=True)
    assert result["status"] == "initializing"
    assert result["reason"] == "ruleset_loading"


@pytest.mark.asyncio
async def test_dashboard_firewall_nft_reordered_dispatch(nft_backend, checker):
    listing = _table()
    fwd = _forward_rules(listing)
    i, j = listing["nftables"].index(fwd[3]), listing["nftables"].index(fwd[4])
    listing["nftables"][i], listing["nftables"][j] = (
        listing["nftables"][j],
        listing["nftables"][i],
    )
    result = await _run_check(checker, listing, _zone_manager())
    assert result["reason"] == "forward_flushed"
    assert result["forward_rule_count"] == 3
    assert result["forward_missing"] == [] and result["forward_unexpected"] == []
    assert "out of order" in result["message"]


@pytest.mark.asyncio
async def test_dashboard_firewall_nft_runtime_jump_in_base_chain(nft_backend, checker):
    listing = _table()
    extra = copy.deepcopy(_forward_rules(listing)[-1])
    extra["rule"]["handle"] = 9999
    extra["rule"]["expr"] = [{"jump": {"target": "ZONE_TRUSTED"}}]
    listing["nftables"].append(extra)
    result = await _run_check(checker, listing, _zone_manager())
    assert result["reason"] == "forward_flushed"
    assert result["forward_unexpected"] == ["ZONE_TRUSTED"]


@pytest.mark.asyncio
async def test_dashboard_firewall_nft_read_failure(nft_backend, checker):
    nft.set_runner(_failing_runner("doas: Operation not permitted"))
    try:
        with patch("api.network.firewall_manager", MagicMock(enabled=True)):
            result = await checker._check_firewall()
    finally:
        nft.set_runner(None)
    assert result["status"] == "degraded"
    assert result["reason"] == "iptables_probe_failed"
    assert result["details"] == {"stderr": "doas: Operation not permitted"}


async def _egress(monkeypatch, runner=None, listing=None) -> bool:
    from api.core import config
    from api.monitoring import health_check

    monkeypatch.setattr(config, "IS_WINDOWS", False)
    monkeypatch.setattr(config, "IS_DEVELOPMENT", False)
    route = MagicMock(returncode=0, stdout=b"default via 10.0.0.1 dev eth0\n")
    with patch.object(health_check.subprocess, "run", return_value=route):
        if runner is not None:
            nft.set_runner(runner)
            try:
                return await health_check._check_internet_egress()
            finally:
                nft.set_runner(None)
        with nft.capture(listings={TABLE_KEY: listing}):
            return await health_check._check_internet_egress()


@pytest.mark.asyncio
async def test_egress_probe_nft_masquerade_present(nft_backend, monkeypatch):
    assert await _egress(monkeypatch, listing=_table()) is True


@pytest.mark.asyncio
async def test_egress_probe_nft_masquerade_missing(nft_backend, monkeypatch):
    listing = _without_rules(_table(), "GADNET_ZONE_MASQ")
    assert await _egress(monkeypatch, listing=listing) is False


@pytest.mark.asyncio
async def test_egress_probe_nft_unreadable_fails_open(nft_backend, monkeypatch):
    assert await _egress(monkeypatch, runner=_failing_runner()) is True


NFT_ACCEPTED = {
    "nft list ruleset": ["nft", "list", "ruleset"],
    "nft list table inet gadnet": ["nft", "list", "table", "inet", "gadnet"],
    "nft list table bridge gadnet_br": ["nft", "list", "table", "bridge", "gadnet_br"],
    "nft list chain inet gadnet ZONE_TRUSTED": [
        "nft",
        "list",
        "chain",
        "inet",
        "gadnet",
        "ZONE_TRUSTED",
    ],
}

NFT_REJECTED = [
    "nft",
    "nft flush ruleset",
    "nft add rule inet gadnet input accept",
    "nft -f /tmp/x",
    "nft list ruleset -a",
    "nft -j list ruleset",
    "nft list table ip filter",
    "nft list table inet",
    "nft list chain inet gadnet",
    "nft list chain inet gadnet ../x",
    "nft list chain inet gadnet 1BAD",
    "nft list set inet gadnet G_PUSH_V4",
    "nft list tables",
    "nft list table inet gadnet extra",
]


@pytest.mark.parametrize("command,argv", NFT_ACCEPTED.items())
def test_terminal_nft_views_accepted(nft_backend, command, argv):
    from api.admin.routes.firewall_terminal import validate_terminal_command

    ok, err, got = validate_terminal_command(command)
    assert ok, err
    assert got == argv


@pytest.mark.parametrize("command", NFT_REJECTED)
def test_terminal_nft_grammar_rejects(nft_backend, command):
    from api.admin.routes.firewall_terminal import validate_terminal_command

    ok, err, got = validate_terminal_command(command)
    assert not ok and err and got == []


@pytest.mark.parametrize("command", ["iptables -L -n", "iptables-save"])
def test_terminal_refuses_iptables_views_on_nft_router(nft_backend, command):
    from api.admin.routes.firewall_terminal import validate_terminal_command

    ok, err, _ = validate_terminal_command(command)
    assert not ok
    assert "nft list ruleset" in err


def _text_runner(text: str, seen: list[list[str]]):
    async def _run(op: str, args: list[str], stdin: bytes | None) -> bytes:
        seen.append([op, *args])
        return text.encode()

    return _run


async def _nft_view(argv: list[str]) -> tuple[int, str, str]:
    from api.admin.routes import firewall_terminal as ft

    seen: list[list[str]] = []
    nft.set_runner(_text_runner(_ruleset_text(), seen))
    try:
        result = await ft._run_terminal_command(argv, "admin")
    finally:
        nft.set_runner(None)
    assert seen == [["nft_list", "--text", "ruleset"]]
    return result


@pytest.mark.asyncio
async def test_terminal_nft_ruleset_view(nft_backend):
    rc, out, err = await _nft_view(["nft", "list", "ruleset"])
    assert (rc, err) == (0, "")
    assert out == _ruleset_text()


@pytest.mark.asyncio
async def test_terminal_nft_table_view_is_one_table(nft_backend):
    rc, out, _ = await _nft_view(["nft", "list", "table", "inet", "gadnet"])
    assert rc == 0
    lines = out.splitlines()
    assert lines[0] == "table inet gadnet {" and lines[-1] == "}"
    assert "\tchain ZONE_TRUSTED {" in lines
    assert "table bridge gadnet_br {" not in out

    rc, out, _ = await _nft_view(["nft", "list", "table", "arp", "gadnet_arp"])
    assert rc == 0 and out.startswith("table arp gadnet_arp {")
    assert "GADNET_ARP_BASE" in out and "ZONE_TRUSTED" not in out


@pytest.mark.asyncio
async def test_terminal_nft_chain_view_is_one_chain(nft_backend):
    rc, out, _ = await _nft_view(
        ["nft", "list", "chain", "inet", "gadnet", "ZONE_TRUSTED"]
    )
    assert rc == 0
    assert out == (
        "table inet gadnet {\n"
        "\tchain ZONE_TRUSTED {\n"
        '\t\toifname "eth0" counter packets 100 bytes 90000 accept '
        'comment "ZONE_ALLOW_trusted:wan"\n'
        "\t}\n"
        "}\n"
    )


@pytest.mark.asyncio
async def test_terminal_nft_absent_chain_is_an_error(nft_backend):
    rc, out, err = await _nft_view(["nft", "list", "chain", "inet", "gadnet", "NOPE"])
    assert rc == 1 and out == ""
    assert "No such file or directory" in err


@pytest.mark.asyncio
async def test_terminal_endpoint_serves_nft_view_and_audits(nft_backend):
    from api.admin.routes import firewall_terminal as ft

    user = MagicMock()
    user.username = "admin"
    seen: list[list[str]] = []
    audit = AsyncMock()
    nft.set_runner(_text_runner(_ruleset_text(), seen))
    try:
        with (
            patch.object(ft, "_enforce_terminal_rate_limit", AsyncMock()),
            patch.object(ft.audit_logger, "log_security_event", audit),
        ):
            resp = await ft.execute_terminal_command(
                ft.TerminalCommandRequest(command="nft list table inet gadnet"),
                current_user=user,
            )
    finally:
        nft.set_runner(None)
    assert resp.success and resp.output.startswith("table inet gadnet {")
    assert audit.await_args.kwargs["details"]["argv"] == "nft list table inet gadnet"


@pytest.mark.parametrize(
    "argv",
    [
        ["nft", "list", "ruleset"],
        ["/usr/sbin/nft", "-f", "/tmp/x"],
        ["doas", "nft", "flush", "ruleset"],
    ],
)
def test_command_validator_refuses_nft(argv):
    from api.infrastructure.validation.validators.command_validator import (
        CommandValidator,
    )

    result = CommandValidator().validate_command(argv)
    assert not result.is_valid
    assert any("api.network.netfilter.nft" in e for e in result.errors)


def test_command_executor_has_no_nft_path():
    from api.infrastructure.system.command_executor import CommandExecutor

    assert "nft" not in CommandExecutor.COMMAND_PATHS


def test_app_config_does_not_locate_an_nft_binary():
    from api.core.config import AppConfig

    assert not hasattr(AppConfig, "_detect_nftables_path")
