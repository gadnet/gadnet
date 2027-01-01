import base64
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
from pydantic import ValidationError

from api.network.netfilter import nft
from api.network.wireguard import health, kernel, service
from api.network.wireguard.firewall import BYPASS, nft_rules
from api.network.wireguard.models import KernelPlan, WireGuardConfig

KEY = base64.b64encode(bytes(range(1, 33))).decode()
PUBLIC_KEY = base64.b64encode(bytes(range(33, 65))).decode()
MAC = "02:11:22:33:44:55"


@pytest.fixture(autouse=True)
def isolated_kernel_state(monkeypatch, tmp_path):
    monkeypatch.setattr(kernel, "STATE", tmp_path)
    monkeypatch.setattr(kernel, "verify_protection", Mock())


def config(**changes):
    return WireGuardConfig(
        **{
            "enabled": True,
            "scope": "selected",
            "devices": [MAC],
            "private_key": KEY,
            "peer_public_key": PUBLIC_KEY,
            "endpoint_ip": "1.2.3.4",
            "address": "10.64.0.2/32",
            **changes,
        }
    )


def plan(**changes):
    return KernelPlan(config=config(**changes), macs=[MAC])


@pytest.mark.parametrize(
    "field,value",
    [
        ("endpoint_ip", "vpn.example.com"),
        ("endpoint_ip", "127.0.0.1"),
        ("endpoint_ip", "::1"),
        ("address", "0.0.0.0/32"),
        ("private_key", "x\nPostUp=evil"),
        ("peer_public_key", "invalid"),
        ("devices", ["ff:ff:ff:ff:ff:ff"]),
        ("devices", ["02:11:22:33:44:55; accept"]),
        ("mtu", 100),
        ("endpoint_port", 0),
        ("PostUp", "touch /root/pwned"),
    ],
)
def test_untrusted_configuration_is_rejected(field, value):
    with pytest.raises(ValidationError):
        config(**{field: value})


def test_private_keys_are_write_only():
    c = config(preshared_key=KEY)
    assert KEY not in repr(c)
    assert KEY not in str(c.public())
    assert c.public()["has_private_key"] is True
    assert c.stored()["private_key"] == KEY


def test_absent_persisted_policy_still_means_disabled():
    assert kernel.load().config.enabled is False


def test_kernel_import_does_not_start_wifi_or_require_api_startup():
    root = str(Path(__file__).resolve().parents[3])
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            f"import sys; sys.path.insert(0, {root!r}); import api.network.wireguard.kernel; assert 'api.network.wireless' not in sys.modules; assert 'api.network.firewall' not in sys.modules",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr


def test_both_protocols_have_early_leak_barriers_without_accepts():
    rules = nft_rules(plan(), ["br-lan", "custom-zone"])
    forward = "\n".join(rules["G_WG_FORWARD"])
    assert f"ether saddr {MAC}" in forward
    assert 'oifname != "gdnwg0" counter drop' in forward
    assert "meta nfproto ipv6 counter drop" in forward
    assert "ct state" not in forward
    assert "accept" not in forward
    output = "\n".join(rules["G_WG_OUTPUT"])
    assert f"meta mark {BYPASS} ip daddr 1.2.3.4 udp dport 51820" in output
    assert "meta nfproto ipv6 counter drop" in output


def test_global_and_transition_policy_cover_all_lan_bridges():
    for p, quarantine in ((plan(scope="all"), False), (plan(), True)):
        rules = nft_rules(p, ["br-lan", "br-iot"], quarantine=quarantine)
        assert 'iifname != "gdnwg0"' in "\n".join(rules["G_WG_FORWARD"])
        assert "ether saddr" not in "\n".join(rules["G_WG_FORWARD"])


def test_router_dns_and_browser_traffic_have_no_uid_or_dns_exemptions():
    rules = nft_rules(plan(), ["br-lan"])
    assert "G_WG_OUTPUT" in rules
    assert "skuid" not in str(rules)
    assert "dport 53" not in str(rules)
    assert not any("1.2.3.4" in r for r in rules["G_WG_FORWARD"])


def _hook_document(output_hooks, nat_hooks, ipsec_output=()):
    hooks = (
        ("wg_prerouting", "prerouting", -150, "filter", ("G_WG_MARK",)),
        ("mangle_forward", "forward", -150, "filter", ("G_WG_FORWARD",)),
        ("output", "output", 0, "filter", output_hooks),
        ("postrouting", "postrouting", 100, "nat", nat_hooks),
    )
    document = []
    for parent, hook, priority, kind, targets in hooks:
        document.append(
            {"chain": {"name": parent, "hook": hook, "prio": priority, "type": kind}}
        )
        document.extend(
            {"rule": {"chain": parent, "expr": [{"jump": {"target": target}}]}}
            for target in targets
        )
    if "G_IPSEC_OUTPUT" in output_hooks:
        document.append({"chain": {"name": "G_IPSEC_OUTPUT"}})
        document.extend(
            {"rule": {"chain": "G_IPSEC_OUTPUT", "expr": row}} for row in ipsec_output
        )
    return {"nftables": document}


@pytest.mark.asyncio
async def test_nft_barrier_is_one_transaction(monkeypatch):

    monkeypatch.setattr(kernel, "bridges", lambda: ["br-lan"])
    document = _hook_document(("G_WG_OUTPUT",), ("G_WG_NAT",))
    monkeypatch.setattr(nft, "list_table", AsyncMock(return_value=document))
    with nft.capture() as captured:
        await kernel.barrier(plan())
    assert len(captured.scripts) == 1
    assert "flush chain inet gadnet G_WG_FORWARD" in captured.text
    assert "counter drop" in captured.text


@pytest.mark.asyncio
async def test_old_firewall_skeleton_cannot_claim_protection(monkeypatch):

    monkeypatch.setattr(kernel, "bridges", lambda: ["br-lan"])
    monkeypatch.setattr(nft, "list_table", AsyncMock(return_value={"nftables": []}))
    with nft.capture() as captured:
        with pytest.raises(RuntimeError, match="Restart the router"):
            await kernel.barrier(plan())
    assert not captured.scripts


@pytest.mark.parametrize(
    ("output_hooks", "nat_hooks", "ipsec_output", "allowed"),
    [
        (("G_WG_OUTPUT",), ("G_WG_NAT",), [], True),
        (("G_WG_OUTPUT",), ("G_WGS_NAT", "G_WG_NAT", "GADNET_ZONE_MASQ"), [], True),
        (("G_WG_OUTPUT",), ("G_WGS_NAT",), [], False),
        (("G_WG_OUTPUT",), ("GADNET_ZONE_MASQ", "G_WG_NAT"), [], False),
        (("G_WG_OUTPUT",), ("G_WGS_NAT", "GADNET_ZONE_MASQ", "G_WG_NAT"), [], False),
        (
            ("G_IPSEC_OUTPUT", "G_WG_OUTPUT"),
            ("G_IPSEC_NAT", "G_WGS_NAT", "G_WG_NAT"),
            [[{"counter": {}}, {"drop": None}]],
            True,
        ),
        (
            ("G_IPSEC_OUTPUT", "G_WG_OUTPUT"),
            ("G_IPSEC_NAT", "G_WGS_NAT", "G_WG_NAT"),
            [[{"accept": None}]],
            False,
        ),
        (
            ("GADNET_BASE_OUTPUT", "G_WG_OUTPUT"),
            ("G_IPSEC_NAT", "G_WGS_NAT", "G_WG_NAT"),
            [],
            False,
        ),
    ],
)
@pytest.mark.asyncio
async def test_client_hooks_require_safe_preceding_rules(
    monkeypatch, output_hooks, nat_hooks, ipsec_output, allowed
):

    monkeypatch.setattr(kernel, "bridges", lambda: ["br-lan"])
    document = _hook_document(output_hooks, nat_hooks, ipsec_output)
    monkeypatch.setattr(nft, "list_table", AsyncMock(return_value=document))
    monkeypatch.setattr(health, "nft_rules", lambda *_: {})
    assert (
        health._nft_firewall(plan(), ["br-lan"], lambda *_: json.dumps(document))
        is allowed
    )
    with nft.capture() as captured:
        if allowed:
            await kernel.barrier(plan())
            assert len(captured.scripts) == 1
        else:
            with pytest.raises(RuntimeError, match="Restart the router"):
                await kernel.barrier(plan())
            assert not captured.scripts


@pytest.mark.asyncio
async def test_foreign_route_collision_does_not_change_network(monkeypatch):
    monkeypatch.setattr(kernel, "load", lambda: KernelPlan(config=WireGuardConfig()))
    monkeypatch.setattr(
        kernel, "run", Mock(return_value='[{"priority": 10470, "table": "main"}]')
    )
    barrier = AsyncMock()
    atomic = Mock()
    monkeypatch.setattr(kernel, "barrier", barrier)
    monkeypatch.setattr(kernel, "atomic", atomic)
    with pytest.raises(RuntimeError, match="already in use"):
        await kernel.execute("apply", plan().stored())
    barrier.assert_not_awaited()
    atomic.assert_not_called()


@pytest.mark.asyncio
async def test_active_vpn_server_blocks_the_outgoing_tunnel(monkeypatch, tmp_path):
    (tmp_path / "server.json").write_text(
        json.dumps(
            {
                "settings": {
                    "enabled": True,
                    "endpoint": "vpn.example.com",
                    "address": "10.40.0.1/24",
                }
            }
        ),
        encoding="utf-8",
    )
    preflight = Mock()
    monkeypatch.setattr(kernel, "preflight", preflight)

    with pytest.raises(ValueError, match="Disable the direct VPN server"):
        await kernel.execute("apply", plan().stored())

    preflight.assert_not_called()


@pytest.mark.asyncio
async def test_saving_initially_disabled_profile_does_not_delete_routes(monkeypatch):
    monkeypatch.setattr(kernel, "load", lambda: KernelPlan(config=WireGuardConfig()))
    monkeypatch.setattr(kernel, "barrier", AsyncMock())
    monkeypatch.setattr(kernel, "atomic", Mock())
    monkeypatch.setattr(kernel, "release_boot_guard", AsyncMock())
    run = Mock()
    monkeypatch.setattr(kernel, "run", run)
    await kernel.execute("apply", {"config": WireGuardConfig().stored(), "macs": []})
    run.assert_not_called()


@pytest.mark.asyncio
async def test_failed_tunnel_keeps_persisted_intent_and_quarantine(monkeypatch):
    events = []
    monkeypatch.setattr(kernel, "load", lambda: KernelPlan(config=WireGuardConfig()))
    monkeypatch.setattr(kernel, "preflight", Mock())

    async def barrier(p, **kw):
        events.append(("barrier", kw.get("quarantine", False)))

    monkeypatch.setattr(kernel, "barrier", barrier)
    monkeypatch.setattr(kernel, "atomic", lambda *a: events.append(("persist", True)))
    monkeypatch.setattr(kernel, "routes", lambda: events.append(("routes", True)))
    monkeypatch.setattr(
        kernel, "tunnel", Mock(side_effect=RuntimeError("peer unavailable"))
    )
    with pytest.raises(RuntimeError):
        await kernel.execute("apply", plan().stored())
    assert events == [("barrier", True), ("persist", True), ("routes", True)]


@pytest.mark.asyncio
async def test_corrupt_boot_policy_installs_global_emergency_barrier(monkeypatch):
    monkeypatch.setattr(kernel, "load", Mock(side_effect=ValueError("corrupt")))
    barrier = AsyncMock()
    monkeypatch.setattr(kernel, "barrier", barrier)
    with pytest.raises(ValueError):
        await kernel.execute("boot", {})
    emergency = barrier.call_args.args[0]
    assert emergency.config.enabled and emergency.config.scope == "all"
    assert barrier.call_args.kwargs == {"quarantine": True}
    assert "counter drop" in str(nft_rules(emergency, ["br-lan"]))


@pytest.mark.asyncio
async def test_key_omission_preserves_keys_and_no_keys_in_response(monkeypatch):
    monkeypatch.setattr(kernel, "load", lambda: plan())
    monkeypatch.setattr(kernel, "barrier", AsyncMock())
    monkeypatch.setattr(kernel, "atomic", Mock())
    monkeypatch.setattr(kernel, "routes", Mock())
    tunnel = Mock()
    monkeypatch.setattr(kernel, "tunnel", tunnel)
    monkeypatch.setattr(kernel, "run", lambda *a, **kw: "")
    monkeypatch.setattr(kernel, "release_boot_guard", AsyncMock())
    result = await kernel.execute(
        "apply",
        {
            "config": config().model_dump(exclude={"private_key", "preshared_key"}),
            "macs": [MAC],
        },
    )
    assert tunnel.call_args.args[0].private_key.get_secret_value() == KEY
    assert KEY not in str(result)


@pytest.mark.asyncio
async def test_saved_preshared_key_can_be_explicitly_removed(monkeypatch):
    monkeypatch.setattr(kernel, "load", lambda: plan(preshared_key=KEY))
    monkeypatch.setattr(kernel, "barrier", AsyncMock())
    monkeypatch.setattr(kernel, "atomic", Mock())
    monkeypatch.setattr(kernel, "routes", Mock())
    tunnel = Mock()
    monkeypatch.setattr(kernel, "tunnel", tunnel)
    monkeypatch.setattr(kernel, "run", lambda *a, **kw: "")
    monkeypatch.setattr(kernel, "release_boot_guard", AsyncMock())
    incoming = config().stored()
    incoming["clear_preshared_key"] = True
    await kernel.execute("apply", {"config": incoming, "macs": [MAC]})
    assert tunnel.call_args.args[0].preshared_key is None


@pytest.mark.asyncio
async def test_reconcile_never_shrinks_protection_on_partial_ownership(monkeypatch):
    monkeypatch.setattr(kernel, "load", lambda: plan())
    monkeypatch.setattr(kernel, "barrier", AsyncMock())
    monkeypatch.setattr(kernel, "atomic", Mock())
    monkeypatch.setattr(kernel, "routes", Mock())
    monkeypatch.setattr(kernel, "run", lambda *a, **kw: "interface present")
    monkeypatch.setattr(kernel, "release_boot_guard", AsyncMock())
    monkeypatch.setattr(kernel, "public", lambda p: p.macs)
    result = await kernel.execute("reconcile", {"macs": []})
    assert result == [MAC]


@pytest.mark.asyncio
async def test_ownership_is_protected_before_assignment(monkeypatch):
    monkeypatch.setattr(service, "_is_dev_host", lambda: False)
    monkeypatch.setattr(
        service,
        "status",
        AsyncMock(return_value={"config": config(users=["alice"]).public()}),
    )
    call = AsyncMock()
    monkeypatch.setattr(service, "call", call)
    await service.protect_new_device("alice", MAC)
    call.assert_awaited_once_with("reconcile", {"macs": [MAC]})


@pytest.mark.asyncio
async def test_inactive_reconcile_still_reads_root_policy_each_time(monkeypatch):
    call = AsyncMock(return_value={"inactive": True})
    expand = AsyncMock()
    monkeypatch.setattr(service, "call", call)
    monkeypatch.setattr(service, "expand", expand)
    await service.reconcile()
    await service.reconcile()
    assert call.await_count == 2
    call.assert_awaited_with("reconcile_state")
    expand.assert_not_awaited()


@pytest.mark.asyncio
async def test_enabled_reconcile_preserves_ownership_expansion(monkeypatch):
    call = AsyncMock(side_effect=[{"config": config(users=["alice"]).public()}, {}])
    expand = AsyncMock(return_value=[MAC])
    monkeypatch.setattr(service, "call", call)
    monkeypatch.setattr(service, "expand", expand)
    await service.reconcile()
    assert call.call_args_list[0].args == ("reconcile_state",)
    assert call.call_args_list[1].args == ("reconcile", {"macs": [MAC]})
    expand.assert_awaited_once()


@pytest.mark.asyncio
async def test_disable_does_not_require_readable_ownership(monkeypatch):
    expand = AsyncMock(side_effect=RuntimeError("database unavailable"))
    monkeypatch.setattr(service, "expand", expand)
    monkeypatch.setattr(
        service, "call", AsyncMock(return_value={"config": {"enabled": False}})
    )
    await service.save(config(enabled=False).stored())
    expand.assert_not_awaited()


def test_routing_retains_a_blackhole_when_interface_disappears(monkeypatch):
    calls = []

    def run(*args, **kw):
        calls.append(args)
        return "[]" if args == ("ip", "-j", "-4", "rule", "show") else ""

    monkeypatch.setattr(kernel, "run", run)
    kernel.routes()
    assert (
        "ip",
        "-4",
        "route",
        "replace",
        "blackhole",
        "default",
        "table",
        kernel.TABLE,
        "metric",
        "32767",
    ) in calls


def test_missing_tools_do_not_expose_a_private_key_in_status(monkeypatch):
    monkeypatch.setattr(kernel.subprocess, "run", Mock(side_effect=FileNotFoundError()))
    result = kernel.public(plan())
    assert result["status"]["state"] == "degraded"
    assert result["status"]["kill_switch"] is False
    assert result["status"]["router_traffic_via_vpn"] is False
    assert KEY not in str(result)


@pytest.mark.parametrize(
    "component",
    ["firewall_verified", "routing_verified", "tunnel_verified", "boot_guard_clear"],
)
def test_recent_handshake_cannot_hide_missing_protection(monkeypatch, component):
    verified = dict.fromkeys(
        (
            "firewall_verified",
            "routing_verified",
            "tunnel_verified",
            "boot_guard_clear",
        ),
        True,
    )
    verified[component] = False
    monkeypatch.setattr(health, "inspect_health", lambda *a, **kw: verified)
    monkeypatch.setattr(
        kernel, "run", lambda *a, **kw: f"{PUBLIC_KEY}\t{int(kernel.time.time())}\n"
    )
    status = kernel.public(plan())["status"]
    assert status["state"] == "degraded"
    assert status["router_traffic_via_vpn"] is False
    assert status["kill_switch"] is verified["firewall_verified"]


@pytest.mark.parametrize(
    "age,state",
    [
        (0, "connected"),
        (179, "connected"),
        (180, "waiting_for_handshake"),
        (-1, "waiting_for_handshake"),
    ],
)
def test_connected_requires_verified_kernel_state_and_recent_handshake(
    monkeypatch, age, state
):
    monkeypatch.setattr(
        health,
        "inspect_health",
        lambda *a, **kw: dict.fromkeys(
            (
                "firewall_verified",
                "routing_verified",
                "tunnel_verified",
                "boot_guard_clear",
            ),
            True,
        ),
    )
    monkeypatch.setattr(kernel.time, "time", lambda: 1000)
    monkeypatch.setattr(kernel, "run", lambda *a, **kw: f"{PUBLIC_KEY}\t{1000 - age}\n")
    assert kernel.public(plan())["status"]["state"] == state


@pytest.mark.parametrize(
    ("timestamp", "expected", "age"),
    [
        ("980", "recent", 20),
        ("820", "older", 180),
        ("0", "never", None),
        ("1001", "unavailable", None),
        ("-1", "unavailable", None),
        ("broken", "unavailable", None),
    ],
)
def test_outbound_handshake_reports_checked_age_or_unknown(
    monkeypatch, timestamp, expected, age
):
    read = Mock(return_value=f"{PUBLIC_KEY}\t{timestamp}\n")
    monkeypatch.setattr(kernel, "run", read)
    monkeypatch.setattr(kernel.time, "time", lambda: 1000)
    state, _, result_age = kernel._client_handshake(plan().config, tunnel_verified=True)
    assert (state, result_age) == (expected, age)
    read.assert_called_once_with("wg", "show", kernel.INTERFACE, "latest-handshakes")


def test_outbound_handshake_does_not_infer_never_from_an_unverified_tunnel(monkeypatch):
    read = Mock(side_effect=RuntimeError("wg status unavailable"))
    monkeypatch.setattr(kernel, "run", read)
    assert kernel._client_handshake(plan().config, tunnel_verified=False) == (
        "unavailable",
        None,
        None,
    )
    read.assert_not_called()
    assert kernel._client_handshake(plan().config, tunnel_verified=True) == (
        "unavailable",
        None,
        None,
    )


def test_health_checks_never_change_or_expose_unreadable_state():
    calls = []

    def unreadable(*args, **kwargs):
        calls.append(args)
        raise RuntimeError(KEY)

    result = health.inspect_health(
        plan(), unreadable, lambda: ["br-lan"], kernel.routing_rules()
    )
    assert not any(result.values())
    assert KEY not in str(result)
    assert all("show" in args or "-S" in args or "list" in args for args in calls)


@pytest.mark.asyncio
async def test_release_boot_guard_only_flushes_its_independent_chain(monkeypatch):
    monkeypatch.setattr(
        kernel,
        "run",
        lambda *a: '{"nftables":[{"table":{"family":"inet","name":"gadnet_wg_boot"}}]}',
    )
    with nft.capture() as captured:
        await kernel.release_boot_guard()
    assert captured.text == "flush chain inet gadnet_wg_boot G_WG_BOOT_OUTPUT\n"


@pytest.mark.asyncio
async def test_boot_guard_is_released_only_after_successful_restoration(monkeypatch):
    events = []
    monkeypatch.setattr(kernel, "load", lambda: plan())

    async def barrier(*args, **kwargs):
        events.append("quarantine" if kwargs.get("quarantine") else "barrier")

    monkeypatch.setattr(kernel, "barrier", barrier)
    monkeypatch.setattr(kernel, "atomic", lambda *a: events.append("persist"))
    monkeypatch.setattr(kernel, "routes", lambda: events.append("routes"))
    monkeypatch.setattr(kernel, "tunnel", lambda *a: events.append("tunnel"))

    async def release():
        events.append("release")

    monkeypatch.setattr(kernel, "release_boot_guard", release)
    monkeypatch.setattr(kernel, "public", lambda p: {})
    await kernel.execute("boot", {})
    assert events == ["quarantine", "persist", "routes", "tunnel", "barrier", "release"]


@pytest.mark.asyncio
async def test_boot_failure_never_releases_emergency_output_guard(monkeypatch):
    monkeypatch.setattr(kernel, "load", lambda: plan())
    monkeypatch.setattr(
        kernel, "barrier", AsyncMock(side_effect=RuntimeError("old skeleton"))
    )
    release = Mock()
    monkeypatch.setattr(kernel, "release_boot_guard", release)
    with pytest.raises(RuntimeError):
        await kernel.execute("boot", {})
    release.assert_not_called()


@pytest.mark.asyncio
async def test_failed_kernel_verification_retains_boot_guard(monkeypatch):
    monkeypatch.setattr(kernel, "load", lambda: plan())
    monkeypatch.setattr(kernel, "barrier", AsyncMock())
    monkeypatch.setattr(kernel, "atomic", Mock())
    monkeypatch.setattr(kernel, "routes", Mock())
    monkeypatch.setattr(kernel, "tunnel", Mock())
    monkeypatch.setattr(
        kernel, "verify_protection", Mock(side_effect=RuntimeError("unverified"))
    )
    release = AsyncMock()
    monkeypatch.setattr(kernel, "release_boot_guard", release)
    with pytest.raises(RuntimeError, match="unverified"):
        await kernel.execute("boot", {})
    release.assert_not_awaited()


@pytest.mark.parametrize("mtu", [1280, 1380, 1420])
def test_supported_mtu_boundaries_are_retained_in_saved_profile(mtu):
    c = WireGuardConfig.model_validate_json(json.dumps(config(mtu=mtu).stored()))
    assert c.mtu == mtu


@pytest.mark.parametrize("mtu", [1279, 1421])
def test_unsupported_mtu_is_rejected(mtu):
    with pytest.raises(ValidationError):
        config(mtu=mtu)


def test_routing_verification_rejects_broadened_dhcp_exception():
    priority, selector, arguments = kernel.routing_rules()[0]
    rule = dict(
        zip(selector[::2], selector[1::2]),
        priority=int(priority),
        src="all",
        table="main",
        sport_mask="0xffff",
        dport_mask="0xffff",
    )
    assert kernel.rule_matches(rule, selector, arguments)
    rule["dport_mask"] = "0xff00"
    assert not kernel.rule_matches(rule, selector, arguments)
