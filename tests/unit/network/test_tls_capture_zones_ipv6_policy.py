from __future__ import annotations

import asyncio
import ipaddress
import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.detection.enforcement_gate import EnforcementMode as GateMode
from api.network.tls_fingerprint import capture as cap_mod
from api.network.tls_fingerprint import models as models_mod
from api.network.tls_fingerprint.capture import TLSCaptureBackend
from api.network.tls_fingerprint.enforcer import TLSEnforcer
from api.network.tls_fingerprint.models import (
    EnforcementMode,
    FingerprintAction,
    ZoneTLSFingerprintPolicy,
)

TLS = bytes([0x16, 0x03, 0x01, 0x00, 0x10, 0x01]) + b"\x00" * 16


def _tcp(dport=443) -> bytes:
    return struct.pack("!HHIIBBHHH", 50000, dport, 1, 0, 5 << 4, 0x18, 64, 0, 0)


def _eth(ethertype: int, vlan: bool = False) -> bytes:
    head = b"\x02" * 6 + b"\x04" * 6
    if vlan:
        return head + struct.pack("!HHH", 0x8100, 40, ethertype)
    return head + struct.pack("!H", ethertype)


def _ipv6(src: str, dst: str, next_header: int, payload: bytes) -> bytes:
    return (
        struct.pack("!IHBB", 6 << 28, len(payload), next_header, 64)
        + ipaddress.IPv6Address(src).packed
        + ipaddress.IPv6Address(dst).packed
        + payload
    )


def _ipv4(src: str, dst: str, payload: bytes) -> bytes:
    return (
        struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 0, 0, 64, 6, 0)
        + ipaddress.IPv4Address(src).packed
        + ipaddress.IPv4Address(dst).packed
        + payload
    )


def test_ipv6_client_hello_is_parsed():
    be = TLSCaptureBackend()
    pkt = _eth(0x86DD) + _ipv6("fd00::20", "2001:db8::1", 6, _tcp() + TLS)
    assert be._extract_tls_from_packet(pkt) == TLS
    assert be._extract_ip_info(pkt) == ("fd00::20", "2001:db8::1", 443)


def test_ipv6_behind_hop_by_hop_and_vlan_tag():
    be = TLSCaptureBackend()
    hop_by_hop = bytes([6, 0]) + b"\x00" * 6
    pkt = _eth(0x86DD, vlan=True) + _ipv6(
        "fd00::21", "2001:db8::2", 0, hop_by_hop + _tcp() + TLS
    )
    assert be._extract_tls_from_packet(pkt) == TLS
    assert be._extract_ip_info(pkt)[0] == "fd00::21"


def test_ipv6_fragment_and_udp_are_skipped():
    be = TLSCaptureBackend()
    assert (
        be._extract_tls_from_packet(
            _eth(0x86DD) + _ipv6("fd00::1", "fd00::2", 44, b"\x00" * 60)
        )
        is None
    )
    assert (
        be._extract_tls_from_packet(
            _eth(0x86DD) + _ipv6("fd00::1", "fd00::2", 17, b"\x00" * 60)
        )
        is None
    )


def test_ipv4_still_parsed():
    be = TLSCaptureBackend()
    pkt = _eth(0x0800) + _ipv4("192.168.40.5", "203.0.113.9", _tcp(443) + TLS)
    assert be._extract_tls_from_packet(pkt) == TLS
    assert be._extract_ip_info(pkt) == ("192.168.40.5", "203.0.113.9", 443)
    assert be._extract_ip_info(b"\x00" * 10) == ("0.0.0.0", "0.0.0.0", 0)


def test_bpf_filter_covers_both_families():
    assert cap_mod._BPF_FILTER.startswith("(ip and tcp port 443")
    assert "ip6[6] = 6" in cap_mod._BPF_FILTER
    assert "ip6" not in cap_mod._BPF_FILTER_V4


@pytest.fixture
def zones(monkeypatch):
    from api.network.zones import zone_manager

    def _set(bridges: dict[str, str]):
        monkeypatch.setattr(
            zone_manager,
            "zones",
            {z: SimpleNamespace(bridge_name=b) for z, b in bridges.items()},
            raising=False,
        )

    return _set


def _lan() -> str:
    from api.core.config import get_config

    return get_config().network.ROUTER_INTERFACE


def test_flat_mode_captures_the_lan_bridge(zones):
    lan = _lan()
    zones({"trusted": lan, "iot": lan, "guest": lan})
    assert models_mod.default_capture_interfaces(exists=lambda n: True) == [lan]


def test_vlan_mode_captures_every_zone_bridge_that_exists(zones):
    lan = _lan()
    zones({"trusted": "br-trusted", "iot": "br-iot", "guest": "br-guest"})
    got = models_mod.default_capture_interfaces(exists=lambda n: n != "br-guest")
    assert got == [lan, "br-trusted", "br-iot"]


def test_nothing_found_falls_back_to_lan(zones):
    zones({})
    assert models_mod.default_capture_interfaces(exists=lambda n: False) == [_lan()]


def test_system_conf_override_is_still_allowlisted(zones, monkeypatch):
    from api.core import config as core_config

    zones({"iot": "br-iot"})
    real = core_config._get_system_value

    def _fake(key, default=None, value_type=str):
        if key == "TLS_FP_CAPTURE_INTERFACES":
            return "br-iot, eth9 any"
        return real(key, default, value_type)

    monkeypatch.setattr(core_config, "_get_system_value", _fake)
    assert models_mod.default_capture_interfaces(exists=lambda n: True) == ["br-iot"]


async def test_reconcile_follows_the_interface_set(monkeypatch):
    be = TLSCaptureBackend()
    started: list[str] = []

    async def _fake(iface):
        started.append(iface)
        await asyncio.sleep(3600)

    monkeypatch.setattr(be, "_capture_interface", _fake)
    be._reconcile_interfaces(["br-lan", "br-iot"])
    await asyncio.sleep(0)
    assert be.interfaces == ["br-iot", "br-lan"]
    old = be._iface_tasks["br-lan"]
    be._reconcile_interfaces(["br-iot", "br-guest"])
    await asyncio.sleep(0)
    assert old.cancelled() or old.cancelling()
    assert be.interfaces == ["br-guest", "br-iot"]
    await be._cancel_interface_tasks()
    assert be.interfaces == []
    assert started == ["br-lan", "br-iot", "br-guest"]


async def test_capture_loop_restarts_a_dead_tcpdump(monkeypatch):
    be = TLSCaptureBackend()
    be._is_running = True
    runs: list[str] = []

    async def _fake(iface):
        runs.append(iface)

    monkeypatch.setattr(be, "_capture_interface", _fake)
    monkeypatch.setattr(be, "_desired_interfaces", lambda: ["br-lan"])
    monkeypatch.setattr(cap_mod, "_refresh_seconds", lambda: 1)
    real_sleep = asyncio.sleep
    ticks = {"n": 0}

    async def _sleep(_s):
        ticks["n"] += 1
        if ticks["n"] >= 3:
            be._is_running = False
        await real_sleep(0)

    monkeypatch.setattr(cap_mod.asyncio, "sleep", _sleep)
    await be._capture_loop()
    assert runs.count("br-lan") >= 2


async def test_refused_filter_falls_back_to_ipv4(monkeypatch):
    be = TLSCaptureBackend()
    be._is_running = True
    filters: list[str] = []

    def _proc(rc):
        p = MagicMock()
        p.returncode = rc
        p.wait = AsyncMock(return_value=rc)
        p.stdout.read = AsyncMock(return_value=b"")
        p.stderr.read = AsyncMock(return_value=b"syntax error in filter")
        return p

    async def _run(iface):
        filters.append(be._bpf_filter)
        return _proc(1)

    monkeypatch.setattr(be, "_run_tcpdump", _run)
    await be._capture_interface("br-lan")
    assert filters == [cap_mod._BPF_FILTER, cap_mod._BPF_FILTER_V4]
    assert be._bpf_filter == cap_mod._BPF_FILTER_V4


def _manager(policy, action=FingerprintAction.BLOCK):
    m = MagicMock()
    m.check_fingerprint = MagicMock(return_value=action)
    m.record_observed = AsyncMock()
    m.log_blocked_connection = AsyncMock()
    m.get_zone_policy = AsyncMock(return_value=policy)
    return m


def _enforcer():
    e = MagicMock()
    e.block_ip = AsyncMock(return_value=True)
    e.report_match = AsyncMock()
    return e


@pytest.fixture
def zone_of(monkeypatch):
    from api.network.zones import zone_manager

    fake = AsyncMock(return_value="iot")
    monkeypatch.setattr(zone_manager, "get_zone_for_ip", fake)
    return fake


async def _hit(be, manager, enforcer):
    await be._handle_fingerprints(
        manager, enforcer, "a" * 32, None, "192.168.40.5", "203.0.113.9", 443
    )


async def test_no_zone_policy_keeps_the_gate_decision(zone_of):
    be, enf = TLSCaptureBackend(), _enforcer()
    mgr = _manager(ZoneTLSFingerprintPolicy(zone_id="iot"))
    await _hit(be, mgr, enf)
    enf.block_ip.assert_awaited_once()
    assert "zone_opt_in" not in enf.block_ip.await_args.kwargs
    mgr.log_blocked_connection.assert_awaited_once()


async def test_block_policy_opts_the_zone_in(zone_of):
    be, enf = TLSCaptureBackend(), _enforcer()
    policy = ZoneTLSFingerprintPolicy(
        zone_id="iot", enabled=True, enforcement_mode=EnforcementMode.BLOCK
    )
    await _hit(be, _manager(policy), enf)
    assert enf.block_ip.await_args.kwargs["zone_opt_in"] == "iot"


async def test_log_only_policy_alerts_without_blocking(zone_of):
    be, enf = TLSCaptureBackend(), _enforcer()
    policy = ZoneTLSFingerprintPolicy(
        zone_id="iot", enabled=True, enforcement_mode=EnforcementMode.LOG_ONLY
    )
    mgr = _manager(policy)
    await _hit(be, mgr, enf)
    enf.block_ip.assert_not_awaited()
    enf.report_match.assert_awaited_once()
    assert enf.report_match.await_args.kwargs["zone_id"] == "iot"
    mgr.log_blocked_connection.assert_not_awaited()


async def test_disabled_policy_does_nothing_but_observe(zone_of):
    be, enf = TLSCaptureBackend(), _enforcer()
    policy = ZoneTLSFingerprintPolicy(
        zone_id="iot", enabled=True, enforcement_mode=EnforcementMode.DISABLED
    )
    mgr = _manager(policy)
    await _hit(be, mgr, enf)
    enf.block_ip.assert_not_awaited()
    enf.report_match.assert_not_awaited()
    mgr.record_observed.assert_awaited_once()


async def test_log_blocked_only_skips_unmatched_observations(zone_of):
    be, enf = TLSCaptureBackend(), _enforcer()
    policy = ZoneTLSFingerprintPolicy(
        zone_id="iot", enabled=True, log_blocked_only=True
    )
    mgr = _manager(policy, action=FingerprintAction.ALLOW)
    await _hit(be, mgr, enf)
    mgr.record_observed.assert_not_awaited()


async def test_unknown_zone_or_broken_lookup_keeps_the_gate(monkeypatch):
    from api.network.zones import zone_manager

    monkeypatch.setattr(
        zone_manager, "get_zone_for_ip", AsyncMock(side_effect=RuntimeError("x"))
    )
    be, enf = TLSCaptureBackend(), _enforcer()
    await _hit(be, _manager(None), enf)
    assert "zone_opt_in" not in enf.block_ip.await_args.kwargs


async def test_policy_is_cached_and_invalidated(zone_of):
    be = TLSCaptureBackend()
    mgr = _manager(ZoneTLSFingerprintPolicy(zone_id="iot"))
    await be._zone_policy_for(mgr, "192.168.40.5")
    await be._zone_policy_for(mgr, "192.168.40.6")
    assert mgr.get_zone_policy.await_count == 1
    be.invalidate_zone_policy("iot")
    await be._zone_policy_for(mgr, "192.168.40.5")
    assert mgr.get_zone_policy.await_count == 2


async def test_manager_update_invalidates_the_capture_cache(monkeypatch):
    from api.network.tls_fingerprint import manager as mgr_mod
    from api.network.tls_fingerprint.models import ZoneTLSFingerprintPolicyUpdate

    calls: list[str] = []
    monkeypatch.setattr(
        cap_mod.tls_capture_backend, "invalidate_zone_policy", calls.append
    )
    fake_db = MagicMock()
    fake_db.get = AsyncMock(return_value=None)
    fake_db.set = AsyncMock()
    monkeypatch.setattr(mgr_mod, "db", fake_db)
    await mgr_mod.TLSFingerprintManager().update_zone_policy(
        "iot", ZoneTLSFingerprintPolicyUpdate(enabled=True)
    )
    assert calls == ["iot"]


def _patched(enf, mode):
    return (
        patch.object(enf, "_nft_block", AsyncMock(return_value=True)),
        patch.object(enf, "_persist_block", AsyncMock()),
        patch.object(enf, "_notify_match", AsyncMock()),
        patch("api.detection.enforcement_gate.policy_for_type", return_value=mode),
        patch("api.network.tls_fingerprint.enforcer.IS_WINDOWS", False),
    )


async def test_zone_opt_in_enforces_through_dry_run():
    enf = TLSEnforcer()
    enf._chain_initialized = True
    a, b, c, d, e = _patched(enf, GateMode.DRY_RUN)
    with a as exec_, b, c, d, e:
        assert await enf.block_ip("192.168.40.5", reason="ja3", zone_opt_in="iot")
    exec_.assert_awaited_once()


async def test_gate_off_wins_over_zone_opt_in():
    enf = TLSEnforcer()
    enf._chain_initialized = True
    a, b, c, d, e = _patched(enf, GateMode.OFF)
    with a as exec_, b, c, d, e:
        assert not await enf.block_ip("192.168.40.5", reason="ja3", zone_opt_in="iot")
    exec_.assert_not_awaited()


async def test_dry_run_without_opt_in_still_does_not_block():
    enf = TLSEnforcer()
    enf._chain_initialized = True
    a, b, c, d, e = _patched(enf, GateMode.DRY_RUN)
    audit = MagicMock(log_security_event=AsyncMock())
    with a as exec_, b, c, d, e, patch(
        "api.infrastructure.logging.audit_logger.audit_logger", audit
    ):
        assert not await enf.block_ip("192.168.40.5", reason="ja3")
    exec_.assert_not_awaited()


async def test_report_match_audits_and_notifies():
    enf = TLSEnforcer()
    audit = MagicMock(log_security_event=AsyncMock())
    with patch.object(enf, "_notify_match", AsyncMock()) as notify, patch(
        "api.infrastructure.logging.audit_logger.audit_logger", audit
    ):
        await enf.report_match("192.168.40.5", "ja3:abc", zone_id="iot")
    kw = audit.log_security_event.await_args.kwargs
    assert kw["event_type"] == "tls_fingerprint_match_logged"
    assert kw["details"]["zone_id"] == "iot"
    assert notify.await_args.kwargs["blocked"] is False
    assert "log only" in notify.await_args.kwargs["why"]
