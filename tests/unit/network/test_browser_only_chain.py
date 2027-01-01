from __future__ import annotations

import asyncio
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network.browser import firewall_extension as fx
from api.network.browser.firewall_extension import (
    BROWSER_ONLY_CHAIN,
    flagged_macs,
)
from api.network.browser.mode_manager import BrowserOnlyManager, default_for_owner
from api.network.dns_filter import dnsmasq_ipset_generator as gen
from api.network.netfilter import nft

REPO_ROOT = Path(__file__).resolve().parents[3]
SYSTEM_CONF = REPO_ROOT / "config" / "system.conf"

MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "AA:BB:CC:DD:EE:02"


def _dev(mac, *, browser_only=True, assignment_id="x"):
    return SimpleNamespace(
        device_mac=mac, browser_only=browser_only, assignment_id=assignment_id
    )


def test_flagged_macs_lowercases_dedupes_and_skips_certificate_assignments(caplog):
    devs = [
        _dev(MAC_B),
        _dev(MAC_B.lower()),
        _dev(MAC_A, browser_only=False),
        _dev(None, assignment_id="cert_S1_trusted"),
    ]
    with caplog.at_level("WARNING"):
        macs = flagged_macs(devs)
    assert macs == [MAC_B.lower()]
    assert "cert_S1_trusted" in caplog.text


class _FakeFirewall:
    wan_interface = "eth0"

    async def _detect_wan_interface(self):
        return None


@pytest.mark.asyncio
async def test_boot_guard_drops_flagged_devices_without_requiring_sets():
    fw = _FakeFirewall()
    replace = AsyncMock()
    with (patch.object(fx.nft, "replace_chain", replace),):
        await fx.block_browser_only_devices(firewall_service=fw, macs=[MAC_A])
    chain, rules = replace.await_args.args
    assert chain == BROWSER_ONLY_CHAIN
    assert len(rules) == 1 and MAC_A in rules[0] and "counter drop" in rules[0]
    assert "@" not in rules[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [False, True])
async def test_boot_restore_failure_reinstalls_guard_and_records_error(failure):
    manager = _manager({"trusted": [_dev(MAC_A)]})
    guard = AsyncMock()
    restore = AsyncMock(
        side_effect=RuntimeError("restore failed") if failure else None,
        return_value=(False, "restore failed"),
    )
    with (
        patch(
            "api.network.browser.mode_manager.is_admin_configured",
            AsyncMock(return_value=True),
        ),
        patch.object(fx, "block_browser_only_devices", guard),
        patch.object(manager, "_reapply_locked", restore),
    ):
        if failure:
            with pytest.raises(RuntimeError, match="restore failed"):
                await manager.reconcile_on_boot()
        else:
            assert await manager.reconcile_on_boot() == (False, "restore failed")
    assert guard.await_count == 2
    assert all(call.kwargs["macs"] == [MAC_A] for call in guard.await_args_list)
    assert manager.last_init_error == "restore failed"


@pytest.mark.asyncio
async def test_stage_one_boot_installs_no_guard():
    manager = _manager({})
    guard = AsyncMock()
    with (
        patch(
            "api.network.browser.mode_manager.is_admin_configured",
            AsyncMock(return_value=False),
        ),
        patch.object(fx, "block_browser_only_devices", guard),
        patch.object(manager, "_reapply_locked", AsyncMock(return_value=(True, "ok"))),
    ):
        assert await manager.reconcile_on_boot() == (True, "ok")
    guard.assert_not_awaited()


@pytest.mark.asyncio
async def test_cancelled_boot_restores_guard():
    manager = _manager({"trusted": [_dev(MAC_A)]})
    guard = AsyncMock()
    with (
        patch(
            "api.network.browser.mode_manager.is_admin_configured",
            AsyncMock(return_value=True),
        ),
        patch.object(fx, "block_browser_only_devices", guard),
        patch.object(
            manager, "_reapply_locked", AsyncMock(side_effect=asyncio.CancelledError)
        ),
    ):
        with pytest.raises(asyncio.CancelledError):
            await manager.reconcile_on_boot()
    assert guard.await_count == 2
    assert manager.last_init_error == "CancelledError"


@pytest.mark.asyncio
async def test_successful_retry_clears_browser_only_error():
    manager = _manager({})
    manager.last_init_error = "previous failure"
    with patch.object(manager, "_reapply_locked", AsyncMock(return_value=(True, "ok"))):
        assert await manager.reapply(reason="retry") == (True, "ok")
    assert manager.last_init_error is None


class _Devices:
    def __init__(self, by_zone):
        self.by_zone = by_zone

    async def get_zone_devices(self, zone_id):
        return list(self.by_zone.get(zone_id, []))


def _manager(by_zone):
    return BrowserOnlyManager(
        device_service=_Devices(by_zone),
        firewall_service=_FakeFirewall(),
        zones_dict={z: SimpleNamespace(zone_id=z) for z in by_zone},
    )


@pytest.fixture
def orchestrated():
    applied: dict = {}

    async def _apply(*, firewall_service, enabled, macs):
        applied["enabled"] = enabled
        applied["macs"] = list(macs)
        return (True, "ok")

    seeded: dict = {}

    async def _seed(domains, cidrs):
        seeded["domains"] = list(domains)
        seeded["cidrs"] = list(cidrs)
        return 0

    with (
        patch.object(fx, "apply_browser_only_rules", side_effect=_apply),
        patch.object(
            gen, "sync_os_allowlist_ipsets", new=AsyncMock(return_value=False)
        ),
        patch.object(gen, "warm_seed_os_allowlist_ipsets", side_effect=_seed),
        patch(
            "api.network.browser.mode_manager.audit_logger.log_event",
            new=AsyncMock(),
        ),
    ):
        yield applied, seeded


@pytest.mark.asyncio
async def test_reapply_collects_flagged_macs_across_zones(orchestrated):
    applied, seeded = orchestrated
    mgr = _manager(
        {
            "trusted": [_dev(MAC_A), _dev(MAC_B, browser_only=False)],
            "iot": [_dev(MAC_B), _dev(None, assignment_id="cert_S1_iot")],
        }
    )
    with patch(
        "api.network.browser.mode_manager.is_admin_configured",
        new=AsyncMock(return_value=True),
    ):
        ok, _ = await mgr.reapply(reason="test")
    assert ok
    assert applied == {"enabled": True, "macs": [MAC_A, MAC_B.lower()]}
    assert mgr.enforced_macs() == [MAC_A, MAC_B.lower()]
    assert seeded["domains"] and "captive.apple.com" in seeded["domains"]


@pytest.mark.asyncio
async def test_stage_one_tears_the_chain_down_and_walks_no_device(orchestrated):
    applied, seeded = orchestrated
    mgr = _manager({"trusted": [_dev(MAC_A)]})
    with patch(
        "api.network.browser.mode_manager.is_admin_configured",
        new=AsyncMock(return_value=False),
    ):
        ok, _ = await mgr.reapply(reason="boot")
    assert ok
    assert applied == {"enabled": False, "macs": []}
    assert seeded == {}


@pytest.mark.asyncio
async def test_default_for_owner_follows_the_roles_browser_only_default():
    async def _defaults(slugs):
        return SimpleNamespace(browser_only_default=("child" in slugs))

    with (
        patch(
            "api.core.database.db.get_user_by_username",
            new=AsyncMock(
                side_effect=lambda u: {
                    "kid": {"policy_roles": ["child"]},
                    "gran": {"policy_roles": ["assisted"]},
                    "adult": {"policy_roles": []},
                }.get(u)
            ),
        ),
        patch("api.auth.roles.store.role_store.defaults_for", side_effect=_defaults),
    ):
        assert await default_for_owner("kid") is True
        assert await default_for_owner("gran") is False
        assert await default_for_owner("adult") is False
        assert await default_for_owner("nobody") is False
        assert await default_for_owner(None) is False


@pytest.mark.asyncio
async def test_os_allowlist_config_is_written_once_and_within_the_line_limit(tmp_path):
    conf = tmp_path / "ipset-browser-os.conf"
    domains = ["captive.apple.com", "time.google.com"] + [
        f"host{i}.example.net" for i in range(60)
    ]
    with (
        patch.object(gen, "DNSMASQ_IPSET_BROWSER_OS_CONF", str(conf)),
        patch.object(gen, "ensure_ipset_exists", new=AsyncMock()),
    ):
        assert await gen.sync_os_allowlist_ipsets(domains) is True
        assert await gen.sync_os_allowlist_ipsets(domains) is False
    text = conf.read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if ln.startswith("nftset=")]
    tail = "/4#inet#gadnet#G_OSALLOW_V4,6#inet#gadnet#G_OSALLOW_V6"
    assert lines and all(ln.endswith(tail) for ln in lines)
    assert all(len(ln) <= gen._IPSET_LINE_MAX_CHARS for ln in lines)
    assert "captive.apple.com" in text
    if shutil.which("dnsmasq"):
        rc = subprocess.run(
            ["dnsmasq", "--test", "--conf-file=" + str(conf)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert rc.returncode == 0, rc.stderr


@pytest.mark.asyncio
async def test_empty_domain_list_writes_a_stub(tmp_path):
    conf = tmp_path / "ipset-browser-os.conf"
    with (
        patch.object(gen, "DNSMASQ_IPSET_BROWSER_OS_CONF", str(conf)),
        patch.object(gen, "ensure_ipset_exists", new=AsyncMock()) as ensure,
    ):
        assert await gen.sync_os_allowlist_ipsets([]) is True
    assert "nftset=" not in conf.read_text(encoding="utf-8")
    ensure.assert_not_called()


@pytest.mark.asyncio
async def test_cidrs_are_seeded_into_the_family_matching_set():
    with nft.capture() as rec:
        n = await gen.warm_seed_os_allowlist_ipsets([], ["17.0.0.0/8", "2620:149::/32"])
    assert n == 2
    assert "add element inet gadnet G_OSALLOW_V4 { 17.0.0.0/8 }" in rec.text
    assert "add element inet gadnet G_OSALLOW_V6 { 2620:149::/32 }" in rec.text


def _exported(name: str) -> str:
    text = SYSTEM_CONF.read_text(encoding="utf-8")
    match = re.search(rf'^export {re.escape(name)}="([^"]*)"', text, re.MULTILINE)
    assert match is not None, f"{name} is not exported by config/system.conf"
    return match.group(1)


@pytest.mark.parametrize(
    "attr",
    ["BROWSER_OS_ALLOW_DOMAINS", "BROWSER_OS_ALLOW_CIDRS", "BROWSER_OS_ALLOW_PORTS"],
)
def test_browser_only_knobs_come_from_system_conf(attr):
    from api.core.config import get_config

    assert getattr(get_config().network, attr) == _exported(attr)


def test_list_properties_parse_the_knobs():
    from api.core.config import get_config

    network = get_config().network
    assert "captive.apple.com" in network.browser_os_allow_domains_list
    assert network.browser_os_allow_ports_list == ["80", "443", "123", "5223"]
    assert network.browser_os_allow_cidrs_list == []


def test_a_malformed_mac_is_skipped_not_emitted():
    from types import SimpleNamespace

    from api.network.browser.firewall_extension import flagged_macs

    devices = [
        SimpleNamespace(browser_only=True, device_mac="AA:BB:CC:DD:EE:01"),
        SimpleNamespace(browser_only=True, device_mac="aa:bb:cc:dd:ee:02 -j ACCEPT"),
        SimpleNamespace(browser_only=True, device_mac="not-a-mac"),
    ]
    assert flagged_macs(devices) == ["aa:bb:cc:dd:ee:01"]
