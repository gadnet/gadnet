from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.zones.services import dhcp_service as mod

PRE_RANGE = "dhcp-range=192.168.1.11,192.168.1.50,255.255.255.0,2m\n"
POST_RANGE = (
    "dhcp-range=tag:zone_isolation,192.168.1.151,192.168.1.250,255.255.255.0,12h\n"
)


@pytest.fixture
def profile(tmp_path, monkeypatch):
    import api.network.wireless.setup_ap

    path = tmp_path / "dnsmasq.conf"
    path.write_text(PRE_RANGE)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None, *args, **kwargs: (
            str(path) if key == "DNSMASQ_CONFIG" else default
        ),
    )
    service = mod.DHCPService()
    service._calculate_flat_mode_aggregate_limit = AsyncMock(return_value=40)
    service.restart_dnsmasq = AsyncMock(return_value=True)
    service.reload_dnsmasq = AsyncMock(return_value=True)

    async def write(target, data, **kwargs):
        Path(target).write_bytes(data)

    writer = AsyncMock(side_effect=write)
    monkeypatch.setattr(mod, "priv_write_async", writer)
    return SimpleNamespace(service=service, path=path, write=writer)


async def test_matching_range_still_repairs_required_options(profile):
    profile.path.write_text(POST_RANGE)
    assert await profile.service.update_base_dnsmasq_for_flat_mode(True) is True
    content = profile.path.read_text()
    assert "dhcp-lease-max=40\n" in content
    assert "\ndhcp-authoritative\n" in content
    assert f"dhcp-hostsdir={profile.service.DHCP_HOSTS_DIR}\n" in content


async def test_base_change_requires_restart_instead_of_sighup(profile):
    assert await profile.service.update_base_dnsmasq_for_flat_mode(True) is True
    profile.service.restart_dnsmasq.assert_awaited_once()
    profile.service.reload_dnsmasq.assert_not_awaited()


async def test_failed_application_is_not_success_and_retries_unchanged_file(profile):
    profile.service.restart_dnsmasq.side_effect = [False, True]
    assert await profile.service.update_base_dnsmasq_for_flat_mode(True) is False
    assert await profile.service.update_base_dnsmasq_for_flat_mode(True) is True
    assert profile.write.await_count == 1
    assert profile.service.restart_dnsmasq.await_count == 2


async def test_unconfirmed_admin_lookup_does_not_select_stage_one(profile, monkeypatch):
    monkeypatch.setattr(
        "api.network.wireless.setup_ap.setup_ap_manager",
        SimpleNamespace(is_admin_configured=AsyncMock(return_value=None)),
    )
    assert await profile.service.update_base_dnsmasq_for_flat_mode() is True
    assert POST_RANGE in profile.path.read_text()


async def test_batch_preparation_defers_daemon_application(profile):
    assert (
        await profile.service.update_base_dnsmasq_for_flat_mode(True, apply=False)
        is True
    )
    profile.service.restart_dnsmasq.assert_not_awaited()
    profile.service.reload_dnsmasq.assert_not_awaited()
    assert (
        await profile.service.update_base_dnsmasq_for_flat_mode(True, apply=False)
        is True
    )
    assert profile.write.await_count == 1


@pytest.mark.parametrize("result", [None, False, 1, "started"])
async def test_unconfirmed_restart_cannot_report_applied(profile, result):
    profile.service.restart_dnsmasq.return_value = result
    assert await profile.service.update_base_dnsmasq_for_flat_mode(True) is False


async def test_comments_and_duplicate_limits_do_not_hide_missing_options(profile):
    profile.path.write_text(
        POST_RANGE
        + "# dhcp-authoritative\n"
        + f"# dhcp-hostsdir={profile.service.DHCP_HOSTS_DIR}\n"
        + "dhcp-lease-max=bad\ndhcp-lease-max=90\ndhcp-limit=br-lan,90\n"
    )
    assert (
        await profile.service.update_base_dnsmasq_for_flat_mode(True, apply=False)
        is True
    )
    lines = profile.path.read_text().splitlines()
    assert lines.count("dhcp-lease-max=40") == 1
    assert "dhcp-authoritative" in lines
    assert f"dhcp-hostsdir={profile.service.DHCP_HOSTS_DIR}" in lines
    assert not any(line.startswith("dhcp-limit=") for line in lines)


async def test_base_config_read_is_outside_event_loop(profile, monkeypatch):
    import threading
    from pathlib import Path

    owner = threading.get_ident()
    original = Path.read_bytes
    readers = []

    def read_bytes(path):
        if path == profile.path:
            readers.append(threading.get_ident())
            assert readers[-1] != owner
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    assert (
        await profile.service.update_base_dnsmasq_for_flat_mode(True, apply=False)
        is True
    )
    assert readers


async def test_restart_short_circuit_does_not_confirm_new_configuration(
    profile, monkeypatch
):
    monkeypatch.setattr(
        "api.network.wireless.setup_ap.is_pre_admin_dnsmasq_active", lambda: False
    )
    monkeypatch.setattr(
        mod,
        "_execute_validated_command",
        AsyncMock(
            side_effect=[
                (0, "", ""),
                (1, "", "restart failed"),
                (0, "", ""),
                (1, "", "already running"),
            ]
        ),
    )
    profile.service._verify_dnsmasq_dns = AsyncMock(return_value=True)
    assert await mod.DHCPService.restart_dnsmasq(profile.service) is False
    profile.service._verify_dnsmasq_dns.assert_not_awaited()


@pytest.mark.parametrize("result", [None, False, 1])
async def test_restart_requires_confirmed_dns_probe(profile, monkeypatch, result):
    monkeypatch.setattr(
        "api.network.wireless.setup_ap.is_pre_admin_dnsmasq_active", lambda: False
    )
    monkeypatch.setattr(
        mod, "_execute_validated_command", AsyncMock(return_value=(0, "", ""))
    )
    profile.service._verify_dnsmasq_dns = AsyncMock(return_value=result)
    assert await mod.DHCPService.restart_dnsmasq(profile.service) is False
