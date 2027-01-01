from __future__ import annotations

import fnmatch
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.zones.services.device_service import DeviceService
from api.network.zones.services.dhcp_service import disassociate_station
from api.registration.certificate._helpers import vlan_transition

MAC = "62:76:96:00:53:54"
ISO_IP = "192.168.1.216"
TRUSTED_IP = "192.168.1.60"

DEVICE_SERVICE_MOD = "api.network.zones.services.device_service"
DHCP_SERVICE_MOD = "api.network.zones.services.dhcp_service"
VT_MOD = "api.registration.certificate._helpers.vlan_transition"


class _FakeDb:
    def __init__(self, store: dict | None = None) -> None:
        self.store = store if store is not None else {}

    async def get(self, key, **kwargs):
        return self.store.get(key)

    async def set(self, key, value, **kwargs):
        self.store[key] = value
        return True

    async def delete(self, key, **kwargs):
        return 1 if self.store.pop(key, None) is not None else 0

    async def keys(self, pattern="*", **kwargs):
        return [k for k in list(self.store) if fnmatch.fnmatch(k, pattern)]


def _zone(zone_id: str, start: str | None, end: str | None) -> SimpleNamespace:
    return SimpleNamespace(
        zone_id=zone_id,
        zone_name=zone_id.title(),
        flat_mode_ip_start=start,
        flat_mode_ip_end=end,
        dhcp_range_start=None,
        dhcp_range_end=None,
        device_count=0,
    )


def _device_service() -> DeviceService:
    return DeviceService(
        {
            "isolation": _zone("isolation", "192.168.1.200", "192.168.1.250"),
            "trusted": _zone("trusted", "192.168.1.11", "192.168.1.150"),
            "novlan": _zone("novlan", None, None),
        }
    )


def _fake_dhcp_service() -> MagicMock:
    inst = MagicMock()
    inst.reload_dnsmasq_debounced = AsyncMock(return_value=True)
    inst.release_and_remove_lease = AsyncMock(return_value=True)
    inst.nudge_client_redhcp = AsyncMock(return_value="arp")
    return inst


def _effects_patches(fake_db: _FakeDb, dhcp_inst: MagicMock, isolation_mock):
    fake_audit = MagicMock(log_security_event=AsyncMock())
    return (
        patch(f"{DEVICE_SERVICE_MOD}.db", fake_db),
        patch(f"{DEVICE_SERVICE_MOD}.audit_logger", fake_audit),
        patch(f"{DHCP_SERVICE_MOD}.DHCPService", return_value=dhcp_inst),
        patch.object(DeviceService, "_update_flat_mode_dhcp_hosts", new=AsyncMock()),
        patch.object(
            DeviceService, "_apply_isolation_side_effects", new=isolation_mock
        ),
    )


@pytest.mark.asyncio
async def test_auto_isolate_keeps_a_lease_already_in_the_isolation_range():
    fake_db = _FakeDb({f"dhcp_lease:{MAC}": {"ip_address": ISO_IP}})
    dhcp_inst = _fake_dhcp_service()
    isolation_mock = AsyncMock()
    svc = _device_service()
    p = _effects_patches(fake_db, dhcp_inst, isolation_mock)

    with p[0], p[1], p[2], p[3], p[4]:
        await svc.apply_zone_network_effects(
            device_mac=MAC,
            device_name="Mi-10T",
            zone_id="isolation",
            assigned_by="system-auto",
            old_zone_ids=[],
        )

    dhcp_inst.release_and_remove_lease.assert_not_awaited()
    dhcp_inst.nudge_client_redhcp.assert_not_awaited()
    assert isolation_mock.await_args.kwargs["evict"] is False


@pytest.mark.asyncio
async def test_out_of_range_lease_is_still_released_and_evicted():
    fake_db = _FakeDb({f"dhcp_lease:{MAC}": {"ip_address": TRUSTED_IP}})
    dhcp_inst = _fake_dhcp_service()
    isolation_mock = AsyncMock()
    svc = _device_service()
    p = _effects_patches(fake_db, dhcp_inst, isolation_mock)

    with p[0], p[1], p[2], p[3], p[4]:
        await svc.apply_zone_network_effects(
            device_mac=MAC,
            device_name="laptop",
            zone_id="isolation",
            assigned_by="admin",
            old_zone_ids=["trusted"],
        )

    dhcp_inst.release_and_remove_lease.assert_awaited_once_with(
        MAC, lease_ip_hint=TRUSTED_IP
    )
    assert isolation_mock.await_args.kwargs["evict"] is True


@pytest.mark.asyncio
async def test_zone_without_a_range_never_claims_the_lease_is_in_range():
    fake_db = _FakeDb({f"dhcp_lease:{MAC}": {"ip_address": ISO_IP}})
    dhcp_inst = _fake_dhcp_service()
    isolation_mock = AsyncMock()
    svc = _device_service()
    p = _effects_patches(fake_db, dhcp_inst, isolation_mock)

    with p[0], p[1], p[2], p[3], p[4]:
        await svc.apply_zone_network_effects(
            device_mac=MAC,
            device_name="dev",
            zone_id="novlan",
            assigned_by="admin",
            old_zone_ids=["trusted"],
        )

    dhcp_inst.release_and_remove_lease.assert_awaited_once()


def test_range_helper_rejects_unparseable_bounds():
    svc = _device_service()
    svc._zones["isolation"].flat_mode_ip_start = MagicMock()
    assert svc._lease_already_in_zone_range(ISO_IP, "isolation") is False
    assert svc._lease_already_in_zone_range(ISO_IP, "missing") is False


def _transition_patches(fake_db: _FakeDb, exec_mock, nudge_mock, mac_lookup):
    dhcp_inst = MagicMock(nudge_client_redhcp=nudge_mock)
    return (
        patch(
            "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command",
            new=exec_mock,
        ),
        patch("api.core.database.db", fake_db),
        patch(f"{DHCP_SERVICE_MOD}.DHCPService", return_value=dhcp_inst),
        patch(
            "api.auth.services.zone_assigner.zone_assigner._get_mac_from_ip",
            new=mac_lookup,
        ),
    )


@pytest.mark.asyncio
async def test_transition_nudges_even_when_the_lease_row_is_gone():
    fake_db = _FakeDb({})
    exec_mock = AsyncMock(return_value=SimpleNamespace(return_code=0, stdout=""))
    nudge_mock = AsyncMock(return_value="wifi")
    mac_lookup = AsyncMock(return_value=MAC)
    p = _transition_patches(fake_db, exec_mock, nudge_mock, mac_lookup)

    with p[0], p[1], p[2], p[3]:
        await vlan_transition.execute_vlan_transition_side_effects(
            ISO_IP, "192.168.1.3", "CERT-VERIFY"
        )

    mac_lookup.assert_awaited_once()
    nudge_mock.assert_awaited_once_with(MAC, ISO_IP)
    cmds = [c.kwargs["cmd"][0] for c in exec_mock.await_args_list]
    assert cmds == ["killall"]


@pytest.mark.asyncio
async def test_transition_releases_then_nudges_when_the_lease_row_exists():
    fake_db = _FakeDb({f"dhcp_lease:{MAC}": {"ip_address": ISO_IP}})
    exec_mock = AsyncMock(return_value=SimpleNamespace(return_code=0, stdout=""))
    nudge_mock = AsyncMock(return_value="arp")
    mac_lookup = AsyncMock(return_value=None)
    p = _transition_patches(fake_db, exec_mock, nudge_mock, mac_lookup)

    with p[0], p[1], p[2], p[3]:
        await vlan_transition.execute_vlan_transition_side_effects(
            ISO_IP, "192.168.1.3", "CERT-VERIFY"
        )

    mac_lookup.assert_not_awaited()
    cmds = [c.kwargs["cmd"][0] for c in exec_mock.await_args_list]
    assert cmds == ["killall", "dhcp_release"]
    nudge_mock.assert_awaited_once_with(MAC, ISO_IP)


@pytest.mark.asyncio
async def test_transition_gives_up_quietly_when_no_mac_can_be_found():
    fake_db = _FakeDb({})
    exec_mock = AsyncMock(return_value=SimpleNamespace(return_code=0, stdout=""))
    nudge_mock = AsyncMock(return_value="arp")
    mac_lookup = AsyncMock(return_value=None)
    p = _transition_patches(fake_db, exec_mock, nudge_mock, mac_lookup)

    with p[0], p[1], p[2], p[3]:
        await vlan_transition.execute_vlan_transition_side_effects(
            ISO_IP, "192.168.1.3", "CERT-VERIFY"
        )

    nudge_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_disassociate_station_logs_stderr_and_names_the_socket(caplog):
    exec_mock = AsyncMock(
        return_value=SimpleNamespace(
            return_code=1,
            stdout="",
            stderr="Failed to connect to hostapd - wpa_ctrl_open: No such file",
        )
    )
    with patch(
        "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command",
        new=exec_mock,
    ):
        assert await disassociate_station(MAC) is False
    text = caplog.text
    assert "wpa_ctrl_open" in text
    assert "/var/run/hostapd/" in text
