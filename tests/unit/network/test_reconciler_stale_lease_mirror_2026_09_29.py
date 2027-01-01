from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.auth.services.ip_reconciler import IPReconciler
from api.network.zones.services.dhcp_service import DHCPService

MAC = "26:6c:e1:00:53:96"
RESERVED_IP = "192.168.1.7"
SETUP_POOL_IP = "192.168.1.67"
LEASE_FILE = "/var/lib/misc/dnsmasq.leases"
DHCP_MOD = "api.network.zones.services.dhcp_service"


def _lease_line(ip: str, mac: str = MAC) -> str:
    return f"1790751665 {mac} {ip} Mi-10T 01:{mac}\n"


class _FakeDB:
    def __init__(self, store: dict | None = None) -> None:
        self.store = store if store is not None else {}

    async def keys(self, pattern, user_context=None):
        return [k for k in self.store if k.startswith("cert_ip_binding:device:")]

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def get(self, key, **kwargs):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **kwargs):
        self.store[key] = value
        return True

    async def execute_lua(self, script, keys, args):
        from api.network.zones.services.dhcp_service import _CLEAR_RELEASED_LEASE

        assert script == _CLEAR_RELEASED_LEASE
        row = await self.get(keys[0])
        if row is None:
            return 1
        if row.get("ip_address") != args[0]:
            return 2
        await self.delete(keys[0])
        return 1

    async def delete(self, key, **kwargs):
        return 1 if self.store.pop(key, None) is not None else 0


def _dhcp_service() -> DHCPService:
    svc = DHCPService.__new__(DHCPService)
    svc.DHCP_LEASE_FILE = LEASE_FILE
    svc._logger = __import__("logging").getLogger("test.dhcp")
    return svc


def _reader(content: str):
    async def _read(path):
        assert path == LEASE_FILE
        return content.encode()

    return _read


@pytest.mark.asyncio
async def test_lease_file_wins_over_stale_mirror() -> None:
    fake = _FakeDB({f"dhcp_lease:{MAC}": {"ip_address": SETUP_POOL_IP}})
    with (
        patch("api.core.database.db", new=fake),
        patch(f"{DHCP_MOD}.priv_read_async", new=_reader(_lease_line(RESERVED_IP))),
    ):
        assert await _dhcp_service().current_lease_ip(MAC) == RESERVED_IP


@pytest.mark.asyncio
async def test_mirror_used_when_lease_file_unreadable() -> None:
    fake = _FakeDB({f"dhcp_lease:{MAC}": {"ip_address": SETUP_POOL_IP}})
    with (
        patch("api.core.database.db", new=fake),
        patch(
            f"{DHCP_MOD}.priv_read_async", new=AsyncMock(side_effect=FileNotFoundError)
        ),
    ):
        assert await _dhcp_service().current_lease_ip(MAC) == SETUP_POOL_IP


@pytest.mark.asyncio
async def test_mirror_used_when_file_has_no_line_for_mac() -> None:
    fake = _FakeDB({f"dhcp_lease:{MAC}": {"ip_address": SETUP_POOL_IP}})
    other = _lease_line("192.168.1.30", mac="aa:bb:cc:dd:ee:ff")
    with (
        patch("api.core.database.db", new=fake),
        patch(f"{DHCP_MOD}.priv_read_async", new=_reader(other)),
    ):
        assert await _dhcp_service().current_lease_ip(MAC) == SETUP_POOL_IP


@pytest.mark.asyncio
async def test_release_refused_when_lease_moved() -> None:
    write = AsyncMock()
    execute = AsyncMock(return_value=(0, "", ""))
    with (
        patch(f"{DHCP_MOD}.priv_read_async", new=_reader(_lease_line(RESERVED_IP))),
        patch(f"{DHCP_MOD}.priv_write_async", new=write),
        patch(f"{DHCP_MOD}._execute_validated_command", new=execute),
    ):
        released = await _dhcp_service().release_and_remove_lease(
            MAC, lease_ip_hint=SETUP_POOL_IP, expected_ip=SETUP_POOL_IP
        )
    assert released is False
    write.assert_not_awaited()
    execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_release_proceeds_when_lease_matches() -> None:
    fake = _FakeDB({f"dhcp_lease:{MAC}": {"ip_address": SETUP_POOL_IP}})
    write = AsyncMock()
    execute = AsyncMock(return_value=(0, "", ""))
    with (
        patch("api.core.database.db", new=fake),
        patch(f"{DHCP_MOD}.priv_read_async", new=_reader(_lease_line(SETUP_POOL_IP))),
        patch(f"{DHCP_MOD}.priv_write_async", new=write),
        patch(f"{DHCP_MOD}._execute_validated_command", new=execute),
    ):
        released = await _dhcp_service().release_and_remove_lease(
            MAC, lease_ip_hint=SETUP_POOL_IP, expected_ip=SETUP_POOL_IP
        )
    assert released is True
    write.assert_awaited_once()
    assert execute.await_args.args[0][2] == SETUP_POOL_IP


def _phase_a_db(mirror_ip: str) -> _FakeDB:
    return _FakeDB(
        {
            "cert_ip_binding:device:UUID1": {
                "zone": "admin",
                "mac_address": MAC,
                "certificate_serial": "",
                "username": "admin",
            },
            "network_zone:admin": {
                "dhcp_range_start": "192.168.1.2",
                "dhcp_range_end": "192.168.1.10",
            },
            f"dhcp_lease:{MAC}": {"ip_address": mirror_ip},
        }
    )


def _phase_a_service() -> DHCPService:
    svc = _dhcp_service()
    svc.generate_flat_mode_hosts = AsyncMock(return_value=False)
    svc.reload_dnsmasq = AsyncMock(return_value=True)
    svc.verify_admin_pin_present = AsyncMock(return_value=True)
    svc.ensure_admin_pin = AsyncMock(return_value=True)
    svc.nudge_client_redhcp = AsyncMock(return_value="wifi")
    return svc


async def _run_phase_a(fake: _FakeDB, svc: DHCPService, lease_file: str) -> None:
    reconciler = IPReconciler()
    reconciler._phase_a_macs = set()
    with (
        patch("api.auth.services.ip_reconciler.db", new=fake),
        patch("api.core.database.db", new=fake),
        patch(
            "api.core.admin_state.is_admin_configured", new=AsyncMock(return_value=True)
        ),
        patch.object(
            reconciler, "_is_device_in_transition", new=AsyncMock(return_value=False)
        ),
        patch.object(
            reconciler, "_ensure_cross_bridge_grant", new=AsyncMock(return_value=True)
        ),
        patch(f"{DHCP_MOD}.priv_read_async", new=_reader(lease_file)),
        patch(f"{DHCP_MOD}.priv_write_async", new=AsyncMock()),
        patch(
            f"{DHCP_MOD}._execute_validated_command",
            new=AsyncMock(return_value=(0, "", "")),
        ),
    ):
        await reconciler._reconcile_admin_devices(is_flat=True, dhcp_svc=svc)


@pytest.mark.asyncio
async def test_phase_a_leaves_admin_on_reserved_ip_despite_stale_mirror() -> None:
    fake = _phase_a_db(mirror_ip=SETUP_POOL_IP)
    svc = _phase_a_service()
    await _run_phase_a(fake, svc, _lease_line(RESERVED_IP))
    svc.nudge_client_redhcp.assert_not_awaited()
    svc.reload_dnsmasq.assert_not_awaited()


@pytest.mark.asyncio
async def test_phase_a_still_releases_a_real_setup_pool_lease() -> None:
    fake = _phase_a_db(mirror_ip=SETUP_POOL_IP)
    svc = _phase_a_service()
    await _run_phase_a(fake, svc, _lease_line(SETUP_POOL_IP))
    svc.nudge_client_redhcp.assert_awaited_once_with(MAC, SETUP_POOL_IP)
