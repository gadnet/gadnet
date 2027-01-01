#!/usr/bin/env python3

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

from api.network.zones.services.device_service import DeviceService


@pytest_asyncio.fixture
async def device_service():
    zones = {
        "isolation": MagicMock(
            zone_id="isolation",
            zone_name="Isolation",
            device_count=1,
            model_dump=lambda: {
                "zone_id": "isolation",
                "zone_name": "Isolation",
                "device_count": 0,
            },
        ),
        "admin": MagicMock(
            zone_id="admin",
            zone_name="Admin",
            device_count=0,
            model_dump=lambda: {
                "zone_id": "admin",
                "zone_name": "Admin",
                "device_count": 0,
            },
        ),
    }
    return DeviceService(zones)


@pytest_asyncio.fixture
async def mock_db_store():
    store = {}

    async def mock_set(key, value, **kwargs):
        store[key] = value
        return True

    async def mock_get(key, **kwargs):
        return store.get(key)

    async def mock_delete(key, **kwargs):
        if key in store:
            del store[key]
            return True
        return False

    async def mock_scan(cursor=0, match="*", count=100, **kwargs):
        import fnmatch

        matched = [k for k in store if fnmatch.fnmatch(k, match)]
        return (0, matched)

    async def mock_keys(pattern):
        _, keys = await mock_scan(match=pattern)
        return keys

    mock = MagicMock()
    mock.keys = AsyncMock(side_effect=mock_keys)
    mock.set = AsyncMock(side_effect=mock_set)
    mock.get = AsyncMock(side_effect=mock_get)
    mock.delete = AsyncMock(side_effect=mock_delete)
    mock.scan = AsyncMock(side_effect=mock_scan)
    mock.sadd = AsyncMock(return_value=1)
    mock.srem = AsyncMock(return_value=1)
    mock.store = store
    return mock


class TestZoneAssignmentCleanup:

    @pytest.mark.asyncio
    async def test_assign_to_admin_removes_isolation_key(
        self, device_service, mock_db_store
    ):
        mac = "08:be:ac:00:53:87"
        mac_clean = mac.replace(":", "").lower()

        isolation_key = f"zone_assignment:{mac_clean}_isolation"
        mock_db_store.store[isolation_key] = {
            "assignment_id": f"{mac_clean}_isolation",
            "device_mac": mac,
            "device_name": "Admin Device",
            "zone_id": "isolation",
            "assigned_by": "system",
            "assigned_at": datetime.now(UTC).isoformat(),
            "is_active": True,
        }

        with patch("api.network.zones.services.device_service.db", mock_db_store):
            with patch.object(
                device_service, "_update_flat_mode_dhcp_hosts", new_callable=AsyncMock
            ) as mock_dhcp:
                result = await device_service.assign_device_to_zone(
                    device_mac=mac,
                    device_name="Admin Device",
                    zone_id="admin",
                    assigned_by="admin_user",
                )

                assert (
                    isolation_key not in mock_db_store.store
                ), f"Stale key {isolation_key} was not removed"

                admin_key = f"zone_assignment:{mac_clean}_admin"
                assert (
                    admin_key in mock_db_store.store
                ), f"New key {admin_key} was not created"

                dhcp_calls = [
                    call.args[0] if call.args else call.kwargs.get("zone_id")
                    for call in mock_dhcp.call_args_list
                ]
                assert (
                    "isolation" in dhcp_calls
                ), "DHCP hosts were not regenerated for old isolation zone"

    @pytest.mark.asyncio
    async def test_assign_to_same_zone_does_not_delete_key(
        self, device_service, mock_db_store
    ):
        mac = "08:be:ac:00:53:87"
        mac_clean = mac.replace(":", "").lower()

        admin_key = f"zone_assignment:{mac_clean}_admin"
        mock_db_store.store[admin_key] = {
            "assignment_id": f"{mac_clean}_admin",
            "device_mac": mac,
            "device_name": "Admin Device",
            "zone_id": "admin",
            "assigned_by": "system",
            "assigned_at": datetime.now(UTC).isoformat(),
            "is_active": True,
        }

        with patch("api.network.zones.services.device_service.db", mock_db_store):
            with patch.object(
                device_service, "_update_flat_mode_dhcp_hosts", new_callable=AsyncMock
            ):
                await device_service.assign_device_to_zone(
                    device_mac=mac,
                    device_name="Admin Device",
                    zone_id="admin",
                    assigned_by="admin_user",
                )

                assert admin_key in mock_db_store.store

    @pytest.mark.asyncio
    async def test_cert_keys_are_not_deleted(self, device_service, mock_db_store):
        mac = "08:be:ac:00:53:87"
        mac_clean = mac.replace(":", "").lower()

        cert_key = "zone_assignment:cert:abc123_isolation"
        mock_db_store.store[cert_key] = {
            "assignment_id": "cert_abc123_isolation",
            "certificate_serial": "abc123",
            "device_mac": None,
            "device_name": "Cert Device",
            "zone_id": "isolation",
            "assigned_by": "system",
            "assigned_at": datetime.now(UTC).isoformat(),
            "is_active": True,
        }

        isolation_key = f"zone_assignment:{mac_clean}_isolation"
        mock_db_store.store[isolation_key] = {
            "assignment_id": f"{mac_clean}_isolation",
            "device_mac": mac,
            "device_name": "Admin Device",
            "zone_id": "isolation",
            "assigned_by": "system",
            "assigned_at": datetime.now(UTC).isoformat(),
            "is_active": True,
        }

        with patch("api.network.zones.services.device_service.db", mock_db_store):
            with patch.object(
                device_service, "_update_flat_mode_dhcp_hosts", new_callable=AsyncMock
            ):
                await device_service.assign_device_to_zone(
                    device_mac=mac,
                    device_name="Admin Device",
                    zone_id="admin",
                    assigned_by="admin_user",
                )

                assert (
                    cert_key in mock_db_store.store
                ), "Certificate key was incorrectly removed"

                assert isolation_key not in mock_db_store.store

    @pytest.mark.asyncio
    async def test_multiple_stale_zones_cleaned_up(self, device_service, mock_db_store):
        device_service._zones["guest"] = MagicMock(
            zone_id="guest",
            zone_name="Guest",
            device_count=1,
            model_dump=lambda: {
                "zone_id": "guest",
                "zone_name": "Guest",
                "device_count": 0,
            },
        )

        mac = "08:be:ac:00:53:87"
        mac_clean = mac.replace(":", "").lower()

        for zone_id in ("isolation", "guest"):
            key = f"zone_assignment:{mac_clean}_{zone_id}"
            mock_db_store.store[key] = {
                "assignment_id": f"{mac_clean}_{zone_id}",
                "device_mac": mac,
                "device_name": "Admin Device",
                "zone_id": zone_id,
                "assigned_by": "system",
                "assigned_at": datetime.now(UTC).isoformat(),
                "is_active": True,
            }

        with patch("api.network.zones.services.device_service.db", mock_db_store):
            with patch.object(
                device_service, "_update_flat_mode_dhcp_hosts", new_callable=AsyncMock
            ) as mock_dhcp:
                await device_service.assign_device_to_zone(
                    device_mac=mac,
                    device_name="Admin Device",
                    zone_id="admin",
                    assigned_by="admin_user",
                )

                assert (
                    f"zone_assignment:{mac_clean}_isolation" not in mock_db_store.store
                )
                assert f"zone_assignment:{mac_clean}_guest" not in mock_db_store.store

                assert f"zone_assignment:{mac_clean}_admin" in mock_db_store.store

                dhcp_zone_args = [
                    call.args[0] if call.args else call.kwargs.get("zone_id")
                    for call in mock_dhcp.call_args_list
                ]
                assert "isolation" in dhcp_zone_args
                assert "guest" in dhcp_zone_args


class TestZoneChangeNetworkEffects:

    def _zones_with_trusted(self):
        def _mk(zid, name):
            return MagicMock(
                zone_id=zid,
                zone_name=name,
                device_count=0,
                model_dump=lambda zid=zid, name=name: {
                    "zone_id": zid,
                    "zone_name": name,
                    "device_count": 0,
                },
            )

        return {
            "isolation": _mk("isolation", "Isolation"),
            "trusted": _mk("trusted", "Trusted"),
            "admin": _mk("admin", "Admin"),
        }

    def _seed_isolation(self, store, mac):
        mac_clean = mac.replace(":", "").lower()
        store[f"zone_assignment:{mac_clean}_isolation"] = {
            "assignment_id": f"{mac_clean}_isolation",
            "device_mac": mac,
            "device_name": "Phone",
            "zone_id": "isolation",
            "assigned_by": "system",
            "assigned_at": datetime.now(UTC).isoformat(),
            "is_active": True,
        }

    @pytest.mark.asyncio
    async def test_move_out_of_isolation_reconciles_and_evicts(self, mock_db_store):
        from api.network.zones.services.device_service import DeviceService

        mac = "46:3b:ca:11:22:33"
        self._seed_isolation(mock_db_store.store, mac)

        firewall_svc = MagicMock()
        firewall_svc.reconcile_isolation_rules = AsyncMock()
        svc = DeviceService(self._zones_with_trusted(), firewall_svc=firewall_svc)

        evict_result = MagicMock(return_code=0)
        with (
            patch("api.network.zones.services.device_service.db", mock_db_store),
            patch.object(svc, "_update_flat_mode_dhcp_hosts", new_callable=AsyncMock),
            patch("api.network.zones.services.dhcp_service.DHCPService") as MockDHCP,
            patch(
                "api.core.admin_state.is_admin_configured",
                new=AsyncMock(return_value=True),
            ),
            patch(
                "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command",
                new=AsyncMock(return_value=evict_result),
            ) as mock_exec,
        ):
            MockDHCP.return_value.reload_dnsmasq_debounced = AsyncMock(
                return_value=True
            )
            MockDHCP.return_value.release_and_remove_lease = AsyncMock(
                return_value=True
            )
            await svc.assign_device_to_zone(
                device_mac=mac,
                device_name="Phone",
                zone_id="trusted",
                assigned_by="admin",
            )

        firewall_svc.reconcile_isolation_rules.assert_awaited()
        assert mock_exec.await_count >= 1
        cmds = [c.kwargs.get("cmd", []) for c in mock_exec.await_args_list]
        assert any("disassociate" in (cmd or []) for cmd in cmds), cmds

    @pytest.mark.asyncio
    async def test_same_zone_reassign_does_not_evict(self, mock_db_store):
        from api.network.zones.services.device_service import DeviceService

        mac = "46:3b:ca:11:22:33"
        mac_clean = mac.replace(":", "").lower()
        mock_db_store.store[f"zone_assignment:{mac_clean}_trusted"] = {
            "assignment_id": f"{mac_clean}_trusted",
            "device_mac": mac,
            "device_name": "Phone",
            "zone_id": "trusted",
            "assigned_by": "system",
            "assigned_at": datetime.now(UTC).isoformat(),
            "is_active": True,
        }

        firewall_svc = MagicMock()
        firewall_svc.reconcile_isolation_rules = AsyncMock()
        svc = DeviceService(self._zones_with_trusted(), firewall_svc=firewall_svc)

        with (
            patch("api.network.zones.services.device_service.db", mock_db_store),
            patch.object(svc, "_update_flat_mode_dhcp_hosts", new_callable=AsyncMock),
            patch("api.network.zones.services.dhcp_service.DHCPService") as MockDHCP,
            patch(
                "api.core.admin_state.is_admin_configured",
                new=AsyncMock(return_value=True),
            ),
            patch(
                "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command",
                new=AsyncMock(return_value=MagicMock(return_code=0)),
            ) as mock_exec,
        ):
            MockDHCP.return_value.reload_dnsmasq_debounced = AsyncMock(
                return_value=True
            )
            MockDHCP.return_value.release_and_remove_lease = AsyncMock(
                return_value=True
            )
            await svc.assign_device_to_zone(
                device_mac=mac,
                device_name="Phone",
                zone_id="trusted",
                assigned_by="admin",
            )

        cmds = [c.kwargs.get("cmd", []) for c in mock_exec.await_args_list]
        assert not any("disassociate" in (cmd or []) for cmd in cmds), cmds

    @pytest.mark.asyncio
    async def test_begin_zone_change_returns_old_zone_ids(self, mock_db_store):
        from api.network.zones.services.device_service import DeviceService

        mac = "46:3b:ca:11:22:33"
        self._seed_isolation(mock_db_store.store, mac)
        svc = DeviceService(self._zones_with_trusted())

        with patch("api.network.zones.services.device_service.db", mock_db_store):
            assignment, old_zone_ids = await svc.begin_zone_change(
                device_mac=mac,
                device_name="Phone",
                zone_id="trusted",
                assigned_by="admin",
            )

        assert assignment.zone_id == "trusted"
        assert "isolation" in old_zone_ids
        mac_clean = mac.replace(":", "").lower()
        assert f"zone_assignment:{mac_clean}_trusted" in mock_db_store.store
        assert f"zone_assignment:{mac_clean}_isolation" not in mock_db_store.store


class TestZoneMoveKeepsDeviceFlags:

    @pytest.mark.asyncio
    async def test_browser_only_and_capabilities_survive_a_zone_move(
        self, device_service, mock_db_store
    ):
        mac = "08:be:ac:00:53:88"
        mac_clean = mac.replace(":", "").lower()
        mock_db_store.store[f"zone_assignment:{mac_clean}_isolation"] = {
            "assignment_id": f"{mac_clean}_isolation",
            "device_mac": mac,
            "device_name": "Kid phone",
            "zone_id": "isolation",
            "assigned_by": "system",
            "assigned_at": datetime.now(UTC).isoformat(),
            "is_active": True,
            "browser_only": True,
            "printer_consumer": True,
        }
        with patch("api.network.zones.services.device_service.db", mock_db_store):
            with patch.object(
                device_service, "_update_flat_mode_dhcp_hosts", new_callable=AsyncMock
            ):
                await device_service.assign_device_to_zone(
                    device_mac=mac,
                    device_name="Kid phone",
                    zone_id="admin",
                    assigned_by="admin_user",
                )
        moved = mock_db_store.store[f"zone_assignment:{mac_clean}_admin"]
        assert moved["browser_only"] is True
        assert moved["printer_consumer"] is True
        assert moved["camera_target"] is False
        assert f"zone_assignment:{mac_clean}_isolation" not in mock_db_store.store


@pytest.mark.asyncio
async def test_retired_assignment_leaves_the_global_index(
    device_service, mock_db_store
):
    mac = "c2:a8:21:00:53:c2"
    isolation_key = "zone_assignment:c2a8210053c2_isolation"
    mock_db_store.store[isolation_key] = {
        "assignment_id": "c2a8210053c2_isolation",
        "device_mac": mac,
        "device_name": "Mi-10T",
        "zone_id": "isolation",
        "assigned_by": "system",
        "assigned_at": datetime.now(UTC).isoformat(),
        "is_active": True,
    }
    with (
        patch("api.network.zones.services.device_service.db", mock_db_store),
        patch.object(
            device_service, "_update_flat_mode_dhcp_hosts", new_callable=AsyncMock
        ),
    ):
        await device_service.assign_device_to_zone(
            device_mac=mac,
            device_name="Mi-10T",
            zone_id="admin",
            assigned_by="admin",
        )
    srem_calls = [c.args for c in mock_db_store.srem.await_args_list]
    assert ("index:zone_assignment", isolation_key) in srem_calls


@pytest.mark.asyncio
@pytest.mark.parametrize("result", [False, None])
async def test_required_release_failure_stops_zone_effects(
    device_service, monkeypatch, result
):
    from api.core.exceptions import NetworkError

    svc = device_service
    isolation = AsyncMock()
    monkeypatch.setattr(svc, "_apply_isolation_side_effects", isolation)
    monkeypatch.setattr(svc, "_update_flat_mode_dhcp_hosts", AsyncMock())
    monkeypatch.setattr(
        svc, "_current_lease_ip", AsyncMock(return_value="192.168.1.200")
    )
    monkeypatch.setattr(svc, "_lease_already_in_zone_range", lambda *_: False)
    with patch("api.network.zones.services.dhcp_service.DHCPService") as factory:
        dhcp = factory.return_value
        dhcp.reload_dnsmasq_debounced = AsyncMock(return_value=True)
        dhcp.release_and_remove_lease = AsyncMock(return_value=result)
        dhcp.nudge_client_redhcp = AsyncMock()
        with pytest.raises(NetworkError, match="release unconfirmed"):
            await svc._apply_zone_network_effects(
                "46:3b:ca:11:22:33", "Phone", "admin", "admin", ["isolation"]
            )
        dhcp.nudge_client_redhcp.assert_not_awaited()
    assert isolation.await_count == 1
    assert isolation.await_args.kwargs["evict"] is False
