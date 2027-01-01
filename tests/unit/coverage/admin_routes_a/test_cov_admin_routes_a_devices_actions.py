from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_admin_routes_a_helpers import (
    FakeDb,
    audit_mock,
    event_types,
    fake_request,
    make_user,
)

from api.admin.models.requests import (
    DeviceBlockRequest,
    DeviceTrustConfirmRequest,
    ScanRequest,
)
from api.admin.routes import devices
from api.core.database_keys import DatabaseKeys
from api.core.exceptions import (
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

MAC = "aa:bb:cc:dd:ee:02"
ADMIN = make_user("admin1")


@pytest.fixture
def env():
    db = FakeDb()
    dm = MagicMock()
    dm.revoke_device_access = AsyncMock(return_value=(True, "ok"))
    dm.get_all_devices = AsyncMock(return_value=[])
    dm.get_admin_device = AsyncMock(return_value=None)
    dm.get_pending_devices = AsyncMock(return_value=[])
    zm = MagicMock()
    zm.get_zone_info = AsyncMock(return_value=SimpleNamespace(zone_name="Isolation"))
    zm.assign_device_to_zone = AsyncMock(
        return_value=SimpleNamespace(
            device_mac=MAC, device_name="cam", assigned_by="admin1"
        )
    )
    limiter = MagicMock()
    limiter.check_rate_limit = AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
    audit = audit_mock()
    scanner = MagicMock()
    for name in (
        "start_scan",
        "get_scan_status",
        "get_scan_results",
        "scan_single_device",
    ):
        setattr(scanner, name, AsyncMock())
    spawned: list = []

    def _spawn(coro, name):
        spawned.append((name, coro))
        return MagicMock()

    with (
        patch.object(devices, "db", db),
        patch.object(devices, "device_manager", dm),
        patch.object(devices, "zone_manager", zm),
        patch.object(devices, "redis_rate_limiter", limiter),
        patch.object(devices, "audit_logger", audit),
        patch.object(devices, "notify_admin_alert", AsyncMock()),
        patch.object(devices, "nmap_scanner", scanner),
        patch.object(devices, "_spawn_bg", _spawn),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            AsyncMock(),
        ),
        patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=None)),
    ):
        yield SimpleNamespace(
            db=db,
            dm=dm,
            zm=zm,
            limiter=limiter,
            audit=audit,
            scanner=scanner,
            spawned=spawned,
        )
    for _name, coro in spawned:
        coro.close()


async def test_isolate_device_success(env):
    result = await devices.isolate_device(
        MAC, fake_request(), device_name="cam", current_user=ADMIN
    )
    assert result["assignment"]["zone_id"] == "isolation"
    env.zm.assign_device_to_zone.assert_awaited_once_with(
        device_mac=MAC, device_name="cam", zone_id="isolation", assigned_by="admin1"
    )
    assert event_types(env.audit) == ["device_isolated"]


async def test_isolate_device_no_isolation_zone(env):
    env.zm.get_zone_info.return_value = None
    with pytest.raises(HTTPInternalError):
        await devices.isolate_device(
            MAC, fake_request(), device_name="cam", current_user=ADMIN
        )


async def test_isolate_device_assignment_failure(env):
    env.zm.assign_device_to_zone.side_effect = RuntimeError("fw")
    with pytest.raises(HTTPInternalError):
        await devices.isolate_device(
            MAC, fake_request(), device_name="cam", current_user=ADMIN
        )


async def test_isolate_device_rate_limited(env):
    env.limiter.check_rate_limit.return_value = (
        RateLimitStatus.BLOCKED,
        {"reset_at": 10**12},
    )
    with pytest.raises(HTTPRateLimitError):
        await devices.isolate_device(
            MAC, fake_request(), device_name="cam", current_user=ADMIN
        )


def _fw(result):
    fm = MagicMock()
    fm.add_device_rule = AsyncMock(return_value=result)
    return fm


async def _block(env, fw_result="ok", duration="24h", reason="policy"):
    req = DeviceBlockRequest(mac_address=MAC, reason=reason, duration=duration)
    nms = MagicMock()
    nms.deactivate_device_connections = AsyncMock(side_effect=RuntimeError("map"))
    with (
        patch("api.network.firewall.firewall_manager", _fw(fw_result)),
        patch("api.network.ui.network_map.network_map_service", nms),
        patch(
            "api.devices.identity.resolve_identity",
            AsyncMock(return_value=SimpleNamespace(name="Camera")),
        ),
    ):
        return await devices.block_device(req, fake_request(), current_user=ADMIN)


async def test_block_device_all_steps_succeed(env):
    result = await _block(env)
    assert result["success"] is True
    assert result["expires_at"] is not None
    record = env.db.store[f"device_block:{MAC}"]
    assert record["reason"] == "policy"
    assert env.db.expires[f"device_block:{MAC}"] == 86400
    assert env.zm.assign_device_to_zone.call_args.kwargs["device_name"] == "Camera"
    assert event_types(env.audit) == ["device_blocked"]
    assert [n for n, _ in env.spawned] == ["network_map_cache_invalidate"]


async def test_block_device_permanent_firewall_error_is_partial(env):
    result = await _block(env, fw_result="error: chain missing", duration="permanent")
    assert result["success"] == "partial"
    assert result["expires_at"] is None
    assert [s["step"] for s in result["failed_steps"]] == ["firewall_drop_rule"]
    assert "firewall_warning" in result
    assert env.db.expires[f"device_block:{MAC}"] == devices.BLOCK_RECORD_TTL


async def test_block_device_all_critical_steps_fail(env):
    env.zm.assign_device_to_zone.side_effect = RuntimeError("zone")
    env.dm.revoke_device_access.side_effect = RuntimeError("revoke")
    result = await _block(env, fw_result="disabled")
    assert {s["step"] for s in result["failed_steps"]} == {
        "zone_isolation",
        "firewall_drop_rule",
        "session_revoke",
    }
    call = env.audit.log_security_event.call_args.kwargs
    assert call["event_type"] == "device_block_failed"
    assert call["severity"] == "critical"


async def test_block_device_cache_invalidation_deletes_network_map_keys(env):
    env.db.store["network_map:a"] = 1
    env.db.store["network_map:b"] = 2
    env.db.store["other"] = 3
    await _block(env)
    name, coro = env.spawned.pop()
    assert name == "network_map_cache_invalidate"
    await coro
    assert "network_map:a" not in env.db.store
    assert "network_map:b" not in env.db.store
    assert env.db.store["other"] == 3


async def test_block_device_cache_invalidation_failure_is_swallowed(env):
    await _block(env)
    _name, coro = env.spawned.pop()
    env.db.scan = AsyncMock(side_effect=RuntimeError("scan"))
    assert await coro is None


async def test_block_device_storage_failure_is_500(env):
    env.db.set = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await _block(env)


def _pending(**extra):
    base = {
        "device_uuid": "uuid-12345678",
        "certificate_serial": "abcdef0123456789abcdef",
        "username": "admin1",
        "client_ip": "192.168.1.5",
        "device_fingerprint_hash": "f" * 32,
    }
    base.update(extra)
    return base


async def test_confirm_trust_confirm_path(env):
    env.db.store["device_auth_pending:uuid-12345678"] = _pending()
    assigner = MagicMock()
    assigner.assign_admin_device = AsyncMock(
        return_value=SimpleNamespace(success=True, error_message=None)
    )
    with patch("api.auth.services.zone_assigner.zone_assigner", assigner):
        result = await devices.confirm_device_trust(
            DeviceTrustConfirmRequest(device_uuid="uuid-12345678", action="confirm"),
            current_user=ADMIN,
        )
    assert result["status"] == "confirmed"
    assert "device_auth_pending:uuid-12345678" not in env.db.store
    confirmed = env.db.store["admin_device_confirmed:uuid-12345678"]
    assert confirmed["confirmed_by"] == "admin1"
    assert assigner.assign_admin_device.call_args.kwargs["zone"] == "admin"


async def test_confirm_trust_zone_assignment_failure_is_500(env):
    env.db.store["device_auth_pending:uuid-12345678"] = _pending()
    assigner = MagicMock()
    assigner.assign_admin_device = AsyncMock(
        return_value=SimpleNamespace(success=False, error_message="no zone")
    )
    with patch("api.auth.services.zone_assigner.zone_assigner", assigner):
        with pytest.raises(HTTPInternalError):
            await devices.confirm_device_trust(
                DeviceTrustConfirmRequest(
                    device_uuid="uuid-12345678", action="confirm"
                ),
                current_user=ADMIN,
            )


async def test_confirm_trust_missing_username_is_422(env):
    env.db.store["device_auth_pending:uuid-12345678"] = _pending(username=None)
    with pytest.raises(HTTPValidationError):
        await devices.confirm_device_trust(
            DeviceTrustConfirmRequest(device_uuid="uuid-12345678", action="confirm"),
            current_user=ADMIN,
        )


async def test_confirm_trust_deny_via_certificate_serial_key(env):
    env.db.store["device_auth_pending:serial-1"] = _pending()
    result = await devices.confirm_device_trust(
        DeviceTrustConfirmRequest(
            device_uuid="unknown", action="deny", certificate_serial="serial-1"
        ),
        current_user=ADMIN,
    )
    assert result["status"] == "denied"
    assert "device_auth_pending:serial-1" not in env.db.store
    assert result["device_uuid"] == "uuid-123..."
    assert event_types(env.audit) == ["admin_device_denied"]


async def test_confirm_trust_no_pending_is_404(env):
    with pytest.raises(HTTPNotFoundError):
        await devices.confirm_device_trust(
            DeviceTrustConfirmRequest(device_uuid="nope", action="deny"),
            current_user=ADMIN,
        )


async def test_confirm_trust_unexpected_error_is_500(env):
    env.db.get = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await devices.confirm_device_trust(
            DeviceTrustConfirmRequest(device_uuid="x", action="deny"),
            current_user=ADMIN,
        )


async def test_admin_device_info_range_from_zone(env):
    env.dm.get_admin_device.return_value = {"ip": "10.0.0.5"}
    env.dm.get_pending_devices.return_value = [{"uuid": "p1"}]
    env.zm.get_zone_info.return_value = SimpleNamespace(
        flat_mode_ip_start="10.0.0.2", flat_mode_ip_end="10.0.0.10"
    )
    with patch("api.network.zones.zone_manager", env.zm):
        result = await devices.get_admin_device_info(
            fake_request(ip="10.0.0.5"), current_user=ADMIN
        )
    assert env.dm.get_admin_device.await_args.kwargs["client_ip"] == "10.0.0.5"
    assert result["pending_count"] == 1
    assert result["zone_migration_status"] == {
        "is_in_admin_range": True,
        "admin_range": "10.0.0.2-10.0.0.10",
        "current_ip": "10.0.0.5",
    }


async def test_admin_device_info_bad_ip_drops_status(env):
    env.dm.get_admin_device.return_value = {"ip": "not-an-ip"}
    zm = MagicMock()
    zm.get_zone_info = AsyncMock(side_effect=RuntimeError("zones"))
    with patch("api.network.zones.zone_manager", zm):
        result = await devices.get_admin_device_info(fake_request(), current_user=ADMIN)
    assert result["zone_migration_status"] is None


async def test_admin_device_info_failure_is_500(env):
    env.dm.get_pending_devices.side_effect = RuntimeError("down")
    with pytest.raises(HTTPInternalError):
        await devices.get_admin_device_info(fake_request(), current_user=ADMIN)


async def test_start_network_scan_success_and_errors(env):
    env.scanner.start_scan.return_value = "scan-1"
    result = await devices.start_network_scan(
        request=ScanRequest(profile="quick", target="192.168.1.0/24"),
        current_user=ADMIN,
    )
    assert result["scan_id"] == "scan-1"
    env.scanner.start_scan.assert_awaited_once_with("192.168.1.0/24", "quick")
    for exc, expected in (
        (RuntimeError("busy"), HTTPConflictError),
        (ValueError("bad"), HTTPValidationError),
        (OSError("nmap"), HTTPInternalError),
    ):
        env.scanner.start_scan.side_effect = exc
        with pytest.raises(expected):
            await devices.start_network_scan(
                request=ScanRequest(target="192.168.1.0/24"), current_user=ADMIN
            )


async def test_start_network_scan_rate_limited(env):
    env.limiter.check_rate_limit.return_value = (RateLimitStatus.LIMITED, {})
    with pytest.raises(HTTPRateLimitError):
        await devices.start_network_scan(request=ScanRequest(), current_user=ADMIN)
    env.scanner.start_scan.assert_not_awaited()


async def test_scan_status(env):
    env.scanner.get_scan_status.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await devices.get_scan_status("s1", current_user=ADMIN)
    status_obj = MagicMock()
    status_obj.model_dump.return_value = {"scan_id": "s1", "status": "running"}
    env.scanner.get_scan_status.return_value = status_obj
    assert (await devices.get_scan_status("s1", current_user=ADMIN))["status"] == (
        "running"
    )


async def test_device_scan_results_with_and_without_result(env):
    env.scanner.get_scan_results.return_value = None
    with patch.object(
        devices, "_best_known_identity", AsyncMock(return_value={"os": "Android"})
    ):
        empty = await devices.get_device_scan_results(MAC, current_user=ADMIN)
        assert empty["result"] is None
        assert empty["identity"] == {"os": "Android"}
        res = MagicMock()
        res.model_dump.return_value = {"ports": [22]}
        env.scanner.get_scan_results.return_value = res
        full = await devices.get_device_scan_results(MAC, current_user=ADMIN)
    assert full["result"] == {"ports": [22]}


async def test_best_known_identity_merges_device_info(env):
    identity = MagicMock()
    identity.to_public_dict.return_value = {"name": "Phone"}
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {
        "hostname_source": "dhcp",
        "fingerprint": {"os": "Android"},
    }
    with (
        patch(
            "api.devices.identity.resolve_identities",
            AsyncMock(return_value={MAC: identity}),
        ),
        patch(
            "api.devices.manager.DeviceManager._public_fingerprint",
            return_value={"os": "Android"},
        ),
    ):
        result = await devices._best_known_identity(MAC)
    assert result == {
        "name": "Phone",
        "hostname_source": "dhcp",
        "fingerprint": {"os": "Android"},
    }


async def test_best_known_identity_none_and_error(env):
    with patch("api.devices.identity.resolve_identities", AsyncMock(return_value={})):
        assert await devices._best_known_identity(MAC) is None
    with patch(
        "api.devices.identity.resolve_identities",
        AsyncMock(side_effect=RuntimeError("x")),
    ):
        assert await devices._best_known_identity(MAC) is None


def _neigh_proc(output: bytes):
    proc = MagicMock()
    proc.communicate = AsyncMock(return_value=(output, b""))
    return proc


async def test_lookup_ip_from_arp_persists_found_ip(env):
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    out = (
        b"10.0.0.9 dev br-lan lladdr 11:22:33:44:55:66 REACHABLE\n"
        b"10.0.0.7 dev br-lan lladdr AA:BB:CC:DD:EE:02 STALE\n"
    )
    with patch(
        "asyncio.create_subprocess_exec", AsyncMock(return_value=_neigh_proc(out))
    ) as spawn:
        ip = await devices._lookup_ip_from_arp(MAC)
    assert ip == "10.0.0.7"
    assert spawn.call_args.args[:3] == ("ip", "neigh", "show")
    assert env.db.store[DatabaseKeys.device_info_key(MAC)]["ip_address"] == "10.0.0.7"


async def test_lookup_ip_from_arp_not_found_and_oserror(env):
    with patch(
        "asyncio.create_subprocess_exec", AsyncMock(return_value=_neigh_proc(b""))
    ):
        assert await devices._lookup_ip_from_arp(MAC) is None
    with patch("asyncio.create_subprocess_exec", AsyncMock(side_effect=OSError)):
        assert await devices._lookup_ip_from_arp(MAC) is None


async def test_scan_single_device_paths(env):
    with pytest.raises(HTTPValidationError):
        await devices.scan_single_device("bad", current_user=ADMIN)
    with pytest.raises(HTTPNotFoundError):
        await devices.scan_single_device(MAC, current_user=ADMIN)
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    with patch.object(devices, "_lookup_ip_from_arp", AsyncMock(return_value=None)):
        with pytest.raises(HTTPValidationError):
            await devices.scan_single_device(MAC, current_user=ADMIN)
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"ip_address": "10.0.0.7"}
    env.scanner.scan_single_device.return_value = "scan-9"
    result = await devices.scan_single_device(MAC, current_user=ADMIN)
    assert result["scan_id"] == "scan-9"
    assert result["target"] == "10.0.0.7"
    for exc, expected in (
        (RuntimeError("busy"), HTTPConflictError),
        (ValueError("bad"), HTTPValidationError),
        (OSError("nmap"), HTTPInternalError),
    ):
        env.scanner.scan_single_device.side_effect = exc
        with pytest.raises(expected):
            await devices.scan_single_device(MAC, current_user=ADMIN)


def _isolated_devices():
    return [
        {"mac_address": "aa:00:00:00:00:01", "zone": "isolation", "hostname": "a"},
        {"mac_address": "aa:00:00:00:00:02", "zone": "isolation"},
        {"mac_address": "aa:00:00:00:00:03", "zone": "trusted"},
        {"zone": "isolation"},
    ]


async def test_recover_pre_admin_dry_run_skips_bound_devices(env):
    env.dm.get_all_devices.return_value = _isolated_devices()
    env.db.store["mac_cert_binding:aa:00:00:00:00:02"] = {"username": "admin1"}
    result = await devices.recover_pre_admin_devices(
        target_zone="trusted", dry_run=True, current_user=ADMIN
    )
    assert result["candidate_count"] == 1
    assert result["candidates"][0]["mac_address"] == "aa:00:00:00:00:01"
    env.zm.assign_device_to_zone.assert_not_awaited()


async def test_recover_pre_admin_migrates_with_partial_failure(env):
    env.dm.get_all_devices.return_value = _isolated_devices()
    env.dm.revoke_device_access.side_effect = RuntimeError("lease")
    env.zm.assign_device_to_zone.side_effect = [None, RuntimeError("zone")]
    result = await devices.recover_pre_admin_devices(
        target_zone="trusted", dry_run=False, current_user=ADMIN
    )
    assert result["success"] == "partial"
    assert result["recovered_count"] == 1
    assert result["failed_count"] == 1
    assert result["failed"][0]["error"] == "RuntimeError: zone"
    assert event_types(env.audit) == ["pre_admin_recovery"]


@pytest.mark.parametrize("dry_run", [True, False])
async def test_recover_pre_admin_stops_if_bindings_are_unavailable(env, dry_run):
    env.dm.get_all_devices.return_value = _isolated_devices()
    env.db.mget = AsyncMock(side_effect=RuntimeError("down"))

    with pytest.raises(HTTPInternalError, match="Failed to verify device bindings"):
        await devices.recover_pre_admin_devices(
            target_zone="trusted", dry_run=dry_run, current_user=ADMIN
        )

    env.zm.assign_device_to_zone.assert_not_awaited()


async def test_recover_pre_admin_zone_errors(env):
    env.zm.get_zone_info.side_effect = [None]
    with pytest.raises(HTTPNotFoundError):
        await devices.recover_pre_admin_devices(
            target_zone="trusted", dry_run=True, current_user=ADMIN
        )
    env.zm.get_zone_info.side_effect = [SimpleNamespace(), None]
    with pytest.raises(HTTPValidationError):
        await devices.recover_pre_admin_devices(
            target_zone="nozone", dry_run=True, current_user=ADMIN
        )
    env.zm.get_zone_info.side_effect = None
    env.dm.get_all_devices.side_effect = RuntimeError("down")
    with pytest.raises(HTTPInternalError):
        await devices.recover_pre_admin_devices(
            target_zone="trusted", dry_run=True, current_user=ADMIN
        )
