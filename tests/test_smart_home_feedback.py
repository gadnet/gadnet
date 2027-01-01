from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from tests.test_smart_home_admin_routes import _assignment, _user, _zone_manager_mock

from api.admin.routes import smart_home as sh
from api.i18n import init_i18n
from api.network.smart_home import mdns_reflector as mdns


@pytest.mark.asyncio
@pytest.mark.parametrize("unchanged", [False, True])
async def test_daemon_failure_is_not_success(tmp_path, unchanged):
    target = tmp_path / "avahi-daemon.conf"
    if unchanged:
        target.write_text("config")
    manager = mdns.MDNSReflectorConfigManager(MagicMock(), {})
    with (
        patch.object(mdns, "_AVAHI_CONF_PATH", target),
        patch.object(mdns, "is_admin_configured", AsyncMock(return_value=True)),
        patch("api.core.config._resolve_mdns_reflector_enabled", return_value=False),
        patch.object(manager, "generate_avahi_daemon_config", return_value="config"),
        patch.object(manager, "_write_daemon_flags", AsyncMock(return_value=False)),
        patch.object(manager, "_converge_daemon_state", AsyncMock(return_value=False)),
        patch.object(mdns, "atomic_write", AsyncMock()),
        patch.object(mdns.audit_logger, "log_event", AsyncMock()) as audit,
    ):
        ok, message = await manager.apply_configuration()
    assert ok is False
    assert "avahi-daemon" in message
    assert audit.await_args.args[0] == "smart_home:reflector_config_failed"


@pytest.mark.asyncio
@pytest.mark.parametrize("raises", [False, True])
async def test_saved_capability_reports_apply_failure(raises):
    init_i18n()
    device = _assignment("AA:BB:CC:DD:EE:01", "iot")
    service = MagicMock(
        find_active_device_by_mac=AsyncMock(return_value=("iot", device))
    )
    zm = _zone_manager_mock(service, MagicMock(), {"iot": MagicMock()})
    database = MagicMock(set=AsyncMock(), sadd=AsyncMock())
    apply = (
        AsyncMock(side_effect=RuntimeError("failed"))
        if raises
        else AsyncMock(return_value=(False, "firewall failed"))
    )
    with (
        patch("api.network.zones.manager.zone_manager", zm),
        patch("api.core.database.db", database),
        patch(
            "api.network.smart_home.capabilities.reapply_smart_home_artefacts", apply
        ),
        patch.object(sh.audit_logger, "log_security_event", AsyncMock()),
    ):
        response = await sh.set_device_capability(
            sh.CapabilityUpdateRequest(cast_receiver=True, cast_discoverer=False),
            device_mac=device.device_mac,
            current_user=_user(),
        )
    database.set.assert_awaited_once()
    assert response.success is True
    assert response.applied is False
    assert response.message != "Capability updated."


@pytest.mark.asyncio
@pytest.mark.parametrize("rc,expected", [(0, True), (3, False), (1, None), (127, None)])
async def test_service_status_does_not_guess_on_command_errors(rc, expected):
    with (
        patch.object(sh.sys, "platform", "linux"),
        patch(
            "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
            AsyncMock(return_value=(rc, "", "")),
        ),
    ):
        assert await sh.avahi_service_running() is expected


@pytest.mark.asyncio
async def test_service_status_timeout_is_unknown():
    with (
        patch.object(sh.sys, "platform", "linux"),
        patch(
            "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
            AsyncMock(side_effect=TimeoutError()),
        ),
    ):
        assert await sh.avahi_service_running() is None


@pytest.mark.asyncio
@pytest.mark.parametrize("applied", [True, False])
async def test_knobs_save_reapplies_and_reports_result(tmp_path, applied):
    init_i18n()
    override = tmp_path / "knobs.json"
    zm = _zone_manager_mock(MagicMock(), MagicMock(), {})
    reapply = AsyncMock(return_value=(applied, "result"))
    with (
        patch.object(sh, "_get_mdns_knobs_override_path", return_value=str(override)),
        patch("api.network.zones.manager.zone_manager", zm),
        patch(
            "api.network.smart_home.capabilities.reapply_smart_home_artefacts", reapply
        ),
        patch.object(sh.audit_logger, "log_security_event", AsyncMock()),
    ):
        response = await sh.update_knobs(
            sh.SmartHomeKnobsUpdate(
                avahi_log_level="warn",
                mdns_filter_drop_log_limit="5/min",
                cast_receiver_tcp_ports="8008",
                cast_receiver_udp_ports="5353",
            ),
            current_user=_user(),
        )
    assert override.exists()
    reapply.assert_awaited_once()
    assert response.applied is applied
