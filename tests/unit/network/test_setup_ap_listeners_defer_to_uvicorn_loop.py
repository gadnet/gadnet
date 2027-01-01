from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytestmark = pytest.mark.asyncio


def _running_manager():
    from api.network.wireless.setup_ap import APStatus, SetupAPManager

    manager = SetupAPManager()
    manager.ap_info = MagicMock()
    manager.ap_info.status = APStatus.RUNNING
    manager.ap_info.setup_id = None
    manager.ap_info.to_dict = MagicMock(return_value={})
    return manager


def _listener_patches():
    http = AsyncMock(return_value=True)
    probe = AsyncMock(return_value=True)
    return (
        http,
        probe,
        patch(
            "api.network.captive_portal.server_manager.start_http_server_for_setup",
            http,
        ),
        patch(
            "api.registration.certificate.tls_probe.start_tls_probe_for_setup",
            probe,
        ),
    )


async def test_main_py_loop_does_not_start_the_listeners():
    manager = _running_manager()
    http, probe, p_http, p_probe = _listener_patches()
    with p_http, p_probe, patch.object(
        manager, "probe_setup_ap_radio", AsyncMock(return_value=True)
    ):
        result = await manager._start_setup_ap_internal(skip_pin_rotation=True)
    assert result["success"] is True
    assert http.await_count == 0, ":80 started on a loop that is about to close"
    assert probe.await_count == 0, "TLS probe started on a loop that is about to close"


async def test_uvicorn_loop_rearms_the_listeners_idempotently():
    manager = _running_manager()
    http, probe, p_http, p_probe = _listener_patches()
    with p_http, p_probe, patch.object(
        manager, "probe_setup_ap_radio", AsyncMock(return_value=True)
    ):
        result = await manager._start_setup_ap_internal(skip_pin_rotation=False)
    assert result["success"] is True
    assert http.await_count == 1
    assert probe.await_count == 1


async def test_probe_failure_does_not_stop_the_http_listener():
    manager = _running_manager()
    http, probe, p_http, p_probe = _listener_patches()
    probe.side_effect = RuntimeError("probe down")
    with p_http, p_probe:
        await manager._start_setup_listeners()
    assert http.await_count == 1
    assert probe.await_count == 1
