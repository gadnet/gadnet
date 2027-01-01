from unittest.mock import AsyncMock

import pytest
from tests.test_zone_create_flat_route_2026_09_12 import (
    _request,
    flat_manager,
)  # noqa: F401
from tests.test_zone_lifecycle_fixes_2026_09_12 import harness  # noqa: F401
from tests.unit.network.test_zone_qos_shaping import (
    _zone,
    _zone_class,
    rec,
)  # noqa: F401

from api.admin.routes import zones as routes
from api.core.exceptions import NetworkError, ValidationError
from api.network.zones.models import ZoneUpdateRequest
from api.network.zones.services.qos_service import QoSService


@pytest.mark.asyncio
@pytest.mark.parametrize("flat", [True, False])
async def test_download_and_upload_have_independent_rates(rec, flat):
    zone = _zone(bandwidth_limit_mbps=50, upload_bandwidth_limit_mbps=7)
    if not flat:
        zone.bridge_name = "br-guest"
    await QoSService().configure_qos(zone, flat_mode=flat, strict=True)
    bridge = "br-lan" if flat else "br-guest"
    ifb = "ifb-lan" if flat else "ifb-guest"
    parent = "1:fffe" if flat else "1:"
    for command in _zone_class(bridge, parent, 50) + _zone_class(ifb, parent, 7):
        assert command in rec.mutating()
    assert _zone_class(ifb, parent, 50)[0] not in rec.mutating()


@pytest.mark.asyncio
async def test_create_keeps_both_limits(flat_manager):
    await routes.create_zone_from_request(
        _request(bandwidth_limit_mbps=50, upload_bandwidth_limit_mbps=7)
    )
    zone = flat_manager.created["zone"]
    assert zone.to_api_dict()["upload_bandwidth_limit_mbps"] == 7
    assert zone.bandwidth_limit_mbps == 50


@pytest.mark.parametrize("value", [0, -1, 10001])
def test_invalid_upload_limits_are_rejected(value):
    with pytest.raises(ValueError):
        ZoneUpdateRequest(upload_bandwidth_limit_mbps=value)


def test_upload_without_download_is_rejected_on_create():
    with pytest.raises(ValueError, match="requires a download"):
        _request(upload_bandwidth_limit_mbps=7)


@pytest.mark.asyncio
async def test_upload_only_update_reapplies_and_persists(harness):
    harness.mgr.zones["guest"].bandwidth_limit_mbps = 50
    await harness.mgr.update_zone("guest", {"upload_bandwidth_limit_mbps": 7})
    zone = harness.mgr.zones["guest"]
    assert zone.bandwidth_limit_mbps == 50
    assert zone.upload_bandwidth_limit_mbps == 7
    harness.mgr._qos_svc.configure_qos.assert_awaited_once_with(
        zone, flat_mode=True, strict=True
    )
    harness.mgr._persistence_svc.sync_zone_to_file_and_redis.assert_awaited_once()


@pytest.mark.asyncio
async def test_clearing_download_also_clears_upload(harness):
    zone = harness.mgr.zones["guest"]
    zone.bandwidth_limit_mbps, zone.upload_bandwidth_limit_mbps = 50, 7
    await harness.mgr.update_zone("guest", {"bandwidth_limit_mbps": None})
    assert zone.bandwidth_limit_mbps is None
    assert zone.upload_bandwidth_limit_mbps is None
    harness.mgr._qos_svc.update_bandwidth_limit.assert_awaited_once_with(
        zone, 50, flat_mode=True
    )


@pytest.mark.asyncio
async def test_upload_limit_cannot_be_set_without_download(harness):
    harness.mgr.zones["guest"].bandwidth_limit_mbps = None
    with pytest.raises(ValidationError, match="requires a download"):
        await harness.mgr.update_zone("guest", {"upload_bandwidth_limit_mbps": 7})
    harness.mgr._qos_svc.configure_qos.assert_not_awaited()


@pytest.mark.asyncio
async def test_upload_apply_failure_is_reported(harness):
    harness.mgr.zones["guest"].bandwidth_limit_mbps = 50
    harness.mgr._qos_svc.configure_qos = AsyncMock(
        side_effect=NetworkError("upload failed")
    )
    with pytest.raises(NetworkError):
        await harness.mgr.update_zone("guest", {"upload_bandwidth_limit_mbps": 7})


@pytest.mark.asyncio
async def test_clearing_upload_override_restores_legacy_rate(harness):
    zone = harness.mgr.zones["guest"]
    zone.bandwidth_limit_mbps, zone.upload_bandwidth_limit_mbps = 50, 7
    await harness.mgr.update_zone("guest", {"upload_bandwidth_limit_mbps": None})
    assert zone.upload_bandwidth_limit_mbps is None
    assert zone.bandwidth_limit_mbps == 50
    harness.mgr._qos_svc.configure_qos.assert_awaited_once_with(
        zone, flat_mode=True, strict=True
    )


@pytest.mark.asyncio
async def test_limits_survive_saved_zone_reload(tmp_path, monkeypatch):
    from api.network.zones.services import persistence_service as persistence

    monkeypatch.setattr(persistence.PersistenceService, "CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(
        persistence, "schedule_lbu_commit_debounced", lambda *args: None
    )
    service = persistence.PersistenceService()
    zone = _zone(bandwidth_limit_mbps=50, upload_bandwidth_limit_mbps=7)
    await service.save_zone_config(zone)
    loaded = await service.load_zone_configs()
    assert loaded["guest"].bandwidth_limit_mbps == 50
    assert loaded["guest"].upload_bandwidth_limit_mbps == 7
