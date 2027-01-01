from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.admin.routes import browser as routes
from api.admin.routes.browser import (
    BrowserOnlyUpdateRequest,
    browser_only_devices,
    browser_only_status,
    set_browser_only,
)
from api.core.exceptions import HTTPNotFoundError
from api.network.zones.models import DeviceZoneAssignment

MAC = "aa:bb:cc:dd:ee:01"
ADMIN = SimpleNamespace(username="parent", roles=["user", "admin"])


def _assignment(mac=MAC, zone="trusted", **flags):
    return DeviceZoneAssignment(
        assignment_id=f"{mac.replace(':', '')}_{zone}",
        device_mac=mac,
        device_name="phone",
        zone_id=zone,
        assigned_by="admin",
        assigned_at=datetime.now(UTC),
        **flags,
    )


class _DeviceService:
    def __init__(self, by_zone):
        self.by_zone = by_zone
        self.saved: list[tuple[str, DeviceZoneAssignment]] = []

    async def get_zone_devices(self, zone_id):
        return list(self.by_zone.get(zone_id, []))

    async def save_zone_device(self, zone_id, assignment):
        self.saved.append((zone_id, assignment))


@pytest.fixture
def world():
    svc = _DeviceService(
        {"trusted": [_assignment()], "iot": [_assignment("11:22:33:44:55:66", "iot")]}
    )
    zm = SimpleNamespace(
        device_service=svc, zones={"trusted": object(), "iot": object()}
    )
    mgr = SimpleNamespace(
        reapply=AsyncMock(return_value=(True, "ok")),
        collect_devices=AsyncMock(return_value=[]),
        enforced_macs=list,
    )
    with (
        patch("api.network.zones.manager.zone_manager", zm),
        patch(
            "api.network.browser.mode_manager.get_browser_only_manager",
            return_value=mgr,
        ),
        patch.object(routes.audit_logger, "log_event", new=AsyncMock()) as audit,
        patch.object(routes, "_owner_info", new=AsyncMock(return_value=(None, None))),
    ):
        yield svc, mgr, audit


@pytest.mark.asyncio
async def test_toggle_saves_audits_and_reapplies(world):
    svc, mgr, audit = world
    resp = await set_browser_only(
        BrowserOnlyUpdateRequest(browser_only=True), device_mac=MAC, current_user=ADMIN
    )
    assert resp.browser_only is True and resp.enforced is True
    assert [(z, a.browser_only) for z, a in svc.saved] == [("trusted", True)]
    mgr.reapply.assert_awaited_once()
    assert audit.await_args.kwargs["username"] == "parent"
    details = audit.await_args.kwargs["details"]
    assert details["device_mac"] == MAC
    assert details["previous_browser_only"] is False and details["browser_only"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reapply",
    [
        AsyncMock(return_value=(False, "iptables-restore failed")),
        AsyncMock(side_effect=RuntimeError("boom")),
    ],
)
async def test_a_flag_the_firewall_did_not_take_is_not_reported_as_enforced(
    world, reapply
):
    svc, mgr, _audit = world
    mgr.reapply = reapply
    resp = await set_browser_only(
        BrowserOnlyUpdateRequest(browser_only=True), device_mac=MAC, current_user=ADMIN
    )
    assert resp.enforced is False
    assert "only through the GADNET Browser" not in resp.message
    assert [(z, a.browser_only) for z, a in svc.saved] == [("trusted", True)]


@pytest.mark.asyncio
async def test_a_missing_manager_is_not_reported_as_enforced(world):
    with patch(
        "api.network.browser.mode_manager.get_browser_only_manager", return_value=None
    ):
        resp = await set_browser_only(
            BrowserOnlyUpdateRequest(browser_only=True),
            device_mac=MAC,
            current_user=ADMIN,
        )
    assert resp.enforced is False


@pytest.mark.asyncio
async def test_unknown_mac_is_404(world):
    with pytest.raises(HTTPNotFoundError):
        await set_browser_only(
            BrowserOnlyUpdateRequest(browser_only=True),
            device_mac="de:ad:be:ef:00:01",
            current_user=ADMIN,
        )


@pytest.mark.asyncio
async def test_listing_shows_flagged_only_unless_candidates(world):
    svc, _mgr, _audit = world
    svc.by_zone["iot"][0].browser_only = True
    flagged = await browser_only_devices(candidates=False, current_user=ADMIN)
    assert [d.device_mac for d in flagged.devices] == ["11:22:33:44:55:66"]
    everyone = await browser_only_devices(candidates=True, current_user=ADMIN)
    assert sorted(d.device_mac for d in everyone.devices) == [
        "11:22:33:44:55:66",
        MAC,
    ]


@pytest.mark.asyncio
async def test_status_reports_readiness_and_the_knobs(world):
    status = await browser_only_status(current_user=ADMIN)
    assert status.ready is True
    assert "captive.apple.com" in status.os_allow_domains
    assert status.os_allow_ports == ["80", "443", "123", "5223"]


@pytest.mark.asyncio
async def test_status_says_whether_the_gateway_is_on(world):
    with patch("api.browser.gateway.gateway_enabled", return_value=False):
        assert (await browser_only_status(current_user=ADMIN)).gateway_enabled is False
    with patch("api.browser.gateway.gateway_enabled", return_value=True):
        assert (await browser_only_status(current_user=ADMIN)).gateway_enabled is True


@pytest.mark.asyncio
async def test_listing_carries_the_owner_and_their_paired_browsers(world):
    with patch.object(routes, "_owner_info", new=AsyncMock(return_value=("kid", 2))):
        listing = await browser_only_devices(candidates=True, current_user=ADMIN)
    assert {(d.owner_username, d.owner_paired_browsers) for d in listing.devices} == {
        ("kid", 2)
    }


@pytest.mark.asyncio
async def test_owner_info_counts_sessions_once_per_owner_and_never_raises():
    calls = []

    async def sessions(owner):
        calls.append(owner)
        return [{"session_id": "a"}, {"session_id": "b"}]

    cache: dict = {}
    with (
        patch(
            "api.devices.device_ownership_manager.get_device_owner",
            new=AsyncMock(return_value=("kid", "uuid-1")),
        ),
        patch("api.browser.store.list_sessions", new=sessions),
    ):
        assert await routes._owner_info(MAC, cache) == ("kid", 2)
        assert await routes._owner_info("11:22:33:44:55:66", cache) == ("kid", 2)
    assert calls == ["kid"]
    with patch(
        "api.devices.device_ownership_manager.get_device_owner",
        new=AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        assert await routes._owner_info(MAC, {}) == (None, None)


def test_router_is_mounted_under_the_admin_api():
    from api.admin.api import admin_api_router
    from api.core.route_inventory import route_paths

    paths = route_paths(admin_api_router)
    assert "/admin/api/browser/devices/{device_mac}/browser-only" in paths
    assert "/admin/api/browser/status" in paths
