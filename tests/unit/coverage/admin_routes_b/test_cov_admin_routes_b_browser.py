from __future__ import annotations

import sys
import types
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import (
    FakeDeviceService,
    admin_user,
    module,
    patch_audit,
)
from fastapi import HTTPException

import api.admin.routes.browser as bw

KID = "aa:bb:cc:dd:00:01"
TV = "aa:bb:cc:dd:00:02"


def _dev(mac, flagged=False):
    return SimpleNamespace(
        device_mac=mac,
        device_name="Tablet",
        zone_id="trusted",
        is_active=True,
        browser_only=flagged,
        current_ip="10.0.1.5",
    )


class FakeMgr:
    def __init__(self):
        self.result = (True, "ok")

    async def collect_devices(self):
        return [1, 2]

    def enforced_macs(self):
        return [KID]

    async def reapply(self, reason):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def env(monkeypatch):
    svc = FakeDeviceService({"trusted": [_dev(KID, True), _dev(TV), _dev("")]})
    zm = SimpleNamespace(device_service=svc, zones={"trusted": None})
    monkeypatch.setattr(module("api.network.zones.manager"), "zone_manager", zm)
    mgr_holder = {"mgr": FakeMgr()}
    monkeypatch.setattr(
        module("api.network.browser.mode_manager"),
        "get_browser_only_manager",
        lambda: mgr_holder["mgr"],
    )
    owners = {KID: "kid", TV: None}

    async def get_owner(mac):
        if mac not in owners:
            raise RuntimeError("ownership store down")
        return owners[mac], "uuid"

    monkeypatch.setattr(
        module("api.devices").device_ownership_manager,
        "get_device_owner",
        get_owner,
        raising=False,
    )
    sessions = {"kid": ["s1", "s2"]}

    async def list_sessions(owner):
        if owner not in sessions:
            raise RuntimeError("x")
        return sessions[owner]

    monkeypatch.setattr(module("api.browser.store"), "list_sessions", list_sessions)
    audit = patch_audit(monkeypatch, bw)
    return SimpleNamespace(
        svc=svc,
        zm=zm,
        holder=mgr_holder,
        owners=owners,
        sessions=sessions,
        audit=audit,
        u=admin_user(),
    )


async def test_status(env, monkeypatch):
    gateway = types.ModuleType("api.browser.gateway")
    gateway.gateway_enabled = lambda: True
    monkeypatch.setitem(sys.modules, "api.browser.gateway", gateway)
    net = SimpleNamespace(
        browser_os_allow_domains_list=["apple.com"], browser_os_allow_ports_list=["443"]
    )
    monkeypatch.setattr(
        module("api.core.config"), "get_config", lambda: SimpleNamespace(network=net)
    )
    out = await bw.browser_only_status(current_user=env.u)
    assert (out.ready, out.flagged_count, out.enforced_macs, out.gateway_enabled) == (
        True,
        2,
        [KID],
        True,
    )

    class Broken(FakeMgr):
        async def collect_devices(self):
            raise RuntimeError("redis")

    env.holder["mgr"] = Broken()
    assert (await bw.browser_only_status(current_user=env.u)).flagged_count == 0
    env.holder["mgr"] = None
    assert (await bw.browser_only_status(current_user=env.u)).ready is False


async def test_devices_listing(env):
    out = await bw.browser_only_devices(candidates=False, current_user=env.u)
    assert [
        (d.device_mac, d.owner_username, d.owner_paired_browsers) for d in out.devices
    ] == [(KID, "kid", 2)]
    out = await bw.browser_only_devices(candidates=True, current_user=env.u)
    assert [d.owner_username for d in out.devices] == ["kid", None]

    env.owners.pop(TV)
    env.owners[KID] = "ghost"
    out = await bw.browser_only_devices(candidates=True, current_user=env.u)
    assert [(d.owner_username, d.owner_paired_browsers) for d in out.devices] == [
        ("ghost", None),
        (None, None),
    ]

    env.zm.device_service = None
    assert (
        await bw.browser_only_devices(candidates=True, current_user=env.u)
    ).devices == []
    assert await bw._find_assignment_by_mac(KID) == (None, None)


async def test_set_browser_only(env):
    req = bw.BrowserOnlyUpdateRequest(browser_only=True)
    out = await bw.set_browser_only(req, device_mac=TV.upper(), current_user=env.u)
    assert out.enforced is True and "only through the GADNET Browser" in out.message
    assert env.svc.saved[-1][1].browser_only is True
    ev = env.audit.events("log_event")[-1]
    assert ev["details"]["previous_browser_only"] is False

    out = await bw.set_browser_only(
        bw.BrowserOnlyUpdateRequest(browser_only=False),
        device_mac=TV,
        current_user=env.u,
    )
    assert out.message == "This device browses freely again."

    env.holder["mgr"].result = (False, "iptables busy")
    out = await bw.set_browser_only(req, device_mac=TV, current_user=env.u)
    assert out.enforced is False and "next restart" in out.message
    env.holder["mgr"].result = RuntimeError("boom")
    assert (
        await bw.set_browser_only(req, device_mac=TV, current_user=env.u)
    ).enforced is False
    env.holder["mgr"] = None
    assert (
        await bw.set_browser_only(req, device_mac=TV, current_user=env.u)
    ).enforced is False


async def test_set_browser_only_failures(env, monkeypatch):
    req = bw.BrowserOnlyUpdateRequest(browser_only=True)
    with pytest.raises(HTTPException) as exc:
        await bw.set_browser_only(
            req, device_mac="00:00:00:00:00:00", current_user=env.u
        )
    assert exc.value.status_code == 404
    env.svc.fail_save = True
    with pytest.raises(HTTPException) as exc:
        await bw.set_browser_only(req, device_mac=TV, current_user=env.u)
    assert exc.value.status_code == 500

    async def found(mac):
        return ("trusted", _dev(TV))

    monkeypatch.setattr(bw, "_find_assignment_by_mac", found)
    env.zm.device_service = None
    with pytest.raises(HTTPException) as exc:
        await bw.set_browser_only(req, device_mac=TV, current_user=env.u)
    assert exc.value.status_code == 500
