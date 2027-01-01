from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, patch_audit
from fastapi import HTTPException

import api.admin.routes.switch as sw
from api.network.switch.orchestrator import SyncReport, UplinkState

MAC = "AA:BB:CC:DD:EE:FF"


@pytest.fixture(autouse=True)
def _no_real_ping(monkeypatch):

    async def _none(ip):
        return None

    monkeypatch.setattr("api.network.utilities.refresh_arp_entry", _none)


class Obj(SimpleNamespace):
    def model_dump(self):
        return {k: v for k, v in vars(self).items() if not callable(v)}


class FakeOrchestrator:
    def __init__(self):
        self.status = Obj(
            connected=True,
            error=None,
            vlans=[Obj(vlan_id=10), Obj(vlan_id=20)],
            port_status=[Obj(port=1, up=True)],
        )
        self.sync_results = {MAC: True}
        self.ok = True
        self.calls = []

    async def get_all_switches(self):
        return [Obj(mac=MAC, driver_id="tplink_easy_smart")]

    async def rediscover(self):
        return [Obj(mac=MAC), Obj(mac="11:22:33:44:55:66")]

    async def get_switch_status(self, mac):
        self.calls.append(("status", mac))
        return self.status

    async def sync_zones_to_switch(self, zones=None, only=None):
        return self.sync_results

    async def sync_switch(self, mac, zones=None):
        if mac not in self.sync_results:
            return None
        return SyncReport(success=self.sync_results[mac])

    async def resolve_uplink(self, mac):
        return UplinkState(override=1)

    async def set_device_port_vlan(self, mac, port, vlan):
        self.calls.append(("port", mac, port, vlan))
        return self.ok

    async def update_credentials(self, mac, username, password):
        self.calls.append(("creds", mac, username))
        return self.ok


@pytest.fixture
def env(monkeypatch):
    orch = FakeOrchestrator()
    monkeypatch.setattr(sw, "switch_orchestrator", orch)
    patch_audit(monkeypatch)

    async def allowed(*_a, **_k):
        return None

    monkeypatch.setattr(sw, "_require_fresh_proof", allowed)
    monkeypatch.setattr(sw, "_refuse_admin_behind_switch", allowed)
    monkeypatch.setattr(sw, "_refuse_unserved_vlan", lambda _v, _m=None: None)

    async def vlan_map(_ip):
        return {}

    monkeypatch.setattr(sw, "switch_vlan_map", vlan_map)
    monkeypatch.setattr(sw, "_refuse_unrouted_vlan", allowed)
    return SimpleNamespace(orch=orch, u=admin_user())


def test_validate_mac():
    assert sw._validate_mac("aa-bb-cc-dd-ee-ff") == MAC
    with pytest.raises(HTTPException) as exc:
        sw._validate_mac("not-a-mac")
    assert exc.value.status_code == 422


async def test_list_and_discover(env):
    out = await sw.list_switches(current_user=env.u)
    assert out["count"] == 1
    assert out["data"] == [{"mac": MAC, "driver_id": "tplink_easy_smart"}]
    out = await sw.discover_switches(http_request=None, current_user=env.u)
    assert out["count"] == 2


async def test_status_vlans_ports(env):
    out = await sw.get_switch_status(mac="aa:bb:cc:dd:ee:ff", current_user=env.u)
    assert out["data"]["connected"] is True
    assert env.orch.calls[0] == ("status", MAC)
    assert (await sw.get_switch_vlans(mac=MAC, current_user=env.u))["count"] == 2
    assert (await sw.get_switch_ports(mac=MAC, current_user=env.u))["data"] == [
        {"port": 1, "up": True}
    ]

    env.orch.status.connected = False
    env.orch.status.error = "timeout"
    for call in (sw.get_switch_vlans, sw.get_switch_ports):
        with pytest.raises(HTTPException) as exc:
            await call(mac=MAC, current_user=env.u)
        assert exc.value.status_code == 503

    env.orch.status = None
    for call in (sw.get_switch_status, sw.get_switch_vlans, sw.get_switch_ports):
        with pytest.raises(HTTPException) as exc:
            await call(mac=MAC, current_user=env.u)
        assert exc.value.status_code == 404


async def test_sync(env):
    out = await sw.sync_switch_vlans(mac=MAC, http_request=None, current_user=env.u)
    assert out["data"] == {"synced": True, "save_required": False, "uplink_port": None}
    env.orch.sync_results = {MAC: False}
    out = await sw.sync_switch_vlans(mac=MAC, http_request=None, current_user=env.u)
    assert out["message"] == "VLAN sync had errors"
    env.orch.sync_results = {}
    with pytest.raises(HTTPException) as exc:
        await sw.sync_switch_vlans(mac=MAC, http_request=None, current_user=env.u)
    assert exc.value.status_code == 404


async def test_port_and_credentials(env):
    req = sw.PortVlanRequest(vlan_id=20)
    out = await sw.set_port_vlan(
        mac=MAC, port=3, request=req, http_request=None, current_user=env.u
    )
    assert "Port 3" in out["message"]
    assert env.orch.calls[-1] == ("port", MAC, 3, 20)
    with pytest.raises(HTTPException) as exc:
        await sw.set_port_vlan(
            mac=MAC, port=0, request=req, http_request=None, current_user=env.u
        )
    assert exc.value.status_code == 422
    creds = sw.SwitchCredentialsRequest(username="admin", password="pw")
    out = await sw.update_switch_credentials(
        mac=MAC, request=creds, http_request=None, current_user=env.u
    )
    assert out["success"] is True
    env.orch.ok = False
    with pytest.raises(HTTPException) as exc:
        await sw.set_port_vlan(
            mac=MAC, port=3, request=req, http_request=None, current_user=env.u
        )
    assert exc.value.status_code == 500

    with pytest.raises(HTTPException) as exc:
        await sw.update_switch_credentials(
            mac=MAC, request=creds, http_request=None, current_user=env.u
        )
    assert exc.value.status_code == 422
    assert exc.value.detail["code"] == "switch.error.credentials_rejected"
