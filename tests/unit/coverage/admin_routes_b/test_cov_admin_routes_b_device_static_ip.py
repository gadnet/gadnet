from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import MemoryDb, admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.device_static_ip as ds
from api.network.zones.services.static_ip import StaticIpError, StaticIpState

MAC = "aa:bb:cc:dd:ee:10"


def _state(**kw):
    data = {
        "device_mac": MAC,
        "zone_id": "trusted",
        "supported": True,
        "reason": None,
        "static_ip": None,
        "current_ip": "10.0.1.50",
        "current_ip_pinnable": True,
        "static_ip_effective": False,
        "range_start": "10.0.1.10",
        "range_end": "10.0.1.99",
        "free_addresses": ["10.0.1.51"],
    }
    data.update(kw)
    return StaticIpState(**data)


@pytest.fixture
def env(monkeypatch):
    db = MemoryDb()
    monkeypatch.setattr(ds, "db", db)
    svc = ds.static_ip_service
    state = {"value": _state()}
    calls = []
    errors = {"pin": None, "unpin": None}

    async def describe(mac):
        return state["value"]

    async def pin(mac, ip, username):
        calls.append(("pin", mac, ip))
        if errors["pin"]:
            raise errors["pin"]
        return {
            "zone_id": "trusted",
            "static_ip": ip,
            "previous": None,
            "current_ip": "10.0.1.50",
            "moved": ip != "10.0.1.50",
        }

    async def unpin(mac, username):
        calls.append(("unpin", mac))
        if errors["unpin"]:
            raise errors["unpin"]
        return {"zone_id": "trusted", "previous": "10.0.1.51"}

    monkeypatch.setattr(svc, "describe", describe)
    monkeypatch.setattr(svc, "pin", pin)
    monkeypatch.setattr(svc, "unpin", unpin)
    utilities = module("api.network.utilities")
    caller = {"mac": "11:22:33:44:55:66"}

    async def mac_of(ip):
        if isinstance(caller["mac"], Exception):
            raise caller["mac"]
        return caller["mac"]

    monkeypatch.setattr(utilities, "get_mac_from_ip", mac_of)
    monkeypatch.setattr(utilities, "get_client_ip", lambda req: "10.0.0.2")
    audit = patch_audit(monkeypatch, ds)
    return SimpleNamespace(
        db=db,
        state=state,
        calls=calls,
        errors=errors,
        caller=caller,
        audit=audit,
        u=admin_user(),
    )


def test_reason_texts():
    assert ds._reason_text(None) is None
    assert "flat network mode" in ds._reason_text("vlan_mode")
    assert (
        ds._reason_text("mystery")
        == "A fixed address is not available for this device."
    )


async def test_get_static_ip(env):
    env.state["value"] = _state(supported=False, reason="zone_isolation")
    out = await ds.get_device_static_ip(device_mac=MAC.upper(), current_user=env.u)
    assert out.supported is False
    assert "waiting for approval" in out.reason_text
    assert out.free_addresses == ["10.0.1.51"]


async def test_set_static_ip_moves_device(env):
    req = ds.DeviceStaticIpUpdateRequest(ip_address="10.0.1.51")
    out = await ds.set_device_static_ip(
        req, http_request=object(), device_mac=MAC.upper(), current_user=env.u
    )
    assert out.moved is True and "reconnecting" in out.message
    assert env.calls == [("pin", MAC, "10.0.1.51")]
    same = ds.DeviceStaticIpUpdateRequest(ip_address="10.0.1.50")
    out = await ds.set_device_static_ip(
        same, http_request=object(), device_mac=MAC, current_user=env.u
    )
    assert out.moved is False and out.message == "Fixed address 10.0.1.50 saved."


async def test_set_static_ip_refusals(env):
    req = ds.DeviceStaticIpUpdateRequest(ip_address="10.0.1.51")
    await env.db.set(f"zone_change_inflight:{MAC}", True)
    with pytest.raises(HTTPException) as exc:
        await ds.set_device_static_ip(
            req, http_request=object(), device_mac=MAC, current_user=env.u
        )
    assert exc.value.status_code == 409
    await env.db.delete(f"zone_change_inflight:{MAC}")

    env.caller["mac"] = MAC.upper()
    with pytest.raises(HTTPException) as exc:
        await ds.set_device_static_ip(
            req, http_request=object(), device_mac=MAC, current_user=env.u
        )
    assert exc.value.status_code == 409
    assert env.audit.event_types() == ["admin_self_lockout_prevented"]
    assert env.calls == []

    env.caller["mac"] = RuntimeError("arp")
    env.errors["pin"] = StaticIpError("invalid_ip", "bad", status=422)
    with pytest.raises(HTTPException) as exc:
        await ds.set_device_static_ip(
            req, http_request=object(), device_mac=MAC, current_user=env.u
        )
    assert exc.value.status_code == 422
    env.errors["pin"] = StaticIpError("address_leased", "taken")
    with pytest.raises(HTTPException) as exc:
        await ds.set_device_static_ip(
            req, http_request=object(), device_mac=MAC, current_user=env.u
        )
    assert exc.value.status_code == 409


async def test_clear_static_ip(env):
    out = await ds.clear_device_static_ip(device_mac=MAC.upper(), current_user=env.u)
    assert (out.static_ip, out.previous) == (None, "10.0.1.51")
    env.errors["unpin"] = StaticIpError("no_zone_assignment", "none", status=422)
    with pytest.raises(HTTPException) as exc:
        await ds.clear_device_static_ip(device_mac=MAC, current_user=env.u)
    assert exc.value.status_code == 422
