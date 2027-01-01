from __future__ import annotations

import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_routes_b_helpers import MemoryDb, admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.browser_remote as br
from api.browser.partner_profile import PartnerProfile
from api.browser.remote_config import (
    IdentityProbeInput,
    RemoteSettings,
    ResourceInput,
    resource_key,
)
from api.browser.remote_identity import IdentityPin, ProbeFailed

NAS = "aa:bb:cc:00:11:22"
TLS_FP = "ab" * 32


@pytest.mark.asyncio
async def test_partner_profiles_are_independent_and_do_not_change_access(env):
    bank = uuid.uuid4()
    firm = uuid.uuid4()
    actor = admin_user()
    profile = PartnerProfile(
        name="Bank",
        relay_url="wss://relay.example.test/remote/v1/",
        access_policy="device_passkey",
    )
    with pytest.raises(HTTPException) as exc:
        await br.save_partner_profile(
            bank,
            profile.model_copy(update={"access_policy": "certificate_fido2"}),
            actor,
        )
    assert exc.value.status_code == 422
    assert await br.list_partner_profiles() == {}
    await br.save_partner_profile(bank, profile, actor)
    await br.save_partner_profile(
        firm, profile.model_copy(update={"name": "Firm"}), actor
    )

    assert (await br.list_partner_profiles())[bank].relay_url.endswith("/remote/v1")
    assert not (await br.get_settings()).requested_enabled
    await br.delete_partner_profile(bank, actor)
    assert set(await br.list_partner_profiles()) == {firm}


@pytest.mark.asyncio
async def test_partner_profiles_load_sorted_batches_and_skip_missing(env, monkeypatch):
    profile = PartnerProfile(
        name="Partner",
        relay_url="wss://relay.example.test/remote/v1/",
        access_policy="certificate_fido2",
    )
    ids = [uuid.UUID(int=index) for index in range(102)]
    keys = [br.PARTNER_PROFILE_PREFIX + str(partner_id) for partner_id in ids]
    env.db.store.update({key: profile.model_dump(mode="json") for key in keys[:-1]})
    monkeypatch.setattr(env.db, "keys", AsyncMock(return_value=list(reversed(keys))))
    mget = AsyncMock(wraps=env.db.mget)
    monkeypatch.setattr(env.db, "mget", mget)

    profiles = await br.list_partner_profiles()

    assert list(profiles) == ids[:-1]
    assert [len(call.args[0]) for call in mget.await_args_list] == [100, 2]


@pytest.mark.asyncio
async def test_partner_guide_requires_admin_and_downloads_bundled_pdf():
    route = next(
        route
        for route in br.browser_remote_router.routes
        if route.path == "/browser/remote/guide"
    )
    assert any(
        dependency.dependency is br.require_admin for dependency in route.dependencies
    )
    response = await br.download_partner_ztna_guide()

    assert response.status_code == 200
    assert response.headers["content-disposition"] == (
        'attachment; filename="gadnet-partner-ztna-instrukcja.pdf"'
    )
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-type"] == "application/pdf"
    assert Path(response.path).read_bytes().startswith(b"%PDF-")


def _candidate(mac=NAS, ip="192.168.1.50"):
    return {
        "device_mac": mac,
        "assignment_id": "as-1",
        "assigned_at": "2026-10-01T00:00:00+00:00",
        "zone_id": "trusted",
        "current_ip": ip,
    }


@pytest.fixture
def env(monkeypatch):
    db = MemoryDb()
    users = {
        "alice": {"uuid": str(uuid.uuid4()), "is_active": True},
        "frozen": {"uuid": str(uuid.uuid4()), "is_active": False},
        "broken": {"uuid": "not-a-uuid"},
    }

    async def get_user_by_username(name):
        return users.get(name)

    db.get_user_by_username = get_user_by_username
    monkeypatch.setattr(br, "db", db)
    monkeypatch.setattr(module("api.core.database"), "db", db)
    cands = [_candidate()]

    async def candidates():
        return [dict(c) for c in cands]

    monkeypatch.setattr(br, "candidates", candidates)
    audit = patch_audit(monkeypatch, br)
    return SimpleNamespace(db=db, users=users, cands=cands, audit=audit, u=admin_user())


def _resource(**kw):
    data = {
        "label": "NAS",
        "device_mac": NAS,
        "service": "https",
        "port": 443,
        "users": ["alice"],
    }
    data.update(kw)
    return ResourceInput(**data)


async def test_status_payload(env, monkeypatch):
    async def presence():
        return {NAS: True}

    monkeypatch.setattr(module("api.devices.presence"), "presence_by_mac", presence)
    connector = module("api.browser.remote_connector")
    monkeypatch.setitem(connector.STATE, "stage", "enrolling")
    out = await br.status(current_user=env.u)
    assert out["devices"][0]["is_online"] is True
    assert out["stage"] == "enrolling"
    assert out["settings"]["requested_enabled"] is False
    assert out["resources"] == []


async def test_save_settings_and_rotate(env, monkeypatch):
    transport = module("api.browser.remote_transport")
    ensured = []

    async def ensure():
        ensured.append(True)

    async def rotate():
        return {"channel": "ch-1", "client_secret": "never-returned"}

    monkeypatch.setattr(transport, "ensure_transport", ensure)
    monkeypatch.setattr(transport, "rotate_transport", rotate)
    out = await br.save_settings(
        RemoteSettings(requested_enabled=True), current_user=env.u
    )
    assert out == {"success": True, "operational": False}
    stored = await env.db.get(br.SETTINGS_KEY)
    assert "relay_url" not in stored and stored["requested_enabled"] is True
    assert ensured == [True]
    out = await br.rotate_transport(current_user=env.u)
    assert out == {"success": True, "channel": "ch-1"}
    assert [c[1][0] for c in env.audit.calls] == [
        "browser_remote:settings_saved",
        "browser_remote:transport_rotated",
    ]


async def test_resource_lifecycle(env):
    out = await br.create_resource(_resource(), current_user=env.u)
    record = out["resource"]
    assert record["user_uuids"]["alice"] == env.users["alice"]["uuid"]
    assert record["device_binding"]["assignment_id"] == "as-1"
    rid = record["id"]
    out = await br.update_resource(
        _resource(label="NAS 2"), resource_id=rid, current_user=env.u
    )
    assert out["resource"]["label"] == "NAS 2"
    assert (await br.delete_resource(resource_id=rid, current_user=env.u)) == {
        "success": True
    }
    assert not await env.db.exists(resource_key(rid))
    missing = str(uuid.uuid4())
    for call in (
        br.update_resource(_resource(), resource_id=missing, current_user=env.u),
        br.delete_resource(resource_id=missing, current_user=env.u),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 404


@pytest.mark.parametrize("users", [["ghost"], ["frozen"], ["broken"]])
async def test_validate_members_rejects_users(env, users):
    with pytest.raises(HTTPException) as exc:
        await br.validate_members(_resource(users=users))
    assert exc.value.status_code == 422


async def test_validate_members_rejects_unknown_device(env):
    env.cands.clear()
    with pytest.raises(HTTPException) as exc:
        await br.validate_members(_resource())
    assert exc.value.status_code == 422


async def test_identity_pin_requires_receipt(env):
    pin = IdentityPin(kind="tls", sha256=TLS_FP)
    with pytest.raises(HTTPException) as exc:
        await br.create_resource(_resource(identity=pin), current_user=env.u)
    assert exc.value.status_code == 422
    await env.db.set(br._receipt_key(NAS, "https", 443, TLS_FP), True)
    out = await br.create_resource(_resource(identity=pin), current_user=env.u)
    rid = out["resource"]["id"]
    await env.db.delete(br._receipt_key(NAS, "https", 443, TLS_FP))
    out = await br.update_resource(
        _resource(identity=pin, label="x"), resource_id=rid, current_user=env.u
    )
    assert out["resource"]["identity"]["sha256"] == TLS_FP


async def test_read_identity(env, monkeypatch):
    admission = module("api.browser.remote_admission")
    identity_mod = module("api.browser.remote_identity")
    snap = SimpleNamespace(
        candidates=[_candidate()],
        leases={NAS: "192.168.1.50"},
        router_addresses={"192.168.1.1"},
    )
    state = {"snap": snap}

    async def snapshot(fresh=False):
        if isinstance(state["snap"], Exception):
            raise state["snap"]
        return state["snap"]

    result = {"value": IdentityPin(kind="tls", sha256=TLS_FP)}

    async def probe(service, address, port):
        if isinstance(result["value"], Exception):
            raise result["value"]
        return result["value"]

    monkeypatch.setattr(admission, "snapshot", snapshot)
    monkeypatch.setattr(identity_mod, "probe", probe)
    req = IdentityProbeInput(device_mac=NAS.upper(), service="https", port=443)
    out = await br.read_identity(req, current_user=env.u)
    assert out["identity"]["sha256"] == TLS_FP
    assert await env.db.get(br._receipt_key(NAS, "https", 443, TLS_FP)) is True

    result["value"] = ProbeFailed("timeout")
    out = await br.read_identity(req, current_user=env.u)
    assert out == {"success": False, "error": "timeout"}

    snap.leases[NAS] = "192.168.1.1"
    with pytest.raises(HTTPException) as exc:
        await br.read_identity(req, current_user=env.u)
    assert exc.value.status_code == 422

    state["snap"] = LookupError("no leases")
    with pytest.raises(HTTPException) as exc:
        await br.read_identity(req, current_user=env.u)
    assert exc.value.status_code == 503

    env.db.store[br.PROBE_RATE_PREFIX + "admin"] = br.PROBE_RATE_LIMIT
    with pytest.raises(HTTPException) as exc:
        await br.read_identity(req, current_user=env.u)
    assert exc.value.status_code == 429
