from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import install_db

from api.auth import guardian
from api.auth.services import member_enrolment as me
from api.auth.services import passkey_rebind as pr

CFG = "api.auth.guardian._get_system_value"


@pytest.fixture
def db(monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    return install_db(monkeypatch)


def test_guardian_settings_are_clamped():
    values = {
        "GUARDIAN_REQUEST_TTL_SECONDS": 5,
        "GUARDIAN_MAX_GRANT_MINUTES": 30,
        "GUARDIAN_DEFAULT_GRANT_MINUTES": 90,
        "GUARDIAN_REQUESTS_PER_HOUR": "x",
    }

    def _value(name, default, cast=None):
        v = values.get(name, default)
        return cast(v) if cast else v

    with patch(CFG, side_effect=_value):
        assert guardian.request_ttl_seconds() == 600
        assert guardian.max_grant_minutes() == 30
        assert guardian.default_grant_minutes() == 30
        assert guardian.requests_per_hour() == 5


def test_domain_and_target_normalisation():
    assert guardian._normalise("HTTPS://Example.com:443/path") == "example.com"
    for bad in ("*.com", "localhost", ""):
        with pytest.raises(guardian.GuardianError) as err:
            guardian._normalise(bad)
        assert err.value.code == "invalid_domain"
    with pytest.raises(guardian.GuardianError):
        guardian._normalise_target("bogus", "x")
    with pytest.raises(guardian.GuardianError):
        guardian._normalise_target("youtube_video", "")
    assert guardian._entry_fold("social_handle", "X:Someone") == "x:someone"
    assert guardian._entry_fold("youtube_video", "AbC") == "AbC"
    assert guardian._target_site("social_handle", "instagram:abc") == "instagram.com"
    assert guardian._target_site("youtube_video", "abc") == "youtube.com"


async def test_domain_request_lifecycle(db):
    req, created = await guardian.create_request("kid1", "Example.com", " pls ", "ip")
    assert created and req.domain == "example.com" and req.reason == "pls"
    again, created = await guardian.create_request("kid1", "example.com", "", "ip")
    assert created is False and again.request_id == req.request_id
    assert [r.request_id for r in await guardian.list_requests("pending", "kid1")] == [
        req.request_id
    ]

    with pytest.raises(guardian.GuardianError) as err:
        await guardian.decide(req.request_id, True, "boss", minutes=0)
    assert err.value.code == "invalid_minutes"
    done = await guardian.decide(req.request_id, True, "boss", minutes=15)
    assert done.status == "approved" and done.decided_by == "boss"
    grant_key = guardian._grant_key("kid1", "example.com")
    assert db.expires[grant_key] == 900
    assert req.request_id not in db.sets[guardian._PENDING_INDEX]
    with pytest.raises(guardian.GuardianError) as err:
        await guardian.decide(req.request_id, False, "boss")
    assert err.value.code == "not_pending"
    with pytest.raises(guardian.GuardianError):
        await guardian.decide("missing", True, "boss")

    assert await guardian.active_grants() == {"kid1": {"example.com"}}
    grants = await guardian.grants_for("kid1")
    assert grants[0]["domain"] == "example.com"
    approved = await guardian.list_requests("approved")
    assert approved[0].request_id == req.request_id
    assert len(await guardian.list_requests()) == 1

    view = guardian.member_request_view(done)
    assert "source_ip" not in view and "decided_by" not in view
    assert guardian.request_view(done)["source_ip"] == "ip"


async def test_entry_request_and_grant(db):
    req, created = await guardian.create_request(
        "kid1", "", "", None, target_type="youtube_video", target="dQw4w9WgXcQ"
    )
    assert created and req.domain == "youtube.com"
    assert guardian.target_label(req) == "dQw4w9WgXcQ (youtube.com)"
    same, created = await guardian.create_request(
        "kid1", "not a domain", "", None, "youtube_video", "dQw4w9WgXcQ"
    )
    assert created is False and same.request_id == req.request_id

    await guardian.decide(req.request_id, True, "boss")
    assert await guardian.active_grants() == {}
    assert await guardian.entry_grant_holders() == {
        "kid1": {"youtube_video:dQw4w9WgXcQ"}
    }
    assert await guardian.active_entry_grants("kid1") == [
        {"type": "youtube_video", "value": "dQw4w9WgXcQ"}
    ]


async def test_rate_limit_and_stale_index(db):
    with patch.object(guardian, "requests_per_hour", return_value=1):
        await guardian.create_request("kid2", "a.com", "", None)
        with pytest.raises(guardian.GuardianError) as err:
            await guardian.create_request("kid2", "b.com", "", None)
    assert err.value.code == "rate_limited"

    db.sets[guardian._PENDING_INDEX].update({"gone", "broken"})
    db.store[f"{guardian._REQUEST_PREFIX}broken"] = {"request_id": "broken"}
    pending = await guardian.list_requests("pending")
    assert [r.domain for r in pending] == ["a.com"]
    assert db.sets[guardian._PENDING_INDEX] == {pending[0].request_id}

    denied = await guardian.decide(pending[0].request_id, False, "boss")
    assert denied.status == "denied"
    assert await guardian.grants_for("kid2") == []


async def test_notify_guardians(db):
    req = guardian.UnlockRequest(
        request_id="r1",
        username="kid1",
        domain="example.com",
        created_at="2026-10-13T00:00:00+00:00",
    )
    with patch(
        "api.infrastructure.notifications.dispatch.notify_admins", AsyncMock()
    ) as notify:
        await guardian.notify_guardians(req)
    assert notify.await_args.kwargs["body"] == "kid1 asks to open example.com"
    with patch(
        "api.infrastructure.notifications.dispatch.notify_admins",
        AsyncMock(side_effect=RuntimeError()),
    ) as notify:
        await guardian.notify_guardians(req)
    notify.assert_awaited_once()


async def test_member_enrolment_flow(db):
    db.users["kid1"] = {"username": "kid1", "uuid": "u-1", "roles": ["user"]}
    db.users["boss"] = {"username": "boss", "uuid": "u-0", "roles": ["admin"]}
    with pytest.raises(me.EnrolmentRefused) as err:
        await me.issue("boss", "boss")
    assert str(err.value) == "admin_account"

    first, _ = await me.issue("kid1", "boss")
    token, expires = await me.issue("kid1", "boss")
    assert await me.resolve(first) is None
    resolved = await me.resolve(token)
    assert resolved["uuid"] == "u-1" and resolved["user"]["username"] == "kid1"

    claimed = await me.claim(token)
    assert claimed is not None and await me.claim(token) is None
    await me.release(token)
    assert await me.account_state(claimed) == "ok"
    await me.finish(token, claimed)
    assert await me.resolve(token) is None
    assert "member_enrol_by_user:u-1" not in db.store

    assert await me.resolve("") is None and await me.resolve("x" * 300) is None


async def test_member_enrolment_states_and_revoke(db):
    db.users["kid1"] = {"username": "kid1", "uuid": "u-1", "roles": ["user"]}
    token, _ = await me.issue("kid1", "boss")
    db.users["kid1"]["uuid"] = "u-2"
    assert await me.resolve(token) is None
    assert await me.claim(token) is None
    assert await me.account_state({"username": "kid1", "uuid": "u-1"}) == "replaced"
    assert await me.account_state({"username": "ghost"}) == "missing"
    db.users["kid1"]["is_active"] = False
    assert await me.account_state({"username": "kid1", "uuid": "u-2"}) == "refused"

    db.users["kid1"] = {"username": "kid1", "uuid": "u-3", "roles": ["user"]}
    token, _ = await me.issue("kid1", "boss")
    await me.revoke_for_user("u-3")
    assert await me.resolve(token) is None
    db.store["member_enrol_by_user:legacy"] = "abc"
    assert await me._pointer_digest("legacy") == "abc"


def test_member_enrolment_urls_and_ttl():
    values = {"GADNET_HOSTNAME": "gadnet.lan", "BROWSER_API_PORT": "8445"}
    with patch.object(
        me, "_get_system_value", side_effect=lambda n, d, *a: values.get(n, d)
    ):
        assert me.enrol_url("tok") == "https://gadnet.lan:8445/auth/enrol/tok"
        assert me.enrol_ttl_seconds() == 900
    with patch.object(me, "_get_system_value", return_value=10**9):
        assert me.enrol_ttl_seconds() == 7 * 24 * 3600
    with patch.object(me, "_get_system_value", side_effect=ValueError()):
        assert me.enrol_ttl_seconds() == 900
    with patch(
        "api.onboarding.hosting.onboarding_http_url",
        return_value="http://onboarding.gadnet.lan/",
    ):
        assert me.guided_enrol_url("t") == "http://onboarding.gadnet.lan/#enrol=t"


def _binding(reserved):
    mgr = MagicMock()
    mgr.get_reserved_static_ip = AsyncMock(return_value=reserved)
    return mgr


async def test_provisioning_for():
    target = "api.certificates.network.cert_ip_binding_manager"
    with patch(target, _binding("10.0.0.5")):
        assert await pr.provisioning_for("cred", "boss", "10.0.0.5") is None
        out = await pr.provisioning_for("cred", "boss", "10.0.0.9", device_uuid="d")
    assert out == {
        "device_uuid": "d",
        "cert_serial": "cred",
        "username": "boss",
        "client_ip": "10.0.0.9",
    }
    with patch(target, _binding(None)):
        assert await pr.provisioning_for("cred", "boss", "ip") is None
        out = await pr.provisioning_for("cred", "boss", "ip", enroll_if_missing=True)
    assert out["device_uuid"] == "cred"


async def test_session_rebind_target_and_run(monkeypatch):
    wm = MagicMock()
    creds = [SimpleNamespace(credential_id="c1"), SimpleNamespace(credential_id="c2")]
    wm.get_user_credentials = AsyncMock(return_value=creds)
    monkeypatch.setattr("api.auth.webauthn_manager", wm)
    target = "api.certificates.network.cert_ip_binding_manager"
    with patch(target, _binding("10.0.0.5")):
        assert await pr._session_rebind_target("boss", "10.0.0.9") is None
        out = await pr._session_rebind_target("boss", "10.0.0.9", "c2")
        assert out["cert_serial"] == "c2"
        with (
            patch.object(pr, "SESSION_REBIND_DELAY_SECONDS", 0),
            patch(
                "api.registration.certificate.verification_routes._run_admin_provisioning",
                AsyncMock(),
            ) as run,
        ):
            await pr._run_session_rebind("boss", "10.0.0.9", "c1")
            await pr._run_session_rebind("boss", "10.0.0.5", "c1")
    run.assert_awaited_once()
    assert run.await_args.kwargs["vlan_lookup_key"] == "c1"
    assert run.await_args.kwargs["is_on_setup_ap"] is False
    monkeypatch.setattr("api.auth.webauthn_manager", None)
    assert await pr._session_rebind_target("boss", "ip") is None


async def test_schedule_session_rebind(db):
    with patch.object(pr, "_run_session_rebind", AsyncMock()) as run:
        await pr.schedule_session_rebind("boss", "10.0.0.9", "c1")
        await pr.schedule_session_rebind("boss", "10.0.0.9", "c1")
        await asyncio.gather(*list(pr._BACKGROUND_TASKS))
    run.assert_awaited_once_with("boss", "10.0.0.9", "c1")
    assert db.expires["passkey_rebind:10.0.0.9"] == pr.SESSION_REBIND_DEDUPE_TTL_SECONDS
    db.set_nx = AsyncMock(side_effect=RuntimeError())
    with patch.object(pr, "_run_session_rebind", AsyncMock()) as run:
        await pr.schedule_session_rebind("boss", "10.0.0.8")
    run.assert_not_awaited()
