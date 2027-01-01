from __future__ import annotations

import asyncio
import hashlib
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.auth.services import member_enrolment as me
from api.browser.profile_code import key as _code_key

class _FakeDB:
    def __init__(self):
        self.kv: dict = {}
        self.ttl: dict = {}
        self.users: dict[str, dict] = {}

    async def get(self, key):
        return self.kv.get(key)

    async def mget_confirmed_records(self, keys):
        return [self.kv.get(key) for key in keys]

    async def set(self, key, value, expire=None):
        self.kv[key] = value
        self.ttl[key] = expire
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.kv:
            return False
        self.kv[key] = value
        self.ttl[key] = expire
        return True

    async def delete(self, key):
        return self.kv.pop(key, None) is not None

    async def get_user_by_username(self, username):
        return self.users.get(username)


@pytest.fixture
def fake_db():
    db = _FakeDB()
    db.users["kid"] = {
        "username": "kid",
        "uuid": "u-kid",
        "roles": ["user"],
        "is_active": True,
        "full_name": "Kid",
    }
    db.users["root"] = {
        "username": "root",
        "uuid": "u-root",
        "roles": ["admin"],
        "is_active": True,
    }
    db.users["off"] = {
        "username": "off",
        "uuid": "u-off",
        "roles": ["user"],
        "is_active": False,
    }
    with patch.object(me, "db", db):
        yield db


@pytest.mark.asyncio
async def test_child_pairing_link_requires_ownership_and_a_live_session(fake_db):
    mac = "aa:bb:cc:dd:ee:01"
    session = {
        "username": "kid",
        "user_uuid": "u-kid",
        "session_id": "pairing",
        "device_mac": mac,
        "revoked": False,
    }
    fake_db.users["kid"]["policy_roles"] = ["child"]
    manual, _ = await me.issue("kid", "root")
    owns = AsyncMock(return_value=False)
    active = AsyncMock(return_value=False)
    with (
        patch.object(me, "_owns_device", owns),
        patch.object(me, "has_active_passkey", active),
        patch("api.browser.posture.device_mac_for_ip", AsyncMock(return_value=mac)),
        patch("api.browser.store.get_session", AsyncMock(return_value=session)),
    ):
        assert await me.issue_child_passkey_setup(session, "192.0.2.3") is None
        owns.return_value = True
        active.return_value = True
        assert await me.issue_child_passkey_setup(session, "192.0.2.3") is None
        active.return_value = False
        session["device_mac"] = "aa:bb:cc:dd:ee:02"
        assert await me.issue_child_passkey_setup(session, "192.0.2.3") is None
        session["device_mac"] = mac
        url = await me.issue_child_passkey_setup(session, "192.0.2.3")
        assert url is not None
        token = url.rsplit("/", 1)[1]
        record = await me.resolve(token)
        assert record is not None and me.is_child_pairing_link(record)
        assert not me.is_admin_device_link(record)
        assert [
            link["kind"] for link in await me.observe_member_links(fake_db.users["kid"])
        ] == ["admin_issued", "child_pairing"]
        assert await me.resolve(manual) is not None
        assert await me.check_device_binding(record, "192.0.2.3") is None
        with patch(
            "api.browser.posture.device_mac_for_ip", AsyncMock(return_value=None)
        ):
            assert await me.check_device_binding(record, "192.0.2.4") == "wrong_device"
        owns.return_value = False
        assert await me.check_device_binding(record, "192.0.2.3") == "not_owned"
        owns.return_value = True
        session["revoked"] = True
        assert await me.check_device_binding(record, "192.0.2.3") == "pairing_ended"
        fake_db.users["kid"]["policy_roles"] = []
        assert await me.resolve(token) is None
        assert [
            link["kind"] for link in await me.observe_member_links(fake_db.users["kid"])
        ] == ["admin_issued"]


@pytest.mark.asyncio
async def test_issue_stores_only_the_hash_with_the_configured_ttl(fake_db):
    with patch.object(me, "enrol_ttl_seconds", return_value=600):
        token, expires_at = await me.issue("kid", "root")
    digest = hashlib.sha256(token.encode()).hexdigest()
    assert f"member_enrol:{digest}" in fake_db.kv
    assert fake_db.ttl[f"member_enrol:{digest}"] == 600
    assert not any(token in str(k) or token in str(v) for k, v in fake_db.kv.items())
    assert len(token) >= 40
    assert expires_at.tzinfo is not None


@pytest.mark.asyncio
async def test_a_new_link_voids_the_previous_one(fake_db):
    old, _ = await me.issue("kid", "root")
    new, _ = await me.issue("kid", "root")
    assert await me.resolve(old) is None
    assert (await me.resolve(new))["username"] == "kid"


@pytest.mark.asyncio
async def test_observe_member_link_reports_only_safe_metadata_and_never_mutates(
    fake_db,
):
    token, expiry = await me.issue("kid", "root")
    account = fake_db.users["kid"]
    expected = {"kind": "admin_issued", "expires_at": expiry.isoformat()}
    before = dict(fake_db.kv)
    assert await me.observe_member_links(account) == [
        {**expected, "registration_in_progress": False}
    ]
    assert fake_db.kv == before

    record = await me.claim(token)
    assert record is not None
    before = dict(fake_db.kv)
    assert await me.observe_member_links(account) == [
        {**expected, "registration_in_progress": True}
    ]
    assert fake_db.kv == before
    await me.finish(token, record)
    assert await me.observe_member_links(account) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario", ["expired", "replaced_account", "changed_pointer"])
async def test_observe_member_link_checks_current_identity_and_expiry(
    fake_db, scenario
):
    token, _ = await me.issue("kid", "root")
    digest = me.token_hash(token)
    record = fake_db.kv[f"member_enrol:{digest}"]
    if scenario == "expired":
        record["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
        assert await me.observe_member_links(fake_db.users["kid"]) == []
        return
    if scenario == "replaced_account":
        record["uuid"] = "previous-user"
    else:
        fake_db.mget_confirmed_records = AsyncMock(
            side_effect=[
                [digest, None],
                [{"digest": "a" * 64}, None, record, None],
            ]
        )
    with pytest.raises(ValueError, match=r"does not match|changed during observation"):
        await me.observe_member_links(fake_db.users["kid"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("user", "reason"),
    [("root", "admin_account"), ("off", "user_disabled"), ("ghost", "user_not_found")],
)
async def test_admins_disabled_and_unknown_users_get_no_link(fake_db, user, reason):
    with pytest.raises(me.EnrolmentRefused, match=reason):
        await me.issue(user, "root")


@pytest.mark.asyncio
async def test_a_link_dies_when_its_user_is_promoted_disabled_or_deleted(fake_db):
    for mutate in (
        lambda u: u.update(roles=["user", "admin"]),
        lambda u: u.update(is_active=False),
    ):
        fake_db.users["kid"] = {
            "username": "kid",
            "uuid": "u-kid",
            "roles": ["user"],
            "is_active": True,
        }
        token, _ = await me.issue("kid", "root")
        mutate(fake_db.users["kid"])
        assert await me.resolve(token) is None
    fake_db.users["kid"] = {
        "username": "kid",
        "uuid": "u-kid",
        "roles": ["user"],
        "is_active": True,
    }
    token, _ = await me.issue("kid", "root")
    del fake_db.users["kid"]
    assert await me.resolve(token) is None


@pytest.mark.asyncio
async def test_claim_is_exclusive_release_allows_retry_finish_burns(fake_db):
    token, _ = await me.issue("kid", "root")
    first = await me.claim(token)
    assert first is not None and first["username"] == "kid"
    assert await me.claim(token) is None
    await me.release(token)
    again = await me.claim(token)
    assert again is not None
    await me.finish(token, again)
    await me.release(token)
    assert await me.resolve(token) is None
    assert await me.claim(token) is None


@pytest.mark.asyncio
async def test_revoke_for_user_kills_the_outstanding_link(fake_db):
    token, _ = await me.issue("kid", "root")
    await me.revoke_for_user("u-kid")
    assert await me.resolve(token) is None


@pytest.mark.asyncio
async def test_resolve_rejects_garbage(fake_db):
    assert await me.resolve("") is None
    assert await me.resolve("x" * 300) is None
    assert await me.resolve("not-a-token") is None


def test_ttl_is_clamped_and_url_uses_the_configured_hostname():
    with patch.object(me, "_get_system_value", return_value=5):
        assert me.enrol_ttl_seconds() == 60
    with patch.object(me, "_get_system_value", return_value=10**9):
        assert me.enrol_ttl_seconds() == 7 * 24 * 3600
    values = {"GADNET_HOSTNAME": "home.lan", "BROWSER_API_PORT": "8445"}
    with patch.object(
        me, "_get_system_value", side_effect=lambda key, default=None, *a: values[key]
    ):
        assert me.enrol_url("abc") == "https://home.lan:8445/auth/enrol/abc"


def _app() -> TestClient:
    from api.auth.enrol.endpoints import enrol_router

    app = FastAPI()
    app.include_router(enrol_router)
    return TestClient(app)


@pytest.fixture
def routes(fake_db):
    import api.auth.enrol.endpoints as ep

    manager = MagicMock()
    manager.generate_registration_options = AsyncMock(return_value={"challenge": "c"})
    credential = MagicMock(credential_id="cred-1", name="Phone")
    manager.verify_registration_no_persist = AsyncMock(return_value=credential)
    manager.persist_credential = AsyncMock()
    manager.revoke_credential = AsyncMock(return_value=True)
    audit = AsyncMock()
    fake_db.kv[_code_key("kid")] = {"hash": "h", "revision": "r", "must_change": False}
    with (
        patch.object(ep, "_profile_code_db", return_value=fake_db),
        patch.object(ep, "is_admin_configured", AsyncMock(return_value=True)),
        patch.object(ep, "_limited", AsyncMock(return_value=False)),
        patch.object(ep, "webauthn_manager", return_value=manager),
        patch.object(ep.audit_logger, "log_security_event", audit),
        patch(
            "api.auth.schemas.WebAuthnRegistrationResponse", side_effect=lambda **kw: kw
        ),
    ):
        yield ep, manager, audit


@pytest.mark.asyncio
async def test_page_renders_for_a_valid_link_and_410_otherwise(routes):
    token, _ = await me.issue("kid", "root")
    client = _app()
    ok = client.get(f"/auth/enrol/{token}")
    assert ok.status_code == 200
    assert "Kid" in ok.text and "enrol-form" in ok.text
    android = client.get(
        f"/auth/enrol/{token}",
        headers={"User-Agent": "Mozilla/5.0 (Linux; Android 12)"},
    )
    assert 'value="platform" checked' in android.text
    assert "Android phone or tablet" in android.text
    assert "Windows Hello" not in android.text
    windows = client.get(
        f"/auth/enrol/{token}", headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0)"}
    )
    assert "Windows Hello" in windows.text
    assert 'value="external" checked' in windows.text
    gone = client.get("/auth/enrol/bogus-token")
    assert gone.status_code == 410
    assert "enrol-form" not in gone.text


@pytest.mark.asyncio
async def test_stage1_answers_404_everywhere(routes):
    ep, _manager, _audit = routes
    token, _ = await me.issue("kid", "root")
    client = _app()
    with patch.object(ep, "is_admin_configured", AsyncMock(return_value=False)):
        assert client.get(f"/auth/enrol/{token}").status_code == 404
        assert client.post(f"/auth/enrol/{token}/options").status_code == 404
        assert client.post(f"/auth/enrol/{token}/complete", json={}).status_code == 404


@pytest.mark.asyncio
async def test_options_require_a_discoverable_key(routes):
    _ep, manager, _audit = routes
    token, _ = await me.issue("kid", "root")
    resp = _app().post(f"/auth/enrol/{token}/options")
    assert resp.status_code == 200
    assert resp.json()["options"] == {"challenge": "c"}
    user = manager.generate_registration_options.await_args.args[0]
    assert user.username == "kid" and not user.is_admin()
    assert manager.generate_registration_options.await_args.kwargs == {
        "allow_platform": False,
        "require_discoverable": True,
    }


@pytest.mark.asyncio
async def test_complete_stores_the_passkey_and_burns_the_link(routes, fake_db):
    _ep, manager, audit = routes
    token, _ = await me.issue("kid", "root")
    client = _app()
    resp = client.post(
        f"/auth/enrol/{token}/complete", json={"id": "x", "credential_name": "Phone"}
    )
    assert resp.status_code == 200 and resp.json()["username"] == "kid"
    manager.persist_credential.assert_awaited_once()
    assert manager.verify_registration_no_persist.await_args.args[0].username == "kid"
    assert audit.await_args.kwargs["event_type"] == "member_passkey_enrolled"
    assert "set-cookie" not in {k.lower() for k in resp.headers}
    again = client.post(f"/auth/enrol/{token}/complete", json={"id": "x"})
    assert again.status_code == 410


GOOD_CODE = {"new_profile_code": "48151623", "repeat_profile_code": "48151623"}


@pytest.mark.asyncio
async def test_page_asks_for_the_code_only_while_the_person_has_none(routes, fake_db):
    token, _ = await me.issue("kid", "root")
    client = _app()
    assert 'id="enrol-code-new"' not in client.get(f"/auth/enrol/{token}").text
    del fake_db.kv[_code_key("kid")]
    assert 'id="enrol-code-new"' in client.get(f"/auth/enrol/{token}").text
    fake_db.kv[_code_key("kid")] = {"hash": "h", "revision": "r", "must_change": True}
    assert 'id="enrol-code-new"' in client.get(f"/auth/enrol/{token}").text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body, error",
    [
        ({}, "profile_code_format"),
        (
            {"new_profile_code": "1234", "repeat_profile_code": "1234"},
            "profile_code_format",
        ),
        (
            {"new_profile_code": "48151623", "repeat_profile_code": "48151624"},
            "profile_code_mismatch",
        ),
    ],
)
async def test_a_bad_code_is_refused_before_the_link_is_spent(
    routes, fake_db, body, error
):
    _ep, manager, _audit = routes
    del fake_db.kv[_code_key("kid")]
    token, _ = await me.issue("kid", "root")
    resp = _app().post(f"/auth/enrol/{token}/complete", json={"id": "x", **body})
    assert resp.status_code == 400 and resp.json()["error"] == error
    manager.verify_registration_no_persist.assert_not_awaited()
    assert await me.resolve(token) is not None
    assert _code_key("kid") not in fake_db.kv


@pytest.mark.asyncio
@pytest.mark.parametrize("temporary", [False, True])
async def test_the_code_is_stored_with_the_passkey(routes, fake_db, temporary):
    from api.browser.profile_code import needs_setup, verify_code

    _ep, manager, audit = routes
    if temporary:
        fake_db.kv[_code_key("kid")] = {
            "hash": "h",
            "revision": "r",
            "must_change": True,
        }
    else:
        del fake_db.kv[_code_key("kid")]
    token, _ = await me.issue("kid", "root")
    resp = _app().post(f"/auth/enrol/{token}/complete", json={"id": "x", **GOOD_CODE})
    assert resp.status_code == 200 and resp.json()["profile_code_set"] is True
    manager.persist_credential.assert_awaited_once()
    assert not await needs_setup(fake_db, "kid")
    fake_db.incr = AsyncMock(return_value=1)
    fake_db.expire = AsyncMock()
    assert await verify_code(fake_db, "kid", "48151623", required=True)
    assert audit.await_args.kwargs["details"]["profile_code_set"] is True
    sent = manager.verify_registration_no_persist.await_args.args[1]
    assert "new_profile_code" not in sent and "repeat_profile_code" not in sent


@pytest.mark.asyncio
async def test_an_enrolment_link_never_replaces_a_code_the_person_chose(
    routes, fake_db
):
    own = dict(fake_db.kv[_code_key("kid")])
    token, _ = await me.issue("kid", "root")
    resp = _app().post(
        f"/auth/enrol/{token}/complete",
        json={
            "id": "x",
            "new_profile_code": "11112222",
            "repeat_profile_code": "11112222",
        },
    )
    assert resp.status_code == 200 and resp.json()["profile_code_set"] is False
    assert fake_db.kv[_code_key("kid")] == own


@pytest.mark.asyncio
async def test_a_failed_ceremony_keeps_the_link_usable(routes):
    _ep, manager, audit = routes
    token, _ = await me.issue("kid", "root")
    manager.verify_registration_no_persist.side_effect = ValueError("bad attestation")
    client = _app()
    resp = client.post(f"/auth/enrol/{token}/complete", json={"id": "x"})
    assert resp.status_code == 400
    assert audit.await_args.kwargs["event_type"] == "member_enrolment_failed"
    manager.verify_registration_no_persist.side_effect = None
    assert (
        client.post(f"/auth/enrol/{token}/complete", json={"id": "x"}).status_code
        == 200
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["disable", "promote", "replace", "reissue"])
async def test_account_change_during_verification_never_stores_a_passkey(
    routes, fake_db, change
):
    _ep, manager, _audit = routes
    token, _ = await me.issue("kid", "root")

    async def verify(*args, **kwargs):
        if change == "disable":
            fake_db.users["kid"]["is_active"] = False
        elif change == "promote":
            fake_db.users["kid"]["roles"] = ["admin"]
        elif change == "replace":
            fake_db.users["kid"]["uuid"] = "another-account"
        else:
            await me.issue("kid", "root")
        return MagicMock(credential_id="new-key", name="Phone")

    manager.verify_registration_no_persist.side_effect = verify
    response = _app().post(f"/auth/enrol/{token}/complete", json={"id": "x"})
    assert response.status_code == 410
    manager.persist_credential.assert_not_awaited()


@pytest.mark.asyncio
async def test_promotion_during_persistence_revokes_the_new_key(routes, fake_db):
    _ep, manager, _audit = routes
    token, _ = await me.issue("kid", "root")

    async def persist(*args):
        fake_db.users["kid"]["roles"] = ["admin"]

    manager.persist_credential.side_effect = persist
    response = _app().post(f"/auth/enrol/{token}/complete", json={"id": "x"})
    assert response.status_code == 410
    manager.revoke_credential.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["promote", "disable", "reset"])
async def test_admin_mutation_waits_for_the_registration_commit(
    routes, fake_db, operation
):
    from starlette.requests import Request

    from api.admin.models.requests import UserUpdateRequest
    from api.admin.routes import users
    from api.auth.models import User

    ep, manager, _audit = routes
    token, _ = await me.issue("kid", "root")
    entered, release = asyncio.Event(), asyncio.Event()
    order = []
    actor = User(
        username="root",
        full_name="Root",
        email="root@gadnet.local",
        hashed_password="",
        roles=["admin"],
    )

    async def verify(*args, **kwargs):
        entered.set()
        await release.wait()
        return MagicMock(credential_id="new-key", name="Phone")

    async def persist(*args):
        order.append("persist")

    async def wipe(*args):
        order.append("wipe")
        return 1

    manager.verify_registration_no_persist.side_effect = verify
    manager.persist_credential.side_effect = persist
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/",
            "headers": [],
            "client": ("10.0.0.31", 1234),
        }
    )
    with (
        patch.object(users, "db", fake_db),
        patch.object(users, "_invalidate_cache", AsyncMock()),
        patch.object(
            users.session_manager, "revoke_all_user_sessions", AsyncMock(return_value=1)
        ),
        patch.object(users, "_end_portal_sessions", AsyncMock(return_value=0)),
        patch.object(users, "_revoke_member_certificates", AsyncMock()),
        patch.object(users, "_revoke_enrol_link", AsyncMock()),
        patch.object(users, "_enforce_user_action_rate_limit", AsyncMock()),
        patch.object(
            users.credential_manager,
            "wipe_user_credentials",
            AsyncMock(side_effect=wipe),
        ),
        patch.object(
            users.credential_manager, "sync_registered_credential", AsyncMock()
        ),
        patch.object(users, "_issue_enrol_link", AsyncMock(return_value=None)),
    ):
        completion = asyncio.create_task(ep.enrol_complete(request, token, {"id": "x"}))
        await asyncio.wait_for(entered.wait(), 2)
        if operation == "promote":
            mutation = asyncio.create_task(
                users.update_user(UserUpdateRequest(roles=["admin"]), "kid", actor)
            )
        elif operation == "disable":
            mutation = asyncio.create_task(users.disable_user("kid", actor))
        else:
            mutation = asyncio.create_task(users.reset_user_passkey("kid", actor))
        try:
            await asyncio.sleep(0.04)
            assert not mutation.done()
            assert fake_db.users["kid"]["roles"] == ["user"]
            assert fake_db.users["kid"]["is_active"]
            assert order == []
        finally:
            release.set()
        assert (await asyncio.wait_for(completion, 2)).status_code == 200
        assert (await asyncio.wait_for(mutation, 2))["success"]
        assert order == (["persist", "wipe"] if operation == "reset" else ["persist"])


@pytest.mark.asyncio
async def test_a_concurrent_completion_gets_409(routes, fake_db):
    token, _ = await me.issue("kid", "root")
    await me.claim(token)
    resp = _app().post(f"/auth/enrol/{token}/complete", json={"id": "x"})
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_rate_limit_answers_429(routes):
    ep, _manager, _audit = routes
    token, _ = await me.issue("kid", "root")
    with patch.object(ep, "_limited", AsyncMock(return_value=True)):
        client = _app()
        assert client.get(f"/auth/enrol/{token}").status_code == 429
        assert client.post(f"/auth/enrol/{token}/options").status_code == 429


@pytest.mark.asyncio
async def test_a_failing_rate_limiter_refuses_rather_than_admits():
    import api.auth.enrol.endpoints as ep

    request = MagicMock()
    with (
        patch.object(ep, "get_client_ip", return_value="10.0.0.5"),
        patch.object(
            ep.redis_rate_limiter,
            "check_rate_limit",
            AsyncMock(side_effect=RuntimeError("down")),
        ),
    ):
        assert await ep._limited(request, "page", (1, 1)) is True


def test_access_log_redacts_the_enrolment_token():
    from api.infrastructure.middleware.access_log import _redact_path

    token = "Zx9" + "a" * 40
    assert _redact_path(f"/auth/enrol/{token}") == "/auth/enrol/Zx9aaa..."
    assert (
        _redact_path(f"/auth/enrol/{token}/complete")
        == "/auth/enrol/Zx9aaa.../complete"
    )
    assert token not in _redact_path(f"/auth/enrol/{token}/options")
    assert _redact_path("/admin/users") == "/admin/users"
    assert _redact_path("/auth/enrol/") == "/auth/enrol/"


@pytest.mark.asyncio
async def test_users_helper_issues_for_members_and_not_for_admins(fake_db):
    from api.admin.routes import users

    link = await users._issue_enrol_link("kid", "root")
    assert link is not None
    assert link["enrol_url"].startswith("https://gadnet.lan:8445/auth/enrol/")
    assert "/auth/enrol/" in link["enrol_url"]
    assert await users._issue_enrol_link("root", "root") is None
    await users._revoke_enrol_link(fake_db.users["kid"])
    token = link["enrol_url"].rsplit("/", 1)[1]
    assert await me.resolve(token) is None


@pytest.mark.asyncio
async def test_a_link_does_not_follow_the_name_to_a_recreated_account(fake_db):
    token, _ = await me.issue("kid", "root")
    fake_db.users["kid"] = {**fake_db.users["kid"], "uuid": "u-kid-2"}
    assert await me.resolve(token) is None


@pytest.mark.asyncio
async def test_finishing_an_old_link_keeps_the_pointer_to_a_newer_one(fake_db):
    old, _ = await me.issue("kid", "root")
    resolved = await me.claim(old)
    new, _ = await me.issue("kid", "root")
    await me.finish(old, resolved)
    await me.revoke_for_user("u-kid")
    assert await me.resolve(new) is None


@pytest.mark.asyncio
async def test_a_ceremony_that_outlives_the_account_leaves_no_passkey(routes, fake_db):
    ep, manager, _audit = routes
    token, _ = await me.issue("kid", "root")

    async def _delete_during_ceremony(*_a, **_k):
        fake_db.users.pop("kid")
        return MagicMock(credential_id="cred-1", name="Phone")

    manager.verify_registration_no_persist.side_effect = _delete_during_ceremony
    wipe = AsyncMock(return_value=1)
    with patch("api.auth.credentials.credential_manager.wipe_user_credentials", wipe):
        resp = _app().post(f"/auth/enrol/{token}/complete", json={"id": "x"})
    assert resp.status_code == 410
    wipe.assert_not_awaited()
    manager.persist_credential.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_qr_link_carries_the_same_token_in_the_fragment_only(fake_db):
    from api.admin.routes import users

    link = await users._issue_enrol_link("kid", "root")
    assert link is not None
    token = link["enrol_url"].rsplit("/", 1)[1]
    assert link["enrol_guided_url"] == f"http://onboarding.gadnet.lan/#enrol={token}"
    assert me.guided_enrol_url("abc").endswith("/#enrol=abc")


@pytest.mark.asyncio
async def test_pointer_is_stored_as_a_dict(fake_db):
    token, _ = await me.issue("kid", "root")

    pointer = fake_db.kv["member_enrol_by_user:u-kid"]
    assert pointer == {"digest": me.token_hash(token)}


@pytest.mark.asyncio
async def test_legacy_string_pointer_is_still_voided_and_revoked(fake_db):
    old_token, _ = await me.issue("kid", "root")
    old_digest = me.token_hash(old_token)
    fake_db.kv["member_enrol_by_user:u-kid"] = old_digest

    new_token, _ = await me.issue("kid", "root")
    assert f"member_enrol:{old_digest}" not in fake_db.kv

    fake_db.kv["member_enrol_by_user:u-kid"] = me.token_hash(new_token)
    await me.revoke_for_user("u-kid")
    assert f"member_enrol:{me.token_hash(new_token)}" not in fake_db.kv
    assert "member_enrol_by_user:u-kid" not in fake_db.kv
