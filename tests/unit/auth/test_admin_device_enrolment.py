from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException
from test_member_enrolment import _app, fake_db, routes  # noqa: F401

from api.auth.models import User
from api.auth.services import member_enrolment as me

MAC = "aa:bb:cc:dd:ee:01"
HERE = "testclient"


def _device(**over):
    device = {
        "mac": MAC,
        "name": "Admin phone",
        "ip": HERE,
        "zone": "admin",
        "zone_name": "Admin",
        "online": True,
        "owned": True,
    }
    device.update(over)
    return device


@pytest.fixture
def facts():
    devices = [_device()]
    with patch.object(
        me, "admin_device_facts", AsyncMock(side_effect=lambda *a, **k: devices)
    ):
        yield devices


def _admin() -> User:
    return User(
        username="root",
        uuid="u-root",
        email="root@gadnet.local",
        full_name="root",
        hashed_password="",
        roles=["admin"],
    )


@pytest.mark.asyncio
async def test_an_admin_gets_a_device_link_and_still_no_member_link(
    fake_db,
):  # noqa: F811
    with pytest.raises(me.EnrolmentRefused, match="admin_account"):
        await me.issue("root", "root")
    token, _ = await me.issue_for_admin_device(
        "root", "AA-BB-CC-DD-EE-01", "root", "Phone"
    )
    record = await me.resolve(token)
    assert record["bound_mac"] == MAC
    assert record["kind"] == "admin_device"
    assert record["device_name"] == "Phone"


@pytest.mark.asyncio
async def test_device_link_ttl_comes_from_its_own_setting(fake_db):  # noqa: F811
    with patch.object(me, "admin_device_enrol_ttl_seconds", return_value=300):
        token, _ = await me.issue_for_admin_device("root", MAC, "root")
    assert fake_db.ttl[f"member_enrol:{me.token_hash(token)}"] == 300


def test_device_link_ttl_is_clamped():
    with patch.object(me, "_get_system_value", return_value=99999):
        assert me.admin_device_enrol_ttl_seconds() == 1800
    with patch.object(me, "_get_system_value", return_value=5):
        assert me.admin_device_enrol_ttl_seconds() == 60
    with patch.object(me, "_get_system_value", return_value="x"):
        assert me.admin_device_enrol_ttl_seconds() == 600


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("user", "reason"), [("kid", "not_admin"), ("off", "user_disabled")]
)
async def test_only_an_active_admin_gets_a_device_link(
    fake_db, user, reason
):  # noqa: F811
    with pytest.raises(me.EnrolmentRefused, match=reason):
        await me.issue_for_admin_device(user, MAC, "root")


@pytest.mark.asyncio
async def test_a_garbage_mac_gets_no_link(fake_db):  # noqa: F811
    with pytest.raises(me.EnrolmentRefused, match="bad_mac"):
        await me.issue_for_admin_device("root", "not a mac", "root")


@pytest.mark.asyncio
async def test_a_demoted_admin_loses_the_device_link(fake_db):  # noqa: F811
    token, _ = await me.issue_for_admin_device("root", MAC, "root")
    fake_db.users["root"]["roles"] = ["user"]
    assert await me.resolve(token) is None


@pytest.mark.asyncio
async def test_a_device_link_voids_an_older_one(fake_db):  # noqa: F811
    old, _ = await me.issue_for_admin_device("root", MAC, "root")
    new, _ = await me.issue_for_admin_device("root", "aa:bb:cc:dd:ee:02", "root")
    assert await me.resolve(old) is None
    assert (await me.resolve(new))["bound_mac"] == "aa:bb:cc:dd:ee:02"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("device", "ip", "reason"),
    [
        (_device(), HERE, None),
        (_device(), "192.0.2.9", "wrong_device"),
        (_device(ip=None), HERE, "wrong_device"),
        (_device(zone="trusted"), HERE, "not_admin_zone"),
        (_device(mac="aa:bb:cc:dd:ee:99"), HERE, "not_owned"),
    ],
)
async def test_binding_check(fake_db, device, ip, reason):  # noqa: F811
    token, _ = await me.issue_for_admin_device("root", MAC, "root")
    resolved = await me.resolve(token)
    with patch.object(me, "admin_device_facts", AsyncMock(return_value=[device])):
        assert await me.check_device_binding(resolved, ip) == reason


@pytest.mark.asyncio
async def test_binding_check_fails_closed(fake_db):  # noqa: F811
    token, _ = await me.issue_for_admin_device("root", MAC, "root")
    resolved = await me.resolve(token)
    with patch.object(
        me, "admin_device_facts", AsyncMock(side_effect=RuntimeError("redis"))
    ):
        assert await me.check_device_binding(resolved, HERE) == "lookup_failed"


@pytest.mark.asyncio
async def test_a_member_link_needs_no_device(fake_db):  # noqa: F811
    token, _ = await me.issue("kid", "root")
    assert await me.check_device_binding(await me.resolve(token), "192.0.2.9") is None


@pytest.mark.asyncio
async def test_withdrawal_voids_only_a_device_link(fake_db):  # noqa: F811
    member, _ = await me.issue("kid", "root")
    assert await me.revoke_admin_device_link("kid") is False
    assert await me.resolve(member) is not None

    token, _ = await me.issue_for_admin_device("root", MAC, "root")
    assert await me.revoke_admin_device_link("root") is True
    assert await me.resolve(token) is None
    assert await me.revoke_admin_device_link("root") is False


async def test_strict_withdrawal_does_not_hide_lookup_failure(
    fake_db, monkeypatch
):  # noqa: F811
    monkeypatch.setattr(
        fake_db, "get_user_by_username", AsyncMock(side_effect=RuntimeError("offline"))
    )
    with pytest.raises(RuntimeError, match="withdrawal incomplete"):
        await me.revoke_admin_device_link("root", strict=True)
    assert await me.revoke_admin_device_link("root") is False


async def test_strict_withdrawal_checks_failed_token_deletion(
    fake_db, facts, monkeypatch
):  # noqa: F811
    token, _ = await me.issue_for_admin_device("root", MAC, "root")
    monkeypatch.setattr(fake_db, "delete", AsyncMock(return_value=False))
    with pytest.raises(RuntimeError, match="withdrawal incomplete"):
        await me.revoke_admin_device_link("root", strict=True)
    assert await fake_db.get(f"member_enrol:{me.token_hash(token)}") is not None


@pytest.mark.asyncio
async def test_device_facts_are_the_owned_member_page_cards(fake_db):  # noqa: F811
    summary = {"devices": [_device(), _device(mac="aa:bb:cc:dd:ee:02", owned=False)]}
    with patch(
        "api.auth.member.overview.devices_summary", AsyncMock(return_value=summary)
    ) as cards:
        devices = await me.admin_device_facts("root", "10.0.0.5")
    assert [d["mac"] for d in devices] == [MAC]
    viewer, current_ip = cards.await_args.args[:2]
    assert viewer.username == "root" and current_ip == "10.0.0.5"
    assert await me.admin_device_facts("ghost") == []


@pytest.mark.asyncio
async def test_page_is_refused_off_the_device(routes, fake_db, facts):  # noqa: F811
    token, _ = await me.issue_for_admin_device("root", MAC, "root", "Admin phone")
    client = _app()
    ok = client.get(f"/auth/enrol/{token}")
    assert ok.status_code == 200
    assert "enrol-form" in ok.text and 'data-admin-link="true"' in ok.text
    assert "enrol-profile-code" not in ok.text

    facts[0]["ip"] = "192.0.2.9"
    refused = client.get(f"/auth/enrol/{token}")
    assert refused.status_code == 403
    assert "enrol-form" not in refused.text
    assert "Admin phone" not in refused.text


@pytest.mark.asyncio
async def test_options_allow_the_device_authenticator(
    routes, fake_db, facts
):  # noqa: F811
    _ep, manager, _audit = routes
    token, _ = await me.issue_for_admin_device("root", MAC, "root")
    client = _app()
    assert client.post(f"/auth/enrol/{token}/options").status_code == 200
    user = manager.generate_registration_options.await_args.args[0]
    assert user.is_admin()
    assert manager.generate_registration_options.await_args.kwargs == {
        "allow_platform": True,
        "require_discoverable": True,
    }
    facts[0]["zone"] = "trusted"
    wrong = client.post(f"/auth/enrol/{token}/options")
    assert wrong.status_code == 403 and wrong.json()["error"] == "wrong_device"


@pytest.mark.asyncio
async def test_complete_records_the_device_and_burns_the_link(
    routes, fake_db, facts
):  # noqa: F811
    _ep, manager, audit = routes
    token, _ = await me.issue_for_admin_device("root", MAC, "root", "Admin phone")
    client = _app()
    with patch(
        "api.infrastructure.notifications.dispatch.notify_admin_alert", AsyncMock()
    ) as alert:
        resp = client.post(
            f"/auth/enrol/{token}/complete", json={"id": "x", "device_name": "typed"}
        )
    assert resp.status_code == 200
    assert resp.json()["admin_login_url"].startswith("https://admin.")
    credential = manager.persist_credential.await_args.args[1]
    assert credential.device_mac == MAC
    assert credential.device_name == "Admin phone"
    assert audit.await_args.kwargs["event_type"] == "admin_passkey_added_on_device"
    assert alert.await_args.args[0] == "admin_passkey_added"
    assert (
        client.post(f"/auth/enrol/{token}/complete", json={"id": "x"}).status_code
        == 410
    )


@pytest.mark.asyncio
async def test_complete_off_the_device_stores_nothing(
    routes, fake_db, facts
):  # noqa: F811
    _ep, manager, audit = routes
    token, _ = await me.issue_for_admin_device("root", MAC, "root")
    facts[0]["ip"] = "192.0.2.9"
    resp = _app().post(f"/auth/enrol/{token}/complete", json={"id": "x"})
    assert resp.status_code == 403
    manager.verify_registration_no_persist.assert_not_awaited()
    manager.persist_credential.assert_not_awaited()
    assert audit.await_args.kwargs["event_type"] == "admin_device_enrol_refused"
    assert await me.resolve(token) is not None


@pytest.mark.asyncio
async def test_device_leaving_the_zone_mid_ceremony_keeps_the_key_out(
    routes,
    fake_db,
    facts,  # noqa: F811
):
    _ep, manager, _audit = routes

    async def verify(*_a, **_k):
        facts[0]["zone"] = "trusted"
        return SimpleNamespace(credential_id="c1", name="P", device_name="P")

    manager.verify_registration_no_persist = AsyncMock(side_effect=verify)
    token, _ = await me.issue_for_admin_device("root", MAC, "root")
    resp = _app().post(f"/auth/enrol/{token}/complete", json={"id": "x"})
    assert resp.status_code == 403
    manager.persist_credential.assert_not_awaited()


@pytest.fixture
def admin_routes(fake_db, facts):  # noqa: F811
    from api.admin.routes import webauthn as wr

    audit = AsyncMock()
    with (
        patch.object(wr, "get_client_ip", return_value="10.0.0.2"),
        patch.object(wr, "has_fresh_proof", AsyncMock(return_value=True)),
        patch.object(
            wr.redis_rate_limiter,
            "check_rate_limit",
            AsyncMock(return_value=(wr.RateLimitStatus.ALLOWED, {})),
        ),
        patch.object(wr.audit_logger, "log_security_event", audit),
    ):
        yield wr, audit


def _req():
    return SimpleNamespace(state=SimpleNamespace(), client=None)


@pytest.mark.asyncio
async def test_list_says_why_a_device_cannot_be_picked(admin_routes, facts):
    wr, _audit = admin_routes
    facts[:] = [
        _device(ip="10.0.0.7"),
        _device(mac="aa:bb:cc:dd:ee:02", name="Laptop", zone="trusted"),
        _device(mac="aa:bb:cc:dd:ee:03", name="Tablet", ip=None),
        _device(mac="aa:bb:cc:dd:ee:04", name="Here", ip="10.0.0.2"),
    ]
    resp = await wr.list_enrol_devices(_req(), _admin())
    by_name = {d.name: d for d in resp.devices}
    assert by_name["Admin phone"].eligible
    assert by_name["Laptop"].reason == "not_admin_zone"
    assert by_name["Tablet"].reason == "offline"
    assert by_name["Here"].reason == "this_device"
    assert resp.devices[0].name == "Admin phone"


@pytest.mark.asyncio
async def test_link_needs_a_fresh_proof(admin_routes):
    wr, _audit = admin_routes
    with patch.object(wr, "has_fresh_proof", AsyncMock(return_value=False)):
        with pytest.raises(HTTPException) as err:
            await wr.create_device_enrol_link(
                _req(), wr.DeviceEnrolLinkRequest(mac=MAC), _admin()
            )
    assert err.value.status_code == 401
    assert err.value.detail["step_up_required"] is True
    assert err.value.detail["username"] == "root"


@pytest.mark.asyncio
async def test_link_for_an_eligible_device(admin_routes, facts, fake_db):  # noqa: F811
    wr, audit = admin_routes
    facts[0]["ip"] = "10.0.0.7"
    resp = await wr.create_device_enrol_link(
        _req(), wr.DeviceEnrolLinkRequest(mac=MAC.upper()), _admin()
    )
    assert "#enrol=" in resp.enrol_guided_url
    assert resp.device_name == "Admin phone"
    token = resp.enrol_url.rsplit("/", 1)[1]
    assert (await me.resolve(token))["bound_mac"] == MAC
    assert audit.await_args.kwargs["event_type"] == "admin_device_enrol_link_issued"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"mac": "aa:bb:cc:dd:ee:99"}, "not_owned"),
        ({"zone": "iot"}, "not_admin_zone"),
        ({"ip": None}, "offline"),
        ({"ip": "10.0.0.2"}, "this_device"),
    ],
)
async def test_link_is_refused_for_an_ineligible_device(
    admin_routes, facts, over, reason
):
    wr, _audit = admin_routes
    facts[0].update({"ip": "10.0.0.7", **over})
    with pytest.raises(HTTPException) as err:
        await wr.create_device_enrol_link(
            _req(), wr.DeviceEnrolLinkRequest(mac=MAC), _admin()
        )
    assert err.value.status_code == 409
    assert err.value.detail["reason"] == reason


@pytest.mark.asyncio
async def test_link_is_rate_limited(admin_routes):
    wr, _audit = admin_routes
    with patch.object(
        wr.redis_rate_limiter,
        "check_rate_limit",
        AsyncMock(return_value=(wr.RateLimitStatus.BLOCKED, {})),
    ):
        with pytest.raises(wr.HTTPRateLimitError):
            await wr.create_device_enrol_link(
                _req(), wr.DeviceEnrolLinkRequest(mac=MAC), _admin()
            )


@pytest.mark.asyncio
async def test_a_refused_issue_is_a_conflict(admin_routes, facts):
    wr, _audit = admin_routes
    facts[0]["ip"] = "10.0.0.7"
    with patch.object(
        me, "issue_for_admin_device", AsyncMock(side_effect=me.EnrolmentRefused("x"))
    ):
        with pytest.raises(HTTPException) as err:
            await wr.create_device_enrol_link(
                _req(), wr.DeviceEnrolLinkRequest(mac=MAC), _admin()
            )
    assert err.value.status_code == 409


@pytest.mark.asyncio
async def test_fresh_proof_marker_and_certificate():
    import time

    from api.auth import fresh_proof

    class _DB:
        def __init__(self, value):
            self.value = value

        async def get(self, _key):
            if isinstance(self.value, Exception):
                raise self.value
            return self.value

    req = SimpleNamespace(
        state=SimpleNamespace(tls_cert_verified=None, cert_username="root"),
        headers={"authorization": "Bearer test"},
        cookies={},
    )
    with (
        patch(
            "api.security.manager.security_manager.validate_jwt_token",
            AsyncMock(return_value={"username": "root", "sid": "one", "jti": "test"}),
        ),
        patch.object(fresh_proof, "db", _DB(str(int(time.time()) - 10))),
    ):
        assert await fresh_proof.has_fresh_proof(req, "root")
    with (
        patch(
            "api.security.manager.security_manager.validate_jwt_token",
            AsyncMock(return_value={"username": "root", "sid": "one", "jti": "test"}),
        ),
        patch.object(fresh_proof, "db", _DB(str(int(time.time()) - 3600))),
    ):
        assert not await fresh_proof.has_fresh_proof(req, "root")
        req.state.tls_cert_verified = True
        assert await fresh_proof.has_fresh_proof(req, "root")
    req.state.tls_cert_verified = False
    with (
        patch(
            "api.security.manager.security_manager.validate_jwt_token",
            AsyncMock(return_value={"username": "root", "sid": "one", "jti": "test"}),
        ),
        patch.object(fresh_proof, "db", _DB(RuntimeError("down"))),
    ):
        assert not await fresh_proof.has_fresh_proof(req, "root")


def test_credentials_page_flow_confirms_shows_the_code_and_sees_the_key():
    import json
    import shutil
    import subprocess
    from pathlib import Path

    if shutil.which("node") is None:
        pytest.skip("node required")
    root = Path(__file__).resolve().parents[3]
    out = subprocess.run(
        [
            "node",
            str(root / "tests" / "js" / "credentials_device_enrol_harness.js"),
            str(root),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    r = json.loads(out)
    assert r["buttons"] == [{"disabled": False}, {"disabled": True}]
    assert "Not in the admin zone" in r["listText"]
    assert "fresh confirmation" in r["stepUpText"]
    assert r["calls"][1:5] == [
        "POST /admin/api/webauthn/device-enrol-link",
        "POST /auth/webauthn/authenticate/begin?username=root",
        "POST /auth/webauthn/authenticate/complete",
        "POST /admin/api/webauthn/device-enrol-link",
    ]
    assert r["qr"] == ["http://onboarding.gadnet.lan/#enrol=T"]
    assert "Admin phone" in r["codeText"]
    assert "Passkey added on Admin phone" in r["doneText"]
    assert r["reloaded"] == [True]
    assert r["liveIntervals"] == 0
