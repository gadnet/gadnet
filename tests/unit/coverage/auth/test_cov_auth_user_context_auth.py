from __future__ import annotations

import datetime as _dt
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import install_db
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from api.auth.models import (
    ActiveUserSession,
    UserContextHeartbeatRequest,
    UserContextLoginRequest,
    UserContextLogoutRequest,
    UserSessionPolicy,
)
from api.auth.user_context.auth import UserContextAuthenticator
from api.core.database_keys import DatabaseKeys

MAC = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"
FW = "api.network.firewall.FirewallManager"


@pytest.fixture
def db(monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    fake = install_db(monkeypatch)
    fake.users["kid1"] = {"username": "kid1", "is_active": True, "policy_roles": []}
    return fake


@pytest.fixture
def fw():
    inst = MagicMock()
    inst.add_device_to_zone = AsyncMock(return_value=True)
    inst.remove_device_from_all_zones = AsyncMock(return_value=True)
    with patch(FW, MagicMock(return_value=inst)):
        yield inst


@pytest.fixture
def auth():
    a = UserContextAuthenticator()
    with patch.object(UserContextAuthenticator, "_schedule_dns_reapply"):
        yield a


def _policy(mode="per_user", **kw):
    data = {
        "username": "kid1",
        "device_mac": None,
        "device_name": "phone",
        "session_mode": mode,
        "created_by": "admin",
        "allowed_zones": ["trusted"],
        "timeout_minutes": 60,
    }
    data.update(kw)
    return UserSessionPolicy(**data)


def _store_policy(db, policy, mac=None):
    db.store[DatabaseKeys.user_session_policy_key(policy.username, mac)] = (
        policy.model_dump()
    )


def _login(**kw):
    data = {"device_mac": MAC, "username": "kid1", "ip_address": "192.168.1.30"}
    data.update(kw)
    return UserContextLoginRequest(**data)


def _cert_pem(cn, *, key=None, signer=None, issuer=None, days=(-1, 1), serial=7):
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = _dt.datetime.now(_dt.UTC)
    subject = (
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        if cn
        else (x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "org")]))
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer or subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now + _dt.timedelta(days=days[0]))
        .not_valid_after(now + _dt.timedelta(days=days[1]))
        .sign(signer or key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


async def test_policy_exact_then_wide(db, auth):
    assert await auth._get_user_session_policy("kid1", MAC) is None
    _store_policy(db, _policy(device_name="wide"))
    assert (await auth._get_user_session_policy("kid1", MAC)).device_name == "wide"
    _store_policy(db, _policy(device_mac=MAC, device_name="exact"), MAC)
    assert (await auth._get_user_session_policy("kid1", MAC)).device_name == "exact"


async def test_legacy_policy_is_migrated(db, auth):
    legacy = _policy(device_mac=MAC.upper(), device_name="legacy").model_dump()
    db.store["user_session_policy:kid1:My Phone"] = legacy
    db.store["user_session_policy:kid1:junk"] = {"username": "other"}
    db.store["user_session_policy:kid1:bad"] = {"username": "kid1", "device_mac": "zz"}
    policy = await auth._get_user_session_policy("kid1", MAC)
    assert policy.device_name == "legacy"
    assert "user_session_policy:kid1:My Phone" not in db.store
    canonical = DatabaseKeys.user_session_policy_key("kid1", MAC.upper())
    assert db.store[canonical]["device_name"] == "legacy"


async def test_legacy_policy_wide_and_unreadable(db, auth):
    db.store["user_session_policy:kid1:x"] = {"username": "kid1", "device_name": ""}
    db.store["user_session_policy:kid1:y"] = {
        "username": "kid1",
        "device_mac": MAC2,
        "device_name": "other-dev",
        "created_by": "a",
    }
    assert await auth._adopt_legacy_policy("kid1", None, None, "w") is None
    assert await auth._adopt_legacy_policy("kid1", MAC, "e", "w") is None
    db.scan = AsyncMock(side_effect=RuntimeError())
    assert await auth._adopt_legacy_policy("kid1", MAC, "e", "w") is None


async def test_role_session_policy(db, auth):
    from api.auth.roles.models import RoleSessionDefaults

    db.users["kid1"]["policy_roles"] = ["noschedule", "child"]
    roles = {
        "noschedule": SimpleNamespace(defaults=SimpleNamespace(session_policy=None)),
        "child": SimpleNamespace(
            defaults=SimpleNamespace(
                session_policy=RoleSessionDefaults(
                    timeout_minutes=30, allowed_zones=["guest"]
                )
            )
        ),
    }
    store = MagicMock()
    store.get_role = AsyncMock(side_effect=lambda slug: roles.get(slug))
    with patch("api.auth.roles.store.role_store", store):
        policy = await auth._get_user_session_policy("kid1", MAC)
        assert policy.policy_id == "role-child"
        assert policy.timeout_minutes == 30 and policy.created_by == "role:child"
        assert await auth._role_session_policy("nobody") is None
        store.get_role = AsyncMock(side_effect=RuntimeError())
        assert await auth._role_session_policy("kid1") is None


def testcheck_policy_schedule(auth):
    assert auth.check_policy_schedule(_policy("per_user"))[0] is True
    with patch(
        "api.scheduling.schedule_validator.ScheduleValidator.is_access_allowed",
        return_value=(False, "outside hours"),
    ):
        assert auth.check_policy_schedule(_policy("per_user_with_schedule")) == (
            False,
            "outside hours",
        )
    assert auth.check_policy_schedule(_policy("disabled")) == (True, "Access allowed")


async def test_authenticate_user_context_rejections(db, auth, fw):
    audit = MagicMock()
    audit.log_auth_attempt = AsyncMock(side_effect=RuntimeError("audit down"))
    with patch("api.infrastructure.logging.audit_logger.audit_logger", audit):
        ok, msg, _ = await auth.authenticate_user_context(_login())
        assert (ok, msg) == (False, "No policy found for this user and device")
        _store_policy(db, _policy(is_active=False))
        assert (await auth.authenticate_user_context(_login()))[1] == (
            "Policy is inactive"
        )
        for mode, text in (
            ("disabled", "User context authentication is disabled"),
            ("per_device", "Device uses per-device authentication mode"),
        ):
            _store_policy(db, _policy(mode))
            assert (await auth.authenticate_user_context(_login()))[1] == text
        _store_policy(db, _policy())
        res = await auth.authenticate_user_context(_login(certificate="nonsense"))
        assert res[1] == "Invalid client certificate"
        res = await auth.authenticate_user_context(_login(token="t"))
        assert res[1] == "Invalid authentication token"
    assert audit.log_auth_attempt.await_count == 6


async def test_authenticate_user_context_denied_and_success(db, auth, fw):
    _store_policy(db, _policy(unauthorized_action="isolation"))
    db.store[f"device_token:{MAC}"] = "secret-token"
    with patch.object(auth, "check_policy_schedule", return_value=(False, "night")):
        ok, msg, _ = await auth.authenticate_user_context(_login(token="secret-token"))
    assert (ok, msg) == (False, "Access denied: night")
    fw.add_device_to_zone.assert_awaited_with(MAC, "isolation", temporary=False)

    ok, msg, session = await auth.authenticate_user_context(
        _login(token="secret-token")
    )
    assert ok is True and session.zone == "trusted"
    key = DatabaseKeys.active_user_session_key(MAC)
    assert db.store[key]["session_id"] == session.session_id
    assert db.expires[key] == 3600
    assert MAC in db.sets[DatabaseKeys.ACTIVE_SESSIONS_INDEX]
    assert fw.add_device_to_zone.await_args.kwargs["duration_hours"] == 1

    db.users["kid1"]["is_active"] = False
    ok, msg, _ = await auth.authenticate_user_context(_login())
    assert ok is False and "Account unavailable" in msg


async def test_create_session_without_timeout_and_firewall_error(db, auth):
    inst = MagicMock()
    inst.add_device_to_zone = AsyncMock(side_effect=RuntimeError("nft"))
    with patch(FW, MagicMock(return_value=inst)):
        with pytest.raises(RuntimeError, match="Firewall policy enforcement rejected"):
            await auth._create_user_session(
                _login(), _policy(timeout_minutes=0, allowed_zones=[])
            )
    assert DatabaseKeys.active_user_session_key(MAC) not in db.store
    assert MAC not in db.sets[DatabaseKeys.ACTIVE_SESSIONS_INDEX]
    assert inst.add_device_to_zone.await_args.kwargs["duration_hours"] == 24


async def test_authenticate_with_certificate_early_exits(db, auth):
    ok, msg, _ = await auth.authenticate_with_certificate("garbage", MAC, "ip")
    assert msg == "Invalid certificate format"
    ok, msg, _ = await auth.authenticate_with_certificate(_cert_pem(None), MAC, "ip")
    assert msg == "Certificate missing username (CN)"


async def test_authenticate_with_passkey(db, auth, fw):
    ok, msg, _ = await auth.authenticate_with_passkey("kid1", MAC, "ip")
    assert msg == "No policy found for this user and device"
    _store_policy(db, _policy(is_active=False))
    assert (await auth.authenticate_with_passkey("kid1", MAC, "ip"))[1] == (
        "Policy is inactive"
    )
    _store_policy(db, _policy("disabled"))
    assert (await auth.authenticate_with_passkey("kid1", MAC, "ip"))[1] == (
        "User context authentication is disabled"
    )
    _store_policy(db, _policy(unauthorized_action="block"))
    with patch.object(auth, "check_policy_schedule", return_value=(False, "x")):
        ok, msg, _ = await auth.authenticate_with_passkey("kid1", MAC, "ip")
    assert msg == "Access denied: x"
    fw.remove_device_from_all_zones.assert_awaited_with(MAC)
    ok, msg, session = await auth.authenticate_with_passkey("kid1", MAC, "1.2.3.4")
    assert ok and session.ip_address == "1.2.3.4"
    with patch.object(
        auth, "_get_user_session_policy", AsyncMock(side_effect=RuntimeError("e"))
    ):
        assert (await auth.authenticate_with_passkey("kid1", MAC, "ip"))[1] == (
            "Authentication error: e"
        )


async def _session(db, auth, fw, **policy_kw):
    _store_policy(db, _policy(**policy_kw))
    ok, _, session = await auth.authenticate_with_passkey("kid1", MAC, "ip")
    assert ok
    return session


async def test_heartbeat_paths(db, auth, fw):
    hb = UserContextHeartbeatRequest(device_mac=MAC, session_id="nope")
    assert await auth.process_heartbeat(hb) == (False, "Session not found")
    session = await _session(db, auth, fw)
    hb = UserContextHeartbeatRequest(device_mac=MAC, session_id=session.session_id)
    assert await auth.process_heartbeat(hb) == (True, "Heartbeat processed")

    with patch.object(auth, "check_policy_schedule", return_value=(False, "late")):
        assert await auth.process_heartbeat(hb) == (False, "Access revoked: late")
    assert db.store[DatabaseKeys.active_user_session_key(MAC)]["is_active"] is False
    assert await auth.process_heartbeat(hb) == (False, "Session is not active")


async def test_heartbeat_expired_and_policy_gone(db, auth, fw):
    session = await _session(db, auth, fw)
    key = DatabaseKeys.active_user_session_key(MAC)
    db.store[key]["expires_at"] = _dt.datetime.now(_dt.UTC) - _dt.timedelta(minutes=1)
    hb = UserContextHeartbeatRequest(device_mac=MAC, session_id=session.session_id)
    assert await auth.process_heartbeat(hb) == (False, "Session has expired")

    session = await _session(db, auth, fw)
    db.store.pop(DatabaseKeys.user_session_policy_key("kid1", None))
    hb = UserContextHeartbeatRequest(device_mac=MAC, session_id=session.session_id)
    with patch.object(auth, "_role_session_policy", AsyncMock(return_value=None)):
        assert await auth.process_heartbeat(hb) == (False, "Policy not found")
    with patch.object(
        auth, "_get_active_session", AsyncMock(side_effect=RuntimeError("x"))
    ):
        assert await auth.process_heartbeat(hb) == (False, "Heartbeat error: x")


@pytest.mark.parametrize(
    "changes,reason",
    [
        ({"is_active": False}, "Policy is inactive or disabled"),
        ({"session_mode": "disabled"}, "Policy is inactive or disabled"),
        ({"allowed_zones": ["guest"]}, "Session zone is no longer allowed"),
        ({"timeout_minutes": 15}, "Session has expired"),
    ],
)
async def test_heartbeat_enforces_changed_policy(db, auth, fw, changes, reason):
    session = await _session(db, auth, fw)
    key = DatabaseKeys.active_user_session_key(MAC)
    db.store[key]["login_time"] = _dt.datetime.now(_dt.UTC) - _dt.timedelta(minutes=20)
    db.store[DatabaseKeys.user_session_policy_key("kid1", None)].update(changes)
    status = await auth.check_session_status(MAC)
    assert status["access_allowed"] is False
    request = UserContextHeartbeatRequest(device_mac=MAC, session_id=session.session_id)
    assert await auth.process_heartbeat(request) == (False, reason)
    assert db.store[key]["is_active"] is False


@pytest.mark.parametrize("minutes", [30, 120])
async def test_policy_timeout_shortens_but_does_not_extend_existing_session(
    db, auth, fw, minutes
):
    session = await _session(db, auth, fw)
    key = DatabaseKeys.active_user_session_key(MAC)
    original = session.expires_at
    db.store[DatabaseKeys.user_session_policy_key("kid1", None)][
        "timeout_minutes"
    ] = minutes
    request = UserContextHeartbeatRequest(device_mac=MAC, session_id=session.session_id)
    assert await auth.process_heartbeat(request) == (True, "Heartbeat processed")
    updated = db.store[key]["expires_at"]
    assert updated == min(original, session.login_time + _dt.timedelta(minutes=minutes))


async def test_live_session_renews_without_reauthentication(db, auth, fw):
    session = await _session(
        db, auth, fw, require_reauthentication=False, timeout_minutes=15
    )
    key = DatabaseKeys.active_user_session_key(MAC)
    now = _dt.datetime.now(_dt.UTC)
    db.store[key]["login_time"] = now - _dt.timedelta(hours=1)
    db.store[key]["last_heartbeat"] = now - _dt.timedelta(minutes=5)
    db.store[key]["expires_at"] = now + _dt.timedelta(minutes=1)
    old_expiry = db.store[key]["expires_at"]
    request = UserContextHeartbeatRequest(device_mac=MAC, session_id=session.session_id)
    assert await auth.process_heartbeat(request) == (True, "Heartbeat processed")
    assert db.store[key]["expires_at"] > old_expiry + _dt.timedelta(minutes=10)
    assert fw.add_device_to_zone.await_args.kwargs["duration_hours"] == 0.25


@pytest.mark.parametrize("case", ["stale", "expired", "schedule", "account", "role"])
async def test_automatic_renewal_cannot_revive_or_bypass_revoked_access(
    db, auth, fw, case
):
    session = await _session(
        db, auth, fw, require_reauthentication=False, timeout_minutes=15
    )
    key = DatabaseKeys.active_user_session_key(MAC)
    policy_key = DatabaseKeys.user_session_policy_key("kid1", None)
    request = UserContextHeartbeatRequest(device_mac=MAC, session_id=session.session_id)
    fw.add_device_to_zone.reset_mock()
    if case == "stale":
        db.store[key]["last_heartbeat"] = _dt.datetime.now(_dt.UTC) - _dt.timedelta(
            minutes=11
        )
    elif case == "expired":
        db.store[key]["expires_at"] = _dt.datetime.now(_dt.UTC) - _dt.timedelta(
            seconds=1
        )
    elif case == "account":
        db.users["kid1"]["is_active"] = False
    elif case == "role":
        db.store.pop(policy_key)
        auth._role_session_policy = AsyncMock(return_value=_policy(mode="disabled"))
    else:
        auth.check_policy_schedule = MagicMock(return_value=(False, "outside schedule"))
    ok, _ = await auth.process_heartbeat(request)
    assert not ok
    assert db.store[key]["is_active"] is False
    assert not any(
        call.kwargs.get("zone") == "trusted"
        for call in fw.add_device_to_zone.await_args_list
    )


async def test_logout_paths(db, auth, fw):
    session = await _session(db, auth, fw)
    req = UserContextLogoutRequest(device_mac=MAC, session_id="other")
    assert await auth.logout_user_context(req) == (False, "Session not found")
    req = UserContextLogoutRequest(device_mac=MAC, session_id=session.session_id)
    assert await auth.logout_user_context(req) == (True, "Session terminated")
    assert db.lists["session_audit:kid1"][-1]["reason"] == "User logout"
    assert MAC not in db.sets[DatabaseKeys.ACTIVE_SESSIONS_INDEX]

    await _session(db, auth, fw)
    req = UserContextLogoutRequest(device_mac=MAC)
    assert await auth.logout_user_context(req) == (True, "1 session(s) terminated")
    req = UserContextLogoutRequest(device_mac=MAC2)
    assert await auth.logout_user_context(req) == (True, "0 session(s) terminated")
    with patch.object(
        auth, "_terminate_all_device_sessions", AsyncMock(side_effect=OSError("x"))
    ):
        assert await auth.logout_user_context(req) == (False, "Logout error: x")


async def test_check_session_status(db, auth, fw):
    assert await auth.check_session_status(MAC) is None
    session = await _session(db, auth, fw)
    status = await auth.check_session_status(MAC)
    assert status["session_id"] == session.session_id
    assert status["access_allowed"] is True and status["timeout_minutes"] == 60
    with patch.object(auth, "_get_user_session_policy", AsyncMock(return_value=None)):
        assert await auth.check_session_status(MAC) is None
    db.store[DatabaseKeys.active_user_session_key(MAC)] = {"bad": 1}
    assert await auth.check_session_status(MAC) is None


async def test_terminate_session_guard_and_user_sweep(db, auth, fw):
    session = await _session(db, auth, fw)
    stranger = ActiveUserSession(
        device_mac=MAC, username="kid1", zone="guest", ip_address="ip", policy_id="p"
    )
    assert await auth.terminate_session(stranger, "x") is False

    db.sets[DatabaseKeys.ACTIVE_SESSIONS_INDEX].update({"not-a-mac", MAC2})
    assert await auth.terminate_user_sessions("kid1", "account disabled") == 1
    assert db.sets[DatabaseKeys.ACTIVE_SESSIONS_INDEX] == set()
    assert db.lists["session_audit:kid1"][-1]["session_id"] == session.session_id


@pytest.mark.parametrize("failed_step", ["firewall", "storage"])
async def test_strict_portal_withdrawal_retries_session_outside_index(
    db, auth, fw, monkeypatch, failed_step
):
    session = await _session(db, auth, fw)
    key = DatabaseKeys.active_user_session_key(MAC)
    db.sets[DatabaseKeys.ACTIVE_SESSIONS_INDEX].clear()

    async def key_batches(pattern, count):
        assert pattern == "active_user_session:*" and count == 100
        yield [key] if key in db.store else []

    async def delete_record(selected, *, file_first):
        assert selected == key and file_first is True
        await db.delete(selected)
        return selected not in db.store

    monkeypatch.setattr(db, "iter_confirmed_key_batches", key_batches, raising=False)
    monkeypatch.setattr(db, "mget_confirmed_records", db.mget, raising=False)
    delete = AsyncMock(
        return_value=False,
        side_effect=delete_record if failed_step == "firewall" else None,
    )
    monkeypatch.setattr(db, "delete_confirmed", delete, raising=False)
    fw.remove_device_from_all_zones.return_value = failed_step != "firewall"

    with pytest.raises(RuntimeError, match="withdrawal was not confirmed"):
        await auth.terminate_user_sessions("kid1", "Passkey reset", strict=True)
    assert db.store[key]["is_active"] is True
    if failed_step == "firewall":
        delete.assert_not_awaited()

    fw.remove_device_from_all_zones.return_value = True
    delete.side_effect = delete_record
    assert await auth.terminate_user_sessions("kid1", "Passkey reset", strict=True) == 1
    assert key not in db.store
    assert db.lists["session_audit:kid1"][-1]["session_id"] == session.session_id


async def test_active_session_records_and_counts(db, auth, fw):
    assert await auth.get_active_session_records() == []
    await _session(db, auth, fw)
    db.store[DatabaseKeys.active_user_session_key(MAC2)] = {
        "username": "other",
        "is_active": True,
    }
    db.sets[DatabaseKeys.ACTIVE_SESSIONS_INDEX].add(MAC2)
    assert await auth.get_active_sessions_count() == 2
    assert await auth.terminate_user_sessions("other", "r") == 0
    db.smembers = AsyncMock(side_effect=RuntimeError())
    assert await auth.get_active_session_records() == []

    db.store["user_session_policy:a:b"] = {}
    db.store["user_session_policy:c:d"] = {}
    assert await auth.get_total_policies_count() == 3
    db.keys = AsyncMock(side_effect=RuntimeError())
    assert await auth.get_total_policies_count() == 0


async def test_unauthorized_actions(auth, fw):
    await auth._handle_unauthorized_access(MAC, "quarantine")
    fw.add_device_to_zone.assert_awaited_with(MAC, "isolation", temporary=False)
    await auth._handle_unauthorized_access(MAC, "block")
    fw.remove_device_from_all_zones.assert_awaited_with(MAC)
    fw.remove_device_from_all_zones = AsyncMock(side_effect=RuntimeError())
    await auth._remove_firewall_rules(MAC)
    fw.remove_device_from_all_zones.assert_awaited_once_with(MAC)


def test_schedule_dns_reapply_swallows_errors():
    with patch(
        "api.auth.roles.store.schedule_dns_reapply", side_effect=RuntimeError()
    ) as hook:
        UserContextAuthenticator._schedule_dns_reapply("why")
    hook.assert_called_once_with("why")


def _cfg(tmp_path, ca_path=None, debug=False, crl=None, rev_file=None):
    sec = SimpleNamespace(CA_CERT_PATH=str(ca_path or tmp_path / "missing.pem"))
    if crl:
        sec.CRL_URL = crl
    if rev_file:
        sec.REVOCATION_LIST_FILE = str(rev_file)
    return SimpleNamespace(security=sec, debug_mode=debug)


async def test_validate_certificate_rsa_ca(auth, db, tmp_path):
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_pem = _cert_pem("ca", key=ca_key)
    ca_path = tmp_path / "ca.pem"
    ca_path.write_text(ca_pem)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca")])
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = _cert_pem(
        "AABBCCDDEE01", key=leaf_key, signer=ca_key, issuer=ca_name, serial=99
    )
    target = "api.auth.user_context.auth.get_config"
    with patch(target, return_value=_cfg(tmp_path, ca_path)):
        assert await auth._validate_certificate(leaf, MAC) is True
        assert await auth._validate_certificate(leaf, MAC2) is False
        other = _cert_pem("AABBCCDDEE01", issuer=ca_name)
        assert await auth._validate_certificate(other, MAC) is False

    rev = tmp_path / "revoked.txt"
    rev.write_text("99\nabc\n")
    with patch(target, return_value=_cfg(tmp_path, ca_path, crl="x", rev_file=rev)):
        assert await auth._validate_certificate(leaf, MAC) is False
        db.store["certificate_revocation_list"] = [1, 2]
        assert await auth._validate_certificate(leaf, MAC) is True
        with patch.object(
            auth, "_get_revoked_serials", AsyncMock(side_effect=RuntimeError())
        ):
            assert await auth._validate_certificate(leaf, MAC) is False


async def test_validate_certificate_dates_and_ca_modes(auth, tmp_path):
    target = "api.auth.user_context.auth.get_config"
    with patch(target, return_value=_cfg(tmp_path)):
        assert await auth._validate_certificate("junk", MAC) is False
        future = _cert_pem("x", days=(1, 2))
        assert await auth._validate_certificate(future, MAC) is False
        past = _cert_pem("x", days=(-3, -1))
        assert await auth._validate_certificate(past, MAC) is False
        assert await auth._validate_certificate(_cert_pem("aabbccddee01"), MAC) is False

    with patch(target, return_value=_cfg(tmp_path, debug=True)):
        assert await auth._validate_certificate(_cert_pem("aabbccddee01"), MAC)
        assert await auth._validate_certificate(_cert_pem("wrong"), MAC)
        assert await auth._validate_certificate(_cert_pem(None), MAC)

    ec_ca = tmp_path / "ec_ca.pem"
    ec_ca.write_text(_cert_pem("ca"))
    with patch(target, return_value=_cfg(tmp_path, ec_ca)):
        assert await auth._validate_certificate(_cert_pem("aabbccddee01"), MAC) is False
    with patch(target, return_value=_cfg(tmp_path, ec_ca, debug=True)):
        assert await auth._validate_certificate(_cert_pem("aabbccddee01"), MAC)


async def test_get_revoked_serials_and_token(auth, db, tmp_path):
    target = "api.auth.user_context.auth.get_config"
    with patch(target, return_value=_cfg(tmp_path)):
        assert await auth._get_revoked_serials() == set()
    with patch(target, side_effect=RuntimeError()):
        assert await auth._get_revoked_serials() == set()

    assert await auth._validate_token("t", MAC) is False
    db.store[f"device_token:{MAC}"] = "t"
    assert await auth._validate_token("t", MAC) is True
