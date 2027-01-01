from __future__ import annotations

import asyncio
import base64
import importlib
import secrets
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from test_browser_certificate import FakeDB, ca  # noqa: F401
from test_guardian_code_pairing_flow import AppKey, main_app  # noqa: F401

from api.browser import certs, member_cert, store
from api.browser import routes as routes_mod
from api.core.db_utils.constants import SENSITIVE_KEY_PREFIXES

pin_validator_mod = importlib.import_module("api.auth.services.pin_validator")

VERIFIER = secrets.token_urlsafe(48)
CHALLENGE = store.pkce_challenge(VERIFIER)
PAIRED = "gadnet-browser://paired"
UNLOCKED = "gadnet-browser://unlocked"
BASE = "https://gadnet:8445"
ORIGIN = {"Origin": BASE, "Sec-Fetch-Site": "same-origin"}
PIN = "246813"


class Peer:

    pem: str | None = None


class _ConfirmedFakeDB(FakeDB):
    async def read_durable_records(self, key):
        row = await self.get(key)
        return (row, row) if isinstance(row, dict) else None

    async def confirm_durable_value(self, key, expected):
        return await self.get(key) == expected

    async def replace_matching_durable(self, key, expected, value):
        if await self.confirm_durable_value(key, expected) is not True:
            return False
        return await self.set_durable(key, value) is True

    async def set_durable(self, key, value, expire=None):
        if await self.set(key, value, expire=expire) is not True:
            return False
        return await self.get(key) == value


@pytest.fixture
def env(ca):  # noqa: F811
    manager, root, intermediate = ca
    db = _ConfirmedFakeDB()
    db.users["kid"] = {
        "username": "kid",
        "uuid": "u-kid",
        "roles": ["user"],
        "policy_roles": ["child"],
        "is_active": True,
    }
    db.users["boss"] = {
        "username": "boss",
        "uuid": "u-boss",
        "roles": ["admin"],
        "is_active": True,
    }

    from api.certificates.manager import CertificateManager

    verifier = CertificateManager.__new__(CertificateManager)

    async def verify_certificate(pem: str, expected_username: str) -> bool:
        leaf = x509.load_pem_x509_certificate(pem.encode())
        return verifier._verify_chain_with_policybuilder(
            leaf, root, intermediate, expected_username
        )

    Peer.pem = None
    with (
        patch.object(store, "db", db),
        patch.object(certs, "db", db),
        patch.object(member_cert, "db", db),
        patch.object(pin_validator_mod, "db", db),
        patch("api.core.database.db", db),
        patch(
            "api.certificates.internal_ca.get_internal_ca_manager", return_value=manager
        ),
        patch(
            "api.certificates.certificate_manager.verify_certificate",
            side_effect=verify_certificate,
        ),
        patch.object(routes_mod, "get_tls_peer_cert_pem", lambda _r: Peer.pem),
        patch.object(routes_mod, "is_admin_configured", AsyncMock(return_value=True)),
        patch.object(routes_mod, "_limited", AsyncMock(return_value=False)),
        patch.object(routes_mod.audit_logger, "log_auth_attempt", AsyncMock()),
        patch.object(routes_mod.audit_logger, "log_security_event", AsyncMock()),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            AsyncMock(),
        ),
    ):
        yield SimpleNamespace(
            db=db, manager=manager, root=root, intermediate=intermediate
        )


@pytest.fixture
def client(env):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    return TestClient(create_browser_api_app(), base_url=BASE)


def _issue(username: str = "kid", pin: str = PIN) -> dict:
    return asyncio.run(member_cert.issue_member_certificate(username, pin))


def _leaf_pem(issued: dict) -> str:
    _key, leaf, _cas = pkcs12.load_key_and_certificates(
        base64.b64decode(issued["p12_b64"]), issued["passphrase"].encode()
    )
    from cryptography.hazmat.primitives import serialization

    assert leaf is not None
    return leaf.public_bytes(serialization.Encoding.PEM).decode()


def _cert_pin(client, pin: str, redirect: str = PAIRED):
    return client.post(
        "/browser/pair/cert-pin",
        json={
            "redirect_uri": redirect,
            "code_challenge": CHALLENGE,
            "device_label": "Kid's phone",
            "pin": pin,
        },
        headers=ORIGIN,
    )


def _code_from(client, response) -> str:
    from tests.unit.browser._pair_approval import code_after_approval

    return code_after_approval(client, response, ORIGIN)


def test_p12_is_the_android_profile_and_opens_with_the_passphrase(env):
    issued = _issue()
    blob = base64.b64decode(issued["p12_b64"])
    key, leaf, cas = pkcs12.load_key_and_certificates(
        blob, issued["passphrase"].encode()
    )
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    assert leaf is not None and len(cas) == 2
    ou = leaf.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    assert ou[0].value == "Household Members"
    assert leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "kid"
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert "urn:gadnet:member:u-kid" in san.value.get_values_for_type(
        x509.UniformResourceIdentifier
    )
    assert str(leaf.serial_number) == issued["serial"]
    raw = issued["passphrase"].replace("-", "")
    assert len(raw) == 24 and not set(raw) & set("0O1lI")
    assert bytes.fromhex("2a864886f70d010c0103") in blob
    assert issued["filename"] == "gadnet-kid.p12"
    assert env.manager.ledger[issued["serial"]]["certificate_type"] == (
        "household_member"
    )


def test_pin_record_never_touches_the_admin_keys(env):
    issued = _issue()
    record = env.db.kv[f"member_cert_pin:{issued['serial']}"]
    assert record["pin_hash"].startswith("$argon2")
    assert PIN not in str(record)
    assert record["username"] == "kid" and record["status"] == "active"
    assert env.db.sets["member_certs:kid"] == {issued["serial"]}
    assert not [k for k in env.db.kv if k.startswith(("cert_pin:", "cert_ip_binding"))]
    assert "certificate_serial" not in env.db.users["kid"]
    assert "member_cert_pin:" in SENSITIVE_KEY_PREFIXES


def test_member_certificate_is_never_an_admin_credential(env):
    from api.auth.services.admin_authenticator import admin_authenticator_kind

    issued = _issue()
    row = dict(env.db.users["kid"], certificate_serial=issued["serial"])
    assert asyncio.run(admin_authenticator_kind(env.db, row)) is None
    admin_row = dict(row, roles=["admin"])
    assert asyncio.run(admin_authenticator_kind(env.db, admin_row)) is None


def test_signer_leaf_passes_the_real_verifier(env):
    issued = _issue()
    from api.certificates.manager import CertificateManager

    leaf = x509.load_pem_x509_certificate(_leaf_pem(issued).encode())
    verifier = CertificateManager.__new__(CertificateManager)
    assert verifier._verify_chain_with_policybuilder(
        leaf, env.root, env.intermediate, "kid"
    )


def test_admins_disabled_and_bad_pins_get_no_certificate(env):
    env.db.users["gone"] = {"username": "gone", "uuid": "u-g", "is_active": False}
    for username, pin, code in (
        ("boss", PIN, "admin_account"),
        ("gone", PIN, "user_disabled"),
        ("nobody", PIN, "user_not_found"),
        ("kid", "12345", "invalid_pin"),
        ("kid", "12ab56", "invalid_pin"),
        ("kid", "1" * 13, "invalid_pin"),
    ):
        with pytest.raises(member_cert.MemberCertificateRefused) as refused:
            _issue(username, pin)
        assert refused.value.code == code


def test_a_new_certificate_revokes_the_previous_one(env):
    first = _issue()
    second = _issue()
    assert env.db.sets["member_certs:kid"] == {second["serial"]}
    assert f"member_cert_pin:{first['serial']}" not in env.db.kv
    env.manager.revoke_certificate.assert_awaited_with(
        int(first["serial"]), reason="superseded", actor="system"
    )
    assert asyncio.run(member_cert.revoke_member_certificates("kid", "admin")) == 1
    assert "member_certs:kid" not in env.db.sets
    assert f"member_cert_pin:{second['serial']}" not in env.db.kv


def test_browser_logout_keeps_the_member_certificate(env):
    issued = _issue()
    asyncio.run(store.revoke_all_for_user("kid", reason="logout"))
    assert f"member_cert_pin:{issued['serial']}" in env.db.kv


def test_member_certificate_and_pin_pair_and_open_the_vault(env, client):
    Peer.pem = _leaf_pem(_issue())
    response = _cert_pin(client, PIN)
    assert response.status_code == 200, response.text[:300]
    assert response.json()["confirm"]["username"] == "kid"
    assert not [k for k in env.db.kv if k.startswith("browser:pair_code:")]
    code = _code_from(client, response)
    stored = [v for k, v in env.db.kv.items() if k.startswith("browser:pair_code:")]
    assert stored and stored[0]["method"] == "cert_pin"

    key = AppKey()
    paired = client.post(
        "/browser/pair/redeem",
        json={"code": code, "code_verifier": VERIFIER, "app_public_key_jwk": key.jwk},
        headers={"DPoP": key.proof(f"{BASE}/browser/pair/redeem")},
    )
    assert paired.status_code == 200, paired.text[:300]
    vault = paired.json()["vault_key"]
    assert vault and paired.json()["username"] == "kid"

    again = _cert_pin(client, PIN, redirect=UNLOCKED)
    assert again.status_code == 200, again.text[:300]
    unlocked = client.post(
        "/browser/vault/unlock",
        json={"code": _code_from(client, again), "code_verifier": VERIFIER},
        headers={
            "DPoP": key.proof(
                f"{BASE}/browser/vault/unlock", nonce=paired.headers["DPoP-Nonce"]
            )
        },
    )
    assert unlocked.status_code == 200, unlocked.text[:300]
    assert unlocked.json()["vault_key"] == vault


def test_wrong_pin_counts_down_and_locks_after_three(env, client):
    Peer.pem = _leaf_pem(_issue())
    first = _cert_pin(client, "000000")
    assert first.status_code == 401
    assert first.json()["error"] == "pin_invalid"
    assert first.json()["attempts_remaining"] == 2
    assert _cert_pin(client, "000000").json()["attempts_remaining"] == 1
    third = _cert_pin(client, "000000")
    assert third.status_code == 429 and third.json()["error"] == "pin_locked"
    locked = _cert_pin(client, PIN)
    assert locked.status_code == 429 and locked.json()["error"] == "pin_locked"
    assert "Retry-After" in locked.headers
    assert not [k for k in env.db.kv if k.startswith("browser:pair_code:")]


def test_member_pin_lock_never_revokes(env, client):
    issued = _issue()
    record_key = f"member_cert_pin:{issued['serial']}"
    env.db.kv[record_key]["attempts"] = 9
    Peer.pem = _leaf_pem(issued)
    assert _cert_pin(client, "000000").status_code == 429
    record = env.db.kv[record_key]
    assert record["status"] == "active"
    locked_until = datetime.fromisoformat(record["locked_until"])
    assert (locked_until - datetime.now(UTC)).total_seconds() > 23 * 3600


def test_no_certificate_is_401(env, client):
    Peer.pem = None
    response = _cert_pin(client, PIN)
    assert response.status_code == 401
    assert response.json()["error"] == "certificate_not_presented"


def test_household_browser_certificate_is_refused(env, client):
    from cryptography.hazmat.primitives import hashes, serialization

    key = ec.generate_private_key(ec.SECP256R1())
    jwk = certs.public_key_jwk(key.public_key())
    session = {
        "session_id": "sess-1",
        "username": "kid",
        "user_uuid": "u-kid",
        "key_thumbprint": store.jwk_thumbprint(jwk),
        "revoked": False,
    }
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    env.db.kv[f"{store._SESSION_PREFIX}sess-1"] = dict(session)
    issued = asyncio.run(certs.issue_certificate(session, csr))
    Peer.pem = issued["certificate_pem"]
    response = _cert_pin(client, PIN)
    assert response.status_code == 403
    assert response.json()["error"] == "certificate_rejected"


def test_member_certificate_of_a_disabled_or_promoted_person_is_refused(env, client):
    Peer.pem = _leaf_pem(_issue())
    env.db.users["kid"]["is_active"] = False
    assert _cert_pin(client, PIN).status_code == 403
    env.db.users["kid"]["is_active"] = True
    env.db.users["kid"]["roles"] = ["admin"]
    assert _cert_pin(client, PIN).json()["error"] == "certificate_rejected"


def test_revoked_member_certificate_is_refused(env, client):
    Peer.pem = _leaf_pem(_issue())
    asyncio.run(member_cert.revoke_member_certificates("kid", "admin"))
    assert _cert_pin(client, PIN).status_code == 403


def _admin_leaf(env) -> tuple[str, str]:
    from cryptography.hazmat.primitives import serialization

    from api.registration.certificate._helpers.certificate_signer import (
        sign_client_certificate,
    )

    result = asyncio.run(
        sign_client_certificate(
            env.manager,
            ec.generate_private_key(ec.SECP256R1()).public_key(),
            "boss",
            user_uuid="u-boss",
        )
    )
    assert result["success"], result
    leaf = x509.load_pem_x509_certificate(result["certificate_pem"].encode())
    return (
        leaf.public_bytes(serialization.Encoding.PEM).decode(),
        str(leaf.serial_number),
    )


def test_admin_certificate_and_pin_pair(env, client):
    from api.infrastructure.security.crypto_utils import hash_password_async

    pem, serial = _admin_leaf(env)
    env.db.kv[f"cert_pin:{serial}"] = {
        "username": "boss",
        "pin_hash": asyncio.run(hash_password_async("135790")),
        "attempts": 0,
        "status": "active",
    }
    Peer.pem = pem
    wrong = _cert_pin(client, "000000")
    assert wrong.status_code == 401 and wrong.json()["error"] == "pin_invalid"
    ok = _cert_pin(client, "135790")
    assert ok.status_code == 200, ok.text[:300]
    assert ok.json()["confirm"]["username"] == "boss"
    _code_from(client, ok)
    stored = [v for k, v in env.db.kv.items() if k.startswith("browser:pair_code:")]
    assert stored[0]["username"] == "boss" and stored[0]["method"] == "cert_pin"


def test_admin_failures_lock_but_never_revoke(env, client):
    from api.infrastructure.security.crypto_utils import hash_password_async

    pem, serial = _admin_leaf(env)
    env.db.kv[f"cert_pin:{serial}"] = {
        "username": "boss",
        "pin_hash": asyncio.run(hash_password_async("135790")),
        "attempts": 9,
        "status": "active",
    }
    Peer.pem = pem
    assert _cert_pin(client, "000000").status_code == 429
    assert env.db.kv[f"cert_pin:{serial}"]["status"] == "active"


def test_passkey_admin_certificate_has_no_pin_path(env, client):
    pem, serial = _admin_leaf(env)
    env.db.kv[f"cert_pin:{serial}"] = {"username": "boss", "two_fa_method": "passkey"}
    Peer.pem = pem
    response = _cert_pin(client, "135790")
    assert response.status_code == 403
    assert response.json()["error"] == "certificate_rejected"


def test_bad_pairing_request_is_400(env, client):
    Peer.pem = _leaf_pem(_issue())
    response = client.post(
        "/browser/pair/cert-pin",
        json={"redirect_uri": "https://evil.example/", "code_challenge": CHALLENGE},
        headers=ORIGIN,
    )
    assert response.status_code == 400


def test_cross_origin_post_is_refused_by_the_listener(env, client):
    Peer.pem = _leaf_pem(_issue())
    response = client.post(
        "/browser/pair/cert-pin",
        json={"redirect_uri": PAIRED, "code_challenge": CHALLENGE, "pin": PIN},
        headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    )
    assert response.status_code == 403
    assert not [k for k in env.db.kv if k.startswith("browser:pair_code:")]


def test_pair_page_names_the_certificate_or_explains_the_install(env, client):
    params = {"redirect_uri": PAIRED, "code_challenge": CHALLENGE}
    Peer.pem = None
    without = client.get("/browser/pair", params=params)
    assert without.status_code == 200
    assert 'id="pair-cert-form"' in without.text
    assert 'id="pair-cert-missing"' in without.text
    assert 'inputmode="numeric"' in without.text
    Peer.pem = _leaf_pem(_issue())
    with_cert = client.get("/browser/pair", params=params)
    assert 'id="pair-cert-name"' in with_cert.text
    assert "kid" in with_cert.text
    assert 'id="pair-cert-missing"' not in with_cert.text


def test_cert_pin_through_the_full_main_app(env, main_app):  # noqa: F811
    from fastapi.testclient import TestClient

    from api.core.config import router_hostname

    Peer.pem = _leaf_pem(_issue())
    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.auth.middleware.ValidationUtils.validate_network_access_async",
            AsyncMock(return_value=True),
        ),
    ):
        client = TestClient(
            main_app,
            base_url=f"https://admin.{router_hostname()}:8443",
            raise_server_exceptions=False,
        )
        response = client.post(
            "/browser/pair/cert-pin",
            json={
                "redirect_uri": PAIRED,
                "code_challenge": CHALLENGE,
                "pin": PIN,
            },
            headers={
                "Origin": f"https://admin.{router_hostname()}:8443",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        assert response.status_code == 200, response.text[:300]
        from tests.unit.browser._pair_approval import approve

        approved = approve(
            client,
            response,
            {
                "Origin": f"https://admin.{router_hostname()}:8443",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        assert approved.status_code == 200, approved.text[:300]
        assert "?code=" in approved.json()["redirect"]
        refused = client.post(
            "/browser/pair/cert-pin",
            json={"redirect_uri": PAIRED, "code_challenge": CHALLENGE, "pin": PIN},
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
        assert refused.status_code == 403


def _admin_route_patches(env):
    from api.admin.routes import users as users_mod

    return (
        patch.object(users_mod, "db", env.db),
        patch.object(
            users_mod, "_enforce_user_action_rate_limit", AsyncMock(return_value=None)
        ),
        patch.object(users_mod.audit_logger, "log_security_event", AsyncMock()),
    )


def test_admin_route_answers_the_p12_uncached(env):
    from api.admin.routes import users as users_mod

    admin = SimpleNamespace(username="boss")
    p1, p2, p3 = _admin_route_patches(env)
    with p1, p2, p3:
        response = asyncio.run(
            users_mod.issue_member_certificate(
                users_mod.MemberCertificateRequest(pin=PIN), "kid", admin
            )
        )
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    import json

    body = json.loads(response.body)
    assert set(body) >= {"p12_b64", "passphrase", "filename", "expires_at"}
    assert "serial" not in body


@pytest.mark.parametrize(
    "username,pin,status",
    [
        ("nobody", PIN, 404),
        ("gone", PIN, 409),
        ("boss", PIN, 422),
        ("kid", "123", 422),
    ],
)
def test_admin_route_refusals(env, username, pin, status):
    from api.admin.routes import users as users_mod

    env.db.users["gone"] = {"username": "gone", "uuid": "u-g", "is_active": False}
    p1, p2, p3 = _admin_route_patches(env)
    with p1, p2, p3, pytest.raises(Exception) as raised:
        asyncio.run(
            users_mod.issue_member_certificate(
                users_mod.MemberCertificateRequest(pin=pin),
                username,
                SimpleNamespace(username="boss"),
            )
        )
    assert getattr(raised.value, "status_code", None) == status


def test_withdrawal_paths_revoke_member_certificates():
    import inspect

    from api.admin.routes import users as users_mod

    for handler in (
        users_mod.disable_user,
        users_mod.delete_user,
        users_mod.reset_user_passkey,
    ):
        assert "_revoke_member_certificates" in inspect.getsource(handler)
    assert "member_cert" not in inspect.getsource(store.revoke_all_for_user)


def test_revoke_helper_sweeps_the_person(env):
    from api.admin.routes import users as users_mod

    issued = _issue()
    asyncio.run(users_mod._revoke_member_certificates("kid", "boss"))
    assert f"member_cert_pin:{issued['serial']}" not in env.db.kv
    env.manager.revoke_certificate.assert_awaited_with(
        int(issued["serial"]), reason="cessation_of_operation", actor="boss"
    )
