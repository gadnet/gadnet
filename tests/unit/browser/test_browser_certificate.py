from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from api.browser import certs, store

_NOW = datetime.now(UTC)


class FakeDB:

    def __init__(self) -> None:
        self.kv: dict[str, Any] = {}
        self.sets: dict[str, set[str]] = {}
        self.users: dict[str, dict] = {}

    async def get(self, key):
        return self.kv.get(key)

    async def mget_confirmed_records(self, keys):
        return await self.mget(keys)

    async def mget(self, keys):
        return [await self.get(key) for key in keys]

    async def incr(self, key):
        self.kv[key] = self.kv.get(key, 0) + 1
        return self.kv[key]

    async def set(self, key, value, expire=None):
        self.kv[key] = value
        return True

    async def set_durable(self, key, value, expire=None):
        return await self.set(key, value, expire=expire)

    async def set_nx(self, key, value, expire=None):
        if key in self.kv:
            return False
        self.kv[key] = value
        return True

    async def delete(self, key):
        self.kv.pop(key, None)
        self.sets.pop(key, None)

    async def sadd(self, key, value):
        members = self.sets.setdefault(key, set())
        before = len(members)
        members.add(str(value))
        return len(members) - before

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sismember(self, key, member):
        return member in self.sets.get(key, set())

    async def smembers_confirmed(self, key):
        return await self.smembers(key)

    async def srem(self, key, *values):
        for value in values:
            self.sets.get(key, set()).discard(str(value))

    async def expire(self, key, seconds):
        return key in self.kv or key in self.sets

    async def get_user_by_username(self, username):
        return self.users.get(username)


@pytest.fixture
def fake_db():
    db = FakeDB()
    db.users["kid"] = {"username": "kid", "uuid": "u-kid", "is_active": True}
    with patch.object(store, "db", db), patch.object(certs, "db", db):
        yield db


def _key_and_session(session_id: str = "sess-1"):
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = certs.public_key_jwk(key.public_key())
    session = {
        "session_id": session_id,
        "username": "kid",
        "user_uuid": "11111111-1111-1111-1111-111111111111",
        "key_thumbprint": store.jwk_thumbprint(jwk),
        "revoked": False,
    }
    return key, session


def _csr(key) -> str:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app")]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def test_the_paired_key_is_accepted():
    key, session = _key_and_session()
    public = certs.parse_csr_for_session(_csr(key), session)
    assert public.public_numbers() == key.public_key().public_numbers()


def test_a_different_key_is_refused():
    _key, session = _key_and_session()
    other = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(certs.CertificateRefused) as exc:
        certs.parse_csr_for_session(_csr(other), session)
    assert exc.value.code == "key_mismatch"


def test_an_rsa_or_other_curve_key_is_refused():
    _key, session = _key_and_session()
    for key in (
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        ec.generate_private_key(ec.SECP384R1()),
    ):
        with pytest.raises(certs.CertificateRefused) as exc:
            certs.parse_csr_for_session(_csr(key), session)
        assert exc.value.code == "unsupported_key"


@pytest.mark.parametrize(
    "pem",
    [
        "",
        "not a csr",
        "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n",
    ],
)
def test_garbage_is_refused(pem):
    _key, session = _key_and_session()
    with pytest.raises(certs.CertificateRefused) as exc:
        certs.parse_csr_for_session(pem, session)
    assert exc.value.code == "invalid_csr"


def _ca(cn: str, issuer: x509.Name, key, issuer_key, path_len) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - timedelta(days=1))
        .not_valid_after(_NOW + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=path_len), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
        .sign(issuer_key, hashes.SHA256())
    )


@pytest.fixture
def ca(tmp_path):
    from api.certificates.internal_ca import InternalCAManager

    root_key = ec.generate_private_key(ec.SECP384R1())
    int_key = ec.generate_private_key(ec.SECP384R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root")])
    root = _ca("Test Root", root_name, root_key, root_key, 1)
    intermediate = _ca("Test Intermediate", root.subject, int_key, root_key, 0)
    (tmp_path / "root_ca.crt").write_bytes(
        root.public_bytes(serialization.Encoding.PEM)
    )
    (tmp_path / "intermediate_ca.crt").write_bytes(
        intermediate.public_bytes(serialization.Encoding.PEM)
    )
    (tmp_path / "intermediate_ca.key").write_bytes(
        int_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    manager = InternalCAManager()
    manager.ca_dir = tmp_path
    manager.intermediate_ca_cert = tmp_path / "intermediate_ca.crt"
    manager.intermediate_ca_key = tmp_path / "intermediate_ca.key"
    manager.root_ca_cert = tmp_path / "root_ca.crt"
    manager.cert_db = tmp_path / "certificates.json"
    manager._load_private_key_with_migration = (  # type: ignore[method-assign]
        lambda path: serialization.load_pem_private_key(
            Path(path).read_bytes(), password=None
        )
    )
    ledger: dict = {}
    manager._record_issued_certificate = (  # type: ignore[method-assign]
        lambda serial, info: ledger.__setitem__(str(serial), info)
    )
    manager.revoke_certificate = AsyncMock(return_value={"success": True})  # type: ignore[method-assign]
    manager.ledger = ledger  # type: ignore[attr-defined]
    return manager, root, intermediate


def test_issued_certificate_is_a_household_leaf_the_verifier_accepts(fake_db, ca):
    from api.certificates.manager import CertificateManager

    manager, root, intermediate = ca
    key, session = _key_and_session()
    fake_db.users["kid"]["uuid"] = session["user_uuid"]
    fake_db.kv[f"{store._SESSION_PREFIX}sess-1"] = dict(session)
    with patch(
        "api.certificates.internal_ca.get_internal_ca_manager", return_value=manager
    ):
        out = asyncio.run(certs.issue_certificate(session, _csr(key)))

    leaf = x509.load_pem_x509_certificate(out["certificate_pem"].encode())
    ou = [
        a.value
        for a in leaf.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    ]
    assert ou == [certs.HOUSEHOLD_OU]
    uris = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "urn:gadnet:browser:sess-1" in uris.get_values_for_type(
        x509.UniformResourceIdentifier
    )
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert list(eku.value) == [ExtendedKeyUsageOID.CLIENT_AUTH] and not eku.critical
    assert manager.ledger[out["serial"]]["certificate_type"] == certs.CERTIFICATE_TYPE

    verifier = CertificateManager.__new__(
        CertificateManager
    )._verify_chain_with_policybuilder
    assert verifier(leaf, root, intermediate, "kid") is True
    assert fake_db.kv[f"browser:cert:{out['serial']}"]["session_id"] == "sess-1"


@pytest.mark.parametrize(
    ("failure", "refusal"),
    [
        ("mapping", "certificate_mapping_unavailable"),
        ("index", "certificate_index_unavailable"),
        ("revoked", "session_revoked"),
    ],
)
def test_failed_publication_withdraws_the_signed_certificate(
    fake_db, ca, monkeypatch, failure, refusal
):
    manager, _root, _int = ca
    key, session = _key_and_session()
    fake_db.users["kid"]["uuid"] = session["user_uuid"]
    fake_db.kv[f"{store._SESSION_PREFIX}sess-1"] = dict(session)
    if failure == "mapping":
        monkeypatch.setattr(fake_db, "set_durable", AsyncMock(return_value=False))
    elif failure == "index":
        monkeypatch.setattr(fake_db, "sadd", AsyncMock(return_value=0))
    else:
        original_sadd = fake_db.sadd

        async def mark_revoked_after_indexing(index, serial):
            added = await original_sadd(index, serial)
            fake_db.kv[f"{store._REVOKED_MARK_PREFIX}sess-1"] = True
            return added

        monkeypatch.setattr(fake_db, "sadd", mark_revoked_after_indexing)

    with (
        patch(
            "api.certificates.internal_ca.get_internal_ca_manager",
            return_value=manager,
        ),
        pytest.raises(certs.CertificateRefused, match=refusal),
    ):
        asyncio.run(certs.issue_certificate(session, _csr(key)))

    (serial,) = manager.ledger
    manager.revoke_certificate.assert_awaited_once_with(
        int(serial), reason="cessation_of_operation", actor="system"
    )


def test_revoking_the_session_revokes_its_certificate(fake_db, ca):
    manager, _root, _int = ca
    key, session = _key_and_session()
    fake_db.users["kid"]["uuid"] = session["user_uuid"]
    fake_db.kv["browser:session:sess-1"] = dict(session)
    with patch(
        "api.certificates.internal_ca.get_internal_ca_manager", return_value=manager
    ):
        out = asyncio.run(certs.issue_certificate(session, _csr(key)))
        assert asyncio.run(certs.session_for_serial(out["serial"])) is not None
        assert asyncio.run(store.revoke_session("sess-1", reason="logout"))

    manager.revoke_certificate.assert_awaited_once()
    assert int(manager.revoke_certificate.await_args.args[0]) == int(out["serial"])
    assert asyncio.run(certs.session_for_serial(out["serial"])) is None


def _jwk():
    return certs.public_key_jwk(ec.generate_private_key(ec.SECP256R1()).public_key())


def test_a_guardian_code_pairs_once(fake_db):
    code, ttl = asyncio.run(store.issue_enrol_code(username="kid", user_uuid="u-kid"))
    assert len(code) == 14 and code.count("-") == 2 and ttl > 0

    typed = code.lower().replace("-", " ")
    session = asyncio.run(
        store.redeem_enrol_code(code=typed, app_public_key_jwk=_jwk(), ip="10.0.0.5")
    )
    assert session["username"] == "kid"
    with pytest.raises(store.PairingRefused):
        asyncio.run(
            store.redeem_enrol_code(code=code, app_public_key_jwk=_jwk(), ip="10.0.0.5")
        )


def test_a_new_code_voids_the_previous_one(fake_db):
    first, _ = asyncio.run(store.issue_enrol_code(username="kid", user_uuid="u-kid"))
    asyncio.run(store.issue_enrol_code(username="kid", user_uuid="u-kid"))
    with pytest.raises(store.PairingRefused):
        asyncio.run(
            store.redeem_enrol_code(code=first, app_public_key_jwk=_jwk(), ip=None)
        )


def test_a_disabled_account_cannot_redeem(fake_db):
    code, _ = asyncio.run(store.issue_enrol_code(username="kid", user_uuid="u-kid"))
    fake_db.users["kid"]["is_active"] = False
    with pytest.raises(store.PairingRefused):
        asyncio.run(
            store.redeem_enrol_code(code=code, app_public_key_jwk=_jwk(), ip=None)
        )


@pytest.mark.parametrize("method", ["guardian", "passkey"])
def test_reusing_a_username_does_not_transfer_a_pairing_code(fake_db, method):
    verifier = "v" * 48
    if method == "guardian":
        code, _ = asyncio.run(store.issue_enrol_code(username="kid", user_uuid="u-kid"))
        redeem = store.redeem_enrol_code
        extra = {}
    else:
        code, _ = asyncio.run(
            store.issue_pair_code(
                username="kid",
                user_uuid="u-kid",
                code_challenge=store.pkce_challenge(verifier),
                redirect_uri="gadnet://paired",
                device_label="PC",
            )
        )
        redeem = store.redeem_pair_code
        extra = {"code_verifier": verifier}
    fake_db.users["kid"].update(uuid="replacement-parent", roles=["admin"])
    with pytest.raises(store.PairingRefused, match="user_unavailable"):
        asyncio.run(redeem(code=code, app_public_key_jwk=_jwk(), ip=None, **extra))


@pytest.mark.parametrize("change", ["disabled", "deleted", "replaced"])
def test_surviving_browser_credentials_cannot_outlive_the_account(fake_db, change):
    session = asyncio.run(
        store.create_session(
            username="kid",
            user_uuid="u-kid",
            app_public_key_jwk=_jwk(),
            device_label="PC",
            ip=None,
        )
    )
    token, _ = asyncio.run(store.issue_token(session["session_id"]))
    fake_db.kv["browser:cert:123"] = {
        "session_id": session["session_id"],
        "username": "kid",
    }
    assert asyncio.run(certs.session_for_serial("123")) is not None
    if change == "disabled":
        fake_db.users["kid"]["is_active"] = False
    elif change == "deleted":
        fake_db.users.pop("kid")
    else:
        fake_db.users["kid"].update(uuid="replacement-parent", roles=["admin"])
    assert asyncio.run(store.verify_tunnel_token(token, "192.0.2.10")) is None
    assert asyncio.run(store.tunnel_token_live(token)) is False
    assert asyncio.run(certs.session_for_serial("123")) is None
    assert asyncio.run(store.session_by_thumbprint(session["key_thumbprint"])) is None
    assert "browser:session_seen:" + session["session_id"] not in fake_db.kv


@pytest.mark.parametrize("stale", ["code", "session"])
@pytest.mark.parametrize("method", ["guardian", "passkey"])
def test_vault_unlock_cannot_transfer_between_reused_account_names(
    fake_db, stale, method
):
    fake_db.users["kid"].update(uuid="replacement-parent", policy_roles=["child"])
    old_uuid = "u-kid"
    new_uuid = "replacement-parent"
    session = {
        "username": "kid",
        "user_uuid": old_uuid if stale == "session" else new_uuid,
    }
    code_uuid = old_uuid if stale == "code" else new_uuid
    verifier = "v" * 48
    if method == "guardian":
        code, _ = asyncio.run(
            store.issue_enrol_code(username="kid", user_uuid=code_uuid)
        )
        extra = {"enrol_code": code}
    else:
        code, _ = asyncio.run(
            store.issue_pair_code(
                username="kid",
                user_uuid=code_uuid,
                code_challenge=store.pkce_challenge(verifier),
                redirect_uri="gadnet://paired",
                device_label="PC",
            )
        )
        extra = {"code": code, "code_verifier": verifier}
    with pytest.raises(store.PairingRefused, match="user_unavailable"):
        asyncio.run(store.unlock_vault(session=session, **extra))


def test_withdrawal_voids_an_unredeemed_code(fake_db):
    code, _ = asyncio.run(store.issue_enrol_code(username="kid", user_uuid="u-kid"))
    asyncio.run(store.revoke_all_for_user("kid", reason="logout"))
    with pytest.raises(store.PairingRefused):
        asyncio.run(
            store.redeem_enrol_code(code=code, app_public_key_jwk=_jwk(), ip=None)
        )


@pytest.mark.parametrize("change", ["disabled", "deleted", "replaced"])
def test_gateway_cached_access_and_open_tunnels_recheck_identity(fake_db, change):
    from api.browser.gateway import Authenticator

    async def scenario():
        session = await store.create_session(
            username="kid",
            user_uuid="u-kid",
            app_public_key_jwk=_jwk(),
            device_label="PC",
            ip=None,
        )
        token, _ = await store.issue_token(session["session_id"])
        auth = Authenticator()
        principal = await auth.from_header("Bearer " + token, "192.0.2.10")
        assert principal is not None
        assert await auth.principal_alive(principal) is True
        if change == "disabled":
            fake_db.users["kid"]["is_active"] = False
        elif change == "deleted":
            fake_db.users.pop("kid")
        else:
            fake_db.users["kid"].update(uuid="replacement-parent", roles=["admin"])
        assert await auth.from_header("Bearer " + token, "192.0.2.10") is None
        assert await auth.principal_alive(principal) is False

    asyncio.run(scenario())


@pytest.fixture
def listener_client():
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    return TestClient(
        create_browser_api_app(),
        base_url="https://gadnet:8445",
        client=("192.168.1.20", 50000),
    )


def test_listener_serves_nothing_but_browser_routes(listener_client):
    assert listener_client.get("/admin/").status_code == 404
    assert listener_client.get("/admin/api/users").status_code == 404
    assert listener_client.get("/browser/sessions").status_code == 404
    assert listener_client.get("/auth/login").status_code == 404
    assert listener_client.get("/member/").status_code == 401


def test_household_pages_live_on_the_listener(listener_client):
    with (
        patch("api.browser.routes.is_admin_configured", AsyncMock(return_value=True)),
        patch("api.browser.routes._limited", AsyncMock(return_value=False)),
    ):
        page = listener_client.get("/browser/pair")
    assert page.status_code == 400
    assert "Pair the GADNET Browser" in page.text
    assert page.headers["x-frame-options"] == "DENY"
    css = listener_client.get("/static/css/setup-portal.css")
    assert css.status_code == 200 and "text/css" in css.headers["content-type"]


def test_the_update_index_is_served_on_the_listener(listener_client):
    with patch(
        "api.onboarding.routes.is_admin_configured", AsyncMock(return_value=False)
    ):
        assert listener_client.get("/browser/apps/latest.json").status_code == 404
    with (
        patch(
            "api.onboarding.routes.is_admin_configured", AsyncMock(return_value=True)
        ),
        patch(
            "api.onboarding.routes.latest_apps",
            lambda: {
                "windows": {
                    "platform": "windows",
                    "version": "0.2.0",
                    "filename": "gadnet-browser-0.2.0-x64-setup.exe",
                    "size": 10,
                    "sha256": "ab" * 32,
                    "signer_fingerprint": "cd" * 32,
                    "released": "2026-09-28",
                }
            },
        ),
        patch("api.onboarding.routes.setup_payload", lambda: {"host": "gadnet"}),
    ):
        r = listener_client.get("/browser/apps/latest.json")
    assert r.status_code == 200
    assert r.json()["apps"]["windows"]["version"] == "0.2.0"
    assert r.headers["cache-control"] == "no-cache"
    assert listener_client.get("/browser/apps/windows/nope.exe").status_code == 404
    with patch(
        "api.auth.enrol.endpoints.is_admin_configured", AsyncMock(return_value=True)
    ), patch("api.auth.enrol.endpoints._limited", AsyncMock(return_value=False)), patch(
        "api.auth.services.member_enrolment.resolve", AsyncMock(return_value=None)
    ):
        enrol = listener_client.get("/auth/enrol/" + "a" * 43)
    assert enrol.status_code in (404, 410)


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://evil.example"},
        {"Origin": "https://admin.gadnet:8443"},
        {"Sec-Fetch-Site": "cross-site"},
    ],
)
def test_page_posts_refuse_a_foreign_origin(listener_client, headers):
    response = listener_client.post(
        "/auth/enrol/" + "a" * 43 + "/options", json={}, headers=headers
    )
    assert response.status_code == 403
    response = listener_client.post("/browser/pair/challenge", json={}, headers=headers)
    assert response.status_code == 403


def test_same_origin_page_post_passes_the_gate(listener_client):
    with patch(
        "api.auth.enrol.endpoints.is_admin_configured", AsyncMock(return_value=False)
    ):
        response = listener_client.post(
            "/auth/enrol/" + "a" * 43 + "/options",
            json={},
            headers={"Origin": "https://gadnet:8445", "Sec-Fetch-Site": "same-origin"},
        )
    assert response.status_code != 403


def test_root_ca_is_served_on_the_listener(tmp_path):
    from cryptography import x509 as _x509
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    key = ec.generate_private_key(ec.SECP256R1())
    name = _x509.Name([_x509.NameAttribute(NameOID.COMMON_NAME, "Root")])
    root = (
        _x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(_NOW - timedelta(days=1))
        .not_valid_after(_NOW + timedelta(days=10))
        .sign(key, hashes.SHA256())
    )
    ca = tmp_path / "root_ca.crt"
    ca.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    with patch(
        "api.browser.listener._get_system_value",
        side_effect=lambda k, d=None, *a: str(ca) if k == "CA_CERT_PATH" else d,
    ):
        client = TestClient(create_browser_api_app(), base_url="https://gadnet:8445")
    response = client.get("/ca.pem")
    assert response.status_code == 200
    assert response.content == ca.read_bytes()


def test_enrol_link_and_webauthn_origin_point_at_the_listener():
    from api.auth.services.member_enrolment import enrol_url
    from api.core.config import get_config

    assert enrol_url("TOKEN") == "https://gadnet.lan:8445/auth/enrol/TOKEN"
    assert "https://gadnet.lan:8445" in get_config().security.WEBAUTHN_ALLOWED_ORIGINS


def test_policy_needs_a_certificate_or_token(listener_client):
    with patch("api.browser.store.verify_tunnel_token", AsyncMock(return_value=None)):
        response = listener_client.get(
            "/browser/policy", headers={"Authorization": "Bearer nope"}
        )
    assert response.status_code == 401
    assert listener_client.get("/browser/policy").status_code == 401


def test_a_household_certificate_reaches_the_snapshot(listener_client):
    session = {"session_id": "sess-1", "username": "kid", "user_uuid": "u-kid"}
    with (
        patch(
            "api.browser.listener.resolve_certificate", AsyncMock(return_value=session)
        ),
        patch(
            "api.browser.policy.effective_policy_for_user",
            AsyncMock(return_value={"version": "v1", "username": "kid"}),
        ),
    ):
        response = listener_client.get("/browser/policy")
    assert response.status_code == 200, response.text[:200]
    assert response.json()["username"] == "kid"
