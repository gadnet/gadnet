from __future__ import annotations

import asyncio
import base64
import json
import time
import uuid
from unittest.mock import AsyncMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
from test_browser_certificate import FakeDB, ca  # noqa: F401

from api.browser import certs, store


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class AppKey:
    def __init__(self) -> None:
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.jwk = certs.public_key_jwk(self.private.public_key())

    def proof(self, htu: str, nonce: str | None = None) -> str:
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk}
        claims = {
            "htm": "POST",
            "htu": htu,
            "iat": int(time.time()),
            "jti": uuid.uuid4().hex,
        }
        if nonce is not None:
            claims["nonce"] = nonce
        signing_input = (
            f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
        )
        der = self.private.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return f"{signing_input}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"

    def csr(self) -> str:
        request = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app")]))
            .sign(self.private, hashes.SHA256())
        )
        return request.public_bytes(serialization.Encoding.PEM).decode()


@pytest.fixture
def env(ca):  # noqa: F811
    manager, _root, _int = ca
    db = FakeDB()
    db.users["kid"] = {
        "username": "kid",
        "uuid": "u-kid",
        "policy_roles": ["child"],
        "is_active": True,
    }
    with (
        patch.object(store, "db", db),
        patch.object(certs, "db", db),
        patch(
            "api.certificates.internal_ca.get_internal_ca_manager", return_value=manager
        ),
        patch("api.browser.routes.is_admin_configured", AsyncMock(return_value=True)),
        patch("api.browser.routes._limited", AsyncMock(return_value=False)),
        patch(
            "api.browser.routes.audit_logger.log_security_event",
            AsyncMock(return_value=None),
        ),
    ):
        yield db


def _flow(client, base: str) -> None:
    code, _ttl = asyncio.run(store.issue_enrol_code(username="kid", user_uuid="u-kid"))
    key = AppKey()

    redeem_url = f"{base}/browser/pair/redeem"
    response = client.post(
        "/browser/pair/redeem",
        json={"enrol_code": code, "app_public_key_jwk": key.jwk, "csr": key.csr()},
        headers={"DPoP": key.proof(redeem_url)},
    )
    assert response.status_code == 200, response.text[:300]
    body = response.json()
    assert body["username"] == "kid" and body["token"]
    assert body["certificate"]["serial"], body
    first_serial = body["certificate"]["serial"]
    nonce = response.headers["DPoP-Nonce"]

    cert_url = f"{base}/browser/cert"
    renewed = client.post(
        "/browser/cert",
        json={"csr": key.csr()},
        headers={"DPoP": key.proof(cert_url, nonce=nonce)},
    )
    assert renewed.status_code == 200, renewed.text[:300]
    assert renewed.json()["serial"] != first_serial

    other = AppKey()
    refused = client.post(
        "/browser/cert",
        json={"csr": other.csr()},
        headers={"DPoP": key.proof(cert_url, nonce=renewed.headers["DPoP-Nonce"])},
    )
    assert refused.status_code == 400
    assert refused.json()["error"] == "key_mismatch"


def test_flow_on_the_browser_api_listener(env):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    client = TestClient(create_browser_api_app(), base_url="https://gadnet:8445")
    _flow(client, "https://gadnet:8445")


@pytest.mark.asyncio
@pytest.mark.parametrize("reopen", [False, True])
async def test_owned_child_guardian_code_offers_passkey_setup(env, reopen):
    from urllib.parse import urlsplit

    from httpx import ASGITransport, AsyncClient

    from api.auth.services import member_enrolment
    from api.browser.listener import create_browser_api_app

    code, _ttl = await store.issue_enrol_code(username="kid", user_uuid="u-kid")
    key = AppKey()
    active = AsyncMock(return_value=False)
    mac = "aa:bb:cc:dd:ee:01"
    observed_mac = AsyncMock(return_value=None if reopen else mac)
    transport = ASGITransport(app=create_browser_api_app())
    with (
        patch(
            "api.auth.enrol.endpoints.is_admin_configured", AsyncMock(return_value=True)
        ),
        patch("api.auth.enrol.endpoints._limited", AsyncMock(return_value=False)),
        patch.object(member_enrolment, "db", env),
        patch.object(member_enrolment, "_owns_device", AsyncMock(return_value=True)),
        patch.object(member_enrolment, "has_active_passkey", active),
        patch("api.browser.posture.device_mac_for_ip", observed_mac),
    ):
        async with AsyncClient(
            transport=transport, base_url="https://gadnet:8445"
        ) as client:
            response = await client.post(
                "/browser/pair/redeem",
                json={
                    "enrol_code": code,
                    "app_public_key_jwk": key.jwk,
                    "prepare_passkey": not reopen,
                },
                headers={"DPoP": key.proof("https://gadnet:8445/browser/pair/redeem")},
            )
            assert response.status_code == 200
            body = response.json()
            auth = {"Authorization": f"Bearer {body['token']}"}
            if reopen:
                assert "passkey_setup_url" not in body
                observed_mac.return_value = mac
                new_code, _ttl = await store.issue_enrol_code(
                    username="kid", user_uuid="u-kid"
                )
                unlock = await client.post(
                    "/browser/vault/unlock",
                    json={"enrol_code": new_code, "prepare_passkey": True},
                    headers={
                        "DPoP": key.proof(
                            "https://gadnet:8445/browser/vault/unlock",
                            response.headers["DPoP-Nonce"],
                        )
                    },
                )
                assert unlock.status_code == 200
                body = unlock.json()
                assert body["vault_key"]
            enrol_path = urlsplit(body["passkey_setup_url"]).path
            page = await client.get(enrol_path)
            assert page.status_code == 200 and 'value="platform" checked' in page.text
            assert (await client.get("/browser/passkey-status")).status_code == 401
            status = await client.get("/browser/passkey-status", headers=auth)
            assert status.json() == {"registered": False}
            active.return_value = True
            status = await client.get("/browser/passkey-status", headers=auth)
            assert status.json() == {"registered": True}


@pytest.fixture(scope="module")
def main_app():
    from api.core.startup_state import StartupPhase, get_startup_state_manager

    manager = get_startup_state_manager()
    for phase in (
        StartupPhase.ENV_LOADING,
        StartupPhase.ENV_LOADED,
        StartupPhase.CONFIG_INITIALIZING,
        StartupPhase.CONFIG_READY,
    ):
        try:
            manager.set_phase(phase)
        except Exception:
            pass
    from api.app_factory import create_app

    return create_app()


def test_flow_through_the_full_main_app(env, main_app):
    from fastapi.testclient import TestClient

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
            base_url="https://admin.gadnet:8443",
            raise_server_exceptions=False,
        )
        _flow(client, "https://admin.gadnet:8443")
