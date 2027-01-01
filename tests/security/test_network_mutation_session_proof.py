import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["ssh", "ports", "switch"])
@pytest.mark.parametrize(
    "case",
    [
        "no-token",
        "legacy-marker",
        "other-session",
        "other-login",
        "other-user",
        "expired",
        "future",
        "revoked-token",
        "other-purpose",
        "other-certificate-owner",
    ],
)
async def test_network_mutations_reject_unbound_proof(monkeypatch, target, case):
    from api.admin.routes import ports, switch
    from api.admin.ssh import routes as ssh
    from api.auth import fresh_proof
    from api.security.manager import security_manager

    monkeypatch.setattr(ssh, "household_surface_active", lambda: True)
    monkeypatch.setattr(ports.service, "household_active", lambda: True)
    route = {"ssh": ssh, "ports": ports, "switch": switch}[target]
    now = int(time.time())
    payload = {
        "type": "access",
        "username": "boss",
        "sid": "proof-session",
        "auth_proof_id": "proof-login",
    }
    request = SimpleNamespace(
        state=SimpleNamespace(tls_cert_verified=False),
        headers={"authorization": "Bearer proof-access-token"},
        cookies={},
    )
    key = "webauthn:session-proof:boss:proof-session:proof-login:admin"
    deadline = now - 10
    if case == "no-token":
        request.headers.clear()
    elif case == "legacy-marker":
        key = "webauthn:last_verified:boss"
    elif case == "other-session":
        payload["sid"] = "other-session"
    elif case == "other-login":
        payload["auth_proof_id"] = "other-login"
    elif case == "other-user":
        payload["username"] = "other-user"
    elif case == "expired":
        deadline = now - 3600
    elif case == "future":
        deadline = now + 3600
    elif case == "other-purpose":
        key = key.removesuffix("admin") + "key-export"
    elif case == "other-certificate-owner":
        request.state.tls_cert_verified = True
        request.state.cert_username = "other-user"

    async def get_proof(requested_key):
        return deadline if requested_key == key else None

    monkeypatch.setattr(fresh_proof, "db", SimpleNamespace(get=get_proof))
    validator = AsyncMock(return_value=None if case == "revoked-token" else payload)
    monkeypatch.setattr(security_manager, "validate_jwt_token", validator)
    with pytest.raises(HTTPException) as error:
        await route._require_fresh_proof(request, "boss")
    assert error.value.status_code == 401
    assert error.value.detail["step_up_required"] is True
