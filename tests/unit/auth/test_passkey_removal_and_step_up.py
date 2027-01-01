from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from fastapi.testclient import TestClient
from tests.unit.auth import test_webauthn_eddsa_assertion as assertion

import api.auth.credentials.manager as cm
import api.auth.dependencies as deps
import api.auth.webauthn.manager as wm
from api.admin import pwa
from api.admin.routes import webauthn as webauthn_routes
from api.core.exceptions import WebAuthnError
from api.core.route_inventory import iter_routes

UID = "11111111-2222-3333-4444-555555555555"
OLD = assertion.CRED_ID
NEW = "TkVXLWNyZWQtaWQtMDAwMg"
LIST_KEY = f"user_webauthn_creds:{UID}"


def _row(private_key, credential_id, account_uuid=None, primary=False):
    row = assertion._credential(assertion._spki(private_key), -7)
    return row | {
        "credential_id": credential_id,
        "name": credential_id,
        "device_name": credential_id,
        "account_uuid": account_uuid,
        "is_primary": primary,
    }


class _Db(assertion._FakeDb):
    file_backend = None

    def __init__(self, rows):
        super().__init__(rows[0])
        self.store.pop(f"user_webauthn_creds:{assertion.USERNAME}", None)
        self.store[LIST_KEY] = [dict(row) for row in rows]
        for row in rows:
            self.store[f"webauthn_credential:{row['credential_id']}"] = dict(row)
        self.refuse_delete = False

    async def delete_confirmed(self, key, **_):
        if self.refuse_delete:
            return False
        self.store.pop(key, None)
        return True

    def listed(self):
        return [row["credential_id"] for row in self.store[LIST_KEY]]


@pytest.fixture
def setup(monkeypatch):
    @asynccontextmanager
    async def no_lock(*_args, **_kwargs):
        yield

    def _setup(account_uuid=None, primary=NEW):
        keys = {OLD: ec.generate_private_key(ec.SECP256R1())}
        keys[NEW] = ec.generate_private_key(ec.SECP256R1())
        db = _Db(
            [
                _row(key, cred_id, account_uuid, primary=cred_id == primary)
                for cred_id, key in keys.items()
            ]
        )

        async def update(key, func, **_):
            db.store[key] = func(db.store[key])
            return db.store[key]

        for module in (cm, wm):
            monkeypatch.setattr(module, "db", db)
            monkeypatch.setattr(module, "account_lock", no_lock)
            monkeypatch.setattr(module, "webauthn_storage_lock", no_lock)
            monkeypatch.setattr(module, "atomic_update_with_retry", update)
        monkeypatch.setattr(cm.audit_logger, "log_event", AsyncMock())
        monkeypatch.setattr(wm.audit_logger, "log_security_event", AsyncMock())
        monkeypatch.setattr(wm.asyncio, "sleep", AsyncMock())
        manager = wm.WebAuthnManager()
        manager.rp_id = assertion.RP_ID
        monkeypatch.setattr(manager, "_check_rate_limit", AsyncMock(return_value=True))
        monkeypatch.setattr(manager, "_validate_origin", AsyncMock(return_value=True))
        return db, manager, keys[OLD]

    return _setup


async def _sign_in(manager, private_key):
    ok, _user = await manager.verify_authentication(
        assertion._assertion(private_key, -7), username=None
    )
    return ok


@pytest.mark.parametrize("account_uuid", [None, UID])
async def test_removed_passkey_no_longer_signs_in(setup, account_uuid):
    db, manager, key = setup(account_uuid)
    assert await cm.CredentialManager().remove_credential(assertion.USERNAME, OLD)
    assert db.listed() == [NEW]
    assert f"webauthn_credential:{OLD}" not in db.store
    assert f"webauthn_credential:{NEW}" in db.store
    assert await _sign_in(manager, key) is False


async def test_passkey_removed_by_an_older_version_no_longer_signs_in(setup):
    db, manager, key = setup()
    db.store[LIST_KEY] = [r for r in db.store[LIST_KEY] if r["credential_id"] != OLD]
    assert f"webauthn_credential:{OLD}" in db.store
    assert await _sign_in(manager, key) is False


@pytest.mark.parametrize("shape", ["uuid", "username", "wrapped"])
async def test_listed_legacy_passkey_still_signs_in(setup, shape):
    db, manager, key = setup()
    if shape == "username":
        db.store[f"user_webauthn_creds:{assertion.USERNAME}"] = db.store.pop(LIST_KEY)
    elif shape == "wrapped":
        db.store[LIST_KEY] = {"credentials": db.store[LIST_KEY]}
    assert await _sign_in(manager, key) is True


async def test_unconfirmed_removal_is_an_error_and_keeps_the_list(setup):
    db, _manager, _key = setup()
    db.refuse_delete = True
    with pytest.raises(WebAuthnError):
        await cm.CredentialManager().remove_credential(assertion.USERNAME, OLD)
    assert db.listed() == [OLD, NEW]


async def test_primary_last_and_unknown_passkeys_are_kept(setup):
    db, _manager, _key = setup(primary=OLD)
    manager = cm.CredentialManager()
    with pytest.raises(ValueError, match="primary"):
        await manager.remove_credential(assertion.USERNAME, OLD)
    assert await manager.remove_credential(assertion.USERNAME, "unknown") is False
    db.store[LIST_KEY] = db.store[LIST_KEY][:1]
    with pytest.raises(ValueError, match="last"):
        await manager.remove_credential(assertion.USERNAME, OLD)
    assert f"webauthn_credential:{OLD}" in db.store


def test_unverified_transfer_routes_are_gone():
    from api.app_factory import create_app

    paths = {str(entry) for entry in iter_routes(create_app())}
    assert any("/credentials/remove" in path for path in paths)
    assert not [path for path in paths if "credentials/transfer" in path]


def _client(monkeypatch, path, endpoint, proof):
    user = SimpleNamespace(username="admin", roles=["admin"])
    issued = AsyncMock(return_value={"challenge": "c"})
    fake = SimpleNamespace(
        generate_registration_options=issued,
        list_user_credentials=AsyncMock(return_value=[]),
    )
    monkeypatch.setattr(webauthn_routes, "webauthn_manager", fake)
    monkeypatch.setattr(pwa, "webauthn_manager", fake)
    monkeypatch.setattr(webauthn_routes.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(
        "api.auth.fresh_proof.has_fresh_proof", AsyncMock(return_value=proof)
    )
    app = FastAPI()
    app.post(path)(endpoint)
    app.dependency_overrides[deps.require_admin] = lambda: user
    app.dependency_overrides[deps.verify_csrf_token_state_changing] = lambda: True
    return TestClient(app), issued


@pytest.mark.parametrize(
    "endpoint",
    [webauthn_routes.begin_webauthn_registration, pwa.register_new_credential],
)
def test_adding_a_passkey_needs_a_fresh_proof(monkeypatch, endpoint):
    client, issued = _client(monkeypatch, "/begin", endpoint, proof=False)
    answer = client.post("/begin", json={"credential_name": "Phone"})
    assert answer.status_code == 401
    assert answer.json()["detail"]["step_up_required"] is True
    assert answer.json()["detail"]["username"] == "admin"
    issued.assert_not_awaited()

    client, issued = _client(monkeypatch, "/begin", endpoint, proof=True)
    assert client.post("/begin", json={"credential_name": "Phone"}).is_success
    issued.assert_awaited_once()
